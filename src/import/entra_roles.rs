use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use super::entra_inventory::valid_page;
use crate::model::{
    Entity, EntityKind, Environment, EvidenceStatus, Limits, Relationship, RelationshipKind,
    Snapshot, ValidationError, validate_id,
};

pub(super) const FORMAT: &str = "microsoft_graph_v1_directory_role_assignments";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Export {
    #[serde(rename = "format")]
    _format: String,
    tenant_id: String,
    snapshot: Snapshot,
    role_definitions: Collection<RoleDefinition>,
    role_assignments: Collection<RoleAssignment>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Collection<T> {
    tenant_id: String,
    request_path: String,
    captured_at: DateTime<Utc>,
    page_count: usize,
    record_count: usize,
    pages: Vec<Page<T>>,
}

#[derive(Deserialize)]
struct Page<T> {
    #[serde(rename = "@odata.context")]
    context: String,
    #[serde(rename = "@odata.nextLink")]
    next: Option<String>,
    value: Vec<T>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RoleDefinition {
    id: String,
    display_name: String,
    is_built_in: Option<bool>,
    is_enabled: Option<bool>,
    is_privileged: Option<bool>,
    template_id: Option<String>,
    deleted_date_time: Option<DateTime<Utc>>,
    #[serde(rename = "@odata.type")]
    object_type: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RoleAssignment {
    id: String,
    principal_id: String,
    role_definition_id: String,
    directory_scope_id: String,
    app_scope_id: Option<String>,
    resource_scope: Option<String>,
    #[serde(rename = "@odata.type")]
    object_type: Option<String>,
}

impl<T> Collection<T> {
    fn validate(
        &self,
        tenant: &str,
        cutoff: DateTime<Utc>,
        resource: &str,
    ) -> Result<(), ValidationError> {
        let path = format!("roleManagement/directory/{resource}");
        if self.tenant_id != tenant
            || self.captured_at > cutoff
            || self.request_path != format!("/v1.0/{path}")
        {
            return Err(issue(
                "entra_role_scope",
                format!(
                    "{resource} must match the declared tenant, directory endpoint and capture cutoff"
                ),
            ));
        }
        let pages = self.pages.len();
        let context = format!("https://graph.microsoft.com/v1.0/$metadata#{path}");
        if pages == 0
            || pages != self.page_count
            || self
                .pages
                .iter()
                .map(|page| page.value.len())
                .sum::<usize>()
                != self.record_count
            || !self.pages.iter().enumerate().all(|(index, page)| {
                valid_page(
                    &page.context,
                    &context,
                    page.next.as_deref(),
                    index + 1 < pages,
                )
            })
        {
            return Err(issue(
                "entra_role_page",
                format!("{resource} has inconsistent counts, context or paging markers"),
            ));
        }
        Ok(())
    }

    fn rows(&self) -> impl Iterator<Item = (usize, usize, &T)> {
        self.pages.iter().enumerate().flat_map(|(page, records)| {
            records
                .value
                .iter()
                .enumerate()
                .map(move |(row, record)| (page + 1, row + 1, record))
        })
    }

    fn evidence(&self, page: usize, row: usize, id: &str) -> String {
        format!(
            "Microsoft Graph {} (captured {}) page {page} record {row} (id {id})",
            self.request_path,
            self.captured_at.to_rfc3339(),
        )
    }
}

pub(super) fn parse(input: &[u8], limits: Limits) -> Result<Snapshot, ValidationError> {
    let Export {
        tenant_id,
        mut snapshot,
        role_definitions,
        role_assignments,
        ..
    } = serde_json::from_slice(input).map_err(|error| {
        issue(
            "entra_role_schema",
            format!(
                "invalid Entra directory role export at line {}, column {}",
                error.line(),
                error.column()
            ),
        )
    })?;
    validate_id(&tenant_id)?;
    if tenant_id.contains(':') {
        return Err(issue(
            "entra_role_scope",
            "tenant ID must fit one namespace segment",
        ));
    }
    role_definitions.validate(&tenant_id, snapshot.captured_at, "roleDefinitions")?;
    role_assignments.validate(&tenant_id, snapshot.captured_at, "roleAssignments")?;
    if snapshot
        .entities
        .len()
        .saturating_add(role_definitions.record_count)
        > limits.entities
    {
        return Err(ValidationError::Limit("entity count"));
    }
    if snapshot
        .relationships
        .len()
        .saturating_add(role_assignments.record_count)
        > limits.relationships
    {
        return Err(ValidationError::Limit("relationship count"));
    }
    if snapshot
        .relationships
        .iter()
        .any(|edge| edge.kind != RelationshipKind::MemberOf)
    {
        return Err(issue(
            "entra_role_scope",
            "base snapshot can contain direct membership evidence only",
        ));
    }

    let prefix = format!("entra:{tenant_id}:");
    let mut principals = BTreeMap::new();
    for entity in &snapshot.entities {
        let Some(object) = entity.properties.get("directory_object_id") else {
            return Err(issue(
                "entra_role_scope",
                "base inventory entities require a directory_object_id",
            ));
        };
        validate_id(object)?;
        if entity.environment != Environment::EntraId
            || entity.authority != tenant_id
            || entity.id.strip_prefix(&prefix) != Some(object)
            || entity.kind == EntityKind::DirectoryRole
        {
            return Err(issue(
                "entra_role_scope",
                "base inventory must use the declared tenant and normalized directory object IDs",
            ));
        }
        if principals.insert(object.as_str(), entity).is_some() {
            return Err(issue(
                "entra_role_duplicate",
                "duplicate directory object ID in inventory",
            ));
        }
    }

    let mut roles = BTreeMap::new();
    for (page, row, definition) in role_definitions.rows() {
        validate_id(&definition.id)?;
        if definition.deleted_date_time.is_some()
            || definition
                .object_type
                .as_deref()
                .is_some_and(|kind| kind != "#microsoft.graph.unifiedRoleDefinition")
        {
            return Err(issue(
                "entra_role_type",
                "expected an active directory role definition",
            ));
        }
        let mut properties = BTreeMap::from([("role_definition_id".into(), definition.id.clone())]);
        if let Some(template) = &definition.template_id {
            properties.insert("role_template_id".into(), template.clone());
        }
        for (key, value) in [
            ("role_builtin", definition.is_built_in),
            ("role_enabled_for_assignment", definition.is_enabled),
        ] {
            if let Some(value) = value {
                properties.insert(key.into(), value.to_string());
            }
        }
        let role = Entity {
            id: format!("entra-role:{tenant_id}:{}", definition.id),
            name: definition.display_name.clone(),
            kind: EntityKind::DirectoryRole,
            environment: Environment::EntraId,
            authority: tenant_id.clone(),
            criticality: Default::default(),
            privileged: definition.is_privileged,
            guest: None,
            enabled: None,
            last_activity_at: None,
            properties,
            evidence: role_definitions.evidence(page, row, &definition.id),
        };
        if roles.insert(definition.id.as_str(), role).is_some() {
            return Err(issue(
                "entra_role_duplicate",
                "duplicate role definition ID",
            ));
        }
    }

    let mut assignment_ids = BTreeSet::new();
    let mut grants = BTreeSet::new();
    for (page, row, assignment) in role_assignments.rows() {
        if assignment.id.is_empty()
            || assignment.id.len() > 256
            || !assignment.id.bytes().all(|byte| byte.is_ascii_graphic())
        {
            return Err(issue(
                "entra_role_schema",
                "invalid opaque role assignment ID",
            ));
        }
        validate_id(&assignment.principal_id)?;
        validate_id(&assignment.role_definition_id)?;
        if assignment.directory_scope_id != "/"
            || assignment.app_scope_id.is_some()
            || assignment
                .resource_scope
                .as_deref()
                .is_some_and(|scope| scope != "/")
        {
            return Err(issue(
                "entra_role_scope",
                "expected a tenant-wide directory role assignment",
            ));
        }
        if assignment
            .object_type
            .as_deref()
            .is_some_and(|kind| kind != "#microsoft.graph.unifiedRoleAssignment")
        {
            return Err(issue(
                "entra_role_type",
                "expected a directory role assignment record",
            ));
        }
        let principal = principals
            .get(assignment.principal_id.as_str())
            .ok_or_else(|| {
                issue(
                    "entra_role_reference",
                    format!("missing inventory principal {}", assignment.principal_id),
                )
            })?;
        if !principal.kind.is_principal()
            || (principal.kind == EntityKind::Group
                && principal
                    .properties
                    .get("assignable_to_role")
                    .map(String::as_str)
                    == Some("false"))
        {
            return Err(issue(
                "entra_role_type",
                "directory role assignments require a supported principal or role-assignable group",
            ));
        }
        let role = roles
            .get(assignment.role_definition_id.as_str())
            .ok_or_else(|| {
                issue(
                    "entra_role_reference",
                    format!("missing role definition {}", assignment.role_definition_id),
                )
            })?;
        if !assignment_ids.insert(assignment.id.as_str())
            || !grants.insert((principal.id.as_str(), role.id.as_str()))
        {
            return Err(issue(
                "entra_role_duplicate",
                "repeated role assignment ID or tenant-wide grant",
            ));
        }
        snapshot.relationships.push(Relationship {
            id: format!(
                "entra-role-grant:{:x}",
                Sha256::digest([principal.id.as_bytes(), b"\0", role.id.as_bytes()].concat()),
            ),
            from: principal.id.clone(),
            to: role.id.clone(),
            kind: RelationshipKind::RoleAssignment,
            status: EvidenceStatus::Observed,
            evidence: role_assignments.evidence(page, row, &assignment.id),
        });
    }
    snapshot.entities.extend(roles.into_values());
    Ok(snapshot)
}

fn issue(code: &'static str, message: impl Into<String>) -> ValidationError {
    ValidationError::Import {
        code,
        message: message.into(),
    }
}
