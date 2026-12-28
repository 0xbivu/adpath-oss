use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use super::entra_inventory::valid_page;
use crate::model::{
    Entity, EntityKind, Environment, EvidenceStatus, Limits, Relationship, RelationshipKind,
    Snapshot, ValidationError, validate_id,
};

pub const FORMAT: &str = "microsoft_graph_v1_group_memberships";
const CONTEXT: &str = "https://graph.microsoft.com/v1.0/$metadata#directoryObjects";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Export {
    #[serde(rename = "format")]
    _format: String,
    tenant_id: String,
    snapshot: Snapshot,
    collections: Vec<Collection>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Collection {
    tenant_id: String,
    request_path: String,
    captured_at: DateTime<Utc>,
    page_count: usize,
    record_count: usize,
    pages: Vec<Page>,
}

#[derive(Deserialize)]
struct Page {
    #[serde(rename = "@odata.context")]
    context: String,
    #[serde(rename = "@odata.nextLink")]
    next: Option<String>,
    value: Vec<Member>,
}

#[derive(Deserialize)]
struct Member {
    id: String,
    #[serde(rename = "@odata.type")]
    object_type: Option<String>,
}

pub fn parse(input: &[u8], limits: Limits) -> Result<Snapshot, ValidationError> {
    let Export {
        tenant_id,
        mut snapshot,
        collections,
        ..
    } = serde_json::from_slice(input).map_err(|error| {
        issue(
            "entra_membership_schema",
            format!(
                "invalid Entra membership export at line {}, column {}",
                error.line(),
                error.column()
            ),
        )
    })?;
    validate_id(&tenant_id)?;
    if snapshot.entities.len() > limits.entities {
        return Err(ValidationError::Limit("entity count"));
    }
    if !snapshot.relationships.is_empty() || collections.is_empty() {
        return Err(issue(
            "entra_membership_scope",
            "supply a relationship-free Entra inventory and at least one membership collection",
        ));
    }
    let mut directory = BTreeMap::new();
    let prefix = format!("entra:{tenant_id}:");
    for entity in &snapshot.entities {
        let Some(object) = entity.properties.get("directory_object_id") else {
            return Err(issue(
                "entra_membership_scope",
                "inventory entities require a directory_object_id",
            ));
        };
        validate_id(object)?;
        if entity.environment != Environment::EntraId
            || entity.authority != tenant_id
            || entity.id.strip_prefix(&prefix) != Some(object)
        {
            return Err(issue(
                "entra_membership_scope",
                "inventory entries must use the declared tenant and its normalized object IDs",
            ));
        }
        if directory.insert(object.as_str(), entity).is_some() {
            return Err(issue(
                "entra_membership_duplicate",
                "duplicate directory object ID in inventory",
            ));
        }
    }

    let mut exported_groups = BTreeSet::new();
    for collection in &collections {
        if collection.tenant_id != tenant_id || collection.captured_at > snapshot.captured_at {
            return Err(issue(
                "entra_membership_scope",
                "collection tenant or capture time is outside the inventory scope",
            ));
        }
        let group_id = collection
            .request_path
            .strip_prefix("/v1.0/groups/")
            .and_then(|path| path.strip_suffix("/members"))
            .ok_or_else(|| {
                issue(
                    "entra_membership_scope",
                    "collection must use a direct v1.0 group members path",
                )
            })?;
        validate_id(group_id)?;
        let group = directory
            .get(group_id)
            .filter(|entity| entity.kind == EntityKind::Group)
            .ok_or_else(|| {
                issue(
                    "entra_membership_reference",
                    format!("group {group_id} is missing from the inventory"),
                )
            })?;
        if !exported_groups.insert(group_id) {
            return Err(issue(
                "entra_membership_duplicate",
                format!("duplicate export for group {group_id}"),
            ));
        }
        let page_count = collection.pages.len();
        let record_count = collection
            .pages
            .iter()
            .map(|page| page.value.len())
            .sum::<usize>();
        if page_count == 0
            || page_count != collection.page_count
            || record_count != collection.record_count
        {
            return Err(issue(
                "entra_membership_page",
                format!("group {group_id} has missing pages or inconsistent page or record counts"),
            ));
        }
        if record_count
            > limits
                .relationships
                .saturating_sub(snapshot.relationships.len())
        {
            return Err(ValidationError::Limit("relationship count"));
        }
        let mut members = BTreeSet::new();
        let captured_at = collection.captured_at.to_rfc3339();
        for (page_index, page) in collection.pages.iter().enumerate() {
            if !valid_page(
                &page.context,
                CONTEXT,
                page.next.as_deref(),
                page_index + 1 < page_count,
            ) {
                return Err(issue(
                    "entra_membership_page",
                    format!(
                        "group {group_id} page {} has an invalid context or paging marker",
                        page_index + 1
                    ),
                ));
            }
            for (row, member) in page.value.iter().enumerate() {
                validate_id(&member.id)?;
                let entity = directory.get(member.id.as_str()).ok_or_else(|| {
                    issue(
                        "entra_membership_reference",
                        format!(
                            "member {} of group {group_id} is missing from the inventory",
                            member.id
                        ),
                    )
                })?;
                if entity.id == group.id
                    || !matches_member_type(entity, member.object_type.as_deref())
                {
                    return Err(issue(
                        "entra_membership_type",
                        format!(
                            "unsupported or inconsistent member {} of group {group_id}",
                            member.id
                        ),
                    ));
                }
                if !members.insert(&member.id) {
                    return Err(issue(
                        "entra_membership_duplicate",
                        format!("repeated member {} in group {group_id}", member.id),
                    ));
                }
                snapshot.relationships.push(Relationship {
                    id: format!(
                        "entra-member:{:x}",
                        Sha256::digest([entity.id.as_bytes(), b"\0", group.id.as_bytes()].concat())
                    ),
                    from: entity.id.clone(),
                    to: group.id.clone(),
                    kind: RelationshipKind::MemberOf,
                    status: EvidenceStatus::Observed,
                    evidence: format!(
                        "Microsoft Graph {} (captured {captured_at}) page {} record {} (id {})",
                        collection.request_path,
                        page_index + 1,
                        row + 1,
                        member.id
                    ),
                });
            }
        }
    }
    Ok(snapshot)
}

fn matches_member_type(entity: &Entity, supplied: Option<&str>) -> bool {
    let expected = match entity.kind {
        EntityKind::User => "#microsoft.graph.user",
        EntityKind::Group => "#microsoft.graph.group",
        EntityKind::ServicePrincipal | EntityKind::ManagedIdentity => {
            "#microsoft.graph.servicePrincipal"
        }
        _ => return false,
    };
    supplied.is_none_or(|value| value == expected)
}

fn issue(code: &'static str, message: impl Into<String>) -> ValidationError {
    ValidationError::Import {
        code,
        message: message.into(),
    }
}
