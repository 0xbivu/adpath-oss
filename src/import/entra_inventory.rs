use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::Deserialize;

use crate::model::{
    Criticality, Entity, EntityKind, Environment, Limits, Snapshot, ValidationError, validate_id,
};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Envelope {
    pub format: Format,
    id: String,
    name: String,
    pub captured_at: DateTime<Utc>,
    source: String,
    pub tenant_id: String,
    pages: Vec<Page>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub(super) enum Format {
    #[serde(rename = "microsoft_graph_v1_users")]
    Users,
    #[serde(rename = "microsoft_graph_v1_groups")]
    Groups,
    #[serde(rename = "microsoft_graph_v1_applications")]
    Applications,
    #[serde(rename = "microsoft_graph_v1_service_principals")]
    ServicePrincipals,
}

#[derive(Debug, Deserialize)]
struct Page {
    #[serde(rename = "@odata.context")]
    context: String,
    #[serde(rename = "@odata.nextLink")]
    next_page: Option<String>,
    value: Vec<DirectoryObject>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DirectoryObject {
    id: String,
    display_name: Option<String>,
    #[serde(rename = "@odata.type")]
    odata_type: Option<String>,
    on_premises_security_identifier: Option<String>,
    user_principal_name: Option<String>,
    account_enabled: Option<bool>,
    user_type: Option<String>,
    on_premises_immutable_id: Option<String>,
    sign_in_activity: Option<SignInActivity>,
    security_enabled: Option<bool>,
    mail_enabled: Option<bool>,
    is_assignable_to_role: Option<bool>,
    group_types: Option<Vec<String>>,
    app_id: Option<String>,
    app_owner_organization_id: Option<String>,
    app_role_assignment_required: Option<bool>,
    service_principal_type: Option<String>,
    sign_in_audience: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SignInActivity {
    last_successful_sign_in_date_time: Option<String>,
}

pub fn parse(input: &[u8], limits: Limits) -> Result<(Snapshot, &'static str), ValidationError> {
    let envelope: Envelope = serde_json::from_slice(input).map_err(|error| {
        ValidationError::Invalid(format!(
            "invalid Microsoft Graph inventory envelope: {error}"
        ))
    })?;
    normalize(envelope, limits)
}

impl Envelope {
    pub fn counts(&self) -> (usize, usize) {
        (
            self.pages.len(),
            self.pages.iter().map(|page| page.value.len()).sum(),
        )
    }
}

pub(super) fn normalize(
    envelope: Envelope,
    limits: Limits,
) -> Result<(Snapshot, &'static str), ValidationError> {
    let Envelope {
        format,
        id,
        name,
        captured_at,
        source,
        tenant_id,
        pages,
    } = envelope;
    validate_id(&tenant_id)?;
    if pages.is_empty() {
        return Err(ValidationError::Invalid(
            "Microsoft Graph inventory requires at least one source page".into(),
        ));
    }
    let (collection, kind, source_format) = match format {
        Format::Users => ("users", EntityKind::User, "microsoft_graph_v1_users"),
        Format::Groups => ("groups", EntityKind::Group, "microsoft_graph_v1_groups"),
        Format::Applications => (
            "applications",
            EntityKind::Application,
            "microsoft_graph_v1_applications",
        ),
        Format::ServicePrincipals => (
            "servicePrincipals",
            EntityKind::ServicePrincipal,
            "microsoft_graph_v1_service_principals",
        ),
    };
    let expected_context = format!("https://graph.microsoft.com/v1.0/$metadata#{collection}");
    let n_pages = pages.len();
    let mut entities = Vec::new();
    for (page_index, page) in pages.into_iter().enumerate() {
        if !valid_page(
            &page.context,
            &expected_context,
            page.next_page.as_deref(),
            page_index + 1 < n_pages,
        ) {
            return Err(ValidationError::Invalid(format!(
                "Microsoft Graph {collection} page {} has the wrong context or an incomplete paging sequence",
                page_index + 1
            )));
        }
        if page.value.len() > limits.entities.saturating_sub(entities.len()) {
            return Err(ValidationError::Limit("entity count"));
        }
        for (row_index, record) in page.value.into_iter().enumerate() {
            validate_id(&record.id)?;
            let evidence = format!(
                "Microsoft Graph v1.0 {collection} page {} record {} (id {})",
                page_index + 1,
                row_index + 1,
                record.id
            );
            entities.push(record.entity(&tenant_id, kind, evidence)?);
        }
    }
    Ok((
        Snapshot {
            schema_version: 1,
            id,
            name,
            captured_at,
            source,
            entities,
            relationships: Vec::new(),
        },
        source_format,
    ))
}

pub(super) fn valid_page(context: &str, expected: &str, next: Option<&str>, more: bool) -> bool {
    (context == expected
        || context
            .strip_prefix(expected)
            .is_some_and(|suffix| suffix.starts_with('(') && suffix.ends_with(')')))
        && next.is_some() == more
        && next.is_none_or(|link| !link.trim().is_empty())
}

impl DirectoryObject {
    fn entity(
        self,
        tenant_id: &str,
        mut kind: EntityKind,
        evidence: String,
    ) -> Result<Entity, ValidationError> {
        let expected_type = match kind {
            EntityKind::User => "#microsoft.graph.user",
            EntityKind::Group => "#microsoft.graph.group",
            EntityKind::Application => "#microsoft.graph.application",
            _ => "#microsoft.graph.servicePrincipal",
        };
        if self
            .odata_type
            .as_deref()
            .is_some_and(|value| value != expected_type)
        {
            return Err(ValidationError::Invalid(format!(
                "unsupported Microsoft Graph record type for {} (expected {expected_type})",
                self.id
            )));
        }
        let mut properties = BTreeMap::from([("directory_object_id".into(), self.id.clone())]);
        if matches!(kind, EntityKind::User | EntityKind::Group)
            && let Some(sid) = self
                .on_premises_security_identifier
                .filter(|value| !value.trim().is_empty())
        {
            properties.insert("on_premises_security_identifier".into(), sid);
        }
        let mut name = self.display_name.filter(|name| !name.trim().is_empty());
        let (guest, enabled, last_activity_at) = if kind == EntityKind::User {
            name = name.or_else(|| self.user_principal_name.clone());
            for (key, value) in [
                ("user_principal_name", self.user_principal_name),
                ("on_premises_immutable_id", self.on_premises_immutable_id),
            ] {
                if let Some(value) = value.filter(|value| !value.trim().is_empty()) {
                    properties.insert(key.into(), value);
                }
            }
            let guest = match self.user_type.as_deref() {
                Some("Guest") => Some(true),
                Some("Member") => Some(false),
                _ => None,
            };
            let last_activity_at = self
                .sign_in_activity
                .and_then(|entry| entry.last_successful_sign_in_date_time)
                .filter(|time| !time.is_empty())
                .map(|time| time.parse::<DateTime<Utc>>())
                .transpose()
                .map_err(|_| {
                    ValidationError::Invalid(format!(
                        "invalid successful sign-in time for {}",
                        self.id
                    ))
                })?;
            (guest, self.account_enabled, last_activity_at)
        } else if kind == EntityKind::Group {
            for (key, value) in [
                ("security_enabled", self.security_enabled),
                ("mail_enabled", self.mail_enabled),
                ("assignable_to_role", self.is_assignable_to_role),
            ] {
                if let Some(value) = value {
                    properties.insert(key.into(), value.to_string());
                }
            }
            if let Some(mut types) = self.group_types.filter(|values| !values.is_empty()) {
                types.sort_unstable();
                types.dedup();
                properties.insert("group_types".into(), types.join(", "));
            }
            (None, None, None)
        } else {
            for (key, value) in [
                ("application_client_id", self.app_id),
                ("sign_in_audience", self.sign_in_audience),
            ] {
                if let Some(value) = value.filter(|value| !value.trim().is_empty()) {
                    properties.insert(key.into(), value);
                }
            }
            if kind == EntityKind::ServicePrincipal {
                if self.service_principal_type.as_deref() == Some("ManagedIdentity") {
                    kind = EntityKind::ManagedIdentity;
                }
                for (key, value) in [
                    (
                        "application_owner_tenant_id",
                        self.app_owner_organization_id,
                    ),
                    ("service_principal_type", self.service_principal_type),
                    (
                        "app_role_assignment_required",
                        self.app_role_assignment_required
                            .map(|required| required.to_string()),
                    ),
                ] {
                    if let Some(value) = value.filter(|value| !value.trim().is_empty()) {
                        properties.insert(key.into(), value);
                    }
                }
                (None, self.account_enabled, None)
            } else {
                (None, None, None)
            }
        };
        Ok(Entity {
            id: format!("entra:{tenant_id}:{}", self.id),
            name: name.unwrap_or(self.id),
            kind,
            environment: Environment::EntraId,
            authority: tenant_id.into(),
            criticality: Criticality::Unknown,
            privileged: None,
            guest,
            enabled,
            last_activity_at,
            properties,
            evidence,
        })
    }
}
