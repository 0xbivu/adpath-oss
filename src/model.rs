use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

#[derive(Debug, thiserror::Error)]
pub enum ValidationError {
    #[error("{0}")]
    Invalid(String),
    #[error("{code}: {message}")]
    Import { code: &'static str, message: String },
    #[error("{0} exceeds the configured limit")]
    Limit(&'static str),
}

#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub bytes: usize,
    pub entities: usize,
    pub relationships: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            bytes: 32 * 1024 * 1024,
            entities: 100_000,
            relationships: 250_000,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Environment {
    ActiveDirectory,
    EntraId,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum EntityKind {
    User,
    Group,
    Computer,
    Domain,
    Forest,
    OrganizationalUnit,
    GroupPolicy,
    ServiceAccount,
    DirectoryRole,
    AdministrativeUnit,
    Application,
    ServicePrincipal,
    ManagedIdentity,
}

impl EntityKind {
    pub fn is_principal(self) -> bool {
        matches!(
            self,
            Self::User
                | Self::Group
                | Self::ServiceAccount
                | Self::ServicePrincipal
                | Self::ManagedIdentity
                | Self::Computer
        )
    }

    pub fn is_service(self) -> bool {
        matches!(
            self,
            Self::ServiceAccount | Self::ServicePrincipal | Self::ManagedIdentity
        )
    }

    fn applies_to(self, environment: Environment) -> bool {
        match self {
            Self::Computer
            | Self::Domain
            | Self::Forest
            | Self::OrganizationalUnit
            | Self::GroupPolicy
            | Self::ServiceAccount => environment == Environment::ActiveDirectory,
            Self::DirectoryRole
            | Self::AdministrativeUnit
            | Self::Application
            | Self::ServicePrincipal
            | Self::ManagedIdentity => environment == Environment::EntraId,
            Self::User | Self::Group => true,
        }
    }
}

#[derive(
    Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, ToSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum Criticality {
    #[default]
    Unknown,
    Standard,
    High,
    Critical,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct Entity {
    pub id: String,
    pub name: String,
    pub kind: EntityKind,
    pub environment: Environment,
    pub authority: String,
    #[serde(default)]
    pub criticality: Criticality,
    pub privileged: Option<bool>,
    pub guest: Option<bool>,
    pub enabled: Option<bool>,
    pub last_activity_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub properties: BTreeMap<String, String>,
    pub evidence: String,
}

impl Entity {
    pub(crate) fn validate_fields(&self) -> Result<(), ValidationError> {
        validate_id(&self.id)?;
        validate_text("entity name", &self.name, 200)?;
        validate_text("authority", &self.authority, 200)?;
        validate_text("entity evidence", &self.evidence, 1_000)?;
        if !self.kind.applies_to(self.environment)
            || (self.guest.is_some()
                && (self.kind != EntityKind::User || self.environment != Environment::EntraId))
        {
            return Err(ValidationError::Invalid(format!(
                "invalid entity kind or guest marker on {}",
                self.id
            )));
        }
        if self.properties.len() > 32 {
            return Err(ValidationError::Limit("properties per entity"));
        }
        for (name, value) in &self.properties {
            validate_text("property name", name, 128)?;
            validate_text("property value", value, 2_000)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RelationshipKind {
    MemberOf,
    RoleAssignment,
    Administers,
    Owns,
    DelegatedPermission,
    ApplicationPermission,
    Trusts,
    Contains,
    HybridLink,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceStatus {
    Observed,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct Relationship {
    pub id: String,
    pub from: String,
    pub to: String,
    pub kind: RelationshipKind,
    pub status: EvidenceStatus,
    pub evidence: String,
}

impl Relationship {
    pub fn models_access(&self) -> bool {
        self.status == EvidenceStatus::Observed
            && matches!(
                self.kind,
                RelationshipKind::MemberOf
                    | RelationshipKind::RoleAssignment
                    | RelationshipKind::Administers
            )
    }

    pub(crate) fn validate_fields(&self) -> Result<(), ValidationError> {
        validate_id(&self.id)?;
        validate_text("relationship evidence", &self.evidence, 1_000)
    }
}

impl RelationshipKind {
    pub(crate) fn accepts(
        self,
        (from_environment, from): (Environment, EntityKind),
        (to_environment, to): (Environment, EntityKind),
    ) -> bool {
        let same_environment = from_environment == to_environment;
        match self {
            RelationshipKind::MemberOf => {
                same_environment && from.is_principal() && to == EntityKind::Group
            }
            RelationshipKind::RoleAssignment => {
                same_environment && to == EntityKind::DirectoryRole && from.is_principal()
            }
            RelationshipKind::Administers => {
                same_environment
                    && from.is_principal()
                    && matches!(
                        to,
                        EntityKind::Computer | EntityKind::Domain | EntityKind::Application
                    )
            }
            RelationshipKind::Owns | RelationshipKind::DelegatedPermission => {
                same_environment && from.is_principal()
            }
            RelationshipKind::ApplicationPermission => {
                same_environment
                    && matches!(
                        from,
                        EntityKind::ServicePrincipal | EntityKind::ManagedIdentity
                    )
                    && matches!(to, EntityKind::Application | EntityKind::ServicePrincipal)
            }
            RelationshipKind::Trusts => {
                same_environment && from == EntityKind::Domain && to == EntityKind::Domain
            }
            RelationshipKind::Contains => {
                same_environment
                    && matches!(
                        from,
                        EntityKind::AdministrativeUnit
                            | EntityKind::OrganizationalUnit
                            | EntityKind::Domain
                            | EntityKind::Forest
                    )
            }
            RelationshipKind::HybridLink => {
                from_environment == Environment::ActiveDirectory
                    && to_environment == Environment::EntraId
                    && from == to
                    && matches!(from, EntityKind::User | EntityKind::Group)
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    pub schema_version: u32,
    pub id: String,
    pub name: String,
    pub captured_at: DateTime<Utc>,
    pub source: String,
    pub entities: Vec<Entity>,
    pub relationships: Vec<Relationship>,
}

pub fn validate_id(value: &str) -> Result<(), ValidationError> {
    if value.is_empty()
        || value.len() > 128
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_.:".contains(&byte))
        || value == "."
        || value == ".."
    {
        return Err(ValidationError::Invalid(
            "IDs must contain 1–128 ASCII letters, digits, hyphens, underscores, dots or colons"
                .into(),
        ));
    }
    Ok(())
}

pub fn validate_text(label: &str, value: &str, max_bytes: usize) -> Result<(), ValidationError> {
    if value.trim().is_empty()
        || value.len() > max_bytes
        || value
            .chars()
            .any(|ch| ch.is_control() && !matches!(ch, '\n' | '\r' | '\t'))
    {
        return Err(ValidationError::Invalid(format!(
            "{label} must contain 1–{max_bytes} bytes of text"
        )));
    }
    Ok(())
}

impl Snapshot {
    pub fn validate(&mut self, limits: Limits) -> Result<(), ValidationError> {
        if self.schema_version != 1 {
            return Err(ValidationError::Invalid(
                "only native snapshot schema version 1 is supported".into(),
            ));
        }
        validate_id(&self.id)?;
        validate_text("snapshot name", &self.name, 200)?;
        validate_text("data source", &self.source, 1_000)?;
        if self.entities.len() > limits.entities {
            return Err(ValidationError::Limit("entity count"));
        }
        if self.relationships.len() > limits.relationships {
            return Err(ValidationError::Limit("relationship count"));
        }
        let mut entities = BTreeMap::new();
        for entry in &self.entities {
            entry.validate_fields()?;
            if entry
                .last_activity_at
                .is_some_and(|time| time > self.captured_at)
            {
                return Err(ValidationError::Invalid(format!(
                    "activity occurs after capture on {}",
                    entry.id
                )));
            }
            if entities.insert(entry.id.as_str(), entry).is_some() {
                return Err(ValidationError::Invalid(format!(
                    "duplicate entity ID {}",
                    entry.id
                )));
            }
        }
        let mut ids = BTreeSet::new();
        let mut edges = BTreeSet::new();
        for edge in &self.relationships {
            edge.validate_fields()?;
            let (Some(from), Some(to)) = (
                entities.get(edge.from.as_str()),
                entities.get(edge.to.as_str()),
            ) else {
                return Err(ValidationError::Invalid(format!(
                    "unknown endpoint on relationship {}",
                    edge.id
                )));
            };
            if !edge
                .kind
                .accepts((from.environment, from.kind), (to.environment, to.kind))
            {
                return Err(ValidationError::Invalid(format!(
                    "invalid direction or endpoints on relationship {}",
                    edge.id
                )));
            }
            if !ids.insert(edge.id.as_str()) {
                return Err(ValidationError::Invalid(format!(
                    "duplicate relationship ID {}",
                    edge.id
                )));
            }
            if !edges.insert((edge.from.as_str(), edge.to.as_str(), edge.kind)) {
                return Err(ValidationError::Invalid(format!(
                    "duplicate typed relationship {}",
                    edge.id
                )));
            }
        }
        self.entities
            .sort_unstable_by(|left, right| left.id.cmp(&right.id));
        self.relationships
            .sort_unstable_by(|left, right| left.id.cmp(&right.id));
        Ok(())
    }
}
