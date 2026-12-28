use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::model::{
    Criticality, Entity, EntityKind, Environment, EvidenceStatus, Limits, Relationship,
    RelationshipKind, Snapshot, ValidationError, validate_id,
};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    format: Format,
    id: String,
    name: String,
    captured_at: DateTime<Utc>,
    source: String,
    files: Vec<File>,
}

#[derive(Debug, Deserialize)]
enum Format {
    #[serde(rename = "sharphound_v6_memberships")]
    Memberships,
}

#[derive(Debug, Deserialize)]
struct File {
    meta: Metadata,
    data: Vec<Object>,
}

#[derive(Debug, Deserialize)]
struct Metadata {
    version: u32,
    count: usize,
    #[serde(rename = "type")]
    kind: FileKind,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
enum FileKind {
    Users,
    Groups,
    Computers,
    Domains,
    Ous,
    Gpos,
}

impl From<FileKind> for EntityKind {
    fn from(kind: FileKind) -> Self {
        match kind {
            FileKind::Users => Self::User,
            FileKind::Groups => Self::Group,
            FileKind::Computers => Self::Computer,
            FileKind::Domains => Self::Domain,
            FileKind::Ous => Self::OrganizationalUnit,
            FileKind::Gpos => Self::GroupPolicy,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Object {
    object_identifier: String,
    properties: Properties,
    members: Option<Vec<Member>>,
}

#[derive(Debug, Deserialize)]
struct Properties {
    domain: String,
    name: Option<String>,
    enabled: Option<bool>,
    distinguishedname: Option<String>,
    samaccountname: Option<String>,
    domainsid: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Member {
    object_identifier: String,
    object_type: MemberType,
}

#[derive(Debug, Clone, Copy, Deserialize)]
enum MemberType {
    User,
    Group,
    Computer,
}

impl From<MemberType> for EntityKind {
    fn from(kind: MemberType) -> Self {
        match kind {
            MemberType::User => Self::User,
            MemberType::Group => Self::Group,
            MemberType::Computer => Self::Computer,
        }
    }
}

pub fn parse(input: &[u8], limits: Limits) -> Result<Snapshot, ValidationError> {
    let Envelope {
        format: Format::Memberships,
        id,
        name,
        captured_at,
        source,
        files,
    } = serde_json::from_slice(input).map_err(|error| {
        ValidationError::Invalid(format!("invalid SharpHound v6 envelope: {error}"))
    })?;
    if files.is_empty() {
        return Err(ValidationError::Invalid(
            "SharpHound v6 envelope requires at least one source file".into(),
        ));
    }

    let mut objects = BTreeMap::new();
    let mut entities = Vec::new();
    let mut pending = Vec::new();

    for (file_index, file) in files.into_iter().enumerate() {
        if file.meta.version != 6 || file.meta.count != file.data.len() {
            return Err(ValidationError::Invalid(format!(
                "SharpHound file {} requires v6 metadata and an accurate record count",
                file_index + 1
            )));
        }
        if file.data.len() > limits.entities.saturating_sub(entities.len()) {
            return Err(ValidationError::Limit("entity count"));
        }
        let kind = EntityKind::from(file.meta.kind);
        for (record_index, object) in file.data.into_iter().enumerate() {
            let record_id = object_id(&object.object_identifier)?;
            let record = format!(
                "SharpHound v6 file {} record {}",
                file_index + 1,
                record_index + 1
            );
            if objects.insert(record_id.clone(), kind).is_some() {
                return Err(ValidationError::Invalid(format!(
                    "duplicate SharpHound object {record_id}"
                )));
            }

            let native_properties = object.properties;
            let mut properties =
                BTreeMap::from([("directory_object_id".into(), object.object_identifier)]);
            for (key, value) in [
                ("distinguished_name", native_properties.distinguishedname),
                ("sam_account_name", native_properties.samaccountname),
                ("domain_sid", native_properties.domainsid),
            ] {
                if let Some(value) = value.filter(|value| !value.trim().is_empty()) {
                    properties.insert(key.into(), value);
                }
            }

            if let Some(members) = object.members.filter(|members| !members.is_empty()) {
                if kind != EntityKind::Group {
                    return Err(ValidationError::Invalid(format!(
                        "{record} contains group memberships on a non-group object"
                    )));
                }
                if members.len() > limits.relationships.saturating_sub(pending.len()) {
                    return Err(ValidationError::Limit("relationship count"));
                }
                pending.extend(members.into_iter().enumerate().map(|(index, member)| {
                    (
                        member,
                        record_id.clone(),
                        format!("{record} Members[{}]", index),
                    )
                }));
            }

            entities.push(Entity {
                id: record_id.clone(),
                name: native_properties
                    .name
                    .filter(|name| !name.trim().is_empty())
                    .unwrap_or(record_id),
                environment: Environment::ActiveDirectory,
                kind,
                authority: native_properties.domain.to_ascii_lowercase(),
                criticality: Criticality::Unknown,
                privileged: None,
                guest: None,
                enabled: native_properties.enabled,
                last_activity_at: None,
                properties,
                evidence: record,
            });
        }
    }

    let mut relationships = Vec::with_capacity(pending.len());
    for (member, to, evidence) in pending {
        let from = object_id(&member.object_identifier)?;
        if objects.get(&from) != Some(&EntityKind::from(member.object_type)) {
            return Err(ValidationError::Invalid(format!(
                "{evidence} references a missing or mismatched object {from}"
            )));
        }
        let id = format!(
            "ad-member:{:x}",
            Sha256::digest([from.as_bytes(), b"\0", to.as_bytes()].concat())
        );
        relationships.push(Relationship {
            id,
            from,
            to,
            kind: RelationshipKind::MemberOf,
            status: EvidenceStatus::Observed,
            evidence,
        });
    }
    Ok(Snapshot {
        schema_version: 1,
        id,
        name,
        captured_at,
        source,
        entities,
        relationships,
    })
}

fn object_id(identity: &str) -> Result<String, ValidationError> {
    validate_id(identity)?;
    let normalized = format!("ad:{}", identity.to_ascii_uppercase());
    validate_id(&normalized)?;
    Ok(normalized)
}
