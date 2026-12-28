use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, de::DeserializeOwned};

use crate::model::{
    Criticality, Entity, Environment, EvidenceStatus, Limits, Relationship, Snapshot,
    ValidationError,
};

pub const HEADER: &str = "record,id,name,captured_at,source,kind,environment,authority,from,to,status,evidence,criticality,privileged,guest,enabled,last_activity_at";

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Record {
    Snapshot,
    Entity,
    Relationship,
}

#[derive(Debug, Deserialize)]
struct Row {
    record: Record,
    id: String,
    name: Option<String>,
    captured_at: Option<DateTime<Utc>>,
    source: Option<String>,
    kind: Option<String>,
    environment: Option<Environment>,
    authority: Option<String>,
    from: Option<String>,
    to: Option<String>,
    status: Option<EvidenceStatus>,
    evidence: Option<String>,
    criticality: Option<Criticality>,
    privileged: Option<bool>,
    guest: Option<bool>,
    enabled: Option<bool>,
    last_activity_at: Option<DateTime<Utc>>,
}

pub fn parse(input: &[u8], limits: Limits) -> Result<Snapshot, ValidationError> {
    let mut reader = csv::Reader::from_reader(input);
    if !reader
        .headers()
        .map_err(csv_error)?
        .iter()
        .eq(HEADER.split(','))
    {
        return Err(ValidationError::Invalid(
            "CSV requires the exact native v1 header".into(),
        ));
    }
    let mut records = reader.deserialize::<Row>();
    let metadata = records
        .next()
        .transpose()
        .map_err(csv_error)?
        .ok_or_else(|| ValidationError::Invalid("CSV requires a snapshot metadata row".into()))?;
    if !matches!(metadata.record, Record::Snapshot) {
        return Err(ValidationError::Invalid(
            "the first CSV record must have type snapshot".into(),
        ));
    }
    let mut snapshot = Snapshot {
        schema_version: 1,
        id: metadata.id,
        name: required(metadata.name, "snapshot name")?,
        captured_at: required(metadata.captured_at, "snapshot captured_at")?,
        source: required(metadata.source, "snapshot source")?,
        entities: Vec::new(),
        relationships: Vec::new(),
    };
    for row in records {
        let row = row.map_err(csv_error)?;
        match row.record {
            Record::Snapshot => {
                return Err(ValidationError::Invalid(
                    "CSV supports one snapshot metadata row".into(),
                ));
            }
            Record::Entity => {
                if snapshot.entities.len() >= limits.entities {
                    return Err(ValidationError::Limit("entity count"));
                }
                snapshot.entities.push(Entity {
                    id: row.id,
                    name: required(row.name, "entity name")?,
                    kind: parse_kind(row.kind)?,
                    environment: required(row.environment, "entity environment")?,
                    authority: required(row.authority, "entity authority")?,
                    criticality: row.criticality.unwrap_or_default(),
                    privileged: row.privileged,
                    guest: row.guest,
                    enabled: row.enabled,
                    last_activity_at: row.last_activity_at,
                    properties: BTreeMap::new(),
                    evidence: required(row.evidence, "entity evidence")?,
                });
            }
            Record::Relationship => {
                if snapshot.relationships.len() >= limits.relationships {
                    return Err(ValidationError::Limit("relationship count"));
                }
                snapshot.relationships.push(Relationship {
                    id: row.id,
                    from: required(row.from, "relationship from")?,
                    to: required(row.to, "relationship to")?,
                    kind: parse_kind(row.kind)?,
                    status: required(row.status, "relationship status")?,
                    evidence: required(row.evidence, "relationship evidence")?,
                });
            }
        }
    }
    Ok(snapshot)
}

fn required<T>(field: Option<T>, label: &'static str) -> Result<T, ValidationError> {
    field.ok_or_else(|| ValidationError::Invalid(format!("CSV row requires {label}")))
}

fn parse_kind<T: DeserializeOwned>(kind: Option<String>) -> Result<T, ValidationError> {
    serde_json::from_value(serde_json::Value::String(required(kind, "kind")?))
        .map_err(|error| ValidationError::Invalid(format!("invalid CSV kind: {error}")))
}

fn csv_error(error: csv::Error) -> ValidationError {
    ValidationError::Invalid(format!("invalid native CSV: {error}"))
}
