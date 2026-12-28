use std::{
    collections::{BTreeMap, btree_map::Entry},
    convert::Infallible,
    io::{Read, Seek},
};

use chrono::{DateTime, Utc};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use super::{
    archive,
    entra_inventory::{Envelope, Format, normalize},
    stream::{StreamError, json_reader},
};
use crate::model::{Entity, Limits, Snapshot, ValidationError, validate_id, validate_text};

pub const FORMAT: &str = "adpath_entra_bundle_v1";
const MANIFEST: &str = "manifest.json";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Manifest {
    format: String,
    pub id: String,
    pub name: String,
    pub captured_at: DateTime<Utc>,
    pub source: String,
    tenant_id: String,
    collections: Collections,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Collections {
    users: Counts,
    groups: Counts,
    applications: Counts,
    service_principals: Counts,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Counts {
    pages: usize,
    records: usize,
}

pub fn recognizes<R: Read + Seek>(archive: &archive::Archive<R>) -> bool {
    archive.index_for_name(MANIFEST).is_some()
}

pub fn parse<R: Read + Seek>(
    archive: &mut archive::Archive<R>,
    limits: Limits,
) -> Result<Snapshot, ValidationError> {
    let mut entities = Vec::new();
    let (manifest, _) = decode(archive, limits, |entity| {
        entities.push(entity);
        Ok::<_, Infallible>(())
    })
    .map_err(|error| match error {
        StreamError::Validation(error) => error,
        StreamError::Sink(never) => match never {},
    })?;
    Ok(Snapshot {
        schema_version: 1,
        id: manifest.id,
        name: manifest.name,
        captured_at: manifest.captured_at,
        source: manifest.source,
        entities,
        relationships: Vec::new(),
    })
}

pub fn decode<R: Read + Seek, E>(
    archive: &mut archive::Archive<R>,
    mut limits: Limits,
    mut emit: impl FnMut(Entity) -> Result<(), E>,
) -> Result<(Manifest, usize), StreamError<E>> {
    archive::validate(archive, 5)
        .map_err(|error| with_code("entra_bundle_archive", MANIFEST, error))?;
    let manifest: Manifest = read_json(
        archive,
        MANIFEST,
        &mut limits.bytes,
        "entra_bundle_manifest",
    )?;
    if manifest.format != FORMAT {
        return Err(issue(
            "entra_bundle_manifest",
            "manifest.json must declare format adpath_entra_bundle_v1".into(),
        )
        .into());
    }
    validate_id(&manifest.id)
        .and_then(|()| validate_id(&manifest.tenant_id))
        .and_then(|()| validate_text("snapshot name", &manifest.name, 200))
        .and_then(|()| validate_text("data source", &manifest.source, 1_000))
        .map_err(|error| with_code("entra_bundle_manifest", MANIFEST, error))?;

    let mut entities: BTreeMap<String, (String, [u8; 32])> = BTreeMap::new();
    for (member, format, counts) in [
        ("users.json", Format::Users, &manifest.collections.users),
        ("groups.json", Format::Groups, &manifest.collections.groups),
        (
            "applications.json",
            Format::Applications,
            &manifest.collections.applications,
        ),
        (
            "service_principals.json",
            Format::ServicePrincipals,
            &manifest.collections.service_principals,
        ),
    ] {
        let member_error = |error| with_code("entra_bundle_member", member, error);
        if counts.records > limits.entities {
            return Err(ValidationError::Limit("entity count").into());
        }
        let envelope: Envelope =
            read_json(archive, member, &mut limits.bytes, "entra_bundle_member")?;
        if envelope.format != format {
            return Err(issue(
                "entra_bundle_member",
                format!("{member} declares the wrong inventory format"),
            )
            .into());
        }
        if envelope.tenant_id != manifest.tenant_id {
            return Err(issue(
                "entra_bundle_tenant_mismatch",
                format!("{member} tenant_id differs from the manifest"),
            )
            .into());
        }
        if envelope.captured_at > manifest.captured_at {
            return Err(issue(
                "entra_bundle_member",
                format!("{member} was captured after the snapshot timestamp"),
            )
            .into());
        }
        let (pages, records) = envelope.counts();
        if pages == 0 || pages != counts.pages || records != counts.records {
            return Err(issue(
                "entra_bundle_incomplete_collection",
                format!(
                    "{member} requires at least one page and must match its declared page and record counts"
                ),
            ).into());
        }
        let (export, _) = normalize(envelope, limits).map_err(member_error)?;
        limits.entities -= records;
        validate_id(&export.id)
            .and_then(|()| validate_text("export name", &export.name, 200))
            .and_then(|()| validate_text("export source", &export.source, 1_000))
            .map_err(member_error)?;
        for mut entity in export.entities {
            if entity
                .last_activity_at
                .is_some_and(|time| time > export.captured_at)
            {
                return Err(issue(
                    "entra_bundle_member",
                    format!("{member} activity occurs after capture for {}", entity.id),
                )
                .into());
            }
            let location = format!(
                "{member} (export {}, captured {}): {}",
                export.id,
                export.captured_at.to_rfc3339(),
                std::mem::take(&mut entity.evidence)
            );
            // Compare normalized data independently of the source row, without retaining its payload.
            let normalized = serde_json::to_vec(&entity).map_err(|_| {
                issue(
                    "entra_bundle_member",
                    format!("{member} has an invalid normalized record"),
                )
            })?;
            let digest: [u8; 32] = Sha256::digest(normalized).into();
            match entities.entry(entity.id.clone()) {
                Entry::Vacant(entry) => {
                    entry.insert((location.clone(), digest));
                    entity.evidence = location;
                    entity.validate_fields().map_err(member_error)?;
                    emit(entity).map_err(StreamError::Sink)?;
                }
                Entry::Occupied(entry) => {
                    let (previous, previous_digest) = entry.get();
                    if digest != *previous_digest {
                        return Err(issue(
                            "entra_bundle_conflicting_duplicate",
                            format!(
                                "{} has conflicting inventory records at {previous} and {location}",
                                entity.id
                            ),
                        )
                        .into());
                    }
                }
            }
        }
    }
    Ok((manifest, entities.len()))
}

fn read_json<T: serde::de::DeserializeOwned, R: Read + Seek>(
    archive: &mut archive::Archive<R>,
    member: &str,
    remaining: &mut usize,
    code: &'static str,
) -> Result<T, ValidationError> {
    archive::with_entry(archive, member, remaining, |reader| {
        json_reader(reader)
            .and_then(serde_json::from_reader)
            .map_err(|error| {
                issue(
                    code,
                    format!(
                        "{member} has invalid JSON or schema at line {}, column {}",
                        error.line(),
                        error.column()
                    ),
                )
            })
    })
    .map_err(|error| with_code("entra_bundle_archive", member, error))
}

pub fn record_error(error: ValidationError) -> ValidationError {
    with_code("entra_bundle_member", "normalized bundle", error)
}

fn with_code(code: &'static str, context: &str, error: ValidationError) -> ValidationError {
    match error {
        ValidationError::Invalid(message) => issue(code, format!("{context}: {message}")),
        other => other,
    }
}

fn issue(code: &'static str, message: String) -> ValidationError {
    ValidationError::Import { code, message }
}
