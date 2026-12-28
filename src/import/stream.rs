use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    io::{self, BufReader, Cursor, Read, Seek},
    marker::PhantomData,
};

use chrono::{DateTime, Utc};
use serde::{
    Deserialize,
    de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor},
};
use sha2::{Digest, Sha256};

use super::{Preview, archive, entra_bundle, strip_bom};
use crate::model::{
    Entity, EntityKind, Environment, Limits, Relationship, RelationshipKind, ValidationError,
    validate_id, validate_text,
};

#[derive(Debug)]
pub enum ImportRecord {
    Entity(Entity),
    Relationship(Relationship),
}

#[derive(Debug)]
pub struct StreamedImport {
    pub schema_version: u32,
    pub captured_at: DateTime<Utc>,
    pub preview: Preview,
}

#[derive(Debug, thiserror::Error)]
pub enum StreamError<E> {
    #[error(transparent)]
    Validation(#[from] ValidationError),
    #[error("import consumer stopped: {0}")]
    Sink(E),
}

/// Decode one native JSON snapshot. The sink must stage records and commit only on success.
pub fn decode_native_json<R, F, E>(
    input: R,
    limits: Limits,
    emit: F,
) -> Result<StreamedImport, StreamError<E>>
where
    R: Read,
    F: FnMut(ImportRecord) -> Result<(), E>,
{
    let mut measured = Input::new(input, limits.bytes);
    let mut records = NativeRecords {
        limits,
        entities: BTreeMap::new(),
        relationships: Vec::new(),
        latest_activity: None,
        emit,
    };
    let mut rejection = None;
    let parsed = (|| {
        let mut json = serde_json::Deserializer::from_reader(json_reader(&mut measured)?);
        let header = de::Deserializer::deserialize_map(
            &mut json,
            Native {
                records: &mut records,
                rejection: &mut rejection,
            },
        )?;
        json.end()?;
        Ok::<_, serde_json::Error>(header)
    })();
    let header = parsed.map_err(|error| {
        rejection.unwrap_or_else(|| {
            if measured.overflow {
                ValidationError::Limit("import size").into()
            } else {
                json_error("native JSON", &error).into()
            }
        })
    })?;
    records.validate(&header)?;
    Ok(StreamedImport {
        schema_version: header.schema_version,
        captured_at: header.captured_at,
        preview: Preview {
            id: header.id,
            name: header.name,
            source: header.source,
            format: "adpath_json_v1".into(),
            sha256: format!("{:x}", measured.digest.finalize()),
            input_bytes: measured.bytes,
            entities: records.entities.len(),
            relationships: records.relationships.len(),
        },
    })
}

/// Decode one Entra ZIP bundle from a stable seekable source. Commit staged records only on success.
pub fn decode_entra_bundle<R, E>(
    mut input: R,
    limits: Limits,
    mut emit: impl FnMut(ImportRecord) -> Result<(), E>,
) -> Result<StreamedImport, StreamError<E>>
where
    R: Read + Seek,
{
    let read_error = |_| ValidationError::Import {
        code: "import_read",
        message: "could not read the Entra ZIP input".into(),
    };
    input.rewind().map_err(read_error)?;
    let mut measured = Input::new(&mut input, limits.bytes);
    if let Err(error) = io::copy(&mut measured, &mut io::sink()) {
        return Err(if measured.overflow {
            ValidationError::Limit("import size")
        } else {
            read_error(error)
        }
        .into());
    }
    let bytes = measured.bytes;
    let sha256 = format!("{:x}", measured.digest.finalize());
    input.rewind().map_err(read_error)?;
    let mut archive = archive::open(input)?;
    let (manifest, entities) = entra_bundle::decode(&mut archive, limits, |entity| {
        emit(ImportRecord::Entity(entity))
    })?;
    Ok(StreamedImport {
        schema_version: 1,
        captured_at: manifest.captured_at,
        preview: Preview {
            id: manifest.id,
            name: manifest.name,
            source: manifest.source,
            format: entra_bundle::FORMAT.into(),
            sha256,
            input_bytes: bytes,
            entities,
            relationships: 0,
        },
    })
}

struct Input<R> {
    source: R,
    limit: usize,
    bytes: usize,
    overflow: bool,
    digest: Sha256,
}

impl<R> Input<R> {
    fn new(source: R, limit: usize) -> Self {
        Self {
            source,
            limit,
            bytes: 0,
            overflow: false,
            digest: Sha256::new(),
        }
    }
}

impl<R: Read> Read for Input<R> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        let remaining = self.limit - self.bytes;
        let capacity = output.len().min(remaining.saturating_add(1));
        let size = self.source.read(&mut output[..capacity])?;
        if size > remaining {
            self.overflow = true;
            return Err(io::Error::other("import byte limit reached"));
        }
        self.bytes += size;
        self.digest.update(&output[..size]);
        Ok(size)
    }
}

pub(super) fn json_reader<R: Read>(mut reader: R) -> Result<impl Read, serde_json::Error> {
    let mut prefix = Vec::with_capacity(3);
    reader
        .by_ref()
        .take(3)
        .read_to_end(&mut prefix)
        .map_err(serde_json::Error::io)?;
    if strip_bom(&prefix).is_empty() {
        prefix.clear();
    }
    Ok(BufReader::new(Cursor::new(prefix).chain(reader)))
}

fn json_error(label: &str, error: &serde_json::Error) -> ValidationError {
    let (code, message) = if error.is_io() {
        ("import_read", format!("could not read {label}"))
    } else {
        (
            "import_json_schema",
            format!(
                "invalid {label} at line {}, column {}",
                error.line(),
                error.column()
            ),
        )
    };
    ValidationError::Import { code, message }
}

struct NativeHeader {
    schema_version: u32,
    id: String,
    name: String,
    captured_at: DateTime<Utc>,
    source: String,
}

struct NativeRecords<F> {
    limits: Limits,
    entities: BTreeMap<String, (Environment, EntityKind)>,
    relationships: Vec<EdgeIndex>,
    latest_activity: Option<(DateTime<Utc>, String)>,
    emit: F,
}

struct EdgeIndex {
    id: String,
    from: String,
    to: String,
    kind: RelationshipKind,
}

impl<F, E> NativeRecords<F>
where
    F: FnMut(ImportRecord) -> Result<(), E>,
{
    fn entity(&mut self, entity: Entity) -> Result<(), StreamError<E>> {
        if self.entities.len() == self.limits.entities {
            return Err(ValidationError::Limit("entity count").into());
        }
        entity.validate_fields()?;
        if self
            .entities
            .insert(entity.id.clone(), (entity.environment, entity.kind))
            .is_some()
        {
            return Err(
                ValidationError::Invalid(format!("duplicate entity ID {}", entity.id)).into(),
            );
        }
        if let Some(time) = entity.last_activity_at
            && self
                .latest_activity
                .as_ref()
                .is_none_or(|(latest, _)| time > *latest)
        {
            self.latest_activity = Some((time, entity.id.clone()));
        }
        (self.emit)(ImportRecord::Entity(entity)).map_err(StreamError::Sink)
    }

    fn relationship(&mut self, relationship: Relationship) -> Result<(), StreamError<E>> {
        if self.relationships.len() == self.limits.relationships {
            return Err(ValidationError::Limit("relationship count").into());
        }
        relationship.validate_fields()?;
        validate_id(&relationship.from)?;
        validate_id(&relationship.to)?;
        self.relationships.push(EdgeIndex {
            id: relationship.id.clone(),
            from: relationship.from.clone(),
            to: relationship.to.clone(),
            kind: relationship.kind,
        });
        (self.emit)(ImportRecord::Relationship(relationship)).map_err(StreamError::Sink)
    }

    fn validate(&self, header: &NativeHeader) -> Result<(), ValidationError> {
        if header.schema_version != 1 {
            return Err(ValidationError::Invalid(
                "only native snapshot schema version 1 is supported".into(),
            ));
        }
        validate_id(&header.id)?;
        validate_text("snapshot name", &header.name, 200)?;
        validate_text("data source", &header.source, 1_000)?;
        if let Some((time, id)) = &self.latest_activity
            && *time > header.captured_at
        {
            return Err(ValidationError::Invalid(format!(
                "activity occurs after capture on {id}"
            )));
        }
        let mut ids = BTreeSet::new();
        let mut edges = BTreeSet::new();
        for edge in &self.relationships {
            let (Some(from), Some(to)) =
                (self.entities.get(&edge.from), self.entities.get(&edge.to))
            else {
                return Err(ValidationError::Invalid(format!(
                    "unknown endpoint on relationship {}",
                    edge.id
                )));
            };
            if !edge.kind.accepts(*from, *to) {
                return Err(ValidationError::Invalid(format!(
                    "invalid direction or endpoints on relationship {}",
                    edge.id
                )));
            }
            if !ids.insert(&edge.id) {
                return Err(ValidationError::Invalid(format!(
                    "duplicate relationship ID {}",
                    edge.id
                )));
            }
            if !edges.insert((edge.kind, &edge.from, &edge.to)) {
                return Err(ValidationError::Invalid(format!(
                    "duplicate typed relationship {}",
                    edge.id
                )));
            }
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(field_identifier, rename_all = "snake_case")]
enum Field {
    SchemaVersion,
    Id,
    Name,
    CapturedAt,
    Source,
    Entities,
    Relationships,
}

struct Native<'a, F, E> {
    records: &'a mut NativeRecords<F>,
    rejection: &'a mut Option<StreamError<E>>,
}

impl<'de, F, E> Visitor<'de> for Native<'_, F, E>
where
    F: FnMut(ImportRecord) -> Result<(), E>,
{
    type Value = NativeHeader;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a native ADPath snapshot object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut schema_version = None;
        let mut id = None;
        let mut name = None;
        let mut captured_at = None;
        let mut source = None;
        let mut entities = false;
        let mut relationships = false;
        while let Some(field) = map.next_key()? {
            match field {
                Field::SchemaVersion => {
                    read_field(&mut map, &mut schema_version, "schema_version")?
                }
                Field::Id => read_field(&mut map, &mut id, "id")?,
                Field::Name => read_field(&mut map, &mut name, "name")?,
                Field::CapturedAt => read_field(&mut map, &mut captured_at, "captured_at")?,
                Field::Source => read_field(&mut map, &mut source, "source")?,
                Field::Entities => {
                    if std::mem::replace(&mut entities, true) {
                        return Err(de::Error::duplicate_field("entities"));
                    }
                    map.next_value_seed(Rows(
                        |entity| self.records.entity(entity),
                        self.rejection,
                        PhantomData,
                    ))?;
                }
                Field::Relationships => {
                    if std::mem::replace(&mut relationships, true) {
                        return Err(de::Error::duplicate_field("relationships"));
                    }
                    map.next_value_seed(Rows(
                        |edge| self.records.relationship(edge),
                        self.rejection,
                        PhantomData,
                    ))?;
                }
            }
        }
        if !entities {
            return Err(de::Error::missing_field("entities"));
        }
        if !relationships {
            return Err(de::Error::missing_field("relationships"));
        }
        Ok(NativeHeader {
            schema_version: schema_version
                .ok_or_else(|| de::Error::missing_field("schema_version"))?,
            id: id.ok_or_else(|| de::Error::missing_field("id"))?,
            name: name.ok_or_else(|| de::Error::missing_field("name"))?,
            captured_at: captured_at.ok_or_else(|| de::Error::missing_field("captured_at"))?,
            source: source.ok_or_else(|| de::Error::missing_field("source"))?,
        })
    }
}

fn read_field<'de, A: MapAccess<'de>, T: Deserialize<'de>>(
    map: &mut A,
    slot: &mut Option<T>,
    field: &'static str,
) -> Result<(), A::Error> {
    if slot.is_some() {
        return Err(de::Error::duplicate_field(field));
    }
    *slot = Some(map.next_value()?);
    Ok(())
}

struct Rows<'a, T, F, E>(F, &'a mut Option<StreamError<E>>, PhantomData<fn(T)>);

impl<'de, T, F, E> DeserializeSeed<'de> for Rows<'_, T, F, E>
where
    T: Deserialize<'de>,
    F: FnMut(T) -> Result<(), StreamError<E>>,
{
    type Value = ();

    fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_seq(self)
    }
}

impl<'de, T, F, E> Visitor<'de> for Rows<'_, T, F, E>
where
    T: Deserialize<'de>,
    F: FnMut(T) -> Result<(), StreamError<E>>,
{
    type Value = ();

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("an array of import records")
    }

    fn visit_seq<A: SeqAccess<'de>>(mut self, mut rows: A) -> Result<(), A::Error> {
        while let Some(record) = rows.next_element()? {
            if let Err(error) = (self.0)(record) {
                *self.1 = Some(error);
                return Err(de::Error::custom("import record rejected"));
            }
        }
        Ok(())
    }
}
