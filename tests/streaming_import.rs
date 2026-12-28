use std::{
    cell::Cell,
    convert::Infallible,
    io::{self, Read},
};

use adpath::{
    import::{Import, ImportRecord, StreamError, decode_native_json},
    model::{Limits, Snapshot, ValidationError},
};

const NATIVE: &str = r#"{
  "relationships": [{"id":"edge","kind":"member_of","from":"user","to":"group","status":"observed","evidence":"members:1"}],
  "entities": [
    {"id":"user","name":"Example User","kind":"user","authority":"example.test","environment":"active_directory","evidence":"users:1","last_activity_at":"2026-01-01T00:00:00Z"},
    {"id":"group","name":"Example Group","kind":"group","authority":"example.test","environment":"active_directory","evidence":"groups:1"}
  ],
  "schema_version": 1, "id": "native", "name": "Synthetic inventory",
  "source": "fixture", "captured_at": "2026-01-02T00:00:00Z"
}"#;

struct Chunked<'a> {
    bytes: &'a [u8],
    position: &'a Cell<usize>,
}

impl Read for Chunked<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let limit = buffer.len().min(2);
        let size = self.bytes.read(&mut buffer[..limit])?;
        self.position.set(self.position.get() + size);
        Ok(size)
    }
}

#[test]
fn emits_records_before_eof_and_matches_legacy_snapshot_and_provenance() {
    let bytes = format!("\u{feff}{NATIVE}{}", " ".repeat(4_096));
    let mut entities = Vec::new();
    let mut relationships = Vec::new();
    let position = Cell::new(0);
    let import = decode_native_json(
        Chunked {
            bytes: bytes.as_bytes(),
            position: &position,
        },
        Limits::default(),
        |record| {
            assert!(position.get() < bytes.len() / 2);
            match record {
                ImportRecord::Entity(entity) => entities.push(entity),
                ImportRecord::Relationship(edge) => {
                    assert!(entities.is_empty());
                    relationships.push(edge);
                }
            }
            Ok::<_, Infallible>(())
        },
    )
    .unwrap();
    let mut snapshot = Snapshot {
        schema_version: import.schema_version,
        id: import.preview.id.clone(),
        name: import.preview.name.clone(),
        captured_at: import.captured_at,
        source: import.preview.source.clone(),
        entities,
        relationships,
    };
    snapshot.validate(Limits::default()).unwrap();
    let original = Import::parse(bytes.as_bytes(), Limits::default()).unwrap();
    assert_eq!(snapshot, original.snapshot);
    assert_eq!(import.preview.sha256, original.preview.sha256);
    assert_eq!(import.preview.input_bytes, bytes.len());
    assert_eq!(position.get(), bytes.len());
}

#[test]
fn late_validation_rejects_records_that_must_be_rolled_back_by_the_sink() {
    for (input, message) in [
        (
            NATIVE.replace("\"to\":\"group\"", "\"to\":\"missing\""),
            "unknown endpoint",
        ),
        (
            NATIVE.replace("\"to\":\"group\"", "\"to\":\"user\""),
            "invalid direction",
        ),
        (
            NATIVE.replace("2026-01-02", "2025-01-01"),
            "activity occurs after capture",
        ),
    ] {
        let mut staged = 0;
        let result = decode_native_json(input.as_bytes(), Limits::default(), |_| {
            staged += 1;
            Ok::<_, Infallible>(())
        });
        assert_eq!(staged, 3);
        assert!(
            matches!(result, Err(StreamError::Validation(ValidationError::Invalid(detail))) if detail.contains(message))
        );
    }
}

#[test]
fn rejects_trailing_json_and_duplicate_root_fields() {
    let repeated = NATIVE.replacen(
        "\"relationships\":",
        "\"relationships\": [], \"relationships\":",
        1,
    );
    for input in [format!("{NATIVE} {{}}"), repeated] {
        assert!(matches!(
            decode_native_json(
                input.as_bytes(),
                Limits::default(),
                |_| Ok::<_, Infallible>(())
            ),
            Err(StreamError::Validation(ValidationError::Import {
                code: "import_json_schema",
                ..
            }))
        ));
    }
}

#[test]
fn stops_at_byte_and_record_limits_or_sink_cancellation() {
    let exact = Limits {
        bytes: NATIVE.len(),
        ..Limits::default()
    };
    assert!(decode_native_json(NATIVE.as_bytes(), exact, |_| Ok::<_, Infallible>(())).is_ok());
    assert!(matches!(
        decode_native_json(
            NATIVE.as_bytes(),
            Limits {
                bytes: exact.bytes - 1,
                ..exact
            },
            |_| Ok::<_, Infallible>(())
        ),
        Err(StreamError::Validation(ValidationError::Limit(
            "import size"
        )))
    ));
    assert!(matches!(
        decode_native_json(
            NATIVE.as_bytes(),
            Limits {
                entities: 1,
                ..exact
            },
            |_| Ok::<_, Infallible>(())
        ),
        Err(StreamError::Validation(ValidationError::Limit(
            "entity count"
        )))
    ));
    assert!(matches!(
        decode_native_json(
            NATIVE.as_bytes(),
            Limits {
                relationships: 0,
                ..exact
            },
            |_| Ok::<_, Infallible>(())
        ),
        Err(StreamError::Validation(ValidationError::Limit(
            "relationship count"
        )))
    ));
    let mut calls = 0;
    let error = decode_native_json(NATIVE.as_bytes(), exact, |_| {
        calls += 1;
        Err("cancelled")
    })
    .unwrap_err();
    assert!(matches!(error, StreamError::Sink("cancelled")));
    assert_eq!(calls, 1);
}
