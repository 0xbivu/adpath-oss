use std::io::{Cursor, Write};

use adpath::{
    import::Import,
    model::{Limits, ValidationError},
};
use serde_json::{Value, json};
use zip::{CompressionMethod, ZipWriter, write::SimpleFileOptions};

const USERS: &[u8] = include_bytes!("../datasets/ground-truth/entra-users.json");
const NATIVE: &[u8] = include_bytes!("../datasets/ground-truth/hybrid.json");

#[test]
fn entra_pages_preserve_scope_evidence_and_unknown_activity() {
    let imports = Import::parse(USERS, Limits::default()).unwrap();
    assert_eq!(imports.preview.format, "microsoft_graph_v1_users");
    assert_eq!(imports.preview.entities, 2);
    assert_eq!(imports.preview.input_bytes, USERS.len());
    let users = &imports.snapshot.entities;
    let namespace = "entra:11111111-0000-0000-0000-000000000001";
    assert_eq!(
        users[0].id,
        format!("{namespace}:11111111-0000-0000-0000-000000000101")
    );
    assert_eq!(users[0].name, users[1].name);
    assert_ne!(users[0].id, users[1].id);
    assert_eq!(users[0].guest, Some(true));
    assert_eq!(users[0].enabled, Some(false));
    assert_eq!(
        users[0].last_activity_at.unwrap().to_rfc3339(),
        "2026-05-20T00:00:00+00:00"
    );
    assert_eq!(
        users[0].properties["on_premises_immutable_id"],
        "synthetic-link-reference"
    );
    assert!(users[0].evidence.contains("page 1 record 1"));
    assert!(users[1].evidence.contains("page 2 record 1"));
    assert_eq!(users[1].guest, None);
    assert_eq!(users[1].enabled, None);
    assert_eq!(users[1].last_activity_at, None);
    assert!(imports.snapshot.relationships.is_empty());
}

#[test]
fn entra_rejects_an_incomplete_inventory_and_duplicate_scoped_identity() {
    let value: Value = serde_json::from_slice(USERS).unwrap();
    let mut missing = value.clone();
    missing["pages"].as_array_mut().unwrap().pop();
    let mut duplicate = value.clone();
    duplicate["pages"][1]["value"][0]["id"] = value["pages"][0]["value"][0]["id"].clone();
    let mut wrong_provider_version = value;
    wrong_provider_version["pages"][0]["@odata.context"] =
        json!("https://graph.microsoft.com/beta/$metadata#users");
    for (input, description) in [
        (missing, "incomplete paging sequence"),
        (duplicate, "duplicate entity ID"),
        (wrong_provider_version, "wrong context"),
    ] {
        let error =
            Import::parse(&serde_json::to_vec(&input).unwrap(), Limits::default()).unwrap_err();
        assert!(error.to_string().contains(description), "{error}");
    }
}

fn archive(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut archive = ZipWriter::new(Cursor::new(Vec::new()));
    for (name, data) in entries {
        archive
            .start_file(
                *name,
                SimpleFileOptions::default().compression_method(CompressionMethod::Deflated),
            )
            .unwrap();
        archive.write_all(data).unwrap();
    }
    archive.finish().unwrap().into_inner()
}

#[test]
fn archive_and_native_import_share_model_with_distinct_provenance() {
    let bundled = archive(&[("snapshot.json", NATIVE)]);
    let raw = Import::parse(NATIVE, Limits::default()).unwrap();
    let wrapped = Import::parse(&bundled, Limits::default()).unwrap();
    assert_eq!(wrapped.snapshot, raw.snapshot);
    assert_eq!(wrapped.preview.format, "adpath_zip_v1");
    assert_eq!(wrapped.preview.input_bytes, bundled.len());
    assert_ne!(wrapped.preview.sha256, raw.preview.sha256);
    assert!(bundled.len() < NATIVE.len());
    assert!(matches!(
        Import::parse(
            &bundled,
            Limits {
                bytes: bundled.len(),
                ..Limits::default()
            }
        ),
        Err(ValidationError::Limit("expanded archive size"))
    ));
    let extra = archive(&[("snapshot.json", NATIVE), ("readme.txt", b"QA manifest")]);
    assert!(matches!(
        Import::parse(&extra, Limits::default()),
        Err(ValidationError::Invalid(_))
    ));
}

#[test]
fn group_inventory_pages_preserve_evidence_without_creating_entitlements() {
    let mut source: Value = serde_json::from_slice(USERS).unwrap();
    source["format"] = json!("microsoft_graph_v1_groups");
    source["id"] = json!("qa-entra-groups");
    source["pages"] = json!([
        {
            "@odata.context": "https://graph.microsoft.com/v1.0/$metadata#groups(id,displayName)",
            "@odata.nextLink": "https://graph.microsoft.com/v1.0/groups?$skiptoken=synthetic-qa",
            "value": [{
                "id": "group-first",
                "displayName": "Role-eligible QA group",
                "securityEnabled": true,
                "isAssignableToRole": true,
                "onPremisesSecurityIdentifier": "S-1-5-21-100-200-300-500"
            }]
        },
        {
            "@odata.context": "https://graph.microsoft.com/v1.0/$metadata#groups",
            "value": [{"id": "group-second", "displayName": "Other QA group"}]
        }
    ]);
    let input = serde_json::to_vec(&source).unwrap();
    let imported = Import::parse(&input, Limits::default()).unwrap();
    assert_eq!(imported.preview.format, "microsoft_graph_v1_groups");
    assert_eq!(imported.preview.entities, 2);
    assert_eq!(imported.preview.relationships, 0);
    let [eligible, other] = imported.snapshot.entities.as_slice() else {
        panic!("expected two paged groups");
    };
    assert_eq!(eligible.properties["assignable_to_role"], "true");
    assert_eq!(eligible.properties["security_enabled"], "true");
    assert_eq!(
        eligible.properties["on_premises_security_identifier"],
        "S-1-5-21-100-200-300-500"
    );
    assert_eq!(eligible.privileged, None);
    assert!(eligible.evidence.contains("groups page 1 record 1"));
    assert!(!other.properties.contains_key("assignable_to_role"));
    assert!(other.evidence.contains("groups page 2 record 1"));

    let limit = Limits {
        entities: 1,
        ..Limits::default()
    };
    assert!(matches!(
        Import::parse(&input, limit),
        Err(ValidationError::Limit("entity count"))
    ));
}
