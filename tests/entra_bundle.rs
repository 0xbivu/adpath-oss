use std::{
    convert::Infallible,
    io::{Cursor, Write},
};

use adpath::{
    api::router,
    import::{Import, ImportRecord, StreamError, decode_entra_bundle},
    model::{EntityKind, Limits, ValidationError},
    store::{Project, Store},
};
use axum::{
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use serde_json::{Value, json};
use tower::ServiceExt;
use zip::{CompressionMethod, ZipWriter, write::SimpleFileOptions};

type Files = Vec<(&'static str, Vec<u8>)>;

fn fixture() -> Files {
    let members = [
        (
            "manifest.json",
            include_str!("fixtures/entra-bundle-v1/manifest.json"),
        ),
        (
            "users.json",
            include_str!("fixtures/entra-bundle-v1/users.json"),
        ),
        (
            "groups.json",
            include_str!("fixtures/entra-bundle-v1/groups.json"),
        ),
        (
            "applications.json",
            include_str!("fixtures/entra-bundle-v1/applications.json"),
        ),
        (
            "service_principals.json",
            include_str!("fixtures/entra-bundle-v1/service_principals.json"),
        ),
    ];
    members
        .into_iter()
        .map(|(name, content)| (name, content.as_bytes().to_vec()))
        .collect()
}

fn pack(files: &Files) -> Vec<u8> {
    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    for (name, contents) in files {
        writer
            .start_file(
                *name,
                SimpleFileOptions::default().compression_method(CompressionMethod::Deflated),
            )
            .unwrap();
        writer.write_all(contents).unwrap();
    }
    writer.finish().unwrap().into_inner()
}

fn edit(files: &mut Files, name: &str, edit: impl FnOnce(&mut Value)) {
    let (_, content) = files
        .iter_mut()
        .find(|(member, _)| *member == name)
        .unwrap();
    let mut value = serde_json::from_slice(content).unwrap();
    edit(&mut value);
    *content = serde_json::to_vec(&value).unwrap();
}

fn reject(files: &Files, expected_code: &str) {
    let error = Import::parse(&pack(files), Limits::default()).unwrap_err();
    assert!(
        matches!(error, ValidationError::Import { code, .. } if code == expected_code),
        "{error}"
    );
}

#[test]
fn combines_inventory_and_keeps_source_locations_and_distinct_object_ids() {
    let mut files = fixture();
    let original = Import::parse(&pack(&files), Limits::default()).unwrap();
    assert_eq!(original.preview.format, "adpath_entra_bundle_v1");
    assert_eq!(original.preview.entities, 6);
    assert!(original.snapshot.relationships.is_empty());
    assert!(
        original
            .snapshot
            .entities
            .iter()
            .all(|entity| entity.authority == "nexus-tenant" && entity.privileged.is_none())
    );
    let [application, group, managed, principal, _, guest] = original.snapshot.entities.as_slice()
    else {
        panic!("unexpected inventory records");
    };
    assert_eq!(application.id, "entra:nexus-tenant:app-object");
    assert_eq!(principal.id, "entra:nexus-tenant:principal-object");
    assert_eq!(application.kind, EntityKind::Application);
    assert_eq!(principal.kind, EntityKind::ServicePrincipal);
    assert_eq!(
        application.properties["application_client_id"],
        principal.properties["application_client_id"]
    );
    assert_eq!(application.properties.len(), 2);
    assert_eq!(group.kind, EntityKind::Group);
    assert_eq!(managed.kind, EntityKind::ManagedIdentity);
    assert_eq!(
        managed.properties["application_owner_tenant_id"],
        "external-fixture-tenant"
    );
    assert_eq!(guest.guest, Some(true));
    assert_eq!(
        guest.evidence,
        "users.json (export nexus-users, captured 2026-01-01T00:00:00+00:00): Microsoft Graph v1.0 users page 2 record 1 (id user-b)"
    );

    files.reverse();
    let reordered = Import::parse(&pack(&files), Limits::default()).unwrap();
    assert_eq!(original.snapshot, reordered.snapshot);
    assert_ne!(original.preview.sha256, reordered.preview.sha256);
}

#[test]
fn rejects_foreign_tenants_and_incomplete_exports() {
    let mut files = fixture();
    edit(&mut files, "groups.json", |value| {
        value["tenant_id"] = json!("different-tenant")
    });
    reject(&files, "entra_bundle_tenant_mismatch");

    let mut files = fixture();
    edit(&mut files, "users.json", |value| {
        value["pages"].as_array_mut().unwrap().pop();
    });
    reject(&files, "entra_bundle_incomplete_collection");
    edit(&mut files, "manifest.json", |value| {
        value["collections"]["users"] = json!({"pages": 1, "records": 1})
    });
    reject(&files, "entra_bundle_member");

    let mut files = fixture();
    files.remove(1);
    reject(&files, "entra_bundle_archive");
}

#[test]
fn accepts_an_empty_collection_with_a_final_page() {
    let mut files = fixture();
    edit(&mut files, "groups.json", |value| {
        value["pages"][0]["value"] = json!([]);
    });
    edit(&mut files, "manifest.json", |value| {
        value["collections"]["groups"]["records"] = json!(0);
    });
    let imported = Import::parse(&pack(&files), Limits::default()).unwrap();
    assert_eq!(imported.preview.entities, 5);
    assert!(imported.snapshot.relationships.is_empty());
}

#[test]
fn collapses_equivalent_duplicates_and_rejects_conflicting_records() {
    let mut files = fixture();
    edit(&mut files, "users.json", |value| {
        value["pages"][1]["value"][0] = value["pages"][0]["value"][0].clone()
    });
    let imported = Import::parse(&pack(&files), Limits::default()).unwrap();
    assert_eq!(imported.snapshot.entities.len(), 5);
    assert!(
        imported
            .snapshot
            .entities
            .last()
            .unwrap()
            .evidence
            .contains("page 1 record 1")
    );

    let error = Import::parse(
        &pack(&files),
        Limits {
            entities: 5,
            ..Limits::default()
        },
    )
    .unwrap_err();
    assert!(matches!(error, ValidationError::Limit("entity count")));

    edit(&mut files, "users.json", |value| {
        value["pages"][1]["value"][0]["userType"] = json!("Guest")
    });
    reject(&files, "entra_bundle_conflicting_duplicate");

    let mut files = fixture();
    edit(&mut files, "service_principals.json", |value| {
        value["pages"][0]["value"][0]["id"] = json!("app-object")
    });
    reject(&files, "entra_bundle_conflicting_duplicate");
}

#[test]
fn rejects_invalid_schema_records_and_archive_members() {
    let mut files = fixture();
    edit(&mut files, "manifest.json", |value| {
        value["format"] = json!("adpath_entra_bundle_v2")
    });
    reject(&files, "entra_bundle_manifest");

    let mut files = fixture();
    edit(&mut files, "groups.json", |value| {
        value["pages"][0]["value"][0]["id"] = json!(false)
    });
    reject(&files, "entra_bundle_member");

    let mut files = fixture();
    edit(&mut files, "groups.json", |value| {
        value["pages"][0]["value"][0]["@odata.type"] = json!("#microsoft.graph.user")
    });
    reject(&files, "entra_bundle_member");

    let mut files = fixture();
    files[1].0 = "../users.json";
    reject(&files, "entra_bundle_archive");
}

#[test]
fn enforces_both_member_and_cumulative_expansion_limits() {
    let mut files = fixture();
    let expanded: usize = files.iter().map(|(_, content)| content.len()).sum();
    let archive = pack(&files);
    let limits = Limits {
        bytes: expanded - 1,
        ..Limits::default()
    };
    assert!(archive.len() <= limits.bytes);
    assert!(
        files
            .iter()
            .all(|(_, content)| content.len() <= limits.bytes)
    );
    assert!(matches!(
        Import::parse(&archive, limits),
        Err(ValidationError::Limit("expanded archive size"))
    ));
    assert!(matches!(
        Import::parse(
            &archive,
            Limits {
                bytes: archive.len() - 1,
                ..limits
            }
        ),
        Err(ValidationError::Limit("import size"))
    ));

    files[1].1.resize(expanded * 8, b' ');
    let archive = pack(&files);
    assert!(archive.len() <= limits.bytes);
    assert!(matches!(
        Import::parse(&archive, limits),
        Err(ValidationError::Limit("expanded archive size"))
    ));
}

#[test]
fn streams_inventory_in_collection_order_from_a_seekable_bundle() {
    let mut files = fixture();
    let original = pack(&files);
    files.reverse();
    let mut reordered = b"\xef\xbb\xbf".to_vec();
    reordered.extend(pack(&files));
    let collect = |bytes: &[u8]| {
        let mut entities = Vec::new();
        let result = decode_entra_bundle(Cursor::new(bytes), Limits::default(), |record| {
            let ImportRecord::Entity(entity) = record else {
                panic!("inventory yielded a relationship")
            };
            entities.push(entity);
            Ok::<_, Infallible>(())
        })
        .unwrap();
        (result, entities)
    };
    let (summary, source_order) = collect(&original);
    let (repacked, reordered_sources) = collect(&reordered);
    assert_eq!(source_order, reordered_sources);
    assert_eq!(source_order[0].id, "entra:nexus-tenant:user-a");
    assert_eq!(summary.preview.entities, 6);
    assert_eq!(repacked.preview.input_bytes, reordered.len());
    assert_ne!(summary.preview.sha256, repacked.preview.sha256);
    let original = Import::parse(&original, Limits::default()).unwrap();
    assert_eq!(summary.preview.sha256, original.preview.sha256);
}

#[test]
fn streamed_bundle_can_fail_after_staging_and_stops_on_sink_error() {
    let mut files = fixture();
    edit(&mut files, "service_principals.json", |value| {
        value["tenant_id"] = json!("another-tenant")
    });
    let bytes = pack(&files);
    let mut staged = 0;
    let result = decode_entra_bundle(Cursor::new(&bytes), Limits::default(), |_| {
        staged += 1;
        Ok::<_, Infallible>(())
    });
    assert_eq!(staged, 4);
    assert!(matches!(
        result,
        Err(StreamError::Validation(ValidationError::Import {
            code: "entra_bundle_tenant_mismatch",
            ..
        }))
    ));
    let mut calls = 0;
    let cancelled = decode_entra_bundle(Cursor::new(bytes), Limits::default(), |_| {
        calls += 1;
        Err("cancelled")
    })
    .unwrap_err();
    assert!(matches!(cancelled, StreamError::Sink("cancelled")));
    assert_eq!(calls, 1);
}

#[tokio::test]
async fn serves_zip_bundles_and_rejects_tenant_mismatch_before_persistence() {
    let directory = tempfile::tempdir().unwrap();
    let store = Store::open(&directory.path().join("entra.sqlite"))
        .await
        .unwrap();
    let project = "nexuscorp";
    store
        .create_project(&Project {
            id: project.into(),
            title: "Synthetic Entra bundle".into(),
            organization: "NexusCorp".into(),
            scope: "Inventory tests".into(),
            archived: false,
        })
        .await
        .unwrap();
    let app = router(
        store.clone(),
        Limits::default(),
        7878,
        "fixture-token".into(),
        1,
    );
    let upload = |path, media, body| {
        app.clone().oneshot(
            Request::post(path)
                .header(header::HOST, "127.0.0.1:7878")
                .header(header::AUTHORIZATION, "Bearer fixture-token")
                .header(header::CONTENT_TYPE, media)
                .body(Body::from(body))
                .unwrap(),
        )
    };
    let preview = "/api/v1/projects/nexuscorp/imports/preview";
    let import = "/api/v1/projects/nexuscorp/imports";
    let valid = pack(&fixture());
    assert_eq!(
        upload(preview, "application/json", valid.clone())
            .await
            .unwrap()
            .status(),
        StatusCode::UNSUPPORTED_MEDIA_TYPE
    );
    assert_eq!(
        upload(preview, "application/zip", valid.clone())
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    let mut files = fixture();
    edit(&mut files, "users.json", |value| {
        value["tenant_id"] = json!("another-tenant")
    });
    let response = upload(import, "application/zip", pack(&files))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let payload: Value =
        serde_json::from_slice(&to_bytes(response.into_body(), 2048).await.unwrap()).unwrap();
    assert_eq!(payload["error"]["code"], "entra_bundle_tenant_mismatch");
    assert!(store.datasets(project).await.unwrap().is_empty());

    assert_eq!(
        upload(import, "application/zip", valid)
            .await
            .unwrap()
            .status(),
        StatusCode::CREATED
    );
    let datasets = store.datasets(project).await.unwrap();
    assert_eq!(datasets.len(), 1);
    assert_eq!(datasets[0].source_format, "adpath_entra_bundle_v1");
    assert_eq!(datasets[0].entity_count, 6);
    assert_eq!(datasets[0].relationship_count, 0);
}
