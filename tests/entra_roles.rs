use adpath::{
    analysis::{Policy, RuleId, assess},
    api::router,
    import::Import,
    model::{EntityKind, EvidenceStatus, Limits, RelationshipKind, ValidationError},
    store::{Project, Store},
};
use axum::{
    body::{Body, to_bytes},
    http::{Request, StatusCode},
};
use serde_json::{Value, json};
use tower::ServiceExt;

const FIXTURE: &[u8] = include_bytes!("fixtures/entra-directory-roles-v1.json");
const FORMAT: &str = "microsoft_graph_v1_directory_role_assignments";

fn fixture() -> Value {
    serde_json::from_slice(FIXTURE).unwrap()
}

fn reject(edit: impl FnOnce(&mut Value), expected: &str) {
    let mut export = fixture();
    edit(&mut export);
    let error =
        Import::parse(&serde_json::to_vec(&export).unwrap(), Limits::default()).unwrap_err();
    assert!(
        matches!(error, ValidationError::Import { code, .. } if code == expected),
        "{error}"
    );
}

fn first_assignment(input: &mut Value) -> &mut Value {
    &mut input["role_assignments"]["pages"][0]["value"][0]
}

#[test]
fn imports_observed_grants_and_preserves_unknown_privilege_and_membership() {
    let imported = Import::parse(FIXTURE, Limits::default()).unwrap();
    assert_eq!(imported.preview.format, FORMAT);
    assert_eq!(
        (imported.preview.entities, imported.preview.relationships),
        (5, 4)
    );
    let snapshot = &imported.snapshot;
    let operator = snapshot
        .entities
        .iter()
        .find(|entity| entity.id == "entra-role:nexus-tenant:role-operate")
        .unwrap();
    assert_eq!(operator.kind, EntityKind::DirectoryRole);
    assert_eq!(operator.privileged, Some(true));
    assert_eq!(operator.enabled, None);
    assert_eq!(operator.properties["role_builtin"], "false");
    assert_eq!(operator.properties["role_enabled_for_assignment"], "true");
    assert_eq!(operator.properties["role_template_id"], "operator-template");
    assert!(operator.evidence.contains("roleDefinitions"));
    let reviewer = snapshot
        .entities
        .iter()
        .find(|entity| entity.id == "entra-role:nexus-tenant:role-review")
        .unwrap();
    assert_eq!(reviewer.privileged, None);
    assert!(
        snapshot
            .relationships
            .iter()
            .any(|edge| edge.id == "reviewer-membership")
    );
    let direct_grant = snapshot
        .relationships
        .iter()
        .find(|edge| edge.to == operator.id)
        .unwrap();
    assert_eq!(direct_grant.from, "entra:nexus-tenant:guest-a");
    assert_eq!(direct_grant.kind, RelationshipKind::RoleAssignment);
    assert_eq!(direct_grant.status, EvidenceStatus::Observed);
    assert!(direct_grant.evidence.contains("grant-guest-operator"));
    assert!(snapshot.relationships.iter().any(|edge| {
        edge.from == "entra:nexus-tenant:reviewers"
            && edge.to == reviewer.id
            && edge.evidence.contains("page 2 record 1")
    }));
    assert!(
        snapshot
            .relationships
            .iter()
            .all(|edge| !edge.evidence.contains("synthetic-continuation-marker"))
    );
    let assessment = assess(snapshot, &Policy::default()).unwrap();
    let guest_grants: Vec<_> = assessment
        .findings
        .iter()
        .filter(|finding| finding.rule == RuleId::GuestPrivilegedGrant)
        .collect();
    assert_eq!(guest_grants.len(), 1);
    assert_eq!(
        guest_grants[0].relationship.as_deref(),
        Some(direct_grant.id.as_str())
    );

    let mut packed = fixture();
    packed["snapshot"]["entities"]
        .as_array_mut()
        .unwrap()
        .reverse();
    let repacked = Import::parse(&serde_json::to_vec(&packed).unwrap(), Limits::default()).unwrap();
    assert_eq!(repacked.snapshot, *snapshot);
    assert_ne!(repacked.preview.sha256, imported.preview.sha256);
}

#[test]
fn rejects_non_directory_scope_incomplete_pages_and_foreign_tenants() {
    reject(
        |export| export["tenant_id"] = json!("foreign:tenant"),
        "entra_role_scope",
    );
    for field in ["role_definitions", "role_assignments"] {
        reject(
            |export| export[field]["tenant_id"] = json!("other-tenant"),
            "entra_role_scope",
        );
        reject(
            |export| export[field]["captured_at"] = json!("2027-04-07T09:30:00Z"),
            "entra_role_scope",
        );
    }
    reject(
        |export| {
            first_assignment(export)["directoryScopeId"] = json!("/administrativeUnits/unit-a")
        },
        "entra_role_scope",
    );
    reject(
        |export| first_assignment(export)["appScopeId"] = json!("/catalog-a"),
        "entra_role_scope",
    );
    reject(
        |export| {
            export["role_assignments"]["request_path"] =
                json!("/v1.0/roleManagement/directory/roleEligibilityScheduleInstances")
        },
        "entra_role_scope",
    );
    reject(
        |export| {
            export["role_assignments"]["pages"]
                .as_array_mut()
                .unwrap()
                .pop();
        },
        "entra_role_page",
    );
    reject(
        |export| export["role_assignments"]["record_count"] = json!(4),
        "entra_role_page",
    );
    reject(
        |export| {
            export["role_definitions"]["pages"][0]["@odata.context"] =
                json!("https://graph.microsoft.com/v1.0/$metadata#directoryRoles")
        },
        "entra_role_page",
    );
}

#[test]
fn resolves_only_actual_principal_and_role_definition_ids() {
    reject(
        |export| {
            export["snapshot"]["entities"][1]["properties"]["assignable_to_role"] = json!("false")
        },
        "entra_role_type",
    );
    reject(
        |export| first_assignment(export)["principalId"] = json!("client-id"),
        "entra_role_reference",
    );
    reject(
        |export| first_assignment(export)["principalId"] = json!("app-object"),
        "entra_role_type",
    );
    reject(
        |export| first_assignment(export)["roleDefinitionId"] = json!("operator-template"),
        "entra_role_reference",
    );
    reject(
        |export| {
            export["role_definitions"]["pages"][0]["value"][0]["deletedDateTime"] =
                json!("2026-04-06T09:00:00Z")
        },
        "entra_role_type",
    );
    reject(
        |export| export["role_definitions"]["pages"][0]["value"][1]["id"] = json!("role-operate"),
        "entra_role_duplicate",
    );
    reject(
        |export| {
            export["role_assignments"]["pages"][1]["value"][0]["id"] = json!("grant-guest-operator")
        },
        "entra_role_duplicate",
    );
    reject(
        |export| {
            export["role_assignments"]["pages"][0]["value"][1]["roleDefinitionId"] =
                json!("role-operate")
        },
        "entra_role_duplicate",
    );
    reject(
        |export| first_assignment(export)["directoryScopeId"] = Value::Null,
        "entra_role_schema",
    );
}

#[test]
fn limits_count_combined_inventory_and_relationships() {
    for (limits, expected) in [
        (
            Limits {
                entities: 4,
                ..Limits::default()
            },
            "entity count",
        ),
        (
            Limits {
                relationships: 3,
                ..Limits::default()
            },
            "relationship count",
        ),
    ] {
        assert!(
            matches!(Import::parse(FIXTURE, limits), Err(ValidationError::Limit(kind)) if kind == expected)
        );
    }
}

#[tokio::test]
async fn previews_applies_and_rejects_role_evidence_through_the_existing_api() {
    let workspace = tempfile::tempdir().unwrap();
    let store = Store::open(&workspace.path().join("workspace.sqlite"))
        .await
        .unwrap();
    store
        .create_project(&Project {
            id: "roles".into(),
            title: "Synthetic role review".into(),
            organization: "NexusCorp".into(),
            scope: "Synthetic offline evidence".into(),
            archived: false,
        })
        .await
        .unwrap();
    let app = router(
        store.clone(),
        Limits::default(),
        7878,
        "synthetic-test-token".into(),
        1,
    );
    let upload = |path: &str, bytes: Vec<u8>| {
        Request::post(path)
            .header("host", "127.0.0.1:7878")
            .header("authorization", "Bearer synthetic-test-token")
            .header("content-type", "application/json")
            .body(Body::from(bytes))
            .unwrap()
    };
    let check = |response: axum::response::Response| async {
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 16 * 1024).await.unwrap();
        (status, serde_json::from_slice::<Value>(&bytes).unwrap())
    };
    let (status, preview) = check(
        app.clone()
            .oneshot(upload(
                "/api/v1/projects/roles/imports/preview",
                FIXTURE.to_vec(),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(preview["format"], FORMAT);
    assert!(store.datasets("roles").await.unwrap().is_empty());

    let mut rejected = fixture();
    first_assignment(&mut rejected)["directoryScopeId"] = json!("/resource-a");
    let (status, response) = check(
        app.clone()
            .oneshot(upload(
                "/api/v1/projects/roles/imports",
                serde_json::to_vec(&rejected).unwrap(),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(response["error"]["code"], "entra_role_scope");
    assert!(store.datasets("roles").await.unwrap().is_empty());

    let (status, _) = check(
        app.oneshot(upload("/api/v1/projects/roles/imports", FIXTURE.to_vec()))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let snapshot = store
        .snapshot("roles", "entra-role-fixture", Limits::default())
        .await
        .unwrap();
    assert_eq!(
        snapshot,
        Import::parse(FIXTURE, Limits::default()).unwrap().snapshot
    );
}
