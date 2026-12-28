use adpath::{
    analysis::{Policy, RuleId, assess},
    import::Import,
    model::{EvidenceStatus, Limits, RelationshipKind, ValidationError},
};
use serde_json::{Value, json};

const FIXTURE: &[u8] = include_bytes!("fixtures/entra-membership-v1.json");

fn reject(edit: impl FnOnce(&mut Value), expected: &str) {
    let mut export: Value = serde_json::from_slice(FIXTURE).unwrap();
    edit(&mut export);
    let error =
        Import::parse(&serde_json::to_vec(&export).unwrap(), Limits::default()).unwrap_err();
    assert!(
        matches!(error, ValidationError::Import { code, .. } if code == expected),
        "{error}"
    );
}

#[test]
fn links_exact_objects_to_their_groups_with_original_evidence() {
    let imported = Import::parse(FIXTURE, Limits::default()).unwrap();
    assert_eq!(
        imported.preview.format,
        "microsoft_graph_v1_group_memberships"
    );
    assert_eq!(imported.preview.entities, 4);
    assert_eq!(imported.preview.relationships, 3);
    let edges = &imported.snapshot.relationships;
    assert!(
        edges
            .iter()
            .all(|edge| edge.kind == RelationshipKind::MemberOf
                && edge.status == EvidenceStatus::Observed)
    );
    let guest = edges
        .iter()
        .find(|edge| edge.from == "entra:nexus-tenant:guest-a")
        .unwrap();
    assert_eq!(guest.to, "entra:nexus-tenant:reviewers");
    assert!(guest.evidence.contains("/v1.0/groups/reviewers/members"));
    assert!(guest.evidence.contains("page 1 record 1"));
    assert!(
        edges
            .iter()
            .all(|edge| !edge.evidence.contains("synthetic-continuation-marker"))
    );
    assert!(
        edges
            .iter()
            .any(|edge| edge.from == "entra:nexus-tenant:team-a"
                && edge.to == "entra:nexus-tenant:reviewers"
                && edge.evidence.contains("page 2 record 1"))
    );
    assert!(
        edges
            .iter()
            .any(|edge| edge.from == "entra:nexus-tenant:managed-a"
                && edge.to == "entra:nexus-tenant:team-a")
    );
    let assessment = assess(&imported.snapshot, &Policy::default()).unwrap();
    assert!(
        assessment
            .findings
            .iter()
            .any(|finding| finding.rule == RuleId::GuestPrivilegedGrant
                && finding.relationship.as_deref() == Some(&guest.id))
    );

    let mut export: Value = serde_json::from_slice(FIXTURE).unwrap();
    export["collections"].as_array_mut().unwrap().reverse();
    export["snapshot"]["entities"]
        .as_array_mut()
        .unwrap()
        .reverse();
    let repacked = Import::parse(&serde_json::to_vec(&export).unwrap(), Limits::default()).unwrap();
    assert_eq!(repacked.snapshot, imported.snapshot);
    assert_ne!(repacked.preview.sha256, imported.preview.sha256);
}

#[test]
fn rejects_foreign_scope_transitive_collection_and_incomplete_pages() {
    reject(
        |export| export["collections"][0]["tenant_id"] = json!("foreign-tenant"),
        "entra_membership_scope",
    );
    reject(
        |export| export["snapshot"]["entities"][0]["authority"] = json!("foreign-tenant"),
        "entra_membership_scope",
    );
    reject(
        |export| {
            export["collections"][0]["request_path"] =
                json!("/v1.0/groups/reviewers/transitiveMembers")
        },
        "entra_membership_scope",
    );
    reject(
        |export| {
            export["collections"][0]["pages"]
                .as_array_mut()
                .unwrap()
                .pop();
        },
        "entra_membership_page",
    );
    reject(
        |export| export["collections"][0]["pages"][1]["@odata.nextLink"] = json!("more-pages"),
        "entra_membership_page",
    );
}

#[test]
fn rejects_unresolved_ids_type_conflicts_and_repeated_records() {
    reject(
        |export| export["collections"][0]["pages"][0]["value"][0]["id"] = json!("missing"),
        "entra_membership_reference",
    );
    reject(
        |export| export["collections"][0]["request_path"] = json!("/v1.0/groups/guest-a/members"),
        "entra_membership_reference",
    );
    reject(
        |export| {
            export["collections"][0]["pages"][0]["value"][0]["@odata.type"] =
                json!("#microsoft.graph.group")
        },
        "entra_membership_type",
    );
    reject(
        |export| export["collections"][0]["pages"][1]["value"][0]["id"] = json!("guest-a"),
        "entra_membership_duplicate",
    );
}

#[test]
fn applies_one_relationship_limit_across_exported_groups() {
    let limits = Limits {
        relationships: 2,
        ..Limits::default()
    };
    assert!(matches!(
        Import::parse(FIXTURE, limits),
        Err(ValidationError::Limit("relationship count"))
    ));
}
