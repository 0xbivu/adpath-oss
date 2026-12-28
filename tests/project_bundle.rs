use adpath::{
    analysis::{Policy, assess},
    import::Import,
    model::{Limits, ValidationError},
    project_bundle::{BundleManifest, BundledReview, BundledSnapshot, ProjectBundle},
    store::{Manifest, Review, Run, Status},
};
use serde_json::{Value, json};

fn fixture() -> ProjectBundle {
    let manifest: BundleManifest =
        serde_json::from_str(include_str!("fixtures/project-bundle-v1/manifest.json")).unwrap();
    let imported = Import::parse(
        include_bytes!("../datasets/nexuscorp/baseline.json"),
        Limits::default(),
    )
    .unwrap();
    let snapshot = imported.snapshot;
    let preview = imported.preview;
    let first = assess(&snapshot, &Policy::default()).unwrap();
    let finding = &first.findings[0];
    let mut next_policy = Policy::default();
    next_policy.disabled_rules.insert(finding.rule);
    let second = assess(&snapshot, &next_policy).unwrap();
    assert!(second.findings.iter().all(|entry| entry.id != finding.id));
    let reviews = [Status::InProgress, Status::Resolved]
        .into_iter()
        .enumerate()
        .map(|(index, status)| BundledReview {
            sequence: 10 + index as i64,
            finding: finding.id.clone(),
            recorded_at: format!("2026-12-20T00:00:0{index}Z"),
            review: Review {
                status,
                note: format!("Fictional historical review {index}"),
                owner: Some("Nexus assessor".into()),
                due: None,
            },
        })
        .collect();
    let bundle = ProjectBundle::new(
        manifest.project,
        vec![BundledSnapshot {
            provenance: Manifest {
                id: preview.id,
                name: preview.name,
                captured_at: snapshot.captured_at.to_rfc3339(),
                source: preview.source,
                source_format: preview.format,
                sha256: preview.sha256,
                input_bytes: preview.input_bytes as i64,
                entity_count: preview.entities as i64,
                relationship_count: preview.relationships as i64,
            },
            snapshot,
            runs: vec![
                Run {
                    sequence: 124,
                    recorded_at: "2026-12-20T00:00:00Z".into(),
                    assessment: first,
                },
                Run {
                    sequence: 127,
                    recorded_at: "2026-12-21T00:00:00Z".into(),
                    assessment: second,
                },
            ],
            reviews,
        }],
    );
    assert_eq!(
        serde_json::to_value(&bundle.manifest).unwrap(),
        serde_json::from_str::<Value>(include_str!("fixtures/project-bundle-v1/manifest.json"))
            .unwrap()
    );
    bundle
}

#[test]
fn round_trip_preserves_provenance_prior_runs_and_review_identities() {
    let limits = Limits::default();
    let mut bundle = fixture();
    let source = &bundle.snapshots[0];
    let report_data = json!({
        "project": bundle.manifest.project,
        "dataset": source.provenance,
        "run": source.runs[0],
    });
    let reviews_json = serde_json::to_value(&source.reviews).unwrap();
    bundle.snapshots[0].runs.reverse();
    bundle.snapshots[0].reviews.reverse();
    bundle.snapshots[0].snapshot.entities.reverse();
    let encoded = bundle.encode(limits).unwrap();
    assert!(Import::parse(&encoded, limits).is_err());
    let decoded = ProjectBundle::decode(&encoded, limits).unwrap();
    let restored_source = &decoded.snapshots[0];
    assert!(decoded.manifest.project.archived);
    assert_eq!(restored_source.runs[0].sequence, 124);
    assert_eq!(restored_source.runs[1].sequence, 127);
    assert_eq!(
        json!({
            "project": decoded.manifest.project,
            "dataset": restored_source.provenance,
            "run": restored_source.runs[0],
        }),
        report_data
    );
    assert_eq!(
        serde_json::to_value(&restored_source.reviews).unwrap(),
        reviews_json
    );
    assert_eq!(decoded.encode(limits).unwrap(), encoded);
}

fn reject(edit: impl FnOnce(&mut Value), code: &str) {
    let mut bundle = serde_json::to_value(fixture()).unwrap();
    edit(&mut bundle);
    let bytes = serde_json::to_vec(&bundle).unwrap();
    let error = ProjectBundle::decode(&bytes, Limits::default()).unwrap_err();
    assert!(
        matches!(error, ValidationError::Import { code: actual, .. } if actual == code),
        "{error}"
    );
}

#[test]
fn rejects_unsupported_format_missing_records_and_inconsistent_provenance() {
    reject(
        |bundle| bundle["manifest"]["format"] = json!("adpath_project_bundle_v2"),
        "project_bundle_version",
    );
    reject(
        |bundle| {
            bundle["snapshots"][0]["runs"].as_array_mut().unwrap().pop();
        },
        "project_bundle_counts",
    );
    reject(
        |bundle| bundle["snapshots"][0]["provenance"]["sha256"] = json!("no-digest"),
        "project_bundle_provenance",
    );
    reject(
        |bundle| bundle["snapshots"][0]["provenance"]["id"] = json!("other-snapshot"),
        "project_bundle_provenance",
    );
    reject(
        |bundle| bundle["manifest"]["members"] = json!(["user-a"]),
        "project_bundle_schema",
    );
}

#[test]
fn rejects_duplicate_source_ids_and_unresolved_saved_references() {
    reject(
        |bundle| bundle["snapshots"][0]["runs"][1]["sequence"] = json!(124),
        "project_bundle_duplicate",
    );
    reject(
        |bundle| bundle["snapshots"][0]["reviews"][1]["sequence"] = json!(10),
        "project_bundle_duplicate",
    );
    reject(
        |bundle| bundle["snapshots"][0]["reviews"][0]["finding"] = json!("not-in-the-snapshot"),
        "project_bundle_reference",
    );
    reject(
        |bundle| {
            bundle["snapshots"][0]["runs"][0]["assessment"]["findings"][0]["subject"] =
                json!("outside-snapshot")
        },
        "project_bundle_reference",
    );
}

#[test]
fn checks_export_and_import_byte_limits_and_snapshot_record_budgets() {
    let limits = Limits::default();
    let bytes = fixture().encode(limits).unwrap();
    let tiny = Limits {
        bytes: bytes.len() - 1,
        ..limits
    };
    assert!(matches!(
        fixture().encode(tiny),
        Err(ValidationError::Limit("project bundle size"))
    ));
    assert!(matches!(
        ProjectBundle::decode(&bytes, tiny),
        Err(ValidationError::Limit("project bundle size"))
    ));
    let tiny = Limits {
        entities: 1,
        ..limits
    };
    assert!(matches!(
        ProjectBundle::decode(&bytes, tiny),
        Err(ValidationError::Limit("entity count"))
    ));
}

#[test]
fn aggregates_snapshot_budgets_and_preserves_each_history_scope() {
    let limits = Limits::default();
    let mut bundle = serde_json::to_value(fixture()).unwrap();
    let mut second = bundle["snapshots"][0].clone();
    second["snapshot"]["id"] = json!("another-snapshot");
    second["provenance"]["id"] = json!("another-snapshot");
    for collection in ["runs", "reviews"] {
        for event in second[collection].as_array_mut().unwrap() {
            event["sequence"] = json!(event["sequence"].as_i64().unwrap() + 1000);
        }
    }
    bundle["manifest"]["snapshot_count"] = json!(2);
    bundle["manifest"]["run_count"] = json!(4);
    bundle["manifest"]["review_count"] = json!(4);
    bundle["snapshots"].as_array_mut().unwrap().push(second);
    let bytes = serde_json::to_vec(&bundle).unwrap();
    let decoded = ProjectBundle::decode(&bytes, limits).unwrap();
    assert_eq!(decoded.snapshots[0].snapshot.id, "another-snapshot");
    assert_eq!(decoded.snapshots[0].runs[0].sequence, 1124);
    assert_eq!(decoded.snapshots[1].runs[0].sequence, 124);
    let entity_limit = Limits {
        entities: decoded.snapshots[0].snapshot.entities.len(),
        ..limits
    };
    assert!(matches!(
        ProjectBundle::decode(&bytes, entity_limit),
        Err(ValidationError::Limit("entity count"))
    ));
    let relationship_limit = Limits {
        relationships: decoded.snapshots[0].snapshot.relationships.len(),
        ..limits
    };
    assert!(matches!(
        ProjectBundle::decode(&bytes, relationship_limit),
        Err(ValidationError::Limit("relationship count"))
    ));
}
