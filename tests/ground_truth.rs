use adpath::{
    analysis::{Policy, RuleId, assess},
    compare::{Comparison, simulate_removal},
    graph::{Graph, SearchOptions},
    import::Import,
    model::{Limits, RelationshipKind, ValidationError},
};
use proptest::prelude::*;
use serde_json::{Value, json};

const INPUT: &[u8] = include_bytes!("../datasets/ground-truth/hybrid.json");
const EXPECTED: &str = include_str!("../datasets/ground-truth/hybrid.expected.json");

fn fixture() -> Import {
    Import::parse(INPUT, Limits::default()).expect("valid synthetic snapshot")
}

fn import_value(input: &Value) -> Import {
    Import::parse(&serde_json::to_vec(input).unwrap(), Limits::default()).unwrap()
}

#[test]
fn independent_finding_oracle_matches_assessment() {
    let snapshot = fixture().snapshot;
    let expected: Value = serde_json::from_str(EXPECTED).unwrap();
    let assessment = assess(&snapshot, &Policy::default()).unwrap();
    assert_eq!(
        serde_json::to_value(&assessment.summary).unwrap(),
        expected["summary"]
    );

    let entities = snapshot
        .entities
        .iter()
        .map(|entity| (entity.id.as_str(), &entity.evidence))
        .collect::<std::collections::BTreeMap<_, _>>();
    let relationships = snapshot
        .relationships
        .iter()
        .map(|edge| (edge.id.as_str(), edge))
        .collect::<std::collections::BTreeMap<_, _>>();

    let mut actual_findings = Vec::new();
    for finding in &assessment.findings {
        assert!(!finding.explanation.is_empty());
        assert!(!finding.remediation.is_empty());
        assert_eq!(finding.risk.policy_adjustment, 0);
        let mut evidence = vec![format!(
            "{}: {}",
            finding.subject,
            entities[finding.subject.as_str()]
        )];
        if let Some(id) = &finding.relationship {
            let edge = relationships[id.as_str()];
            assert_eq!(edge.from, finding.subject);
            assert_eq!(Some(edge.to.as_str()), finding.target.as_deref());
            evidence.push(format!("{}: {}", edge.id, edge.evidence));
            evidence.push(format!("{}: {}", edge.to, entities[edge.to.as_str()]));
        }
        assert_eq!(finding.evidence, evidence);
        actual_findings.push(json!({
            "id": finding.id,
            "subject": finding.subject,
            "relationship": finding.relationship,
            "target": finding.target,
            "base": finding.risk.base,
            "criticality_bonus": finding.risk.criticality_bonus,
            "score": finding.risk.score,
            "severity": finding.risk.severity,
        }));
    }
    assert_eq!(Value::Array(actual_findings), expected["findings"]);
}

#[test]
fn graph_oracle_enforces_direction_and_evidence() {
    let snapshot = fixture().snapshot;
    let expected: Value = serde_json::from_str(EXPECTED).unwrap();
    let graph = Graph::new(&snapshot);
    let entities = snapshot
        .entities
        .iter()
        .map(|entity| entity.id.as_str())
        .collect::<std::collections::BTreeSet<_>>();

    for query in expected["queries"].as_array().unwrap() {
        let from = query["from"].as_str().unwrap();
        let to = query["to"].as_str().unwrap();
        let result = graph.paths(from, to, &SearchOptions::default()).unwrap();
        assert!(result.complete, "{from} to {to}");
        let paths: Vec<Vec<&str>> = result
            .paths
            .iter()
            .map(|path| {
                assert_eq!(path.entities.first().unwrap(), from);
                assert_eq!(path.entities.last().unwrap(), to);
                assert_eq!(path.entities.len(), path.relationships.len() + 1);
                assert!(
                    path.entities
                        .iter()
                        .all(|id| entities.contains(id.as_str()))
                );
                path.relationships
                    .iter()
                    .zip(path.entities.windows(2))
                    .map(|(edge, endpoints)| {
                        assert_eq!(edge.from, endpoints[0]);
                        assert_eq!(edge.to, endpoints[1]);
                        assert!(!edge.evidence.is_empty());
                        edge.id.as_str()
                    })
                    .collect()
            })
            .collect();
        assert_eq!(json!(paths), query["relationships"], "{from} to {to}");
    }

    let (groups, complete) = graph.transitive_groups("ad.alex", 100).unwrap();
    assert!(complete);
    assert_eq!(json!(groups), expected["transitive_groups"]);
}

#[test]
fn path_search_budget_and_order_are_visible() {
    let mut input: Value = serde_json::from_slice(INPUT).unwrap();
    let alternate = input["relationships"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|edge| edge["id"] == "ad.05")
        .unwrap();
    alternate["status"] = json!("observed");
    alternate["evidence"] = json!("QA supplemental verified record");
    let snapshot = import_value(&input).snapshot;
    let graph = Graph::new(&snapshot);
    let paths = graph
        .paths("ad.alex", "ad.asset", &SearchOptions::default())
        .unwrap();
    assert!(paths.complete);
    assert_eq!(paths.paths.len(), 2);
    assert_eq!(paths.paths[0].relationships[0].id, "ad.01");
    assert_eq!(paths.paths[1].relationships[0].id, "ad.05");

    let path_limited = graph
        .paths(
            "ad.alex",
            "ad.asset",
            &SearchOptions {
                max_paths: 1,
                ..SearchOptions::default()
            },
        )
        .unwrap();
    assert!(!path_limited.complete);
    assert_eq!(path_limited.paths, paths.paths[..1]);
    assert_eq!(path_limited.limits_reached, ["paths"]);

    let depth_limited = graph
        .paths(
            "ad.alex",
            "ad.asset",
            &SearchOptions {
                max_depth: 1,
                ..SearchOptions::default()
            },
        )
        .unwrap();
    assert_eq!(depth_limited.limits_reached, ["depth"]);
    assert!(depth_limited.paths.is_empty());

    let work_limited = graph
        .paths(
            "ad.alex",
            "ad.asset",
            &SearchOptions {
                max_work: 1,
                ..SearchOptions::default()
            },
        )
        .unwrap();
    assert_eq!(work_limited.limits_reached, ["work"]);
    assert_eq!(work_limited.examined_edges, 1);

    let filtered = graph
        .paths(
            "ad.alex",
            "ad.asset",
            &SearchOptions {
                kinds: vec![RelationshipKind::MemberOf],
                ..SearchOptions::default()
            },
        )
        .unwrap();
    assert!(filtered.complete);
    assert!(filtered.paths.is_empty());
}

#[test]
fn import_enforces_counts_and_referenced_types() {
    let exact = Limits {
        bytes: INPUT.len(),
        entities: 12,
        relationships: 9,
    };
    let parsed = Import::parse(INPUT, exact).unwrap();
    assert_eq!(parsed.preview.entities, 12);
    assert_eq!(parsed.preview.relationships, 9);
    let cases = [
        (
            Limits {
                bytes: INPUT.len() - 1,
                ..exact
            },
            "import size",
        ),
        (
            Limits {
                entities: 11,
                ..exact
            },
            "entity count",
        ),
        (
            Limits {
                relationships: 8,
                ..exact
            },
            "relationship count",
        ),
    ];
    for (limits, label) in cases {
        assert!(matches!(
            Import::parse(INPUT, limits),
            Err(ValidationError::Limit(actual)) if actual == label
        ));
    }

    let input: Value = serde_json::from_slice(INPUT).unwrap();
    for (key, value, reason) in [
        ("to", json!("missing"), "unknown endpoint"),
        ("kind", json!("member_of"), "invalid direction or endpoints"),
        ("evidence", json!(""), "relationship evidence"),
    ] {
        let mut invalid = input.clone();
        invalid["relationships"][0][key] = value;
        let error =
            Import::parse(&serde_json::to_vec(&invalid).unwrap(), Limits::default()).unwrap_err();
        assert!(error.to_string().contains(reason), "{error}");
    }
}

#[test]
fn assessment_is_stable_under_import_permutations() {
    let mut input: Value = serde_json::from_slice(INPUT).unwrap();
    input["entities"].as_array_mut().unwrap().reverse();
    input["relationships"].as_array_mut().unwrap().reverse();
    let original = fixture();
    let reordered = import_value(&input);
    assert_eq!(original.snapshot, reordered.snapshot);
    assert_ne!(original.preview.sha256, reordered.preview.sha256);
    let policy = Policy::default();
    let assess_json = |snapshot| serde_json::to_vec(&assess(snapshot, &policy).unwrap()).unwrap();
    assert_eq!(
        assess_json(&original.snapshot),
        assess_json(&reordered.snapshot)
    );
}

#[test]
fn comparison_reports_resolution_and_changed_risk() {
    let before = fixture().snapshot;
    let mut updated: Value = serde_json::from_slice(INPUT).unwrap();
    updated["id"] = json!("qa-hybrid-v2");
    updated["relationships"]
        .as_array_mut()
        .unwrap()
        .retain(|edge| edge["id"] != "cloud.01");
    for entity in updated["entities"].as_array_mut().unwrap() {
        match entity["id"].as_str().unwrap() {
            "ad.asset" => entity["criticality"] = json!("high"),
            "cloud.alex" => entity["enabled"] = json!(true),
            _ => {}
        }
    }

    let after = import_value(&updated).snapshot;
    let result = Comparison::new(&before, &after, &Policy::default()).unwrap();
    assert_eq!(result.entities.changed, ["ad.asset", "cloud.alex"]);
    assert_eq!(result.relationships.removed, ["cloud.01"]);
    assert_eq!(
        result.resolved_findings,
        [
            "guest_privileged_grant|cloud.01",
            "hybrid_enabled_mismatch|ad.07"
        ]
    );
    assert_eq!(
        result.findings_with_score_changes,
        ["sensitive_asset_administration|ad.04"]
    );
    assert!(result.new_findings.is_empty());
    assert_eq!(result.recurring_findings.len(), 5);

    let simulated = simulate_removal(&before, &["ad.04".into()], &Policy::default()).unwrap();
    assert_eq!(simulated.relationships.removed, ["ad.04"]);
    assert_eq!(
        simulated.resolved_findings,
        ["sensitive_asset_administration|ad.04"]
    );
    assert_eq!(before.relationships.len(), 9);
}

#[test]
fn policy_applies_documented_thresholds_and_score_caps() {
    let policy = Policy {
        stale_days: 91,
        severity_adjustments: [(RuleId::SensitiveAssetAdministration, 30)].into(),
        ..Policy::default()
    };
    let assessment = assess(&fixture().snapshot, &policy).unwrap();
    assert!(
        !assessment
            .findings
            .iter()
            .any(|finding| finding.rule == RuleId::StalePrivilegedIdentity)
    );
    let adjusted = &assessment.findings[0];
    assert_eq!(adjusted.rule, RuleId::SensitiveAssetAdministration);
    assert_eq!(adjusted.risk.policy_adjustment, 30);
    assert_eq!(adjusted.risk.score, 100);
    assert_eq!(json!(adjusted.risk.severity), json!("critical"));
}

proptest! {
    #[test]
    fn transitive_membership_matches_boolean_closure(states in prop::array::uniform12(0u8..3)) {
        let ids = ["user", "group.a", "group.b", "group.c"];
        let entities: Vec<_> = ids.iter().enumerate().map(|(index, id)| json!({
            "id": id, "name": id, "kind": if index == 0 { "user" } else { "group" },
            "environment": "active_directory", "authority": "qa.example", "evidence": "QA identity",
        })).collect();
        let mut direct = [[false; 4]; 4];
        let mut relationships = Vec::new();
        for (from, row) in direct.iter_mut().enumerate() {
            for (to, cell) in row.iter_mut().enumerate().skip(1) {
                let state = states[from * 3 + to - 1];
                if state == 0 {
                    continue;
                }
                *cell = state == 1;
                relationships.push(json!({
                    "id": format!("edge.{from}.{to}"), "from": ids[from], "to": ids[to],
                    "kind": "member_of", "status": if state == 1 { "observed" } else { "unknown" },
                    "evidence": "QA membership",
                }));
            }
        }
        // Boolean transitive closure provides an oracle independent of the production traversal.
        for pivot in 0..4 {
            let destinations = direct[pivot];
            for row in &mut direct {
                if row[pivot] {
                    for (entry, reachable) in row.iter_mut().zip(destinations) {
                        *entry |= reachable;
                    }
                }
            }
        }
        let snapshot = import_value(&json!({
            "schema_version": 1, "id": "closure", "name": "Synthetic closure check",
            "captured_at": "2026-06-01T00:00:00Z", "source": "QA", "entities": entities,
            "relationships": relationships,
        })).snapshot;
        let graph = Graph::new(&snapshot);
        for (from, id) in ids.iter().enumerate() {
            let expected: Vec<_> = (1..4).filter(|&target| target != from && direct[from][target])
                .map(|target| ids[target].to_owned()).collect();
            let (groups, complete) = graph.transitive_groups(id, 100).unwrap();
            prop_assert!(complete);
            prop_assert_eq!(groups, expected);
        }
    }
}

#[test]
fn entra_role_assignment_uses_direct_membership_only() {
    let mut input: Value = serde_json::from_slice(INPUT).unwrap();
    input["entities"].as_array_mut().unwrap().extend([
        json!({"id":"cloud.outer","name":"Outer group","kind":"group","environment":"entra_id","authority":"qa-cloud.example","evidence":"QA tenant export"}),
        json!({"id":"cloud.inner","name":"Inner group","kind":"group","environment":"entra_id","authority":"qa-cloud.example","evidence":"QA tenant export"}),
    ]);
    input["relationships"].as_array_mut().unwrap().extend([
        json!({"id":"cloud.03","from":"cloud.alex","to":"cloud.inner","kind":"member_of","status":"observed","evidence":"QA membership export"}),
        json!({"id":"cloud.04","from":"cloud.inner","to":"cloud.outer","kind":"member_of","status":"observed","evidence":"QA membership export"}),
        json!({"id":"cloud.05","from":"cloud.outer","to":"cloud.role","kind":"role_assignment","status":"observed","evidence":"QA role assignment export"}),
        json!({"id":"cloud.06","from":"cloud.inner","to":"cloud.role","kind":"role_assignment","status":"observed","evidence":"QA role assignment export"}),
        json!({"id":"cloud.07","from":"cloud.inner","to":"cloud.app","kind":"administers","status":"observed","evidence":"QA administration grant export"}),
    ]);
    let snapshot = import_value(&input).snapshot;
    let graph = Graph::new(&snapshot);
    let roles = graph
        .paths("cloud.alex", "cloud.role", &SearchOptions::default())
        .unwrap();
    assert!(roles.complete);
    assert_eq!(roles.paths.len(), 1);
    assert_eq!(
        roles.paths[0].entities,
        ["cloud.alex", "cloud.inner", "cloud.role"]
    );
    let app = graph
        .paths("cloud.alex", "cloud.app", &SearchOptions::default())
        .unwrap();
    assert!(app.complete);
    assert!(app.paths.is_empty());
    let direct_app = graph
        .paths("cloud.inner", "cloud.app", &SearchOptions::default())
        .unwrap();
    assert!(direct_app.complete);
    assert_eq!(direct_app.paths.len(), 1);
}

proptest! {
    #[test]
    fn importer_handles_bounded_fixture_mutations(
        offsets in prop::collection::vec((0usize..INPUT.len(), any::<u8>()), 1..9)
    ) {
        let mut mutated = INPUT.to_vec();
        for (offset, byte) in offsets {
            mutated[offset] = byte;
        }
        let limits = Limits::default();
        if let Ok(import) = Import::parse(&mutated, limits) {
            let duplicate = Import::parse(&mutated, limits).unwrap();
            prop_assert_eq!(import.preview.input_bytes, mutated.len());
            prop_assert_eq!(import.preview.entities, import.snapshot.entities.len());
            prop_assert_eq!(import.preview.relationships, import.snapshot.relationships.len());
            prop_assert_eq!(import.snapshot, duplicate.snapshot);
        }
    }
}

#[test]
fn hybrid_sid_pair_and_observed_link_are_separate_evidence() {
    let mut input: Value = serde_json::from_slice(INPUT).unwrap();
    for entity in input["entities"].as_array_mut().unwrap() {
        match entity["id"].as_str().unwrap() {
            "ad.alex" => {
                entity["properties"] = json!({"directory_object_id": "S-1-5-21-100-200-300-400"});
            }
            "cloud.alex" => {
                entity["properties"] =
                    json!({"on_premises_security_identifier": "s-1-5-21-100-200-300-400"});
            }
            _ => {}
        }
    }
    let observed = import_value(&input).snapshot;
    let policy = Policy::default();
    let result = assess(&observed, &policy).unwrap();
    let hybrid = result.summary.hybrid_evidence.unwrap();
    assert_eq!(hybrid.unique_sid_pairs, 1);
    assert_eq!(hybrid.links_with_matching_sids, 1);
    assert!(
        Graph::new(&observed)
            .paths("ad.alex", "cloud.alex", &SearchOptions::default())
            .unwrap()
            .paths
            .is_empty()
    );

    let explicit_link = input["relationships"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|edge| edge["id"] == "ad.07")
        .unwrap();
    explicit_link["status"] = json!("unknown");
    let unverified = assess(&import_value(&input).snapshot, &policy).unwrap();
    let hybrid = unverified.summary.hybrid_evidence.unwrap();
    assert_eq!(hybrid.unique_sid_pairs, 1);
    assert_eq!(hybrid.links_with_matching_sids, 0);
    assert_eq!(hybrid.links_without_corroborating_sids, 1);
    assert!(
        !unverified
            .findings
            .iter()
            .any(|entry| entry.rule == RuleId::HybridEnabledMismatch)
    );
}
