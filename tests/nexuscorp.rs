use adpath::{
    analysis::{Policy, assess},
    compare::Comparison,
    graph::{Graph, SearchOptions},
    import::Import,
    model::Limits,
};

#[test]
fn demonstration_retest_preserves_unresolved_evidence() {
    let baseline = Import::parse(
        include_bytes!("../datasets/nexuscorp/baseline.json"),
        Limits::default(),
    )
    .unwrap()
    .snapshot;
    let current = Import::parse(
        include_bytes!("../datasets/nexuscorp/current.json"),
        Limits::default(),
    )
    .unwrap()
    .snapshot;
    let policy = Policy::default();
    let comparison = Comparison::new(&baseline, &current, &policy).unwrap();
    assert_eq!(baseline.id, "nexuscorp-baseline");
    assert_eq!(current.id, "nexuscorp-current");
    assert_eq!(
        comparison.resolved_findings,
        [
            "guest_privileged_grant|entra.edge.partner-admin",
            "hybrid_enabled_mismatch|hybrid.edge.support",
            "nested_privileged_group|ad.edge.support-nested",
            "stale_privileged_identity|ad.user.backup",
        ]
    );
    assert_eq!(
        comparison.recurring_findings,
        [
            "sensitive_asset_administration|ad.edge.platform-files",
            "sensitive_ownership|entra.edge.app-owner",
            "unknown_relationship|ad.edge.audit-unverified",
        ]
    );
    assert!(comparison.new_findings.is_empty());
    let before = Graph::new(&baseline)
        .paths(
            "ad.user.support",
            "ad.computer.files",
            &SearchOptions::default(),
        )
        .unwrap();
    let after = Graph::new(&current)
        .paths(
            "ad.user.support",
            "ad.computer.files",
            &SearchOptions::default(),
        )
        .unwrap();
    assert!(before.complete && after.complete);
    assert_eq!(before.paths.len(), 1);
    assert!(after.paths.is_empty());
    assert_eq!(
        assess(&baseline, &policy)
            .unwrap()
            .summary
            .membership_cycles
            .len(),
        1
    );
    assert!(
        assess(&current, &policy)
            .unwrap()
            .summary
            .membership_cycles
            .is_empty()
    );
}
