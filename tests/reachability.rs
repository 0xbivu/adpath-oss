use adpath::{
    graph::{Graph, ReachabilityOptions},
    import::Import,
    model::{Limits, RelationshipKind},
};

#[test]
fn high_value_reachability_keeps_membership_context_and_limits() {
    let snapshot = Import::parse(
        include_bytes!("../datasets/ground-truth/hybrid.json"),
        Limits::default(),
    )
    .unwrap()
    .snapshot;
    let graph = Graph::new(&snapshot);
    let options = ReachabilityOptions {
        high_value_only: true,
        ..Default::default()
    };
    let reachable = graph.reachable("ad.alex", &options).unwrap();
    assert!(reachable.complete);
    assert_eq!(reachable.paths.len(), 2);
    assert_eq!(
        reachable.paths[0].entities,
        ["ad.alex", "ad.ops", "ad.admins"]
    );
    assert_eq!(
        reachable.paths[1].entities,
        ["ad.alex", "ad.ops", "ad.admins", "ad.asset"]
    );
    assert!(
        reachable
            .paths
            .iter()
            .flat_map(|path| &path.relationships)
            .all(|edge| { !edge.evidence.is_empty() && edge.models_access() })
    );

    let bounded = graph
        .reachable(
            "ad.alex",
            &ReachabilityOptions {
                max_results: 1,
                ..options.clone()
            },
        )
        .unwrap();
    assert!(!bounded.complete);
    assert_eq!(bounded.limits_reached, ["results"]);
    assert_eq!(bounded.paths, reachable.paths[..1]);

    let filtered = graph
        .reachable(
            "ad.alex",
            &ReachabilityOptions {
                kinds: vec![RelationshipKind::MemberOf],
                ..options.clone()
            },
        )
        .unwrap();
    assert!(filtered.complete);
    assert_eq!(filtered.paths, reachable.paths[..1]);

    let isolated = graph.reachable("cloud.svc", &options).unwrap();
    assert!(isolated.complete && isolated.paths.is_empty());
}
