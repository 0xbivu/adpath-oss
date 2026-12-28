use std::{
    env, fs,
    path::PathBuf,
    time::{Duration, Instant},
};

use adpath::{
    analysis::{Policy, Severity, assess},
    graph::{Graph, SearchOptions},
    import::{Import, read_bounded},
    model::Limits,
    store::{Project, Store},
};
use serde_json::json;

fn milliseconds(elapsed: Duration) -> f64 {
    elapsed.as_secs_f64() * 1_000.0
}

fn peak_rss_kib() -> Option<u64> {
    let status = fs::read_to_string("/proc/self/status").ok()?;
    status
        .lines()
        .find_map(|line| line.strip_prefix("VmHWM:"))?
        .split_whitespace()
        .next()?
        .parse()
        .ok()
}

#[tokio::test]
#[ignore = "Run with a generated dataset and the benchmark environment variables"]
async fn measure_core() {
    let input = PathBuf::from(env::var_os("ADPATH_BENCHMARK_INPUT").unwrap());
    let cohorts: usize = env::var("ADPATH_BENCHMARK_COHORTS")
        .unwrap()
        .parse()
        .unwrap();
    let limits = Limits::default();
    let temporary = tempfile::tempdir().unwrap();
    let total = Instant::now();

    let start = Instant::now();
    let bytes = read_bounded(&input, limits.bytes).await.unwrap();
    let read = start.elapsed();

    let start = Instant::now();
    let import = Import::parse(&bytes, limits).unwrap();
    let parse = start.elapsed();
    let input_bytes = bytes.len();
    drop(bytes);
    assert_eq!(import.preview.entities, 7 * cohorts);
    assert_eq!(import.preview.relationships, 6 * cohorts);

    let start = Instant::now();
    let store = Store::open(&temporary.path().join("benchmark.sqlite"))
        .await
        .unwrap();
    store
        .create_project(&Project {
            id: "benchmark".into(),
            title: "Synthetic benchmark".into(),
            organization: "QA Example".into(),
            scope: "Synthetic native dataset".into(),
            archived: false,
        })
        .await
        .unwrap();
    let open = start.elapsed();

    let start = Instant::now();
    store.import("benchmark", &import).await.unwrap();
    let persist = start.elapsed();
    let dataset = import.snapshot.id.clone();
    drop(import);

    let start = Instant::now();
    let snapshot = store.snapshot("benchmark", &dataset, limits).await.unwrap();
    let reload = start.elapsed();

    let start = Instant::now();
    let assessment = assess(&snapshot, &Policy::default()).unwrap();
    let analysis = start.elapsed();
    assert_eq!(assessment.summary.observed_relationships, 5 * cohorts);
    assert_eq!(assessment.summary.access_components, 3 * cohorts);
    assert_eq!(assessment.findings.len(), 4 * cohorts);
    assert_eq!(
        assessment.summary.by_severity[&Severity::Informational],
        cohorts
    );
    assert_eq!(
        assessment.summary.by_severity[&Severity::Medium],
        2 * cohorts
    );
    assert_eq!(assessment.summary.by_severity[&Severity::High], cohorts);

    let start = Instant::now();
    let graph = Graph::new(&snapshot);
    let paths = graph
        .paths(
            "qa000000.person",
            "qa000000.asset",
            &SearchOptions::default(),
        )
        .unwrap();
    let trace = start.elapsed();
    assert!(paths.complete);
    assert_eq!(paths.paths.len(), 1);
    assert_eq!(paths.paths[0].relationships.len(), 3);
    drop(graph);
    drop(snapshot);

    let start = Instant::now();
    store
        .save_run("benchmark", &dataset, &assessment)
        .await
        .unwrap();
    let persist_analysis = start.elapsed();

    let workspace_bytes: u64 = fs::read_dir(temporary.path())
        .unwrap()
        .map(|entry| entry.unwrap().metadata().unwrap().len())
        .sum();
    println!(
        "{}",
        json!({
            "input_bytes": input_bytes,
            "workspace_bytes_including_journals": workspace_bytes,
            "peak_rss_kib": peak_rss_kib(),
            "cohorts": cohorts,
            "entities": assessment.summary.entities,
            "relationships": assessment.summary.relationships,
            "findings": assessment.findings.len(),
            "milliseconds": {
                "read": milliseconds(read),
                "parse_and_validate": milliseconds(parse),
                "create_workspace": milliseconds(open),
                "persist_snapshot": milliseconds(persist),
                "reload_snapshot": milliseconds(reload),
                "assess": milliseconds(analysis),
                "build_graph_and_trace": milliseconds(trace),
                "persist_assessment": milliseconds(persist_analysis),
                "total": milliseconds(total.elapsed()),
            },
        })
    );
}
