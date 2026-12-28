use super::*;
use crate::{analysis::assess, model::Limits};
use sqlx::migrate::Migrator;

async fn verify_projection_upgrade(store: Store, migrations: Migrator) {
    let initial = Migrator::with_migrations(migrations.iter().take(4).cloned().collect());
    initial.run(&store.pool).await.unwrap();
    let fixture = Import::parse(
        include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/datasets/nexuscorp/baseline.json"
        )),
        Limits::default(),
    )
    .unwrap();
    let dataset = &fixture.snapshot.id;
    for id in ["projection-north", "projection-south"] {
        store
            .seed_project(
                &Project {
                    id: id.into(),
                    title: "Synthetic projection test".into(),
                    organization: "NexusCorp".into(),
                    scope: "Synthetic migration history".into(),
                    archived: false,
                },
                &[&fixture],
            )
            .await
            .unwrap();
    }
    let project = "projection-north";
    let assessment = assess(&fixture.snapshot, &Policy::default()).unwrap();
    let ids: Vec<_> = assessment
        .findings
        .iter()
        .map(|finding| finding.id.clone())
        .collect();
    let reviewed = &ids[0];
    let legacy: i64 = sqlx::query_scalar(
        "INSERT INTO analysis_runs (project, dataset, assessment) VALUES ($1, $2, $3) RETURNING sequence",
    ).bind(project).bind(dataset).bind(serde_json::to_string(&assessment).unwrap()).fetch_one(&store.pool).await.unwrap();
    for status in [Status::InProgress, Status::Resolved] {
        let review = Review {
            status,
            note: "Synthetic private note".into(),
            owner: Some("Synthetic reviewer".into()),
            due: None,
        };
        sqlx::query(
            "INSERT INTO reviews (project, dataset, finding, record) VALUES ($1, $2, $3, $4)",
        )
        .bind(project)
        .bind(dataset)
        .bind(reviewed)
        .bind(serde_json::to_string(&review).unwrap())
        .execute(&store.pool)
        .await
        .unwrap();
    }
    let earlier_id = "a".repeat(32);
    let later_id = "b".repeat(32);
    for id in [&earlier_id, &later_id] {
        sqlx::query(
            "INSERT INTO access_audit (id, action, project, recorded_at, result)
             VALUES ($1, 'legacy_fixture', $2, 100, 'succeeded')",
        )
        .bind(id)
        .bind(project)
        .execute(&store.pool)
        .await
        .unwrap();
    }
    migrations.run(&store.pool).await.unwrap();
    let instances: Vec<String> = sqlx::query_scalar("SELECT instance FROM projects ORDER BY id")
        .fetch_all(&store.pool)
        .await
        .unwrap();
    assert_eq!(instances.len(), 2);
    assert!(instances.iter().all(|instance| !instance.is_empty()));
    assert_ne!(instances[0], instances[1]);
    store
        .pin_project(project)
        .await
        .unwrap()
        .check_project_instance()
        .await
        .unwrap();
    let mut audit = AuditHistoryQuery {
        limit: 1,
        action: Some("legacy_fixture".into()),
        ..AuditHistoryQuery::default()
    };
    let first_event = store.audit_history(&audit).await.unwrap();
    assert_eq!(first_event.items[0].event_id, later_id);
    audit.after = Some(first_event.next.unwrap());
    let second_event = store.audit_history(&audit).await.unwrap();
    assert_eq!(second_event.items.len(), 1);
    assert_eq!(second_event.items[0].event_id, earlier_id);
    assert!(second_event.next.is_none());
    let summary = store
        .latest_run_summary(project, dataset)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(summary.sequence, legacy);
    assert_eq!(
        serde_json::to_value(summary.summary).unwrap(),
        serde_json::to_value(&assessment.summary).unwrap()
    );
    assert!(
        store
            .latest_run_summary("projection-south", dataset)
            .await
            .unwrap()
            .is_none()
    );
    assert!(matches!(
        store
            .page_findings(
                "projection-south",
                dataset,
                legacy,
                &FindingsQuery::default()
            )
            .await,
        Err(StoreError::Missing(_))
    ));
    let mut query = FindingsQuery {
        limit: 2,
        ..FindingsQuery::default()
    };
    let first = store
        .page_findings(project, dataset, legacy, &query)
        .await
        .unwrap();
    assert_eq!(first.items[0].finding.id, *reviewed);
    let first_review = first.items[0].review.as_ref().unwrap();
    assert!(matches!(first_review.status, Status::Resolved));
    assert_eq!(first_review.owner.as_deref(), Some("Synthetic reviewer"));
    assert!(
        !serde_json::to_string(&first)
            .unwrap()
            .contains("Synthetic private note")
    );
    query.after = first.next.clone();

    let later = store.save_run(project, dataset, &assessment).await.unwrap();
    assert!(later > legacy);
    let pinned = crate::report_data::ReportData::load_run(&store, project, dataset, legacy)
        .await
        .unwrap();
    assert_eq!(pinned.run.sequence, legacy);
    assert_eq!(
        store
            .analysis_run_for_render(project, dataset, None, 64 * 1024 * 1024)
            .await
            .unwrap()
            .sequence,
        later
    );
    assert_eq!(
        store
            .analysis_run_for_render(project, dataset, Some(legacy), 64 * 1024 * 1024)
            .await
            .unwrap()
            .sequence,
        legacy
    );
    assert!(matches!(
        store
            .analysis_run_for_render(project, dataset, Some(legacy), 16)
            .await,
        Err(StoreError::Invalid(ValidationError::Limit(_)))
    ));
    assert!(matches!(
        store
            .analysis_run_for_render("projection-south", dataset, Some(legacy), 64 * 1024 * 1024)
            .await,
        Err(StoreError::Missing(_))
    ));
    assert!(matches!(
        crate::report_data::ReportData::load_run(&store, "projection-south", dataset, legacy).await,
        Err(StoreError::Missing(_))
    ));
    assert_eq!(
        store
            .latest_run_summary(project, dataset)
            .await
            .unwrap()
            .unwrap()
            .sequence,
        later
    );
    assert!(matches!(
        store.page_findings(project, dataset, later, &query).await,
        Err(StoreError::Invalid(_))
    ));
    let wrong_filter = FindingsQuery {
        severity: Some(Severity::High),
        after: query.after.clone(),
        ..FindingsQuery::default()
    };
    assert!(matches!(
        store
            .page_findings(project, dataset, legacy, &wrong_filter)
            .await,
        Err(StoreError::Invalid(_))
    ));
    let mut seen: Vec<_> = first
        .items
        .into_iter()
        .map(|entry| entry.finding.id)
        .collect();
    while query.after.is_some() {
        let page = store
            .page_findings(project, dataset, legacy, &query)
            .await
            .unwrap();
        seen.extend(page.items.into_iter().map(|entry| entry.finding.id));
        assert!(seen.len() <= ids.len());
        query.after = page.next;
    }
    assert_eq!(seen, ids);
    let severity = assessment.findings[0].risk.severity;
    let rule = assessment.findings[0].rule;
    let filters = FindingsQuery {
        severity: Some(severity),
        rule: Some(rule),
        ..FindingsQuery::default()
    };
    let entries = store
        .page_findings(project, dataset, later, &filters)
        .await
        .unwrap();
    assert_eq!(
        entries.items.len(),
        assessment
            .findings
            .iter()
            .filter(|item| item.risk.severity == severity && item.rule == rule)
            .count()
    );
    let updated = Review {
        status: Status::RiskAccepted,
        note: "Synthetic audit rationale".into(),
        owner: None,
        due: None,
    };
    let review_sequence = store
        .save_review(project, dataset, reviewed, &updated)
        .await
        .unwrap();
    let counts = store
        .run_review_summary(project, dataset, legacy)
        .await
        .unwrap();
    assert_eq!(counts.by_status["risk_accepted"], 1);
    assert_eq!(counts.by_status["resolved"], 0);
    assert_eq!(counts.by_status["open"], ids.len() as i64 - 1);
    let page = store
        .page_findings(project, dataset, legacy, &FindingsQuery::default())
        .await
        .unwrap();
    assert_eq!(
        page.items[0].review.as_ref().unwrap().sequence,
        review_sequence
    );
    let full = store.latest_run(project, dataset).await.unwrap().unwrap();
    assert_eq!(
        serde_json::to_value(full.assessment).unwrap(),
        serde_json::to_value(assessment).unwrap()
    );
}

#[test]
fn findings_cursor_accepts_a_maximum_length_conflict_id() {
    let project = "p".repeat(128);
    let dataset = "d".repeat(128);
    let id = format!(
        "conflicting_entitlements|{}|{}",
        "r".repeat(128),
        "u".repeat(128)
    );
    let query = FindingsQuery::default();
    let cursor = serde_json::to_string(&Cursor {
        project: project.clone(),
        dataset: dataset.clone(),
        run: i64::MAX,
        severity: None,
        rule: None,
        score: 50,
        id: id.clone(),
    })
    .unwrap();
    assert_eq!(
        decode_cursor(&cursor, &project, &dataset, i64::MAX, &query).unwrap(),
        (50, id)
    );
}

#[tokio::test]
async fn sqlite_projection_migrates_legacy_assessments_and_review_history() {
    sqlx::any::install_default_drivers();
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("workspace.sqlite");
    protect_database_file(&path).unwrap();
    let pool = AnyPoolOptions::new()
        .max_connections(1)
        .connect_with(sqlite_options(&path, "").unwrap())
        .await
        .unwrap();
    verify_projection_upgrade(
        Store {
            pool,
            backend: Backend::Sqlite,
            project_instance: None,
        },
        sqlx::migrate!(),
    )
    .await;
}

#[tokio::test]
#[ignore = "requires ADPATH_TEST_PROJECTIONS_POSTGRES_URL pointing to an empty PostgreSQL database"]
async fn postgres_projection_migrates_legacy_assessments_and_review_history() {
    sqlx::any::install_default_drivers();
    let url = std::env::var("ADPATH_TEST_PROJECTIONS_POSTGRES_URL")
        .expect("supply an empty PostgreSQL projection test database");
    let pool = AnyPoolOptions::new().connect(&url).await.unwrap();
    verify_projection_upgrade(
        Store {
            pool,
            backend: Backend::Postgres,
            project_instance: None,
        },
        sqlx::migrate!("./migrations/postgres"),
    )
    .await;
}
