use super::*;
use crate::{
    analysis::{Policy, assess},
    model::Limits,
};
use serde_json::json;

fn project(id: &str) -> Project {
    Project {
        id: id.into(),
        title: format!("Synthetic workspace {id}"),
        organization: "NexusCorp".into(),
        scope: "Fictional directory records".into(),
        archived: false,
    }
}

fn fixture(id: &str, source: &str) -> Import {
    let mut entities = vec![json!({
        "id": "team", "name": "Engineering", "kind": "group", "environment": "active_directory",
        "authority": "nexus.example", "evidence": "synthetic directory"
    })];
    let mut relationships = Vec::new();
    for number in 0..130 {
        let id = format!("user-{number:03}");
        let name = match number {
            0 => "Net_% Analyst".into(),
            1 => "NetAB Analyst".into(),
            _ => format!("Analyst {number:03}"),
        };
        entities.push(json!({
            "id": id, "name": name, "kind": "user", "environment": "active_directory",
            "authority": "nexus.example", "privileged": number == 0, "enabled": true,
            "last_activity_at": "2024-01-01T00:00:00Z", "evidence": "synthetic directory"
        }));
        relationships.push(json!({
            "id": format!("member-{number:03}"), "from": id, "to": "team", "kind": "member_of",
            "status": "observed", "evidence": "synthetic membership record"
        }));
    }
    let input = json!({
        "schema_version": 1, "id": id, "name": "Synthetic inventory", "source": source,
        "captured_at": "2025-01-01T00:00:00Z", "entities": entities, "relationships": relationships
    });
    Import::parse(&serde_json::to_vec(&input).unwrap(), Limits::default()).unwrap()
}

async fn verify_project_deletion(store: Store) {
    let limits = Limits::default();
    let dataset = "inventory";
    let input = fixture(dataset, "Synthetic deletion fixture");
    let policy = Policy::default();
    let assessment = assess(&input.snapshot, &policy).unwrap();
    let finding = &assessment.findings[0].id;
    let password = || zeroize::Zeroizing::new("synthetic deletion test passphrase".into());
    store
        .create_account("operator", password(), true)
        .await
        .unwrap();
    store
        .create_account("analyst", password(), false)
        .await
        .unwrap();
    let review = Review {
        status: Status::InProgress,
        note: "Verify retention".into(),
        owner: None,
        due: None,
    };
    for id in ["north", "south"] {
        store.seed_project(&project(id), &[&input]).await.unwrap();
        store
            .record_run(id, dataset, assessment.clone())
            .await
            .unwrap();
        store
            .save_review(id, dataset, finding, &review)
            .await
            .unwrap();
        store
            .grant_project_access(id, "analyst", ProjectRole::Analyst)
            .await
            .unwrap();
    }
    let north = store
        .issue_project_token("north", "analyst", 1, ProjectTokenScope::Read)
        .await
        .unwrap();
    let south = store
        .issue_project_token("south", "analyst", 1, ProjectTokenScope::Read)
        .await
        .unwrap();
    let old_principal = store.authenticate(&north.token).await.unwrap().unwrap();
    let pinned = store.pin_project("north").await.unwrap();
    let saved = store.latest_run("north", dataset).await.unwrap().unwrap();
    let survivor = store.latest_run("south", dataset).await.unwrap().unwrap();
    let bundle = store
        .export_project_bundle("north", limits)
        .await
        .unwrap()
        .encode(limits)
        .unwrap();
    assert!(matches!(
        store
            .restore_project_bundle(bundle.clone(), None, limits)
            .await,
        Err(StoreError::Conflict(_))
    ));
    assert!(matches!(
        store.delete_project("north", "south").await,
        Err(StoreError::Invalid(_))
    ));

    store
        .submit_analysis_as_operator("north", dataset, "analyst", &policy)
        .await
        .unwrap();
    let running = store.claim_analysis_job().await.unwrap().unwrap();
    store
        .submit_analysis_as_operator("north", dataset, "analyst", &policy)
        .await
        .unwrap();
    let untouched_job = store
        .submit_analysis_as_operator("south", dataset, "analyst", &policy)
        .await
        .unwrap();

    // A late foreign-key failure must roll back every earlier removal.
    sqlx::query("CREATE TABLE deletion_test_hold (project TEXT REFERENCES projects(id))")
        .execute(&store.pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO deletion_test_hold (project) VALUES ('north')")
        .execute(&store.pool)
        .await
        .unwrap();
    assert!(matches!(
        pinned.delete_project("north", "north").await,
        Err(StoreError::Sql(_))
    ));
    assert_eq!(
        store
            .latest_run("north", dataset)
            .await
            .unwrap()
            .unwrap()
            .sequence,
        saved.sequence
    );
    assert_eq!(
        store
            .reviews("north", dataset, finding)
            .await
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        store.analysis_jobs("north", dataset).await.unwrap().len(),
        2
    );
    assert!(store.authenticate(&north.token).await.unwrap().is_some());
    assert!(
        !store
            .access_audit(100)
            .await
            .unwrap()
            .iter()
            .any(|event| event.action == "delete_project")
    );
    sqlx::query("DROP TABLE deletion_test_hold")
        .execute(&store.pool)
        .await
        .unwrap();

    let (left, right, completed) = tokio::join!(
        pinned.delete_project("north", "north"),
        pinned.delete_project("north", "north"),
        store.complete_analysis_job(&running, Ok(assessment.clone())),
    );
    assert!(matches!(
        (left, right),
        (Ok(()), Err(StoreError::Missing(_))) | (Err(StoreError::Missing(_)), Ok(()))
    ));
    completed.unwrap();
    for sql in [
        "SELECT COUNT(*) FROM projects WHERE id = 'north'",
        "SELECT COUNT(*) FROM snapshots WHERE project = 'north'",
        "SELECT COUNT(*) FROM entities WHERE project = 'north'",
        "SELECT COUNT(*) FROM relationships WHERE project = 'north'",
        "SELECT COUNT(*) FROM analysis_runs WHERE project = 'north'",
        "SELECT COUNT(*) FROM analysis_jobs WHERE project = 'north'",
        "SELECT COUNT(*) FROM reviews WHERE project = 'north'",
        "SELECT COUNT(*) FROM analysis_current_reviews WHERE project = 'north'",
        "SELECT COUNT(*) FROM access_memberships WHERE project = 'north'",
        "SELECT COUNT(*) FROM analysis_run_summaries WHERE run_sequence NOT IN (SELECT sequence FROM analysis_runs WHERE project = 'south')",
        "SELECT COUNT(*) FROM analysis_run_findings WHERE run_sequence NOT IN (SELECT sequence FROM analysis_runs WHERE project = 'south')",
    ] {
        let count: i64 = sqlx::query_scalar(AssertSqlSafe(sql))
            .fetch_one(&store.pool)
            .await
            .unwrap();
        assert_eq!(count, 0, "{sql}");
    }
    assert!(store.authenticate(&north.token).await.unwrap().is_none());
    let removed_token: Option<String> =
        sqlx::query_scalar("SELECT id FROM access_credentials WHERE id = $1")
            .bind(&north.id)
            .fetch_optional(&store.pool)
            .await
            .unwrap();
    assert!(removed_token.is_none());
    assert!(store.authenticate(&south.token).await.unwrap().is_some());
    assert_eq!(
        store
            .analysis_job("south", dataset, &untouched_job.id)
            .await
            .unwrap()
            .state,
        "queued"
    );
    assert_eq!(
        store
            .latest_run("south", dataset)
            .await
            .unwrap()
            .unwrap()
            .sequence,
        survivor.sequence
    );
    assert_eq!(
        store
            .reviews("south", dataset, finding)
            .await
            .unwrap()
            .len(),
        1
    );
    assert!(matches!(
        store.delete_project("north", "north").await,
        Err(StoreError::Missing(_))
    ));
    let events = store.access_audit(100).await.unwrap();
    assert_eq!(
        events
            .iter()
            .filter(|event| event.action == "delete_project"
                && event.project.as_deref() == Some("north"))
            .count(),
        1
    );
    assert!(
        events
            .iter()
            .any(|event| event.action == "issue_project_token"
                && event.project.as_deref() == Some("north"))
    );

    let receipt = store
        .restore_project_bundle(bundle.clone(), None, limits)
        .await
        .unwrap();
    assert_eq!(receipt.project.id, "north");
    store
        .complete_analysis_job(&running, Ok(assessment.clone()))
        .await
        .unwrap();
    assert!(
        store
            .analysis_jobs("north", dataset)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        store
            .latest_run("north", dataset)
            .await
            .unwrap()
            .unwrap()
            .sequence,
        receipt.run_sequences[&saved.sequence]
    );
    assert_eq!(
        store
            .reviews("north", dataset, finding)
            .await
            .unwrap()
            .len(),
        1
    );
    assert!(matches!(
        pinned.record_run("north", dataset, assessment).await,
        Err(StoreError::Missing(_))
    ));
    assert!(matches!(
        pinned.pin_project("north").await,
        Err(StoreError::Missing(_))
    ));
    assert!(matches!(
        pinned.snapshot("north", dataset, limits).await,
        Err(StoreError::Missing(_))
    ));
    store
        .grant_project_access("north", "analyst", ProjectRole::Analyst)
        .await
        .unwrap();
    assert!(
        store
            .membership_role(&old_principal, "north")
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .project_list_for(&old_principal)
            .await
            .unwrap()
            .is_empty()
    );

    let (deleted, restored) = tokio::join!(
        store.delete_project("north", "north"),
        store.restore_project_bundle(bundle, None, limits),
    );
    deleted.unwrap();
    match restored {
        Ok(_) => assert_eq!(store.datasets("north").await.unwrap().len(), 1),
        Err(StoreError::Conflict(_)) => assert!(matches!(
            store.project("north").await,
            Err(StoreError::Missing(_))
        )),
        other => panic!("unexpected concurrent restore outcome: {other:?}"),
    }
}

#[tokio::test]
async fn sqlite_project_deletion_is_atomic_and_isolated() {
    let dir = tempfile::tempdir().unwrap();
    verify_project_deletion(
        Store::open(&dir.path().join("workspace.sqlite"))
            .await
            .unwrap(),
    )
    .await;
}

#[tokio::test]
#[ignore = "requires ADPATH_TEST_DELETION_POSTGRES_URL pointing to an empty PostgreSQL database"]
async fn postgres_project_deletion_is_atomic_and_isolated() {
    let url = std::env::var("ADPATH_TEST_DELETION_POSTGRES_URL").unwrap();
    let store = Store::open_postgres(&url).await.unwrap();
    assert!(store.projects().await.unwrap().is_empty());
    assert!(!store.accounts_configured().await.unwrap());
    verify_project_deletion(store).await;
}

async fn verify_workspace(store: &Store) {
    let north = project("storage-north");
    let mut south = project("storage-south");
    let dataset = "inventory";
    let first = fixture(dataset, "North inventory");
    let second = fixture(dataset, "South inventory");

    store.seed_project(&north, &[&first]).await.unwrap();
    assert!(matches!(
        store.create_project(&north).await,
        Err(StoreError::Conflict(_))
    ));
    store.create_project(&south).await.unwrap();
    let (left, right) = tokio::join!(
        store.import(&south.id, &second),
        store.import(&south.id, &second)
    );
    assert!(matches!(
        (left, right),
        (Ok(()), Err(StoreError::Conflict(_))) | (Err(StoreError::Conflict(_)), Ok(()))
    ));
    assert_eq!(store.datasets(&south.id).await.unwrap().len(), 1);
    assert_eq!(store.projects().await.unwrap().len(), 2);
    assert_eq!(
        store
            .snapshot(&north.id, dataset, Limits::default())
            .await
            .unwrap(),
        first.snapshot
    );
    assert_eq!(
        store
            .snapshot(&south.id, dataset, Limits::default())
            .await
            .unwrap(),
        second.snapshot
    );

    let mut invalid = fixture("invalid", "Synthetic data");
    // Exercise the database foreign key after the first relationship batch has been executed.
    invalid.snapshot.relationships.last_mut().unwrap().to = "missing".into();
    assert!(store.import(&south.id, &invalid).await.is_err());
    assert!(matches!(
        store.manifest(&south.id, "invalid").await,
        Err(StoreError::Missing(_))
    ));
    verify_staged_workspace(store, &south.id).await;

    let filter = PageQuery {
        q: "nET_%".into(),
        kind: "user".into(),
        ..PageQuery::default()
    };
    let filtered = store.entities(&north.id, dataset, &filter).await.unwrap();
    assert_eq!(filtered.items.len(), 1);
    assert_eq!(filtered.items[0].id, "user-000");
    let mut cursor = PageQuery {
        limit: 2,
        ..PageQuery::default()
    };
    let first_page = store.entities(&north.id, dataset, &cursor).await.unwrap();
    cursor.after = first_page.next.unwrap();
    let second_page = store.entities(&north.id, dataset, &cursor).await.unwrap();
    assert_eq!(second_page.items[0].id, "user-001");
    let neighborhood = store
        .neighborhood(&north.id, dataset, "team", &cursor)
        .await
        .unwrap();
    assert_eq!(neighborhood.entities.len(), 3);
    assert_eq!(neighborhood.relationships.len(), 2);
    assert!(!neighborhood.complete);

    let assessment = assess(&first.snapshot, &Policy::default()).unwrap();
    assert_eq!(assessment.findings.len(), 1);
    let finding = assessment.findings[0].id.clone();
    let run = store
        .record_run(&north.id, dataset, assessment)
        .await
        .unwrap();
    let note = Review {
        status: Status::InProgress,
        note: "Confirm owner".into(),
        owner: None,
        due: None,
    };
    assert!(matches!(
        store.save_review(&south.id, dataset, &finding, &note).await,
        Err(StoreError::Missing(_))
    ));
    store
        .save_review(&north.id, dataset, &finding, &note)
        .await
        .unwrap();
    let history = store.reviews(&north.id, dataset, &finding).await.unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].review.note, note.note);
    assert!(history[0].recorded_at.parse::<DateTime<Utc>>().is_ok());
    let latest = store.latest_run(&north.id, dataset).await.unwrap().unwrap();
    assert_eq!(latest.sequence, run.sequence);
    assert!(latest.recorded_at.parse::<DateTime<Utc>>().is_ok());
    assert!(
        store
            .latest_run(&south.id, dataset)
            .await
            .unwrap()
            .is_none()
    );

    south.archived = true;
    store.update_project(&south).await.unwrap();
    assert!(store.project(&south.id).await.unwrap().archived);
    let fresh = fixture("fresh", "Synthetic data");
    assert!(matches!(
        store.import(&south.id, &fresh).await,
        Err(StoreError::Conflict(_))
    ));
}

async fn verify_staged_workspace(store: &Store, project: &str) {
    let temp = tempfile::tempdir().unwrap();
    let input = temp.path().join("native.json");
    let staged = fixture("staged", "Synthetic native input");
    // Deliberately write relationships before their entities and metadata.
    let snapshot = &staged.snapshot;
    let native = format!(
        "{{\"relationships\":{},\"entities\":{},\"id\":{},\"name\":{},\"source\":{},\"captured_at\":{},\"schema_version\":1}}",
        serde_json::to_string(&snapshot.relationships).unwrap(),
        serde_json::to_string(&snapshot.entities).unwrap(),
        serde_json::to_string(&snapshot.id).unwrap(),
        serde_json::to_string(&snapshot.name).unwrap(),
        serde_json::to_string(&snapshot.source).unwrap(),
        serde_json::to_string(&snapshot.captured_at).unwrap(),
    );
    fs::write(&input, format!("{native} {{}}")).unwrap();
    assert!(
        store
            .import_file(project, &input, Limits::default(), false)
            .await
            .is_err()
    );
    assert!(matches!(
        store.manifest(project, "staged").await,
        Err(StoreError::Missing(_))
    ));

    fs::write(&input, &native).unwrap();
    let preview = store
        .import_file(project, &input, Limits::default(), true)
        .await
        .unwrap();
    assert!(matches!(
        store.manifest(project, "staged").await,
        Err(StoreError::Missing(_))
    ));
    let expected = Import::parse(native.as_bytes(), Limits::default()).unwrap();
    assert_eq!(
        serde_json::to_value(&expected.preview).unwrap(),
        serde_json::to_value(&preview).unwrap()
    );

    // Force a storage error after a validated first batch to exercise transaction rollback.
    let prepared = PreparedImport::read(
        fs::File::open(&input).unwrap(),
        Limits::default(),
        false,
        None,
        Default::default(),
    )
    .unwrap();
    let PreparedImport::Staged {
        header, entities, ..
    } = prepared
    else {
        panic!("native input must use staging");
    };
    let mut corrupted_edges = tempfile::tempfile().unwrap();
    for (index, edge) in snapshot.relationships.iter().enumerate() {
        let mut edge = edge.clone();
        if index == 129 {
            edge.to = "missing".into();
        }
        serde_json::to_writer(&mut corrupted_edges, &edge).unwrap();
        std::io::Write::write_all(&mut corrupted_edges, b"\n").unwrap();
    }
    std::io::Seek::rewind(&mut corrupted_edges).unwrap();
    let corrupted = PreparedImport::Staged {
        header,
        entities,
        relationships: corrupted_edges,
    };
    assert!(store.commit_import(project, corrupted, None).await.is_err());
    assert!(matches!(
        store.manifest(project, "staged").await,
        Err(StoreError::Missing(_))
    ));
    let audit = store
        .audit_history(&AuditHistoryQuery {
            project: Some(project.into()),
            action: Some("import_snapshot".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(
        audit
            .items
            .iter()
            .all(|entry| entry.event.subject.as_deref() != Some("staged"))
    );

    let imported = store
        .import_file(project, &input, Limits::default(), false)
        .await
        .unwrap();
    assert_eq!(imported.sha256, preview.sha256);
    assert_eq!(
        store
            .snapshot(project, "staged", Limits::default())
            .await
            .unwrap(),
        *snapshot
    );
    let audit = store
        .audit_history(&AuditHistoryQuery {
            project: Some(project.into()),
            action: Some("import_snapshot".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(
        audit
            .items
            .iter()
            .filter(|entry| entry.event.subject.as_deref() == Some("staged"))
            .count(),
        1
    );
}

async fn verify_portability(store: &Store) {
    use crate::{analysis::RuleId, project_bundle::ProjectBundle, report_data::ReportData};

    let limits = Limits::default();
    let mut source = project("portable-source");
    let baseline = fixture("baseline", "Earlier synthetic inventory");
    let current = fixture("current", "Later synthetic inventory");
    store
        .seed_project(&source, &[&baseline, &current])
        .await
        .unwrap();
    let assessment = assess(&baseline.snapshot, &Policy::default()).unwrap();
    let finding = assessment.findings[0].id.clone();
    let original = store
        .record_run(&source.id, "baseline", assessment)
        .await
        .unwrap();
    let note = Review {
        status: Status::InProgress,
        note: "Confirm owner".into(),
        owner: None,
        due: None,
    };
    let earlier_review = store
        .save_review(&source.id, "baseline", &finding, &note)
        .await
        .unwrap();
    let other = store
        .record_run(
            &source.id,
            "current",
            assess(&current.snapshot, &Policy::default()).unwrap(),
        )
        .await
        .unwrap();
    let other_review = store
        .save_review(&source.id, "current", &finding, &note)
        .await
        .unwrap();
    let latest_review = store
        .save_review(
            &source.id,
            "baseline",
            &finding,
            &Review {
                status: Status::RiskAccepted,
                note: "Documented decision".into(),
                ..note
            },
        )
        .await
        .unwrap();
    let newer_policy = Policy {
        disabled_rules: [RuleId::StalePrivilegedIdentity].into(),
        ..Default::default()
    };
    let newer = store
        .record_run(
            &source.id,
            "baseline",
            assess(&baseline.snapshot, &newer_policy).unwrap(),
        )
        .await
        .unwrap();
    assert!(newer.assessment.findings.is_empty());
    source.archived = true;
    store.update_project(&source).await.unwrap();

    let bytes = store
        .export_project_bundle(&source.id, limits)
        .await
        .unwrap()
        .encode(limits)
        .unwrap();
    assert!(matches!(
        store
            .export_project_bundle(
                &source.id,
                Limits {
                    entities: 200,
                    ..limits
                }
            )
            .await,
        Err(StoreError::Invalid(ValidationError::Limit(_)))
    ));
    assert!(
        store
            .restore_project_bundle(b"{}".to_vec(), Some("portable-copy"), limits)
            .await
            .is_err()
    );
    assert!(matches!(
        store.project("portable-copy").await,
        Err(StoreError::Missing(_))
    ));

    // Fail the last relationship batch after the header and preceding snapshot are inserted.
    let mut corrupted = ProjectBundle::decode(&bytes, limits).unwrap();
    corrupted.snapshots[1]
        .snapshot
        .relationships
        .last_mut()
        .unwrap()
        .to = "missing".into();
    assert!(
        store
            .restore_bundle_as(corrupted, Some("portable-copy"), None)
            .await
            .is_err()
    );
    assert!(matches!(
        store.project("portable-copy").await,
        Err(StoreError::Missing(_))
    ));
    let audit_query = AuditHistoryQuery {
        project: Some("portable-copy".into()),
        action: Some("restore_project".into()),
        ..Default::default()
    };
    assert!(
        store
            .audit_history(&audit_query)
            .await
            .unwrap()
            .items
            .is_empty()
    );

    let copy = store
        .restore_project_bundle(bytes.clone(), Some("portable-copy"), limits)
        .await
        .unwrap();
    assert!(copy.project.archived);
    assert_eq!(copy.snapshots, 2);
    let sequences = &copy.run_sequences;
    let reviews = &copy.review_sequences;
    assert!(sequences[&original.sequence] > newer.sequence);
    assert!(sequences[&original.sequence] < sequences[&other.sequence]);
    assert!(sequences[&other.sequence] < sequences[&newer.sequence]);
    assert!(reviews[&earlier_review] < reviews[&other_review]);
    assert!(reviews[&other_review] < reviews[&latest_review]);
    assert_eq!(
        store
            .latest_run(&copy.project.id, "baseline")
            .await
            .unwrap()
            .unwrap()
            .sequence,
        sequences[&newer.sequence]
    );

    let restored_run = sequences[&original.sequence];
    let pinned = ReportData::load_run(store, &copy.project.id, "baseline", restored_run)
        .await
        .unwrap();
    let previous = ReportData::load_run(store, &source.id, "baseline", original.sequence)
        .await
        .unwrap();
    assert_eq!(
        serde_json::to_value(&pinned.dataset).unwrap(),
        serde_json::to_value(&previous.dataset).unwrap()
    );
    assert_eq!(pinned.run.recorded_at, previous.run.recorded_at);
    assert_eq!(
        serde_json::to_value(&pinned.run.assessment).unwrap(),
        serde_json::to_value(&previous.run.assessment).unwrap()
    );
    let page = store
        .page_findings(
            &copy.project.id,
            "baseline",
            restored_run,
            &FindingsQuery::default(),
        )
        .await
        .unwrap();
    let review = page.items[0].review.as_ref().unwrap();
    assert_eq!(review.sequence, reviews[&latest_review]);
    assert!(matches!(review.status, Status::RiskAccepted));
    let history = store
        .reviews(&copy.project.id, "baseline", &finding)
        .await
        .unwrap();
    let previous = store
        .reviews(&source.id, "baseline", &finding)
        .await
        .unwrap();
    assert_eq!(history.len(), 2);
    for (copy, original) in history.iter().zip(previous) {
        assert_eq!(copy.sequence, reviews[&original.sequence]);
        assert_eq!(copy.recorded_at, original.recorded_at);
        assert_eq!(
            serde_json::to_value(&copy.review).unwrap(),
            serde_json::to_value(&original.review).unwrap()
        );
    }
    assert!(matches!(
        store
            .restore_project_bundle(bytes.clone(), Some(&copy.project.id), limits)
            .await,
        Err(StoreError::Conflict(_))
    ));
    assert!(matches!(
        store
            .restore_project_bundle(bytes.clone(), None, limits)
            .await,
        Err(StoreError::Conflict(_))
    ));
    assert_eq!(
        store.audit_history(&audit_query).await.unwrap().items.len(),
        1
    );
    assert_eq!(
        store
            .export_project_bundle(&source.id, limits)
            .await
            .unwrap()
            .encode(limits)
            .unwrap(),
        bytes
    );
    let exported_copy = store
        .export_project_bundle(&copy.project.id, limits)
        .await
        .unwrap()
        .encode(limits)
        .unwrap();
    assert_eq!(
        ProjectBundle::decode(&exported_copy, limits)
            .unwrap()
            .manifest
            .run_count,
        3
    );
}

#[tokio::test]
async fn sqlite_workspace_supports_legacy_schema_and_backup() {
    let workspace = tempfile::tempdir().unwrap();
    let name = if cfg!(windows) {
        "workspace #%.sqlite"
    } else {
        "workspace #%?.sqlite"
    };
    let file = workspace.path().join(name);
    // Populate a database through the pre-PostgreSQL migration and typed SQLite driver.
    protect_database_file(&file).unwrap();
    let legacy = sqlx::sqlite::SqlitePoolOptions::new()
        .connect_with(sqlx::sqlite::SqliteConnectOptions::new().filename(&file))
        .await
        .unwrap();
    let initial = sqlx::migrate!().iter().take(1).cloned().collect();
    sqlx::migrate::Migrator::with_migrations(initial)
        .run(&legacy)
        .await
        .unwrap();
    sqlx::query("INSERT INTO projects (id, title, organization, scope) VALUES ('legacy', 'Legacy', 'Legacy', 'Legacy')")
        .execute(&legacy).await.unwrap();
    legacy.close().await;
    let store = Store::open(&file).await.unwrap();
    assert!(!store.project("legacy").await.unwrap().archived);
    assert!(!store.accounts_configured().await.unwrap());

    let fixture_file = workspace.path().join("new-workspace.sqlite");
    let fixture_store = Store::open(&fixture_file).await.unwrap();
    verify_workspace(&fixture_store).await;
    let copy = workspace.path().join("backup.sqlite");
    let restored = workspace.path().join("restored.sqlite");
    fixture_store.backup(&copy).await.unwrap();
    assert!(fixture_store.backup(&copy).await.is_err());
    Store::restore(&copy, &restored).await.unwrap();
    assert!(Store::restore(&copy, &restored).await.is_err());
    assert_eq!(
        Store::open(&restored)
            .await
            .unwrap()
            .projects()
            .await
            .unwrap()
            .len(),
        2
    );
    verify_portability(&fixture_store).await;
}

#[tokio::test]
#[ignore = "requires ADPATH_TEST_POSTGRES_URL pointing to an empty PostgreSQL test database"]
async fn postgres_workspace_supports_migrations_and_restart() {
    let url = std::env::var("ADPATH_TEST_POSTGRES_URL")
        .expect("supply an empty PostgreSQL test database");
    sqlx::any::install_default_drivers();
    let pool = AnyPoolOptions::new().connect(&url).await.unwrap();
    let legacy = sqlx::migrate!("./migrations/postgres")
        .iter()
        .take_while(|migration| migration.version < 11)
        .cloned()
        .collect();
    sqlx::migrate::Migrator::with_migrations(legacy)
        .run(&pool)
        .await
        .unwrap();
    let store = Store {
        pool,
        backend: Backend::Postgres,
        project_instance: None,
    };
    assert!(
        store.projects().await.unwrap().is_empty(),
        "use an empty PostgreSQL test database"
    );
    verify_workspace(&store).await;
    let mut query = PageQuery {
        kind: "user".into(),
        limit: 2,
        ..Default::default()
    };
    query.after = store
        .entities("storage-north", "inventory", &query)
        .await
        .unwrap()
        .next
        .unwrap();
    let page = store
        .entities("storage-north", "inventory", &query)
        .await
        .unwrap();
    let report = crate::report_data::ReportData::load(&store, "storage-north", "inventory")
        .await
        .unwrap();
    store.pool.close().await;

    let reopened = Store::open_postgres(&url).await.unwrap();
    assert!(reopened.project("storage-south").await.unwrap().archived);
    let upgraded_report =
        crate::report_data::ReportData::load(&reopened, "storage-north", "inventory")
            .await
            .unwrap();
    assert_eq!(
        serde_json::to_value(report).unwrap(),
        serde_json::to_value(upgraded_report).unwrap()
    );
    let upgraded_page = reopened
        .entities("storage-north", "inventory", &query)
        .await
        .unwrap();
    assert_eq!(
        serde_json::to_value(page).unwrap(),
        serde_json::to_value(upgraded_page).unwrap()
    );
    let index_replaced: bool = sqlx::query_scalar(
        "SELECT to_regclass('entities_kind') IS NULL AND to_regclass('entities_by_kind') IS NOT NULL",
    ).fetch_one(&reopened.pool).await.unwrap();
    assert!(index_replaced);
    let endpoint_keys: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM pg_constraint WHERE conrelid = 'relationships'::regclass
         AND confrelid = 'entities'::regclass AND contype = 'f' AND convalidated",
    )
    .fetch_one(&reopened.pool)
    .await
    .unwrap();
    assert_eq!(endpoint_keys, 2);
    assert_ne!(
        reopened
            .manifest("storage-north", "inventory")
            .await
            .unwrap()
            .sha256,
        reopened
            .manifest("storage-south", "inventory")
            .await
            .unwrap()
            .sha256,
    );
    verify_portability(&reopened).await;
}
