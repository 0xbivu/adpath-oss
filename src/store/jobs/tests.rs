use super::*;
use crate::{analysis::assess, model::Limits};
use zeroize::Zeroizing;

async fn verify_lease_recovery(store: Store) {
    let password = || Zeroizing::new("password for synthetic job test".to_string());
    store
        .create_account("operator", password(), true)
        .await
        .unwrap();
    store
        .create_account("analyst", password(), false)
        .await
        .unwrap();
    let project = Project {
        id: "queue-test".into(),
        title: "Queue test".into(),
        organization: "NexusCorp".into(),
        scope: "Synthetic workspace".into(),
        archived: false,
    };
    store.create_project(&project).await.unwrap();
    store
        .grant_project_access(&project.id, "analyst", ProjectRole::Analyst)
        .await
        .unwrap();
    let credential = store
        .issue_project_token(&project.id, "analyst", 1, ProjectTokenScope::Assessment)
        .await
        .unwrap();
    let stored_digest: String =
        sqlx::query_scalar("SELECT digest FROM access_credentials WHERE id = $1")
            .bind(&credential.id)
            .fetch_one(&store.pool)
            .await
            .unwrap();
    assert_ne!(stored_digest, credential.token);
    let expired = store
        .issue_project_token(&project.id, "analyst", 1, ProjectTokenScope::Read)
        .await
        .unwrap();
    sqlx::query("UPDATE access_credentials SET expires_at = 0 WHERE id = $1")
        .bind(&expired.id)
        .execute(&store.pool)
        .await
        .unwrap();
    assert!(store.authenticate(&expired.token).await.unwrap().is_none());
    let account = store
        .authenticate(&credential.token)
        .await
        .unwrap()
        .unwrap();
    let input = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/datasets/nexuscorp/baseline.json"
    ));
    let fixture = Import::parse(input, Limits::default()).unwrap();
    store.import(&project.id, &fixture).await.unwrap();
    let dataset = &fixture.snapshot.id;
    let policy = Policy::default();
    let run = || assess(&fixture.snapshot, &policy).unwrap();

    let first = store
        .submit_analysis_job(&project.id, dataset, &account, &policy)
        .await
        .unwrap();
    let (left, right) = tokio::join!(store.claim_analysis_job(), store.claim_analysis_job());
    let original = match (left.unwrap(), right.unwrap()) {
        (Some(job), None) | (None, Some(job)) => job,
        _ => panic!("only one worker should claim the queued job"),
    };
    sqlx::query("UPDATE analysis_jobs SET lease_until = 0 WHERE id = $1")
        .bind(&first.id)
        .execute(&store.pool)
        .await
        .unwrap();
    let replacement = store.claim_analysis_job().await.unwrap().unwrap();
    assert_eq!(original.id, replacement.id);
    assert_ne!(original.claim, replacement.claim);
    store
        .complete_analysis_job(&original, Ok(run()))
        .await
        .unwrap();
    assert!(
        store
            .latest_run(&project.id, dataset)
            .await
            .unwrap()
            .is_none()
    );
    store
        .complete_analysis_job(&replacement, Ok(run()))
        .await
        .unwrap();
    store
        .complete_analysis_job(&replacement, Ok(run()))
        .await
        .unwrap();
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM analysis_runs")
        .fetch_one(&store.pool)
        .await
        .unwrap();
    assert_eq!(count, 1);
    assert_eq!(
        store
            .analysis_job(&project.id, dataset, &first.id)
            .await
            .unwrap()
            .state,
        "succeeded"
    );

    let cancelled = store
        .submit_analysis_job(&project.id, dataset, &account, &policy)
        .await
        .unwrap();
    let claim = store.claim_analysis_job().await.unwrap().unwrap();
    store
        .cancel_analysis_job(&project.id, dataset, &cancelled.id, Some(&account.username))
        .await
        .unwrap();
    assert!(!store.renew_analysis_job(&claim).await.unwrap());
    store
        .complete_analysis_job(&claim, Ok(run()))
        .await
        .unwrap();
    let job = store
        .analysis_job(&project.id, dataset, &cancelled.id)
        .await
        .unwrap();
    assert_eq!(job.state, "cancelled");
    assert!(job.run_sequence.is_none());

    let waiting = store
        .submit_analysis_job(&project.id, dataset, &account, &policy)
        .await
        .unwrap();
    let mut closed = store.project(&project.id).await.unwrap();
    closed.archived = true;
    store.update_project(&closed).await.unwrap();
    assert_eq!(
        store
            .analysis_job(&closed.id, dataset, &waiting.id)
            .await
            .unwrap()
            .state,
        "cancelled"
    );
    assert!(matches!(
        store
            .submit_analysis_job(&closed.id, dataset, &account, &policy)
            .await,
        Err(StoreError::Conflict(_))
    ));
    assert_eq!(
        store
            .analysis_job_result(&closed.id, dataset, &first.id)
            .await
            .unwrap()
            .sequence,
        1
    );
    closed.archived = false;
    store.update_project(&closed).await.unwrap();

    let revoked = store
        .submit_analysis_job(&project.id, dataset, &account, &policy)
        .await
        .unwrap();
    let claim = store.claim_analysis_job().await.unwrap().unwrap();
    store
        .set_account_active(&account.username, false)
        .await
        .unwrap();
    store
        .complete_analysis_job(&claim, Ok(run()))
        .await
        .unwrap();
    let job = store
        .analysis_job(&project.id, dataset, &revoked.id)
        .await
        .unwrap();
    assert_eq!(job.state, "failed");
    assert_eq!(job.failure_code.as_deref(), Some("authorization_changed"));
    assert!(job.run_sequence.is_none());

    sqlx::query("UPDATE analysis_jobs SET finished_at = 0 WHERE id = $1")
        .bind(&first.id)
        .execute(&store.pool)
        .await
        .unwrap();
    sqlx::query("UPDATE access_audit SET recorded_at = 0 WHERE action = 'create_account'")
        .execute(&store.pool)
        .await
        .unwrap();
    let pruned = store.prune_access_history(1, false).await.unwrap();
    assert_eq!(
        (pruned.credentials, pruned.jobs, pruned.audit_events),
        (1, 1, 0)
    );
    assert!(matches!(
        store.analysis_job(&project.id, dataset, &first.id).await,
        Err(StoreError::Missing(_))
    ));
    assert!(
        store
            .latest_run(&project.id, dataset)
            .await
            .unwrap()
            .is_some()
    );
    let pruned = store.prune_access_history(1, true).await.unwrap();
    assert_eq!(pruned.audit_events, 1);

    sqlx::query("UPDATE access_accounts SET active = 0 WHERE administrator = 1")
        .execute(&store.pool)
        .await
        .unwrap();
    assert!(store.accounts_configured().await.unwrap());
    store
        .reset_account_password("operator", password())
        .await
        .unwrap();
    let active: i64 =
        sqlx::query_scalar("SELECT active FROM access_accounts WHERE username = 'operator'")
            .fetch_one(&store.pool)
            .await
            .unwrap();
    assert_eq!(active, 1);
}

#[tokio::test]
async fn sqlite_jobs_recover_leases_without_duplicate_runs() {
    let directory = tempfile::tempdir().unwrap();
    verify_lease_recovery(
        Store::open(&directory.path().join("queue.sqlite"))
            .await
            .unwrap(),
    )
    .await;
}

#[tokio::test]
#[ignore = "requires ADPATH_TEST_JOBS_POSTGRES_URL pointing to an empty PostgreSQL database"]
async fn postgres_jobs_recover_leases_without_duplicate_runs() {
    let url = std::env::var("ADPATH_TEST_JOBS_POSTGRES_URL")
        .expect("supply an empty PostgreSQL job test database");
    let store = Store::open_postgres(&url).await.unwrap();
    assert!(store.projects().await.unwrap().is_empty());
    verify_lease_recovery(store).await;
}
