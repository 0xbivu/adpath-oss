use super::*;
use crate::{
    analysis::{Policy, assess},
    model::Limits,
};

async fn verify_report_configurations_after_restore(store: Store) {
    let limits = Limits::default();
    let fixture = Import::parse(
        include_bytes!("../../../datasets/nexuscorp/current.json"),
        limits,
    )
    .unwrap();
    let dataset = "nexuscorp-current";
    let assessment = assess(&fixture.snapshot, &Policy::default()).unwrap();
    let config = |run| ConfigurationInput {
        expected_version: 0,
        name: "NexusCorp security review".into(),
        run,
        format: Format::Html,
        options: Options::default(),
    };
    for id in ["reports-restore", "reports-survivor"] {
        store
            .seed_project(
                &Project {
                    id: id.into(),
                    title: "Synthetic report review".into(),
                    organization: "NexusCorp".into(),
                    scope: "Fictional directory records".into(),
                    archived: false,
                },
                &[&fixture],
            )
            .await
            .unwrap();
        let run = store
            .record_run(id, dataset, assessment.clone())
            .await
            .unwrap();
        store
            .save_report_configuration(id, dataset, "summary", config(run.sequence), None)
            .await
            .unwrap();
    }
    let id = "reports-restore";
    let original = store.pin_project(id).await.unwrap();
    let bundle = store
        .export_project_bundle(id, limits)
        .await
        .unwrap()
        .encode(limits)
        .unwrap();
    store.delete_project(id, id).await.unwrap();
    let restored = store
        .restore_project_bundle(bundle, None, limits)
        .await
        .unwrap();
    let run = *restored.run_sequences.values().next().unwrap();
    assert!(matches!(
        original
            .save_report_configuration(id, dataset, "summary", config(run), None)
            .await,
        Err(StoreError::Missing("project"))
    ));
    let current = store.pin_project(id).await.unwrap();
    assert!(
        current
            .report_configurations(id, dataset, "", 10)
            .await
            .unwrap()
            .items
            .is_empty()
    );
    assert_eq!(
        store
            .report_configuration("reports-survivor", dataset, "summary", 1)
            .await
            .unwrap()
            .version,
        1
    );
    let saved = current
        .save_report_configuration(id, dataset, "summary", config(run), None)
        .await
        .unwrap();
    assert_eq!((saved.version, saved.run), (1, run));
}

#[tokio::test]
async fn sqlite_report_configurations_after_restore() {
    let directory = tempfile::tempdir().unwrap();
    let store = Store::open(&directory.path().join("workspace.sqlite"))
        .await
        .unwrap();
    verify_report_configurations_after_restore(store).await;
}

#[tokio::test]
#[ignore = "requires ADPATH_TEST_REPORTS_POSTGRES_URL pointing to an empty PostgreSQL database"]
async fn postgres_report_configurations_after_restore() {
    let url = std::env::var("ADPATH_TEST_REPORTS_POSTGRES_URL").unwrap();
    let store = Store::open_postgres(&url).await.unwrap();
    assert!(store.projects().await.unwrap().is_empty());
    verify_report_configurations_after_restore(store).await;
}
