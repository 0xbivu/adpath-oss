use adpath::{
    analysis::{Policy, assess},
    import::Import,
    model::Limits,
    store::{PageQuery, Project, Review, Status, Store, StoreError},
};
use tempfile::tempdir;

const INPUT: &[u8] = include_bytes!("../datasets/ground-truth/hybrid.json");
const DATASET: &str = "qa-hybrid-v1";
const FINDING: &str = "guest_privileged_grant|cloud.01";

fn project(id: &str) -> Project {
    Project {
        id: id.into(),
        title: format!("Synthetic project {id}"),
        organization: "QA Example".into(),
        scope: "Synthetic directory data".into(),
        archived: false,
    }
}

#[tokio::test]
async fn same_dataset_and_finding_ids_are_scoped_to_projects() {
    let workspace = tempdir().unwrap();
    let database = workspace.path().join("workspace.sqlite");
    let store = Store::open(&database).await.unwrap();
    store.create_project(&project("north")).await.unwrap();
    store.create_project(&project("south")).await.unwrap();

    let north = Import::parse(INPUT, Limits::default()).unwrap();
    let mut south_input: serde_json::Value = serde_json::from_slice(INPUT).unwrap();
    south_input["name"] = serde_json::json!("South synthetic directory");
    south_input["entities"][0]["name"] = serde_json::json!("South inventory sync");
    let south = Import::parse(
        &serde_json::to_vec(&south_input).unwrap(),
        Limits::default(),
    )
    .unwrap();
    store.import("north", &north).await.unwrap();
    store.import("south", &south).await.unwrap();

    assert_ne!(
        store.manifest("north", DATASET).await.unwrap().sha256,
        store.manifest("south", DATASET).await.unwrap().sha256
    );
    assert_eq!(
        store
            .snapshot("north", DATASET, Limits::default())
            .await
            .unwrap(),
        north.snapshot
    );
    assert_eq!(
        store
            .snapshot("south", DATASET, Limits::default())
            .await
            .unwrap(),
        south.snapshot
    );

    let page = PageQuery {
        limit: 4,
        ..Default::default()
    };
    let mut ids = Vec::new();
    let mut cursor = String::new();
    loop {
        let page = store
            .entities(
                "north",
                DATASET,
                &PageQuery {
                    after: cursor,
                    ..page.clone()
                },
            )
            .await
            .unwrap();
        ids.extend(page.items.into_iter().map(|item| item.id));
        let Some(next) = page.next else { break };
        assert!(ids.len() < north.snapshot.entities.len());
        cursor = next;
    }
    assert_eq!(
        ids,
        north
            .snapshot
            .entities
            .iter()
            .map(|entity| entity.id.as_str())
            .collect::<Vec<_>>()
    );

    let assessment = assess(&north.snapshot, &Policy::default()).unwrap();
    store.save_run("north", DATASET, &assessment).await.unwrap();
    assert!(store.latest_run("south", DATASET).await.unwrap().is_none());
    let review = Review {
        status: Status::RiskAccepted,
        note: "Approved solely for the synthetic QA exercise".into(),
        owner: Some("QA reviewer".into()),
        due: None,
    };
    assert!(matches!(
        store.save_review("south", DATASET, FINDING, &review).await,
        Err(StoreError::Missing(_))
    ));
    let sequence = store
        .save_review("north", DATASET, FINDING, &review)
        .await
        .unwrap();
    assert!(
        store
            .reviews("south", DATASET, FINDING)
            .await
            .unwrap()
            .is_empty()
    );

    let backup = workspace.path().join("backup.sqlite");
    store.backup(&backup).await.unwrap();
    let restored = Store::open(&backup).await.unwrap();
    let history = restored.reviews("north", DATASET, FINDING).await.unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].sequence, sequence);
    assert_eq!(history[0].review.note, review.note);
    assert!(
        restored
            .reviews("south", DATASET, FINDING)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn concurrent_import_persists_one_complete_snapshot() {
    let workspace = tempdir().unwrap();
    let database = workspace.path().join("workspace.sqlite");
    let store = Store::open(&database).await.unwrap();
    store.create_project(&project("active")).await.unwrap();
    store
        .create_project(&Project {
            archived: true,
            ..project("archived")
        })
        .await
        .unwrap();
    let import = Import::parse(INPUT, Limits::default()).unwrap();

    let (one, two) = tokio::join!(
        store.import("active", &import),
        store.import("active", &import)
    );
    assert!(matches!(
        (one, two),
        (Ok(()), Err(StoreError::Conflict(_))) | (Err(StoreError::Conflict(_)), Ok(()))
    ));
    assert_eq!(store.datasets("active").await.unwrap().len(), 1);
    assert_eq!(
        store
            .snapshot("active", DATASET, Limits::default())
            .await
            .unwrap(),
        import.snapshot
    );

    assert!(matches!(
        store.import("archived", &import).await,
        Err(StoreError::Conflict(_))
    ));
    assert!(store.datasets("archived").await.unwrap().is_empty());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(database).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}
