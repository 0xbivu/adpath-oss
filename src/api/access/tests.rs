use super::*;
use crate::import::Import;
use axum::body::{Body, to_bytes};
use futures_util::stream;
use serde_json::{Value, json};
use std::task::Poll;
use tower::ServiceExt;

const FIXTURE: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/datasets/nexuscorp/baseline.json"
));
const DATASET: &str = "/api/v1/projects/north/datasets/nexuscorp-baseline";
const FINDING: &str = "guest_privileged_grant%7Centra.edge.partner-admin";
const AUDIT_HISTORY: &str = "/api/v1/auth/audit/history";
const RESTORE: &str = "/api/v1/project-bundles/restore";

fn password() -> Zeroizing<String> {
    Zeroizing::new("synthetic fixture passphrase only".into())
}

fn project(id: &str) -> Project {
    Project {
        id: id.into(),
        title: id.into(),
        organization: "NexusCorp".into(),
        scope: "Synthetic ownership test".into(),
        archived: false,
    }
}

fn request(method: &str, path: &str, secret: Option<&str>, body: Body) -> Request {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header(header::HOST, "127.0.0.1:7878")
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(secret) = secret {
        request = request.header(header::AUTHORIZATION, format!("Bearer {secret}"));
    }
    request.body(body).unwrap()
}

async fn call(
    api: &Router,
    method: &str,
    path: &str,
    secret: Option<&str>,
    input: Value,
    expected: StatusCode,
) -> Value {
    let response = api
        .clone()
        .oneshot(request(method, path, secret, Body::from(input.to_string())))
        .await
        .unwrap();
    if expected == StatusCode::UNAUTHORIZED {
        assert_eq!(response.headers()[header::WWW_AUTHENTICATE], "Bearer");
    }
    let status = response.status();
    let body = to_bytes(response.into_body(), 4 * 1024 * 1024)
        .await
        .unwrap();
    assert_eq!(
        status,
        expected,
        "{method} {path}: {}",
        String::from_utf8_lossy(&body)
    );
    if body.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&body).unwrap()
    }
}

async fn sign_in(api: &Router, username: &str) -> String {
    let result = call(
        api,
        "POST",
        "/api/v1/auth/login",
        None,
        json!({"username": username, "password": &*password()}),
        StatusCode::CREATED,
    )
    .await;
    result["token"].as_str().unwrap().into()
}

async fn verify_account_api(store: Store) {
    let limits = Limits::default();
    let fallback = router(store.clone(), limits, 7878, "old-local-session".into(), 1);
    let capabilities = "/api/v1/projects/north/capabilities";
    store.create_project(&project("north")).await.unwrap();
    let operator = call(
        &fallback,
        "GET",
        capabilities,
        Some("old-local-session"),
        Value::Null,
        StatusCode::OK,
    )
    .await;
    assert_eq!(
        operator,
        json!({"assess":true,"review":true,"administer":true})
    );
    let (first, second) = tokio::join!(
        store.create_account("owner", password(), true),
        store.create_account("duplicate", password(), true)
    );
    let administrator = match (first, second) {
        (Ok(()), Err(StoreError::Conflict(_))) => "owner",
        (Err(StoreError::Conflict(_)), Ok(())) => "duplicate",
        _ => panic!("only one initialization may succeed"),
    };
    call(
        &fallback,
        "GET",
        "/api/v1/projects",
        Some("old-local-session"),
        Value::Null,
        StatusCode::UNAUTHORIZED,
    )
    .await;
    store
        .create_account("analyst", password(), false)
        .await
        .unwrap();
    store
        .create_account("reviewer", password(), false)
        .await
        .unwrap();
    store
        .create_account("viewer", password(), false)
        .await
        .unwrap();
    store.create_project(&project("south")).await.unwrap();
    let dataset = Import::parse(FIXTURE, limits).unwrap();
    for id in ["north", "south"] {
        store.import(id, &dataset).await.unwrap();
    }
    store
        .grant_project_access("north", "analyst", ProjectRole::Analyst)
        .await
        .unwrap();
    store
        .grant_project_access("north", "reviewer", ProjectRole::Reviewer)
        .await
        .unwrap();
    store
        .grant_project_access("north", "viewer", ProjectRole::Viewer)
        .await
        .unwrap();
    store
        .grant_project_access("south", "viewer", ProjectRole::Viewer)
        .await
        .unwrap();

    let api = accounts_router(
        store.clone(),
        limits,
        7878,
        Arc::new(Semaphore::new(1)),
        None,
    )
    .unwrap();
    let configuration = call(
        &api,
        "GET",
        "/api/v1/auth/oidc/config",
        None,
        Value::Null,
        StatusCode::OK,
    )
    .await;
    assert_eq!(configuration, json!({"enabled":false}));
    for path in ["/api/v1/auth/oidc/start", "/api/v1/auth/oidc/session"] {
        call(&api, "POST", path, None, json!({}), StatusCode::NOT_FOUND).await;
    }
    let denied = call(
        &api,
        "POST",
        "/api/v1/auth/login",
        None,
        json!({"username":"analyst", "password":"wrong"}),
        StatusCode::UNAUTHORIZED,
    )
    .await;
    let unknown = call(
        &api,
        "POST",
        "/api/v1/auth/login",
        None,
        json!({"username":"unknown", "password":"wrong"}),
        StatusCode::UNAUTHORIZED,
    )
    .await;
    assert_eq!(denied, unknown);
    let admin = sign_in(&api, administrator).await;
    let analyst = sign_in(&api, "analyst").await;
    let reviewer = sign_in(&api, "reviewer").await;
    let viewer = store
        .issue_project_token("north", "viewer", 1, ProjectTokenScope::Read)
        .await
        .unwrap();
    call(
        &api,
        "GET",
        capabilities,
        None,
        Value::Null,
        StatusCode::UNAUTHORIZED,
    )
    .await;
    call(
        &api,
        "GET",
        "/api/v1/projects/south/capabilities",
        Some(&viewer.token),
        Value::Null,
        StatusCode::NOT_FOUND,
    )
    .await;
    for (token, assess, review, administer) in [
        (&admin, true, true, true),
        (&analyst, true, true, false),
        (&reviewer, false, true, false),
        (&viewer.token, false, false, false),
    ] {
        let response = call(
            &api,
            "GET",
            capabilities,
            Some(token),
            Value::Null,
            StatusCode::OK,
        )
        .await;
        assert_eq!(
            response,
            json!({"assess":assess,"review":review,"administer":administer})
        );
    }
    let report_path = format!("{DATASET}/report-data");
    let analysis = format!("{DATASET}/analysis");
    let review = format!("{DATASET}/findings/{FINDING}/reviews");

    let me = call(
        &api,
        "GET",
        "/api/v1/auth/me",
        Some(&admin),
        Value::Null,
        StatusCode::OK,
    )
    .await;
    assert_eq!(
        me,
        json!({"username":administrator, "administrator": true, "project":null})
    );
    let openapi = call(
        &api,
        "GET",
        "/api/v1/openapi.json",
        Some(&admin),
        Value::Null,
        StatusCode::OK,
    )
    .await;
    assert!(openapi["paths"].get("/api/v1/auth/login").is_some());
    assert!(
        openapi["paths"]
            .get("/api/v1/projects/{project}/capabilities")
            .is_some()
    );
    assert!(openapi["paths"].get(AUDIT_HISTORY).is_some());
    assert!(openapi["paths"].get(RESTORE).is_some());
    assert!(
        openapi["paths"]
            .get("/api/v1/projects/{project}/bundle")
            .is_some()
    );
    assert!(openapi["paths"].get("/api/v1/auth/users").is_some());
    assert!(
        openapi["paths"]
            .get("/api/v1/projects/{project}/members")
            .is_some()
    );
    assert!(
        openapi["paths"]
            .get("/api/v1/projects/{project}/tokens")
            .is_some()
    );
    let audit = call(
        &api,
        "GET",
        "/api/v1/auth/audit?limit=2",
        Some(&admin),
        Value::Null,
        StatusCode::OK,
    )
    .await;
    assert_eq!(audit.as_array().unwrap().len(), 2);
    assert!(audit[0].get("event_id").is_none());
    call(
        &api,
        "GET",
        "/api/v1/auth/audit",
        Some(&analyst),
        Value::Null,
        StatusCode::FORBIDDEN,
    )
    .await;
    for (credential, status) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some(analyst.as_str()), StatusCode::FORBIDDEN),
        (Some(viewer.token.as_str()), StatusCode::FORBIDDEN),
    ] {
        call(&api, "GET", AUDIT_HISTORY, credential, Value::Null, status).await;
    }
    let list = call(
        &api,
        "GET",
        "/api/v1/projects",
        Some(&admin),
        Value::Null,
        StatusCode::OK,
    )
    .await;
    assert_eq!(list.as_array().unwrap().len(), 2);
    for credential in [&analyst, &reviewer, &viewer.token] {
        let list = call(
            &api,
            "GET",
            "/api/v1/projects",
            Some(credential),
            Value::Null,
            StatusCode::OK,
        )
        .await;
        assert_eq!(list.as_array().unwrap().len(), 1);
        assert_eq!(list[0]["id"], "north");
        call(
            &api,
            "GET",
            "/api/v1/projects/north",
            Some(credential),
            Value::Null,
            StatusCode::OK,
        )
        .await;
        call(
            &api,
            "GET",
            "/api/v1/projects/south/datasets/nexuscorp-baseline/export",
            Some(credential),
            Value::Null,
            StatusCode::NOT_FOUND,
        )
        .await;
        call(
            &api,
            "POST",
            "/api/v1/projects",
            Some(credential),
            json!({}),
            StatusCode::FORBIDDEN,
        )
        .await;
        call(
            &api,
            "PUT",
            "/api/v1/projects/north",
            Some(credential),
            json!({}),
            StatusCode::FORBIDDEN,
        )
        .await;
    }
    let unread = stream::poll_fn(|_| -> Poll<Option<Result<Bytes, std::io::Error>>> {
        panic!("project checks must precede upload consumption")
    });
    let response = api
        .clone()
        .oneshot(request(
            "POST",
            "/api/v1/projects/south/imports",
            Some(&analyst),
            Body::from_stream(unread),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);

    call(
        &api,
        "POST",
        &analysis,
        Some(&viewer.token),
        json!({}),
        StatusCode::FORBIDDEN,
    )
    .await;
    call(
        &api,
        "POST",
        &analysis,
        Some(&reviewer),
        json!({}),
        StatusCode::FORBIDDEN,
    )
    .await;
    let synchronous_run = call(
        &api,
        "POST",
        &analysis,
        Some(&analyst),
        json!({}),
        StatusCode::CREATED,
    )
    .await;
    call(
        &api,
        "POST",
        &review,
        Some(&viewer.token),
        json!({"status":"resolved","note":"verified"}),
        StatusCode::FORBIDDEN,
    )
    .await;
    let saved_review = call(
        &api,
        "POST",
        &review,
        Some(&reviewer),
        json!({"status":"resolved","note":"private review fixture"}),
        StatusCode::CREATED,
    )
    .await;
    verify_audit_history(&api, &admin, &synchronous_run, &saved_review).await;
    call(
        &api,
        "GET",
        &report_path,
        Some(&viewer.token),
        Value::Null,
        StatusCode::OK,
    )
    .await;
    let queue = format!("{DATASET}/jobs");
    let read_only = store
        .issue_project_token("north", "analyst", 1, ProjectTokenScope::Read)
        .await
        .unwrap();
    let effective_scope = call(
        &api,
        "GET",
        capabilities,
        Some(&read_only.token),
        Value::Null,
        StatusCode::OK,
    )
    .await;
    assert_eq!(
        effective_scope,
        json!({"assess":false,"review":false,"administer":false})
    );
    call(
        &api,
        "GET",
        &queue,
        Some(&read_only.token),
        Value::Null,
        StatusCode::OK,
    )
    .await;
    call(
        &api,
        "POST",
        &queue,
        Some(&read_only.token),
        json!({}),
        StatusCode::FORBIDDEN,
    )
    .await;
    call(
        &api,
        "POST",
        &queue,
        Some(&viewer.token),
        json!({}),
        StatusCode::FORBIDDEN,
    )
    .await;
    let queued = call(
        &api,
        "POST",
        &queue,
        Some(&analyst),
        json!({}),
        StatusCode::ACCEPTED,
    )
    .await;
    let job = format!("{queue}/{}", queued["id"].as_str().unwrap());
    assert_eq!(queued["state"], "queued");
    call(
        &api,
        "GET",
        &format!("{job}/result"),
        Some(&viewer.token),
        Value::Null,
        StatusCode::CONFLICT,
    )
    .await;
    call(
        &api,
        "DELETE",
        &job,
        Some(&reviewer),
        Value::Null,
        StatusCode::FORBIDDEN,
    )
    .await;
    let cancelled = call(
        &api,
        "DELETE",
        &job,
        Some(&analyst),
        Value::Null,
        StatusCode::ACCEPTED,
    )
    .await;
    assert_eq!(cancelled["state"], "cancelled");
    let queued = call(
        &api,
        "POST",
        &queue,
        Some(&analyst),
        json!({}),
        StatusCode::ACCEPTED,
    )
    .await;
    let job = format!("{queue}/{}", queued["id"].as_str().unwrap());
    let wrong_project = job.replace("/north/", "/south/");
    call(
        &api,
        "GET",
        &wrong_project,
        Some(&admin),
        Value::Null,
        StatusCode::NOT_FOUND,
    )
    .await;
    let (stop, shutdown) = tokio::sync::watch::channel(false);
    let worker = tokio::spawn(crate::jobs::run_workers(
        store.clone(),
        limits,
        Arc::new(Semaphore::new(1)),
        1,
        shutdown,
    ));
    let completed = tokio::time::timeout(Duration::from_secs(8), async {
        loop {
            let state = call(
                &api,
                "GET",
                &job,
                Some(&viewer.token),
                Value::Null,
                StatusCode::OK,
            )
            .await;
            if state["state"] == "succeeded" {
                break state;
            }
            assert!(
                matches!(state["state"].as_str(), Some("queued" | "running")),
                "{state}"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap();
    stop.send_replace(true);
    worker.await.unwrap();
    let result = call(
        &api,
        "GET",
        &format!("{job}/result"),
        Some(&viewer.token),
        Value::Null,
        StatusCode::OK,
    )
    .await;
    assert_eq!(result["sequence"], completed["run_sequence"]);
    assert!(
        !result["assessment"]["findings"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    let summary_path = format!("{DATASET}/analysis/summary");
    let summary = call(
        &api,
        "GET",
        &summary_path,
        Some(&viewer.token),
        Value::Null,
        StatusCode::OK,
    )
    .await;
    assert_eq!(summary["sequence"], completed["run_sequence"]);
    assert!(summary.get("findings").is_none());
    let run = summary["sequence"].as_i64().unwrap();
    let findings = format!("{DATASET}/analysis/runs/{run}/findings");
    let page = call(
        &api,
        "GET",
        &format!("{findings}?limit=1"),
        Some(&viewer.token),
        Value::Null,
        StatusCode::OK,
    )
    .await;
    assert_eq!(page["items"].as_array().unwrap().len(), 1);
    let after = percent_encoding::utf8_percent_encode(
        page["next"].as_str().unwrap(),
        percent_encoding::NON_ALPHANUMERIC,
    );
    let next = call(
        &api,
        "GET",
        &format!("{findings}?limit=1&after={after}"),
        Some(&viewer.token),
        Value::Null,
        StatusCode::OK,
    )
    .await;
    assert_ne!(
        page["items"][0]["finding"]["id"],
        next["items"][0]["finding"]["id"]
    );
    call(
        &api,
        "GET",
        &findings.replace("/north/", "/south/"),
        Some(&viewer.token),
        Value::Null,
        StatusCode::NOT_FOUND,
    )
    .await;
    call(
        &api,
        "GET",
        &findings.replace("/north/", "/south/"),
        Some(&admin),
        Value::Null,
        StatusCode::NOT_FOUND,
    )
    .await;

    let report = format!("{DATASET}/analysis/runs/{run}/report-data");
    let pinned = call(
        &api,
        "GET",
        &report,
        Some(&viewer.token),
        Value::Null,
        StatusCode::OK,
    )
    .await;
    assert_eq!(pinned["run"]["sequence"], run);
    verify_project_bundles(&api, &admin, &viewer.token, &pinned, &report).await;
    verify_account_administration(&api, &store, administrator, &admin, &viewer.token).await;
    verify_project_token_inventory(&api, &store, administrator, &admin, &viewer).await;
    let formatted = format!("{DATASET}/analysis/runs/{run}/report");
    call(
        &api,
        "POST",
        &formatted.replace("/north/", "/south/"),
        Some(&viewer.token),
        json!({"format":"pdf"}),
        StatusCode::NOT_FOUND,
    )
    .await;
    call(
        &api,
        "POST",
        &formatted,
        Some(&viewer.token),
        json!({"format":"html","options":{"assessor":"x".repeat(201)}}),
        StatusCode::BAD_REQUEST,
    )
    .await;
    call(
        &api,
        "GET",
        &report.replace("/north/", "/south/"),
        Some(&admin),
        Value::Null,
        StatusCode::NOT_FOUND,
    )
    .await;

    store
        .grant_project_access("north", "analyst", ProjectRole::Viewer)
        .await
        .unwrap();
    call(
        &api,
        "POST",
        &analysis,
        Some(&analyst),
        json!({}),
        StatusCode::FORBIDDEN,
    )
    .await;
    store
        .remove_project_access("north", "viewer")
        .await
        .unwrap();
    store
        .grant_project_access("north", "viewer", ProjectRole::Viewer)
        .await
        .unwrap();
    call(
        &api,
        "GET",
        &report_path,
        Some(&viewer.token),
        Value::Null,
        StatusCode::UNAUTHORIZED,
    )
    .await;
    verify_project_deletion(&api, &store, &admin, &analyst, administrator).await;
    store
        .reset_account_password("analyst", password())
        .await
        .unwrap();
    call(
        &api,
        "GET",
        &report_path,
        Some(&analyst),
        Value::Null,
        StatusCode::UNAUTHORIZED,
    )
    .await;
    store.set_account_active("reviewer", false).await.unwrap();
    store.set_account_active("reviewer", true).await.unwrap();
    call(
        &api,
        "GET",
        &report_path,
        Some(&reviewer),
        Value::Null,
        StatusCode::UNAUTHORIZED,
    )
    .await;
    call(
        &api,
        "DELETE",
        "/api/v1/auth/session",
        Some(&admin),
        Value::Null,
        StatusCode::NO_CONTENT,
    )
    .await;
    call(
        &api,
        "GET",
        "/api/v1/projects",
        Some(&admin),
        Value::Null,
        StatusCode::UNAUTHORIZED,
    )
    .await;
    let events = store.access_audit(50).await.unwrap();
    assert!(
        events.iter().any(|event| event.action == "login_succeeded"
            && event.actor.as_deref() == Some(administrator))
    );
    assert!(
        events
            .iter()
            .any(|event| event.action == "revoke_credential")
    );
    assert!(!serde_json::to_string(&events).unwrap().contains(&admin));
    assert!(
        events
            .iter()
            .any(|event| event.action == "analysis_succeeded" && event.result == "succeeded")
    );
    verify_oidc_binding_admin(&api, &store).await;
    verify_oidc_session_exchange(&store).await;
    for attempt in 0..31 {
        let response = api
            .clone()
            .oneshot(request(
                "POST",
                "/api/v1/auth/login",
                None,
                Body::from(json!({"username": "", "password": "fixture"}).to_string()),
            ))
            .await
            .unwrap();
        if response.status() == StatusCode::TOO_MANY_REQUESTS {
            assert_eq!(response.headers()[header::RETRY_AFTER], "60");
            break;
        }
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_ne!(attempt, 30, "login window must cap attempts");
    }
}

async fn verify_project_deletion(
    api: &Router,
    store: &Store,
    admin: &str,
    analyst: &str,
    administrator: &str,
) {
    let limits = Limits::default();
    let destination = "delete-check";
    let root = "/api/v1/projects/delete-check";
    let delete = "/api/v1/projects/delete-check?confirm=delete-check";
    store.create_project(&project(destination)).await.unwrap();
    store
        .grant_project_access(destination, "analyst", ProjectRole::Analyst)
        .await
        .unwrap();
    let snapshot = Import::parse(FIXTURE, limits).unwrap();
    store.import(destination, &snapshot).await.unwrap();
    let dataset = &snapshot.snapshot.id;
    let report_configs =
        |project| format!("/api/v1/projects/{project}/datasets/{dataset}/report-configurations");
    let configuration = |run| {
        json!({
            "expected_version": 0, "name": "Synthetic report", "run": run, "format": "html",
            "options": {"page_size": "Letter", "report_type": "executive"}
        })
    };
    let mut original_run = 0;
    for id in ["south", destination] {
        let run = store
            .record_run(
                id,
                dataset,
                analysis::assess(&snapshot.snapshot, &Policy::default()).unwrap(),
            )
            .await
            .unwrap();
        let saved = call(
            api,
            "PUT",
            &format!("{}/summary", report_configs(id)),
            Some(admin),
            configuration(run.sequence),
            StatusCode::CREATED,
        )
        .await;
        assert_eq!(saved["run"], run.sequence);
        original_run = run.sequence;
    }
    let saved = store
        .export_project_bundle(destination, limits)
        .await
        .unwrap()
        .encode(limits)
        .unwrap();

    call(
        api,
        "DELETE",
        root,
        Some(admin),
        Value::Null,
        StatusCode::BAD_REQUEST,
    )
    .await;
    call(
        api,
        "DELETE",
        &format!("{root}?confirm=south"),
        Some(admin),
        Value::Null,
        StatusCode::BAD_REQUEST,
    )
    .await;
    call(
        api,
        "DELETE",
        delete,
        Some(analyst),
        Value::Null,
        StatusCode::FORBIDDEN,
    )
    .await;
    call(
        api,
        "DELETE",
        delete,
        None,
        Value::Null,
        StatusCode::UNAUTHORIZED,
    )
    .await;
    call(api, "GET", root, Some(admin), Value::Null, StatusCode::OK).await;

    // Start reading each body after project authorization and resume only after restore.
    let mut pending = Vec::new();
    for (method, path, credential) in [
        ("POST", format!("{root}/imports"), analyst),
        ("PUT", format!("{root}/members/reviewer"), admin),
        (
            "PUT",
            format!("{}/summary", report_configs(destination)),
            analyst,
        ),
    ] {
        let (started, observed) = tokio::sync::oneshot::channel();
        let (release, paused) = tokio::sync::oneshot::channel::<Vec<u8>>();
        let body = Body::from_stream(stream::once(async move {
            started.send(()).unwrap();
            Ok::<_, std::io::Error>(paused.await.unwrap())
        }));
        let task =
            tokio::spawn(
                api.clone()
                    .oneshot(request(method, &path, Some(credential), body)),
            );
        tokio::time::timeout(Duration::from_secs(10), observed)
            .await
            .unwrap()
            .unwrap();
        pending.push((release, task));
    }
    call(
        api,
        "DELETE",
        delete,
        Some(admin),
        Value::Null,
        StatusCode::NO_CONTENT,
    )
    .await;
    call(
        api,
        "GET",
        root,
        Some(admin),
        Value::Null,
        StatusCode::NOT_FOUND,
    )
    .await;
    let receipt = store
        .restore_project_bundle(saved, None, limits)
        .await
        .unwrap();
    store
        .grant_project_access(destination, "analyst", ProjectRole::Analyst)
        .await
        .unwrap();
    let restored_run = receipt.run_sequences[&original_run];
    let payloads = [
        include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/datasets/nexuscorp/current.json"
        ))
        .to_vec(),
        json!({"role": "reviewer"}).to_string().into_bytes(),
        configuration(restored_run).to_string().into_bytes(),
    ];
    for ((release, task), payload) in pending.into_iter().zip(payloads) {
        release.send(payload).unwrap();
        let response = tokio::time::timeout(Duration::from_secs(10), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }
    assert_eq!(store.datasets(destination).await.unwrap().len(), 1);
    assert_eq!(store.datasets("south").await.unwrap().len(), 1);
    let members = call(
        api,
        "GET",
        &format!("{root}/members"),
        Some(admin),
        Value::Null,
        StatusCode::OK,
    )
    .await;
    assert_eq!(
        members["items"],
        json!([{"username": "analyst", "role": "analyst"}])
    );
    for (id, expected) in [(destination, 0), ("south", 1)] {
        let configs = call(
            api,
            "GET",
            &report_configs(id),
            Some(admin),
            Value::Null,
            StatusCode::OK,
        )
        .await;
        assert_eq!(configs["items"].as_array().unwrap().len(), expected);
    }
    assert!(store.access_audit(100).await.unwrap().iter().any(|event| {
        event.action == "delete_project"
            && event.actor.as_deref() == Some(administrator)
            && event.project.as_deref() == Some(destination)
    }));
}

async fn verify_project_token_inventory(
    api: &Router,
    store: &Store,
    administrator: &str,
    admin: &str,
    viewer: &IssuedCredential,
) {
    let north = "/api/v1/projects/north/tokens";
    let south = "/api/v1/projects/south/tokens";
    let target = store
        .issue_project_token("north", "reviewer", 1, ProjectTokenScope::Review)
        .await
        .unwrap();
    let foreign = store
        .issue_project_token("south", "viewer", 1, ProjectTokenScope::Read)
        .await
        .unwrap();
    let target_path = format!("{north}/{}", target.id);
    let foreign_path = format!("{north}/{}", foreign.id);
    call(
        api,
        "GET",
        north,
        None,
        Value::Null,
        StatusCode::UNAUTHORIZED,
    )
    .await;
    call(
        api,
        "GET",
        north,
        Some(&viewer.token),
        Value::Null,
        StatusCode::FORBIDDEN,
    )
    .await;
    call(
        api,
        "GET",
        south,
        Some(&viewer.token),
        Value::Null,
        StatusCode::NOT_FOUND,
    )
    .await;
    call(
        api,
        "DELETE",
        &target_path,
        Some(&viewer.token),
        Value::Null,
        StatusCode::FORBIDDEN,
    )
    .await;
    call(
        api,
        "DELETE",
        &foreign_path,
        Some(admin),
        Value::Null,
        StatusCode::NOT_FOUND,
    )
    .await;

    let first = call(
        api,
        "GET",
        &format!("{north}?limit=1"),
        Some(admin),
        Value::Null,
        StatusCode::OK,
    )
    .await;
    assert_eq!(first["items"].as_array().unwrap().len(), 1);
    let next = first["next"].as_str().unwrap();
    assert_eq!(first["items"][0]["id"], next);
    let second = call(
        api,
        "GET",
        &format!("{north}?after={next}"),
        Some(admin),
        Value::Null,
        StatusCode::OK,
    )
    .await;
    assert!(second["next"].is_null());
    let rows: Vec<_> = first["items"]
        .as_array()
        .unwrap()
        .iter()
        .chain(second["items"].as_array().unwrap())
        .collect();
    let item = rows.iter().find(|item| item["id"] == target.id).unwrap();
    assert_eq!(
        **item,
        json!({"id":target.id,"username":"reviewer","operation_scope":"review",
        "expires_at":target.expires_at,"revoked_at":null,"active":true})
    );
    assert_eq!(
        rows.iter().filter(|item| item["id"] == viewer.id).count(),
        1
    );
    assert!(rows.iter().all(|item| item["id"] != foreign.id
        && item.get("token").is_none()
        && item.get("digest").is_none()));

    let send = || {
        api.clone()
            .oneshot(request("DELETE", &target_path, Some(admin), Body::empty()))
    };
    let (first, second) = tokio::join!(send(), send());
    let statuses = (first.unwrap().status(), second.unwrap().status());
    assert!(matches!(
        statuses,
        (StatusCode::NO_CONTENT, StatusCode::NOT_FOUND)
            | (StatusCode::NOT_FOUND, StatusCode::NO_CONTENT)
    ));
    call(
        api,
        "GET",
        "/api/v1/auth/me",
        Some(&target.token),
        Value::Null,
        StatusCode::UNAUTHORIZED,
    )
    .await;
    call(
        api,
        "GET",
        "/api/v1/auth/me",
        Some(&foreign.token),
        Value::Null,
        StatusCode::OK,
    )
    .await;
    let listing = call(api, "GET", north, Some(admin), Value::Null, StatusCode::OK).await;
    let revoked = listing["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["id"] == target.id)
        .unwrap();
    assert!(revoked["revoked_at"].is_i64());
    assert_eq!(revoked["active"], false);
    let events = store.access_audit(50).await.unwrap();
    assert_eq!(
        events
            .iter()
            .filter(|event| event.actor.as_deref() == Some(administrator)
                && event.subject.as_deref() == Some(&target.id)
                && event.project.as_deref() == Some("north")
                && event.action == "revoke_credential")
            .count(),
        1
    );
}

async fn verify_account_administration(
    api: &Router,
    store: &Store,
    administrator: &str,
    admin: &str,
    viewer: &str,
) {
    let users = "/api/v1/auth/users";
    let member_list = "/api/v1/projects/north/members";
    let username = "admin-created";
    let user = format!("{users}/{username}");
    let member = format!("{member_list}/{username}");
    let new_password = "synthetic updated passphrase only";
    call(
        api,
        "GET",
        users,
        None,
        Value::Null,
        StatusCode::UNAUTHORIZED,
    )
    .await;
    call(
        api,
        "GET",
        users,
        Some(viewer),
        Value::Null,
        StatusCode::FORBIDDEN,
    )
    .await;
    call(
        api,
        "GET",
        member_list,
        Some(viewer),
        Value::Null,
        StatusCode::FORBIDDEN,
    )
    .await;
    call(
        api,
        "GET",
        "/api/v1/projects/south/members",
        Some(viewer),
        Value::Null,
        StatusCode::NOT_FOUND,
    )
    .await;
    let unread = stream::poll_fn(|_| -> Poll<Option<Result<Bytes, std::io::Error>>> {
        panic!("account administration must authorize before reading input")
    });
    let denied = api
        .clone()
        .oneshot(request(
            "POST",
            users,
            Some(viewer),
            Body::from_stream(unread),
        ))
        .await
        .unwrap();
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);

    let details = json!({"username": username, "password": password().as_str()});
    let mut injected = details.clone();
    injected["administrator"] = json!(true);
    call(
        api,
        "POST",
        users,
        Some(admin),
        injected,
        StatusCode::BAD_REQUEST,
    )
    .await;
    let summary = call(
        api,
        "POST",
        users,
        Some(admin),
        details.clone(),
        StatusCode::CREATED,
    )
    .await;
    assert_eq!(
        summary,
        json!({"username": username, "administrator": false, "active": true})
    );
    call(
        api,
        "POST",
        users,
        Some(admin),
        details,
        StatusCode::CONFLICT,
    )
    .await;
    call(
        api,
        "GET",
        &format!("{users}?limit=0"),
        Some(admin),
        Value::Null,
        StatusCode::BAD_REQUEST,
    )
    .await;
    let first = call(
        api,
        "GET",
        &format!("{users}?limit=1"),
        Some(admin),
        Value::Null,
        StatusCode::OK,
    )
    .await;
    let cursor = first["next"].as_str().unwrap();
    assert_eq!(first["items"][0]["username"], cursor);
    let second = call(
        api,
        "GET",
        &format!("{users}?after={cursor}"),
        Some(admin),
        Value::Null,
        StatusCode::OK,
    )
    .await;
    assert_eq!(second["next"], Value::Null);
    let listed: Vec<_> = first["items"]
        .as_array()
        .unwrap()
        .iter()
        .chain(second["items"].as_array().unwrap())
        .collect();
    assert_eq!(
        listed
            .iter()
            .filter(|item| item["username"] == username)
            .count(),
        1
    );
    assert!(
        listed
            .iter()
            .all(|item| item.as_object().unwrap().len() == 3)
    );

    call(
        api,
        "PUT",
        &member,
        Some(admin),
        json!({"role":"viewer"}),
        StatusCode::NO_CONTENT,
    )
    .await;
    let members = call(
        api,
        "GET",
        member_list,
        Some(admin),
        Value::Null,
        StatusCode::OK,
    )
    .await;
    assert!(
        members["items"]
            .as_array()
            .unwrap()
            .contains(&json!({"username":username,"role":"viewer"}))
    );
    let before = sign_in(api, username).await;
    call(
        api,
        "GET",
        "/api/v1/projects/north",
        Some(&before),
        Value::Null,
        StatusCode::OK,
    )
    .await;
    call(
        api,
        "GET",
        "/api/v1/projects/south",
        Some(&before),
        Value::Null,
        StatusCode::NOT_FOUND,
    )
    .await;

    call(
        api,
        "PUT",
        &format!("{user}/password"),
        Some(admin),
        json!({"password": new_password}),
        StatusCode::NO_CONTENT,
    )
    .await;
    call(
        api,
        "GET",
        "/api/v1/auth/me",
        Some(&before),
        Value::Null,
        StatusCode::UNAUTHORIZED,
    )
    .await;
    let renewed = call(
        api,
        "POST",
        "/api/v1/auth/login",
        None,
        json!({"username":username,"password":new_password}),
        StatusCode::CREATED,
    )
    .await;
    let renewed = renewed["token"].as_str().unwrap();
    call(
        api,
        "PATCH",
        &user,
        Some(admin),
        json!({"active":false}),
        StatusCode::NO_CONTENT,
    )
    .await;
    call(
        api,
        "GET",
        "/api/v1/auth/me",
        Some(renewed),
        Value::Null,
        StatusCode::UNAUTHORIZED,
    )
    .await;
    call(
        api,
        "PATCH",
        &user,
        Some(admin),
        json!({"active":true}),
        StatusCode::NO_CONTENT,
    )
    .await;
    call(
        api,
        "GET",
        "/api/v1/auth/me",
        Some(renewed),
        Value::Null,
        StatusCode::UNAUTHORIZED,
    )
    .await;

    let project_token = store
        .issue_project_token("north", username, 1, ProjectTokenScope::Read)
        .await
        .unwrap();
    call(
        api,
        "GET",
        "/api/v1/projects/north",
        Some(&project_token.token),
        Value::Null,
        StatusCode::OK,
    )
    .await;
    call(
        api,
        "DELETE",
        &member,
        Some(admin),
        Value::Null,
        StatusCode::NO_CONTENT,
    )
    .await;
    call(
        api,
        "GET",
        "/api/v1/projects/north",
        Some(&project_token.token),
        Value::Null,
        StatusCode::UNAUTHORIZED,
    )
    .await;
    call(
        api,
        "DELETE",
        &member,
        Some(admin),
        Value::Null,
        StatusCode::NOT_FOUND,
    )
    .await;
    call(
        api,
        "PATCH",
        &format!("{users}/{administrator}"),
        Some(admin),
        json!({"active": false}),
        StatusCode::NOT_FOUND,
    )
    .await;
    call(
        api,
        "PUT",
        &format!("{users}/{administrator}/password"),
        Some(admin),
        json!({"password": new_password}),
        StatusCode::NOT_FOUND,
    )
    .await;
    let events = store.access_audit(50).await.unwrap();
    for action in [
        "create_account",
        "reset_password",
        "disable_account",
        "enable_account",
        "viewer",
        "remove_membership",
    ] {
        assert!(
            events
                .iter()
                .any(|event| event.actor.as_deref() == Some(administrator)
                    && event.subject.as_deref() == Some(username)
                    && event.action == action)
        );
    }
    assert!(
        !serde_json::to_string(&events)
            .unwrap()
            .contains(new_password)
    );
}

async fn verify_project_bundles(
    api: &Router,
    admin: &str,
    viewer: &str,
    pinned: &Value,
    report: &str,
) {
    call(
        api,
        "GET",
        "/api/v1/projects/south/bundle",
        Some(viewer),
        Value::Null,
        StatusCode::NOT_FOUND,
    )
    .await;
    let unread = stream::poll_fn(|_| -> Poll<Option<Result<Bytes, std::io::Error>>> {
        panic!("administrator check must precede bundle upload consumption")
    });
    let response = api
        .clone()
        .oneshot(request(
            "POST",
            RESTORE,
            Some(viewer),
            Body::from_stream(unread),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    let response = api
        .clone()
        .oneshot(request(
            "GET",
            "/api/v1/projects/north/bundle",
            Some(viewer),
            Body::empty(),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    assert!(
        response.headers()[header::CONTENT_DISPOSITION]
            .to_str()
            .unwrap()
            .starts_with("attachment;")
    );
    let length: usize = response.headers()[header::CONTENT_LENGTH]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    let bytes = to_bytes(response.into_body(), 4 * 1024 * 1024)
        .await
        .unwrap();
    assert_eq!(length, bytes.len());
    let bundle: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(bundle["manifest"]["project"]["id"], "north");

    let route = format!("{RESTORE}?destination=copy");
    call(
        api,
        "POST",
        &route,
        Some(admin),
        json!({}),
        StatusCode::BAD_REQUEST,
    )
    .await;
    let restored = call(
        api,
        "POST",
        &route,
        Some(admin),
        bundle.clone(),
        StatusCode::CREATED,
    )
    .await;
    assert_eq!(restored["project"]["id"], "copy");
    let sequence = pinned["run"]["sequence"].as_i64().unwrap();
    let new_sequence = restored["run_sequences"][sequence.to_string()]
        .as_i64()
        .unwrap();
    let restored_report = report.replace("/north/", "/copy/").replace(
        &format!("/runs/{sequence}/"),
        &format!("/runs/{new_sequence}/"),
    );
    let copy = call(
        api,
        "GET",
        &restored_report,
        Some(admin),
        Value::Null,
        StatusCode::OK,
    )
    .await;
    assert_eq!(copy["run"]["assessment"], pinned["run"]["assessment"]);
    assert_eq!(copy["run"]["recorded_at"], pinned["run"]["recorded_at"]);
    call(
        api,
        "GET",
        &restored_report,
        Some(viewer),
        Value::Null,
        StatusCode::NOT_FOUND,
    )
    .await;
    call(
        api,
        "POST",
        &route,
        Some(admin),
        bundle,
        StatusCode::CONFLICT,
    )
    .await;
}

async fn verify_oidc_binding_admin(api: &Router, store: &Store) {
    let issuer = "https://identity.example.test/Tenant";
    let subject = "SubjectFixture";
    assert!(matches!(
        store.link_oidc_account("unknown", issuer, subject).await,
        Err(StoreError::Missing("account"))
    ));
    store
        .link_oidc_account("analyst", issuer, subject)
        .await
        .unwrap();
    assert!(matches!(
        store.link_oidc_account("reviewer", issuer, subject).await,
        Err(StoreError::Conflict(_))
    ));
    assert!(matches!(
        store
            .link_oidc_account("analyst", issuer, "different")
            .await,
        Err(StoreError::Conflict(_))
    ));
    store
        .link_oidc_account("reviewer", issuer, "subjectfixture")
        .await
        .unwrap();

    let other_issuer = "https://identity.example.test/tenant";
    let (first, second) = tokio::join!(
        store.link_oidc_account("analyst", other_issuer, subject),
        store.link_oidc_account("reviewer", other_issuer, subject)
    );
    assert!(matches!(
        (first, second),
        (Ok(()), Err(StoreError::Conflict(_))) | (Err(StoreError::Conflict(_)), Ok(()))
    ));

    let session = sign_in(api, "analyst").await;
    let project = store
        .issue_project_token("north", "analyst", 1, ProjectTokenScope::Read)
        .await
        .unwrap();
    let reviewer = sign_in(api, "reviewer").await;
    assert!(matches!(
        store
            .unlink_oidc_account("analyst", "https://elsewhere.example.test")
            .await,
        Err(StoreError::Missing("OIDC account binding"))
    ));
    assert!(store.authenticate(&session).await.unwrap().is_some());
    store.unlink_oidc_account("analyst", issuer).await.unwrap();
    assert!(store.authenticate(&session).await.unwrap().is_none());
    assert!(store.authenticate(&project.token).await.unwrap().is_none());
    assert!(store.authenticate(&reviewer).await.unwrap().is_some());

    store
        .link_oidc_account("analyst", issuer, "replacement")
        .await
        .unwrap();
    let events = store
        .audit_history(&AuditHistoryQuery {
            action: Some("unlink_oidc_account".into()),
            ..AuditHistoryQuery::default()
        })
        .await
        .unwrap();
    assert_eq!(events.items.len(), 1);
    let event = &events.items[0].event;
    assert_eq!(event.subject.as_deref(), Some("analyst"));
    assert!(event.actor.is_none());
    let json = serde_json::to_string(event).unwrap();
    assert!(!json.contains(subject) && !json.contains(issuer));
}

async fn verify_oidc_session_exchange(store: &Store) {
    let issuer = "https://identity.example.test/Tenant";
    let subject = "replacement";
    assert!(
        store
            .create_oidc_ticket(issuer, "unlinked")
            .await
            .unwrap()
            .is_none()
    );
    let ticket = store
        .create_oidc_ticket(issuer, subject)
        .await
        .unwrap()
        .unwrap();
    assert!(
        store
            .redeem_oidc_ticket("https://identity.example.test/tenant", &ticket)
            .await
            .unwrap()
            .is_none()
    );
    let (first, second) = tokio::join!(
        store.redeem_oidc_ticket(issuer, &ticket),
        store.redeem_oidc_ticket(issuer, &ticket)
    );
    let credential = match (first.unwrap(), second.unwrap()) {
        (Some(credential), None) | (None, Some(credential)) => credential,
        _ => panic!("exactly one request can exchange the ticket"),
    };
    let session = store
        .authenticate(&credential.token)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(session.username, "analyst");
    assert!(!session.administrator && session.project.is_none());
    store
        .revoke_access_token(&credential.id, Some(&session))
        .await
        .unwrap();
    assert!(
        store
            .authenticate(&credential.token)
            .await
            .unwrap()
            .is_none()
    );

    let stale = store
        .create_oidc_ticket(issuer, subject)
        .await
        .unwrap()
        .unwrap();
    store.set_account_active("analyst", false).await.unwrap();
    assert!(
        store
            .create_oidc_ticket(issuer, subject)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .redeem_oidc_ticket(issuer, &stale)
            .await
            .unwrap()
            .is_none()
    );
    store.set_account_active("analyst", true).await.unwrap();
    let stale = store
        .create_oidc_ticket(issuer, subject)
        .await
        .unwrap()
        .unwrap();
    store.unlink_oidc_account("analyst", issuer).await.unwrap();
    store
        .link_oidc_account("analyst", issuer, subject)
        .await
        .unwrap();
    assert!(
        store
            .redeem_oidc_ticket(issuer, &stale)
            .await
            .unwrap()
            .is_none()
    );

    let events = store
        .audit_history(&AuditHistoryQuery {
            action: Some("oidc_login_succeeded".into()),
            ..AuditHistoryQuery::default()
        })
        .await
        .unwrap();
    assert_eq!(events.items.len(), 1);
    assert_eq!(events.items[0].event.actor.as_deref(), Some("analyst"));
    let event = serde_json::to_string(&events).unwrap();
    assert!(!event.contains(ticket.as_str()) && !event.contains(&credential.token));
}

async fn verify_audit_history(api: &Router, admin: &str, run: &Value, review: &Value) {
    for (action, actor, saved) in [
        ("run_assessment", "analyst", run),
        ("record_finding_review", "reviewer", review),
    ] {
        let page = call(
            api,
            "GET",
            &format!(
                "{AUDIT_HISTORY}?project=north&actor={actor}&action={action}&result=succeeded"
            ),
            Some(admin),
            Value::Null,
            StatusCode::OK,
        )
        .await;
        assert_eq!(page["items"].as_array().unwrap().len(), 1);
        assert_eq!(page["items"][0]["subject"], saved["sequence"].to_string());
        assert_eq!(page["items"][0]["actor"], actor);
        assert_eq!(page["items"][0]["action"], action);
        assert_eq!(page["items"][0]["project"], "north");
        assert_eq!(page["items"][0]["result"], "succeeded");
        assert_eq!(page["items"][0]["event_id"].as_str().unwrap().len(), 32);
        assert!(page["next"].is_null());
        let json = page.to_string();
        assert!(!json.contains("private review fixture"));
        assert!(!json.contains(password().as_str()));
        assert!(!json.contains(admin));
    }
    let query = format!("{AUDIT_HISTORY}?project=north&result=succeeded&limit=1");
    let page = call(api, "GET", &query, Some(admin), Value::Null, StatusCode::OK).await;
    assert_eq!(page["items"].as_array().unwrap().len(), 1);
    let after = percent_encoding::utf8_percent_encode(
        page["next"].as_str().unwrap(),
        percent_encoding::NON_ALPHANUMERIC,
    );
    let next = call(
        api,
        "GET",
        &format!("{query}&after={after}"),
        Some(admin),
        Value::Null,
        StatusCode::OK,
    )
    .await;
    assert_eq!(next["items"].as_array().unwrap().len(), 1);
    let key = |item: &Value| {
        (
            item["recorded_at"].as_i64().unwrap(),
            item["event_id"].as_str().unwrap().to_owned(),
        )
    };
    assert!(key(&page["items"][0]) > key(&next["items"][0]));
    assert_eq!(next["items"][0]["project"], "north");
    for query in [
        format!("project=south&result=succeeded&after={after}"),
        "limit=201".into(),
        "result=unknown".into(),
        "after=invalid".into(),
    ] {
        call(
            api,
            "GET",
            &format!("{AUDIT_HISTORY}?{query}"),
            Some(admin),
            Value::Null,
            StatusCode::BAD_REQUEST,
        )
        .await;
    }
}

#[tokio::test]
async fn sqlite_accounts_enforce_session_and_project_access() {
    let workspace = tempfile::tempdir().unwrap();
    verify_account_api(
        Store::open(&workspace.path().join("workspace.sqlite"))
            .await
            .unwrap(),
    )
    .await;
}

#[tokio::test]
#[ignore = "requires ADPATH_TEST_ACCESS_POSTGRES_URL pointing to an empty PostgreSQL database"]
async fn postgres_accounts_enforce_session_and_project_access() {
    let url = std::env::var("ADPATH_TEST_ACCESS_POSTGRES_URL")
        .expect("supply an empty PostgreSQL account test database");
    let store = Store::open_postgres(&url).await.unwrap();
    assert!(!store.accounts_configured().await.unwrap());
    assert!(store.projects().await.unwrap().is_empty());
    verify_account_api(store).await;
}
