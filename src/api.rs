mod access;
mod administration;
mod jobs;
mod oidc;
mod portability;
mod projections;
mod report_configurations;
mod reports;

use std::{sync::Arc, time::Duration};

use axum::{
    Extension, Json, Router,
    body::Bytes,
    extract::{
        DefaultBodyLimit, FromRequest, Path, Query, Request, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header},
    middleware::{Next, from_fn, from_fn_with_state},
    response::{IntoResponse, Response},
    routing::{get, post, put},
};
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncSeekExt, AsyncWriteExt};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use utoipa::{
    OpenApi, ToSchema,
    openapi::security::{HttpAuthScheme, HttpBuilder, SecurityScheme},
};

use crate::{
    analysis::{self, Policy, Rule},
    compare::{Comparison, simulate_removal},
    graph::{Graph, SearchOptions, SearchResult},
    import::{ImportMedia, Preview},
    model::{Limits, Snapshot, ValidationError},
    report_data::ReportData,
    report_render::Renderer,
    store::{
        EntityPage, ImportCancellation, Manifest, Neighborhood, PageQuery, PreparedImport, Project,
        Review, ReviewEvent, Run, Store, StoreError,
    },
};

use access::{AccessMode, Principal};

const INDEX: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/index.html"));
const SCRIPT: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/adpath.js"));
const STYLE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/adpath.css"));
const UPLOAD_TIMEOUT: Duration = Duration::from_secs(60);

pub fn frontend_available() -> bool {
    !INDEX.is_empty() && !SCRIPT.is_empty() && !STYLE.is_empty()
}

#[derive(Clone)]
struct App {
    store: Store,
    limits: Limits,
    authority: String,
    origin: String,
    access: AccessMode,
    workers: Arc<Semaphore>,
    oidc: Option<Arc<oidc::Login>>,
    renderer: Renderer,
}

pub fn router(store: Store, limits: Limits, port: u16, token: String, workers: usize) -> Router {
    let authority = format!("127.0.0.1:{port}");
    build_router(App {
        store,
        limits,
        origin: format!("http://{authority}"),
        authority,
        access: AccessMode::Operator(token.into()),
        workers: Arc::new(Semaphore::new(workers)),
        oidc: None,
        renderer: Renderer::default(),
    })
}

pub fn accounts_router(
    store: Store,
    limits: Limits,
    port: u16,
    workers: Arc<Semaphore>,
    public_origin: Option<&str>,
) -> Result<Router, ValidationError> {
    accounts_router_with_oidc(store, limits, port, workers, public_origin, None)
}

pub fn accounts_router_with_oidc(
    store: Store,
    limits: Limits,
    port: u16,
    workers: Arc<Semaphore>,
    public_origin: Option<&str>,
    provider: Option<crate::oidc::Provider>,
) -> Result<Router, ValidationError> {
    let (authority, origin) = if let Some(origin) = public_origin {
        let invalid = || {
            ValidationError::Invalid("account proxy origin must be an HTTPS origin without a path, query, or user information".into())
        };
        let uri: Uri = origin.parse().map_err(|_| invalid())?;
        let authority = uri
            .authority()
            .filter(|authority| !authority.as_str().contains('@'))
            .ok_or_else(invalid)?;
        if uri.scheme_str() != Some("https") || uri.path() != "/" || uri.query().is_some() {
            return Err(invalid());
        }
        (authority.to_string(), format!("https://{authority}"))
    } else {
        let authority = format!("127.0.0.1:{port}");
        let origin = format!("http://{authority}");
        (authority, origin)
    };
    if provider
        .as_ref()
        .is_some_and(|provider| !provider.matches_origin(&origin))
    {
        return Err(ValidationError::Invalid(
            "OIDC requires the exact browser HTTPS origin".into(),
        ));
    }
    Ok(build_router(App {
        store,
        limits,
        authority,
        origin,
        access: AccessMode::Accounts(Arc::new(Semaphore::new(1))),
        workers,
        oidc: provider.map(oidc::Login::new).map(Arc::new),
        renderer: Renderer::default(),
    }))
}

fn build_router(state: App) -> Router {
    let mut datasets = Router::new()
        .route("/", get(manifest))
        .route("/export", get(export))
        .route("/entities", get(entities))
        .route("/entities/{entity}/neighborhood", get(neighborhood))
        .route(
            "/analysis",
            get(latest_run)
                .merge(post(run_analysis).layer(from_fn(access::require_assessment_access))),
        )
        .route("/paths", post(paths))
        .route("/simulate", post(simulate))
        .route(
            "/findings/{finding}/reviews",
            get(reviews).merge(post(save_review).layer(from_fn(access::require_review_access))),
        )
        .route("/report-data", get(report_data))
        .merge(projections::routes())
        .merge(report_configurations::routes())
        .merge(reports::routes());
    if matches!(state.access, AccessMode::Accounts(_)) {
        datasets = datasets.merge(jobs::routes());
    }
    let mut projects_api = Router::new()
        .route(
            "/",
            get(project)
                .merge(put(update_project).layer(from_fn(access::admin_only)))
                .merge(axum::routing::delete(delete_project).layer(from_fn(access::admin_only))),
        )
        .route("/capabilities", get(access::project_capabilities))
        .route("/datasets", get(self::datasets))
        .route(
            "/imports/preview",
            post(preview_import).layer(from_fn(access::require_assessment_access)),
        )
        .route(
            "/imports",
            post(import).layer(from_fn(access::require_assessment_access)),
        )
        .route("/compare", post(compare))
        .merge(portability::project_routes())
        .nest("/datasets/{dataset}", datasets);
    if matches!(state.access, AccessMode::Accounts(_)) {
        projects_api = projects_api.merge(administration::project_routes());
    }
    let projects_api =
        projects_api.route_layer(from_fn_with_state(state.clone(), access::authorize_project));
    let mut api = Router::new()
        .route("/openapi.json", get(openapi))
        .route("/rules", get(rules))
        .route(
            "/projects",
            get(projects).merge(post(create_project).layer(from_fn(access::admin_only))),
        )
        .nest("/projects/{project}", projects_api)
        .merge(portability::admin_routes());
    if matches!(state.access, AccessMode::Accounts(_)) {
        api = api
            .merge(access::session_routes())
            .merge(administration::routes());
    }
    api = api.route_layer(from_fn_with_state(state.clone(), access::authorize));
    if matches!(state.access, AccessMode::Accounts(_)) {
        api = api
            .merge(access::login_route())
            .merge(oidc::routes(state.oidc.is_some()));
    }
    let api = api.fallback(api_not_found);
    let limits = state.limits;
    let mut routes = Router::new()
        .nest("/api/v1", api)
        .route("/", get(|| async {
            if frontend_available() {
                asset("text/html; charset=utf-8", INDEX)
            } else {
                (StatusCode::SERVICE_UNAVAILABLE, "This binary was built without the web interface. Build the frontend before building ADPath.").into_response()
            }
        }))
        .route("/assets/adpath.js", get(|| async { asset("text/javascript; charset=utf-8", SCRIPT) }))
        .route("/assets/adpath.css", get(|| async { asset("text/css; charset=utf-8", STYLE) }));
    if state.oidc.is_some() {
        routes = routes.route(crate::oidc::CALLBACK, get(oidc::callback));
    }
    routes
        .layer(DefaultBodyLimit::max(limits.bytes))
        .layer(from_fn_with_state(state.clone(), protect_local_origin))
        .with_state(state)
}

fn asset(content_type: &'static str, bytes: &'static [u8]) -> Response {
    if bytes.is_empty() {
        return StatusCode::NOT_FOUND.into_response();
    }
    ([(header::CONTENT_TYPE, content_type)], bytes).into_response()
}

async fn protect_local_origin(State(state): State<App>, request: Request, next: Next) -> Response {
    let headers = request.headers();
    let authority = headers
        .get(header::HOST)
        .and_then(|value| value.to_str().ok());
    let valid_origin = headers
        .get(header::ORIGIN)
        .is_none_or(|value| value.as_bytes() == state.origin.as_bytes());
    let fetch_site = headers
        .get("sec-fetch-site")
        .and_then(|value| value.to_str().ok());
    let oidc_callback = state.oidc.is_some()
        && request.method() == Method::GET
        && request.uri().path() == crate::oidc::CALLBACK;
    // A provider redirect can retain cross-site fetch metadata on the public shell.
    let oidc_landing = state.oidc.is_some()
        && request.method() == Method::GET
        && request.uri().path() == "/"
        && matches!(request.uri().query(), Some("oidc=complete" | "oidc=failed"))
        && headers
            .get("sec-fetch-mode")
            .is_some_and(|value| value == "navigate")
        && headers
            .get("sec-fetch-dest")
            .is_some_and(|value| value == "document");
    let cross_site = matches!(fetch_site, Some("cross-site" | "same-site"));
    let allowed_origin = oidc_callback || valid_origin && (oidc_landing || !cross_site);
    if authority != Some(state.authority.as_str()) || !allowed_origin {
        return ApiError::new(
            StatusCode::FORBIDDEN,
            "invalid_origin",
            if matches!(state.access, AccessMode::Accounts(_)) {
                "Use the configured ADPath origin."
            } else {
                "Use the local ADPath address shown at startup."
            },
        )
        .into_response();
    }
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    for (name, value) in [
        ("cache-control", "no-store"),
        (
            "content-security-policy",
            "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'",
        ),
        ("x-content-type-options", "nosniff"),
        ("referrer-policy", "no-referrer"),
        ("cross-origin-resource-policy", "same-origin"),
        (
            "permissions-policy",
            "camera=(), microphone=(), geolocation=()",
        ),
    ] {
        headers.insert(name, HeaderValue::from_static(value));
    }
    response
}

fn import_content_type(headers: &HeaderMap) -> ApiResult<ImportMedia> {
    let media_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    match media_type.as_str() {
        "application/json" => Ok(ImportMedia::Json),
        "text/csv" => Ok(ImportMedia::Csv),
        "application/zip" => Ok(ImportMedia::Zip),
        _ => Err(ApiError::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "unsupported_media_type",
            "Send snapshots as application/json, text/csv, or application/zip.",
        )),
    }
}

#[derive(Debug)]
struct ApiError {
    status: StatusCode,
    code: &'static str,
    message: String,
}

#[derive(Serialize, ToSchema)]
struct ErrorBody {
    error: ErrorDetail,
}

#[derive(Serialize, ToSchema)]
struct ErrorDetail {
    code: &'static str,
    message: String,
}

impl ApiError {
    fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
        }
    }

    fn internal() -> Self {
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "The operation could not be completed.",
        )
    }

    fn request(status: StatusCode, message: String) -> Self {
        let code = match status {
            StatusCode::PAYLOAD_TOO_LARGE => "resource_limit",
            StatusCode::UNSUPPORTED_MEDIA_TYPE => "unsupported_media_type",
            _ => "validation_error",
        };
        let response_status = if status == StatusCode::UNPROCESSABLE_ENTITY {
            StatusCode::BAD_REQUEST
        } else {
            status
        };
        Self::new(response_status, code, message)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut response = (
            self.status,
            Json(ErrorBody {
                error: ErrorDetail {
                    code: self.code,
                    message: self.message,
                },
            }),
        )
            .into_response();
        if self.status == StatusCode::UNAUTHORIZED {
            response
                .headers_mut()
                .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        }
        if self.status == StatusCode::TOO_MANY_REQUESTS {
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
        }
        response
    }
}

impl From<ValidationError> for ApiError {
    fn from(error: ValidationError) -> Self {
        match error {
            ValidationError::Import {
                code: "import_media_mismatch",
                message,
            } => Self::new(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "unsupported_media_type",
                message,
            ),
            ValidationError::Import { code, message } => {
                Self::new(StatusCode::BAD_REQUEST, code, message)
            }
            ValidationError::Invalid(_) => Self::new(
                StatusCode::BAD_REQUEST,
                "validation_error",
                error.to_string(),
            ),
            ValidationError::Limit(_) => Self::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                "resource_limit",
                error.to_string(),
            ),
        }
    }
}

impl From<StoreError> for ApiError {
    fn from(error: StoreError) -> Self {
        match error {
            StoreError::Invalid(error) => error.into(),
            StoreError::Missing(_) => {
                Self::new(StatusCode::NOT_FOUND, "not_found", error.to_string())
            }
            StoreError::Conflict(_) => {
                Self::new(StatusCode::CONFLICT, "conflict", error.to_string())
            }
            _ => {
                tracing::warn!("local storage operation failed");
                Self::internal()
            }
        }
    }
}

impl From<JsonRejection> for ApiError {
    fn from(error: JsonRejection) -> Self {
        Self::request(error.status(), error.body_text())
    }
}

impl From<QueryRejection> for ApiError {
    fn from(error: QueryRejection) -> Self {
        Self::request(error.status(), error.body_text())
    }
}

type ApiResult<T> = Result<T, ApiError>;

impl App {
    fn admit(&self) -> ApiResult<OwnedSemaphorePermit> {
        self.workers.clone().try_acquire_owned().map_err(|_| {
            ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "busy",
                "The configured assessment workers are busy. Retry shortly.",
            )
        })
    }
}

async fn compute<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, ValidationError> + Send + 'static,
) -> ApiResult<T> {
    Ok(tokio::task::spawn_blocking(work)
        .await
        .map_err(|_| ApiError::internal())??)
}

async fn parse_with_permit<T: Send + 'static, E: Into<ApiError> + Send + 'static>(
    permit: OwnedSemaphorePermit,
    parse: impl FnOnce() -> Result<T, E> + Send + 'static,
) -> ApiResult<(T, OwnedSemaphorePermit)> {
    // The blocking task keeps its permit if the request is cancelled during parsing.
    tokio::task::spawn_blocking(move || parse().map(|parsed| (parsed, permit)))
        .await
        .map_err(|_| ApiError::internal())?
        .map_err(Into::into)
}

async fn api_not_found() -> ApiError {
    ApiError::new(
        StatusCode::NOT_FOUND,
        "not_found",
        "API route was not found.",
    )
}

#[utoipa::path(get, path = "/api/v1/openapi.json", responses((status = 200, description = "This document")))]
async fn openapi(State(state): State<App>) -> Json<utoipa::openapi::OpenApi> {
    let mut document = ApiDocument::openapi();
    document.merge(projections::ProjectionsDocument::openapi());
    document.merge(report_configurations::ReportConfigurationsDocument::openapi());
    document.merge(reports::ReportsDocument::openapi());
    document.merge(portability::BundlesDocument::openapi());
    if matches!(state.access, AccessMode::Accounts(_)) {
        document.merge(access::AccountDocument::openapi());
        document.merge(administration::AdministrationDocument::openapi());
        document.merge(jobs::JobsDocument::openapi());
        oidc::describe(&mut document, state.oidc.is_some());
    }
    Json(document)
}

#[utoipa::path(get, path = "/api/v1/rules", responses((status = 200, body = [Rule])))]
async fn rules() -> Json<&'static [Rule]> {
    Json(analysis::rules())
}

#[utoipa::path(get, path = "/api/v1/projects", responses((status = 200, body = [Project])))]
async fn projects(
    State(state): State<App>,
    Extension(principal): Extension<Principal>,
) -> ApiResult<Json<Vec<Project>>> {
    let visible = match principal {
        Principal::Operator => state.store.projects().await?,
        Principal::Account(account) => state.store.project_list_for(&account).await?,
    };
    Ok(Json(visible))
}

#[utoipa::path(post, path = "/api/v1/projects", request_body = Project, responses((status = 201, body = Project)))]
async fn create_project(
    State(state): State<App>,
    Extension(principal): Extension<Principal>,
    body: Result<Json<Project>, JsonRejection>,
) -> ApiResult<(StatusCode, Json<Project>)> {
    let Json(project) = body?;
    state
        .store
        .create_project_as(&project, principal.username())
        .await?;
    Ok((StatusCode::CREATED, Json(project)))
}

#[utoipa::path(get, path = "/api/v1/projects/{project}", params(("project" = String, Path)), responses((status = 200, body = Project)))]
async fn project(
    State(state): State<App>,
    Path(project): Path<String>,
) -> ApiResult<Json<Project>> {
    Ok(Json(state.store.project(&project).await?))
}

#[utoipa::path(put, path = "/api/v1/projects/{project}", params(("project" = String, Path)), request_body = Project, responses((status = 200, body = Project)))]
async fn update_project(
    Extension(store): Extension<Store>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
    body: Result<Json<Project>, JsonRejection>,
) -> ApiResult<Json<Project>> {
    let Json(project) = body?;
    if id != project.id {
        return Err(ValidationError::Invalid("body and path project IDs must match".into()).into());
    }
    store
        .update_project_as(&project, principal.username())
        .await?;
    Ok(Json(project))
}

#[derive(Deserialize, utoipa::IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
struct DeleteProjectQuery {
    confirm: String,
}

#[derive(Clone)]
struct DeletedProject;

#[utoipa::path(delete, path = "/api/v1/projects/{project}",
    params(("project" = String, Path), DeleteProjectQuery),
    responses((status = 204, description = "Project deleted permanently"),
        (status = 400, body = ErrorBody), (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody), (status = 404, body = ErrorBody)))]
async fn delete_project(
    Extension(store): Extension<Store>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
    query: Result<Query<DeleteProjectQuery>, QueryRejection>,
) -> ApiResult<Response> {
    let Query(query) = query?;
    store
        .delete_project_as(&id, &query.confirm, principal.username())
        .await?;
    let mut response = StatusCode::NO_CONTENT.into_response();
    response.extensions_mut().insert(DeletedProject);
    Ok(response)
}

#[utoipa::path(get, path = "/api/v1/projects/{project}/datasets", params(("project" = String, Path)), responses((status = 200, body = [Manifest])))]
async fn datasets(
    State(state): State<App>,
    Path(project): Path<String>,
) -> ApiResult<Json<Vec<Manifest>>> {
    Ok(Json(state.store.datasets(&project).await?))
}

async fn parse_import(
    state: &App,
    request: Request,
    permit: OwnedSemaphorePermit,
    preview_only: bool,
) -> ApiResult<(PreparedImport, OwnedSemaphorePermit)> {
    let declared = import_content_type(request.headers())?;
    let limits = state.limits;
    let file = tokio::time::timeout(UPLOAD_TIMEOUT, async {
        let mut upload = request.into_body().into_data_stream();
        let mut file = tokio::fs::File::from_std(tempfile::tempfile().map_err(StoreError::from)?);
        let mut bytes = 0_usize;
        while let Some(chunk) = upload.next().await {
            let chunk = chunk.map_err(|_| {
                ApiError::request(
                    StatusCode::BAD_REQUEST,
                    "Could not read the dataset upload.".into(),
                )
            })?;
            if chunk.len() > limits.bytes - bytes {
                return Err(ValidationError::Limit("import size").into());
            }
            bytes += chunk.len();
            file.write_all(&chunk).await.map_err(StoreError::from)?;
        }
        file.rewind().await.map_err(StoreError::from)?;
        Ok::<_, ApiError>(file.into_std().await)
    })
    .await
    .map_err(|_| {
        ApiError::new(
            StatusCode::REQUEST_TIMEOUT,
            "upload_timeout",
            "The upload did not finish within the time limit.",
        )
    })??;
    let cancellation = ImportCancellation::default();
    let flag = cancellation.0.clone();
    parse_with_permit(permit, move || {
        PreparedImport::read(file, limits, preview_only, Some(declared), flag)
    })
    .await
}

#[utoipa::path(
    post,
    path = "/api/v1/projects/{project}/imports/preview",
    params(("project" = String, Path)),
    request_body(
        description = "A supported JSON export, native CSV, native snapshot ZIP, or Entra inventory ZIP bundle.",
        content(("application/json"), (String = "text/csv"), ([u8] = "application/zip")),
    ),
    responses((status = 200, body = Preview), (status = 408, body = ErrorBody), (status = 413, body = ErrorBody), (status = 415, body = ErrorBody), (status = 503, body = ErrorBody))
)]
async fn preview_import(
    State(state): State<App>,
    Path(project): Path<String>,
    request: Request,
) -> ApiResult<Json<Preview>> {
    let permit = state.admit()?;
    state.store.project(&project).await?;
    let (import, _permit) = parse_import(&state, request, permit, true).await?;
    Ok(Json(import.preview()))
}

#[utoipa::path(
    post,
    path = "/api/v1/projects/{project}/imports",
    params(("project" = String, Path)),
    request_body(
        description = "A supported JSON export, native CSV, native snapshot ZIP, or Entra inventory ZIP bundle.",
        content(("application/json"), (String = "text/csv"), ([u8] = "application/zip")),
    ),
    responses((status = 201, body = Preview), (status = 408, body = ErrorBody), (status = 413, body = ErrorBody), (status = 415, body = ErrorBody), (status = 503, body = ErrorBody))
)]
async fn import(
    State(state): State<App>,
    Extension(store): Extension<Store>,
    Extension(principal): Extension<Principal>,
    Path(project): Path<String>,
    request: Request,
) -> ApiResult<(StatusCode, Json<Preview>)> {
    let permit = state.admit()?;
    let (import, _permit) = parse_import(&state, request, permit, false).await?;
    let preview = store
        .commit_import(&project, import, principal.username())
        .await?;
    Ok((StatusCode::CREATED, Json(preview)))
}

#[utoipa::path(get, path = "/api/v1/projects/{project}/datasets/{dataset}", params(("project" = String, Path), ("dataset" = String, Path)), responses((status = 200, body = Manifest)))]
async fn manifest(
    State(state): State<App>,
    Path((project, dataset)): Path<(String, String)>,
) -> ApiResult<Json<Manifest>> {
    Ok(Json(state.store.manifest(&project, &dataset).await?))
}

#[utoipa::path(get, path = "/api/v1/projects/{project}/datasets/{dataset}/export", params(("project" = String, Path), ("dataset" = String, Path)), responses((status = 200, body = Snapshot)))]
async fn export(
    State(state): State<App>,
    Path((project, dataset)): Path<(String, String)>,
) -> ApiResult<Json<Snapshot>> {
    let _permit = state.admit()?;
    Ok(Json(
        state
            .store
            .snapshot(&project, &dataset, state.limits)
            .await?,
    ))
}

#[utoipa::path(get, path = "/api/v1/projects/{project}/datasets/{dataset}/entities", params(("project" = String, Path), ("dataset" = String, Path), PageQuery), responses((status = 200, body = EntityPage)))]
async fn entities(
    State(state): State<App>,
    Path((project, dataset)): Path<(String, String)>,
    query: Result<Query<PageQuery>, QueryRejection>,
) -> ApiResult<Json<EntityPage>> {
    let Query(query) = query?;
    Ok(Json(
        state.store.entities(&project, &dataset, &query).await?,
    ))
}

#[utoipa::path(get, path = "/api/v1/projects/{project}/datasets/{dataset}/entities/{entity}/neighborhood", params(("project" = String, Path), ("dataset" = String, Path), ("entity" = String, Path), PageQuery), responses((status = 200, body = Neighborhood)))]
async fn neighborhood(
    State(state): State<App>,
    Path((project, dataset, entity)): Path<(String, String, String)>,
    query: Result<Query<PageQuery>, QueryRejection>,
) -> ApiResult<Json<Neighborhood>> {
    let Query(query) = query?;
    Ok(Json(
        state
            .store
            .neighborhood(&project, &dataset, &entity, &query)
            .await?,
    ))
}

#[utoipa::path(get, path = "/api/v1/projects/{project}/datasets/{dataset}/analysis", params(("project" = String, Path), ("dataset" = String, Path)), responses((status = 200, body = Option<Run>)))]
async fn latest_run(
    State(state): State<App>,
    Path((project, dataset)): Path<(String, String)>,
) -> ApiResult<Json<Option<Run>>> {
    let _permit = state.admit()?;
    state.store.manifest(&project, &dataset).await?;
    Ok(Json(state.store.latest_run(&project, &dataset).await?))
}

#[utoipa::path(post, path = "/api/v1/projects/{project}/datasets/{dataset}/analysis", params(("project" = String, Path), ("dataset" = String, Path)), request_body = Policy, responses((status = 201, body = Run)))]
async fn run_analysis(
    State(state): State<App>,
    Extension(store): Extension<Store>,
    Extension(principal): Extension<Principal>,
    Path((project, dataset)): Path<(String, String)>,
    body: Result<Json<Policy>, JsonRejection>,
) -> ApiResult<(StatusCode, Json<Run>)> {
    let Json(policy) = body?;
    let permit = state.admit()?;
    let snapshot = store.snapshot(&project, &dataset, state.limits).await?;
    let assessment = compute(move || {
        let _permit = permit;
        analysis::assess(&snapshot, &policy)
    })
    .await?;
    let run = store
        .record_run_as(&project, &dataset, assessment, principal.username())
        .await?;
    Ok((StatusCode::CREATED, Json(run)))
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct PathRequest {
    from: String,
    to: String,
    #[serde(default)]
    options: SearchOptions,
}

#[utoipa::path(post, path = "/api/v1/projects/{project}/datasets/{dataset}/paths", params(("project" = String, Path), ("dataset" = String, Path)), request_body = PathRequest, responses((status = 200, body = SearchResult)))]
async fn paths(
    State(state): State<App>,
    Path((project, dataset)): Path<(String, String)>,
    body: Result<Json<PathRequest>, JsonRejection>,
) -> ApiResult<Json<SearchResult>> {
    let Json(request) = body?;
    let permit = state.admit()?;
    let snapshot = state
        .store
        .snapshot(&project, &dataset, state.limits)
        .await?;
    let result = compute(move || {
        let _permit = permit;
        Graph::new(&snapshot).paths(&request.from, &request.to, &request.options)
    })
    .await?;
    Ok(Json(result))
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct ComparisonRequest {
    baseline: String,
    current: String,
    #[serde(default)]
    policy: Policy,
}

#[utoipa::path(post, path = "/api/v1/projects/{project}/compare", params(("project" = String, Path)), request_body = ComparisonRequest, responses((status = 200, body = Comparison)))]
async fn compare(
    State(state): State<App>,
    Path(project): Path<String>,
    body: Result<Json<ComparisonRequest>, JsonRejection>,
) -> ApiResult<Json<Comparison>> {
    let Json(request) = body?;
    let permit = state.admit()?;
    let baseline = state
        .store
        .snapshot(&project, &request.baseline, state.limits)
        .await?;
    let current = state
        .store
        .snapshot(&project, &request.current, state.limits)
        .await?;
    let result = compute(move || {
        let _permit = permit;
        Comparison::new(&baseline, &current, &request.policy)
    })
    .await?;
    Ok(Json(result))
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct SimulationRequest {
    relationships: Vec<String>,
    #[serde(default)]
    policy: Policy,
}

#[utoipa::path(post, path = "/api/v1/projects/{project}/datasets/{dataset}/simulate", params(("project" = String, Path), ("dataset" = String, Path)), request_body = SimulationRequest, responses((status = 200, body = Comparison)))]
async fn simulate(
    State(state): State<App>,
    Path((project, dataset)): Path<(String, String)>,
    body: Result<Json<SimulationRequest>, JsonRejection>,
) -> ApiResult<Json<Comparison>> {
    let Json(request) = body?;
    let permit = state.admit()?;
    let snapshot = state
        .store
        .snapshot(&project, &dataset, state.limits)
        .await?;
    let result = compute(move || {
        let _permit = permit;
        simulate_removal(&snapshot, &request.relationships, &request.policy)
    })
    .await?;
    Ok(Json(result))
}

#[utoipa::path(get, path = "/api/v1/projects/{project}/datasets/{dataset}/findings/{finding}/reviews", params(("project" = String, Path), ("dataset" = String, Path), ("finding" = String, Path)), responses((status = 200, body = [ReviewEvent])))]
async fn reviews(
    State(state): State<App>,
    Path((project, dataset, finding)): Path<(String, String, String)>,
) -> ApiResult<Json<Vec<ReviewEvent>>> {
    Ok(Json(
        state.store.reviews(&project, &dataset, &finding).await?,
    ))
}

#[derive(Serialize, ToSchema)]
struct Sequence {
    sequence: i64,
}

#[utoipa::path(post, path = "/api/v1/projects/{project}/datasets/{dataset}/findings/{finding}/reviews", params(("project" = String, Path), ("dataset" = String, Path), ("finding" = String, Path)), request_body = Review, responses((status = 201, body = Sequence)))]
async fn save_review(
    Extension(store): Extension<Store>,
    Extension(principal): Extension<Principal>,
    Path((project, dataset, finding)): Path<(String, String, String)>,
    body: Result<Json<Review>, JsonRejection>,
) -> ApiResult<(StatusCode, Json<Sequence>)> {
    let Json(review) = body?;
    let sequence = store
        .save_review_as(&project, &dataset, &finding, &review, principal.username())
        .await?;
    Ok((StatusCode::CREATED, Json(Sequence { sequence })))
}

#[utoipa::path(get, path = "/api/v1/projects/{project}/datasets/{dataset}/report-data", params(("project" = String, Path), ("dataset" = String, Path)), responses((status = 200, body = ReportData)))]
async fn report_data(
    State(state): State<App>,
    Path((project, dataset)): Path<(String, String)>,
) -> ApiResult<Json<ReportData>> {
    let _permit = state.admit()?;
    Ok(Json(
        ReportData::load(&state.store, &project, &dataset).await?,
    ))
}

#[derive(OpenApi)]
#[openapi(
    info(title = "ADPath Local API", description = "Offline assessment of imported identity evidence"),
    paths(openapi, rules, projects, create_project, project, update_project, delete_project, access::project_capabilities, datasets, preview_import, import, manifest, export,
          entities, neighborhood, latest_run, run_analysis, paths, compare, simulate, reviews, save_review, report_data),
    components(schemas(ErrorBody)),
    modifiers(&LocalSecurity),
    security(("local_bearer" = []))
)]
struct ApiDocument;

struct LocalSecurity;
impl utoipa::Modify for LocalSecurity {
    fn modify(&self, api: &mut utoipa::openapi::OpenApi) {
        if let Some(components) = api.components.as_mut() {
            components.add_security_scheme(
                "local_bearer",
                SecurityScheme::Http(HttpBuilder::new().scheme(HttpAuthScheme::Bearer).build()),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Cursor, Write};
    use std::task::Poll;

    use super::*;
    use axum::body::{Body, to_bytes};
    use futures_util::stream;
    use tower::ServiceExt;
    use zip::{ZipWriter, write::SimpleFileOptions};

    #[tokio::test]
    async fn import_admits_a_worker_before_buffering_and_releases_it_after_rejection() {
        let workspace = tempfile::tempdir().unwrap();
        let state = App {
            store: Store::open(&workspace.path().join("workspace.sqlite"))
                .await
                .unwrap(),
            limits: Limits {
                bytes: 4,
                ..Limits::default()
            },
            authority: "127.0.0.1:7878".into(),
            origin: "http://127.0.0.1:7878".into(),
            access: AccessMode::Operator("test".into()),
            workers: Arc::new(Semaphore::new(1)),
            oidc: None,
            renderer: Renderer::default(),
        };
        let router = Router::new()
            .route("/projects/{project}/imports", axum::routing::post(import))
            .route(
                "/projects/{project}/imports/preview",
                axum::routing::post(preview_import),
            )
            .layer(DefaultBodyLimit::max(state.limits.bytes))
            .layer(Extension(Principal::Operator))
            .layer(Extension(state.store.clone()))
            .with_state(state.clone());
        let upload = |content_type, body| {
            Request::post("/projects/nexuscorp/imports")
                .header(header::CONTENT_TYPE, content_type)
                .body(Body::from(body))
                .unwrap()
        };
        let occupied = state.admit().unwrap();
        for path in [
            "/projects/nexuscorp/imports",
            "/projects/nexuscorp/imports/preview",
        ] {
            let unread = stream::poll_fn(|_| -> Poll<Option<Result<Bytes, std::io::Error>>> {
                panic!("an upload rejected at admission must leave the body unread")
            });
            let request = Request::post(path)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from_stream(unread))
                .unwrap();
            let response = router.clone().oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        }
        drop(occupied);

        let response = router
            .clone()
            .oneshot(upload("text/plain", "012345"))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
        let response = router
            .clone()
            .oneshot(upload("application/json", "012345"))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
        let response = router
            .oneshot(upload("application/json", "{}"))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(state.workers.available_permits(), 1);
    }

    #[tokio::test]
    async fn cancelling_an_upload_does_not_release_capacity_while_it_is_parsing() {
        let workers = Arc::new(Semaphore::new(1));
        let permit = workers.clone().try_acquire_owned().unwrap();
        let (started, observed) = tokio::sync::oneshot::channel();
        let (release, blocked) = std::sync::mpsc::channel();
        let task = tokio::spawn(parse_with_permit(permit, move || {
            started.send(()).unwrap();
            blocked.recv().unwrap();
            Err::<(), _>(ValidationError::Invalid("synthetic parse result".into()))
        }));
        tokio::time::timeout(Duration::from_secs(5), observed)
            .await
            .unwrap()
            .unwrap();
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert_eq!(workers.available_permits(), 0);
        release.send(()).unwrap();
        assert!(
            tokio::time::timeout(Duration::from_secs(5), workers.acquire())
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn authenticated_uploads_use_the_declared_dataset_format() {
        let workspace = tempfile::tempdir().unwrap();
        let store = Store::open(&workspace.path().join("workspace.sqlite"))
            .await
            .unwrap();
        let project = Project {
            id: "nexuscorp".into(),
            title: "Fictional assessment".into(),
            organization: "NexusCorp".into(),
            scope: "Synthetic inputs".into(),
            archived: false,
        };
        store.create_project(&project).await.unwrap();
        let api = router(
            store.clone(),
            Limits::default(),
            7878,
            "test-token".into(),
            1,
        );
        let native = br#"{
            "schema_version": 1, "id": "native", "name": "Inventory",
            "captured_at": "2025-01-01T00:00:00Z", "source": "Synthetic input",
            "entities": [], "relationships": []
        }"#;
        let csv = concat!(
            "record,id,name,captured_at,source,kind,environment,authority,from,to,status,evidence,criticality,privileged,guest,enabled,last_activity_at\n",
            "snapshot,csv,Inventory,2025-01-01T00:00:00Z,Synthetic input,,,,,,,,,,,,\n",
        );
        let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
        zip.start_file("snapshot.json", SimpleFileOptions::default())
            .unwrap();
        zip.write_all(native).unwrap();
        let zip = zip.finish().unwrap().into_inner();
        let upload = |path, content_type, body: &[u8]| {
            Request::post(path)
                .header(header::HOST, "127.0.0.1:7878")
                .header(header::AUTHORIZATION, "Bearer test-token")
                .header(header::CONTENT_TYPE, content_type)
                .body(Body::from(body.to_vec()))
                .unwrap()
        };
        let preview = "/api/v1/projects/nexuscorp/imports/preview";
        for (content_type, body, format) in [
            ("application/json", native.as_slice(), "adpath_json_v1"),
            ("Text/CSV; charset=UTF-8", csv.as_bytes(), "adpath_csv_v1"),
            ("application/zip", zip.as_slice(), "adpath_zip_v1"),
        ] {
            let response = api
                .clone()
                .oneshot(upload(preview, content_type, body))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK, "{content_type}");
            let payload = to_bytes(response.into_body(), 2048).await.unwrap();
            let result: serde_json::Value = serde_json::from_slice(&payload).unwrap();
            assert_eq!(result["format"], format);
            assert_eq!(result["input_bytes"], body.len());
        }
        let response = api
            .clone()
            .oneshot(upload(preview, "application/json", &zip))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
        assert!(store.datasets(&project.id).await.unwrap().is_empty());
        let response = api
            .oneshot(upload(
                "/api/v1/projects/nexuscorp/imports",
                "text/csv",
                csv.as_bytes(),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        assert_eq!(
            store
                .manifest(&project.id, "csv")
                .await
                .unwrap()
                .source_format,
            "adpath_csv_v1"
        );
    }
}
