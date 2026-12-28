use serde::de::DeserializeOwned;
use zeroize::Zeroizing;

use super::*;
use crate::store::{
    AccountPage, AccountPageQuery, AccountSummary, ProjectMember, ProjectRole, ProjectToken,
};

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct CreateAccount {
    username: String,
    #[schema(write_only)]
    password: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct Password {
    #[schema(write_only)]
    password: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct Active {
    active: bool,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct Membership {
    role: ProjectRole,
}

pub(super) fn routes() -> Router<App> {
    Router::new()
        .route("/auth/users", get(users).post(create))
        .route("/auth/users/{username}", axum::routing::patch(set_active))
        .route("/auth/users/{username}/password", put(reset))
        .layer(DefaultBodyLimit::max(16 * 1024))
        .route_layer(from_fn(access::admin_only))
}

pub(super) fn project_routes() -> Router<App> {
    Router::new()
        .route("/members", get(members))
        .route("/members/{username}", put(grant).delete(remove))
        .route("/tokens", get(tokens))
        .route("/tokens/{id}", axum::routing::delete(revoke_token))
        .layer(DefaultBodyLimit::max(4096))
        .route_layer(from_fn(access::admin_only))
}

#[utoipa::path(get, path = "/api/v1/auth/users", params(AccountPageQuery), responses(
    (status = 200, body = AccountPage<AccountSummary>), (status = 400, body = ErrorBody),
    (status = 401, body = ErrorBody), (status = 403, body = ErrorBody)
))]
async fn users(
    State(state): State<App>,
    page: Result<Query<AccountPageQuery>, QueryRejection>,
) -> ApiResult<Json<AccountPage<AccountSummary>>> {
    let Query(page) = page?;
    Ok(Json(state.store.list_accounts(&page).await?))
}

#[utoipa::path(post, path = "/api/v1/auth/users", request_body = CreateAccount, responses(
    (status = 201, body = AccountSummary), (status = 400, body = ErrorBody),
    (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
    (status = 409, body = ErrorBody), (status = 429, body = ErrorBody)
))]
async fn create(
    State(state): State<App>,
    Extension(principal): Extension<Principal>,
    request: Request,
) -> ApiResult<(StatusCode, Json<AccountSummary>)> {
    let input: CreateAccount = read_input(&state, request).await?;
    let password = Zeroizing::new(input.password);
    let permit = password_permit(&state)?;
    state
        .store
        .create_account_as(
            &input.username,
            password,
            false,
            principal.username(),
            Some(permit),
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(AccountSummary {
            username: input.username,
            administrator: false,
            active: true,
        }),
    ))
}

#[utoipa::path(patch, path = "/api/v1/auth/users/{username}", params(("username" = String, Path)), request_body = Active, responses(
    (status = 204), (status = 400, body = ErrorBody), (status = 401, body = ErrorBody),
    (status = 403, body = ErrorBody), (status = 404, body = ErrorBody)
))]
async fn set_active(
    State(state): State<App>,
    Extension(principal): Extension<Principal>,
    Path(username): Path<String>,
    request: Request,
) -> ApiResult<StatusCode> {
    let input: Active = read_input(&state, request).await?;
    state
        .store
        .set_account_active_as(&username, input.active, principal.username())
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(put, path = "/api/v1/auth/users/{username}/password", params(("username" = String, Path)), request_body = Password, responses(
    (status = 204), (status = 400, body = ErrorBody), (status = 401, body = ErrorBody),
    (status = 403, body = ErrorBody), (status = 404, body = ErrorBody), (status = 429, body = ErrorBody)
))]
async fn reset(
    State(state): State<App>,
    Extension(principal): Extension<Principal>,
    Path(username): Path<String>,
    request: Request,
) -> ApiResult<StatusCode> {
    let input: Password = read_input(&state, request).await?;
    let password = Zeroizing::new(input.password);
    let permit = password_permit(&state)?;
    state
        .store
        .reset_account_password_as(&username, password, principal.username(), Some(permit))
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(get, path = "/api/v1/projects/{project}/members", params(("project" = String, Path), AccountPageQuery), responses(
    (status = 200, body = AccountPage<ProjectMember>), (status = 400, body = ErrorBody),
    (status = 401, body = ErrorBody), (status = 403, body = ErrorBody), (status = 404, body = ErrorBody)
))]
async fn members(
    State(state): State<App>,
    Path(project): Path<String>,
    page: Result<Query<AccountPageQuery>, QueryRejection>,
) -> ApiResult<Json<AccountPage<ProjectMember>>> {
    let Query(page) = page?;
    Ok(Json(
        state.store.list_project_members(&project, &page).await?,
    ))
}

#[utoipa::path(put, path = "/api/v1/projects/{project}/members/{username}",
    params(("project" = String, Path), ("username" = String, Path)), request_body = Membership, responses(
    (status = 204), (status = 400, body = ErrorBody), (status = 401, body = ErrorBody),
    (status = 403, body = ErrorBody), (status = 404, body = ErrorBody)
))]
async fn grant(
    State(state): State<App>,
    Extension(store): Extension<Store>,
    Extension(principal): Extension<Principal>,
    Path((project, username)): Path<(String, String)>,
    request: Request,
) -> ApiResult<StatusCode> {
    let input: Membership = read_input(&state, request).await?;
    store
        .grant_project_access_as(&project, &username, input.role, principal.username())
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(delete, path = "/api/v1/projects/{project}/members/{username}",
    params(("project" = String, Path), ("username" = String, Path)), responses(
    (status = 204), (status = 400, body = ErrorBody), (status = 401, body = ErrorBody),
    (status = 403, body = ErrorBody), (status = 404, body = ErrorBody)
))]
async fn remove(
    Extension(store): Extension<Store>,
    Extension(principal): Extension<Principal>,
    Path((project, username)): Path<(String, String)>,
) -> ApiResult<StatusCode> {
    store
        .remove_project_access_as(&project, &username, principal.username())
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(get, path = "/api/v1/projects/{project}/tokens",
    params(("project" = String, Path), AccountPageQuery), responses(
    (status = 200, body = AccountPage<ProjectToken>), (status = 400, body = ErrorBody),
    (status = 401, body = ErrorBody), (status = 403, body = ErrorBody), (status = 404, body = ErrorBody)
))]
async fn tokens(
    State(state): State<App>,
    Path(project): Path<String>,
    page: Result<Query<AccountPageQuery>, QueryRejection>,
) -> ApiResult<Json<AccountPage<ProjectToken>>> {
    let Query(page) = page?;
    Ok(Json(
        state.store.list_project_tokens(&project, &page).await?,
    ))
}

#[utoipa::path(delete, path = "/api/v1/projects/{project}/tokens/{id}",
    params(("project" = String, Path), ("id" = String, Path)), responses(
    (status = 204), (status = 400, body = ErrorBody), (status = 401, body = ErrorBody),
    (status = 403, body = ErrorBody), (status = 404, body = ErrorBody)
))]
async fn revoke_token(
    Extension(store): Extension<Store>,
    Extension(principal): Extension<Principal>,
    Path((project, id)): Path<(String, String)>,
) -> ApiResult<StatusCode> {
    let actor = principal
        .username()
        .ok_or_else(access::authentication_required)?;
    store.revoke_project_token_as(&project, &id, actor).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn read_input<T: DeserializeOwned>(state: &App, request: Request) -> ApiResult<T> {
    let Json(input) = tokio::time::timeout(
        Duration::from_secs(10),
        Json::<T>::from_request(request, state),
    )
    .await
    .map_err(|_| {
        ApiError::new(
            StatusCode::REQUEST_TIMEOUT,
            "request_timeout",
            "The request body did not arrive within the time limit.",
        )
    })?
    .map_err(|error| {
        ApiError::request(
            error.status(),
            "Invalid administration JSON request.".into(),
        )
    })?;
    Ok(input)
}

fn password_permit(state: &App) -> ApiResult<OwnedSemaphorePermit> {
    let AccessMode::Accounts(workers) = &state.access else {
        return Err(access::authentication_required());
    };
    workers.clone().try_acquire_owned().map_err(|_| {
        ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "account_rate_limited",
            "Retry the password operation shortly.",
        )
    })
}

#[derive(OpenApi)]
#[openapi(paths(
    users,
    create,
    set_active,
    reset,
    members,
    grant,
    remove,
    tokens,
    revoke_token
))]
pub(super) struct AdministrationDocument;
