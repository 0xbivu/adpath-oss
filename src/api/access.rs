use std::collections::BTreeMap;

use axum::Extension;
use zeroize::Zeroizing;

use super::*;
use crate::store::{
    AccountPrincipal, AuditEvent, AuditHistoryQuery, AuditPage, IssuedCredential, LoginOutcome,
    ProjectRole, ProjectTokenScope,
};

#[derive(Clone)]
pub(super) enum AccessMode {
    Operator(Arc<str>),
    Accounts(Arc<Semaphore>),
}

#[derive(Clone)]
pub(super) enum Principal {
    Operator,
    Account(AccountPrincipal),
}

impl Principal {
    pub(super) fn username(&self) -> Option<&str> {
        match self {
            Self::Operator => None,
            Self::Account(account) => Some(&account.username),
        }
    }

    fn administrator(&self) -> bool {
        match self {
            Self::Operator => true,
            Self::Account(account) => account.administrator,
        }
    }
}

#[derive(Clone, Copy, Serialize, ToSchema)]
pub(super) struct ProjectAccess {
    assess: bool,
    review: bool,
    administer: bool,
}

pub(super) async fn authorize(
    State(state): State<App>,
    mut request: Request,
    next: Next,
) -> Response {
    let reject = || {
        match &state.access {
            AccessMode::Operator(_) => ApiError::new(
                StatusCode::UNAUTHORIZED,
                "authentication_required",
                "A valid local access token is required.",
            ),
            AccessMode::Accounts(_) => authentication_required(),
        }
        .into_response()
    };
    let mut headers = request.headers().get_all(header::AUTHORIZATION).iter();
    let supplied = headers
        .next()
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "));
    let Some(secret) = supplied.filter(|_| headers.next().is_none()) else {
        return reject();
    };
    let principal = match &state.access {
        AccessMode::Operator(token) if bool::from(secret.as_bytes().ct_eq(token.as_bytes())) => {
            match state.store.accounts_configured().await {
                Ok(false) => Principal::Operator,
                Ok(true) => return authentication_required().into_response(),
                Err(error) => return ApiError::from(error).into_response(),
            }
        }
        AccessMode::Operator(_) => return reject(),
        AccessMode::Accounts(_) => match state.store.authenticate(secret).await {
            Ok(Some(account)) => Principal::Account(account),
            Ok(None) => return reject(),
            Err(error) => return ApiError::from(error).into_response(),
        },
    };
    request.extensions_mut().insert(principal);
    next.run(request).await
}

pub(super) fn authentication_required() -> ApiError {
    ApiError::new(
        StatusCode::UNAUTHORIZED,
        "authentication_required",
        "A valid access credential is required.",
    )
}

fn insufficient_role() -> ApiError {
    ApiError::new(
        StatusCode::FORBIDDEN,
        "permission_denied",
        "Your role does not permit this operation.",
    )
}

pub(super) async fn admin_only(
    Extension(principal): Extension<Principal>,
    request: Request,
    next: Next,
) -> ApiResult<Response> {
    if !principal.administrator() {
        return Err(insufficient_role());
    }
    Ok(next.run(request).await)
}

pub(super) async fn authorize_project(
    State(state): State<App>,
    Extension(principal): Extension<Principal>,
    Path(params): Path<BTreeMap<String, String>>,
    mut request: Request,
    next: Next,
) -> ApiResult<Response> {
    let project = params.get("project").ok_or_else(ApiError::internal)?;
    let not_found = || ApiError::from(StoreError::Missing("project"));
    if crate::model::validate_id(project).is_err()
        || matches!(&principal, Principal::Account(account) if account.project.as_ref().is_some_and(|allowed| allowed != project))
    {
        return Err(not_found());
    }
    let store = state.store.pin_project(project).await?;
    let access = if principal.administrator() {
        ProjectAccess {
            assess: true,
            review: true,
            administer: true,
        }
    } else {
        let Principal::Account(account) = principal else {
            return Err(ApiError::internal());
        };
        let role = store
            .membership_role(&account, project)
            .await?
            .ok_or_else(not_found)?;
        let scope = account
            .operation_scope
            .unwrap_or(ProjectTokenScope::Membership);
        ProjectAccess {
            assess: matches!(role, ProjectRole::Analyst)
                && matches!(
                    scope,
                    ProjectTokenScope::Assessment | ProjectTokenScope::Membership
                ),
            review: matches!(role, ProjectRole::Analyst | ProjectRole::Reviewer)
                && matches!(
                    scope,
                    ProjectTokenScope::Review | ProjectTokenScope::Membership
                ),
            administer: false,
        }
    };
    request.extensions_mut().insert(access);
    request.extensions_mut().insert(store.clone());
    let response = next.run(request).await;
    if response.extensions().get::<DeletedProject>().is_none() {
        store.check_project_instance().await?;
    }
    Ok(response)
}

#[utoipa::path(get, path = "/api/v1/projects/{project}/capabilities",
    params(("project" = String, Path)), responses(
        (status = 200, body = ProjectAccess), (status = 401, body = ErrorBody), (status = 404, body = ErrorBody)
    ))]
pub(super) async fn project_capabilities(
    Extension(access): Extension<ProjectAccess>,
) -> Json<ProjectAccess> {
    Json(access)
}

pub(super) async fn require_assessment_access(request: Request, next: Next) -> ApiResult<Response> {
    if !request
        .extensions()
        .get::<ProjectAccess>()
        .is_some_and(|access| access.assess)
    {
        return Err(insufficient_role());
    }
    Ok(next.run(request).await)
}

pub(super) async fn require_review_access(request: Request, next: Next) -> ApiResult<Response> {
    if !request
        .extensions()
        .get::<ProjectAccess>()
        .is_some_and(|access| access.review)
    {
        return Err(insufficient_role());
    }
    Ok(next.run(request).await)
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct LoginRequest {
    username: String,
    #[schema(write_only)]
    password: String,
}

#[utoipa::path(post, path = "/api/v1/auth/login", security(()), request_body = LoginRequest,
    responses((status = 201, body = IssuedCredential), (status = 401, body = ErrorBody), (status = 429, body = ErrorBody)))]
async fn login(
    State(state): State<App>,
    request: Request,
) -> ApiResult<(StatusCode, Json<IssuedCredential>)> {
    let AccessMode::Accounts(workers) = &state.access else {
        return Err(api_not_found().await);
    };
    let busy = || {
        ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "login_rate_limited",
            "Retry login shortly.",
        )
    };
    let permit = workers.clone().try_acquire_owned().map_err(|_| busy())?;
    let Json(input) = tokio::time::timeout(
        Duration::from_secs(10),
        Json::<LoginRequest>::from_request(request, &state),
    )
    .await
    .map_err(|_| {
        ApiError::new(
            StatusCode::REQUEST_TIMEOUT,
            "login_timeout",
            "The login request did not finish within the time limit.",
        )
    })?
    .map_err(|error| {
        ApiError::request(
            error.status(),
            "A JSON username and password are required.".into(),
        )
    })?;
    match state
        .store
        .login(&input.username, Zeroizing::new(input.password), permit)
        .await?
    {
        LoginOutcome::Issued(token) => Ok((StatusCode::CREATED, Json(token))),
        LoginOutcome::Denied => Err(authentication_required()),
        LoginOutcome::Throttled => Err(busy()),
    }
}

#[utoipa::path(get, path = "/api/v1/auth/me", responses((status = 200, body = AccountPrincipal)))]
async fn me(Extension(principal): Extension<Principal>) -> ApiResult<Json<AccountPrincipal>> {
    match principal {
        Principal::Account(account) => Ok(Json(account)),
        Principal::Operator => Err(authentication_required()),
    }
}

#[utoipa::path(delete, path = "/api/v1/auth/session", responses((status = 204)))]
async fn logout(
    State(state): State<App>,
    Extension(principal): Extension<Principal>,
) -> ApiResult<StatusCode> {
    let Principal::Account(account) = principal else {
        return Err(authentication_required());
    };
    state
        .store
        .revoke_access_token(&account.credential, Some(&account))
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) fn session_routes() -> Router<App> {
    Router::new()
        .route("/auth/me", get(me))
        .route("/auth/session", axum::routing::delete(logout))
        .route("/auth/audit", get(audit_log).layer(from_fn(admin_only)))
        .route(
            "/auth/audit/history",
            get(audit_history).layer(from_fn(admin_only)),
        )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AuditQuery {
    limit: Option<u32>,
}

#[utoipa::path(get, path = "/api/v1/auth/audit",
    params(("limit" = Option<u32>, Query)), responses((status = 200, body = [AuditEvent])))]
async fn audit_log(
    State(state): State<App>,
    query: Result<Query<AuditQuery>, QueryRejection>,
) -> ApiResult<Json<Vec<AuditEvent>>> {
    let Query(query) = query?;
    let limit = query.limit.unwrap_or(50);
    if !(1..=200).contains(&limit) {
        return Err(ValidationError::Invalid("audit limit must be 1–200".into()).into());
    }
    Ok(Json(state.store.access_audit(limit).await?))
}

#[utoipa::path(get, path = "/api/v1/auth/audit/history",
    params(AuditHistoryQuery), responses((status = 200, body = AuditPage),
        (status = 400, body = ErrorBody), (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody)))]
async fn audit_history(
    State(state): State<App>,
    query: Result<Query<AuditHistoryQuery>, QueryRejection>,
) -> ApiResult<Json<AuditPage>> {
    let Query(query) = query?;
    Ok(Json(state.store.audit_history(&query).await?))
}

pub(super) fn login_route() -> Router<App> {
    Router::new().route(
        "/auth/login",
        axum::routing::post(login).layer(DefaultBodyLimit::max(4096)),
    )
}

#[derive(OpenApi)]
#[openapi(
    paths(login, me, logout, audit_log, audit_history),
    components(schemas(LoginRequest, IssuedCredential, AccountPrincipal))
)]
pub(super) struct AccountDocument;

#[cfg(test)]
mod tests;
