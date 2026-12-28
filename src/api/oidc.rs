use std::{collections::HashMap, time::Instant};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use tokio::sync::Mutex;
use zeroize::Zeroizing;

use super::*;
use crate::{oidc::Provider, store::IssuedCredential};

const FLOW_COOKIE: &str = "__Host-adpath-oidc-flow";
const TICKET_COOKIE: &str = "__Host-adpath-oidc-ticket";
const FLOW_SECONDS: u64 = 300;
const TICKET_SECONDS: u64 = 60;
const MAX_STARTS_PER_MINUTE: u32 = 30;
const MAX_PENDING: usize = 180;

pub(super) struct Login {
    provider: Provider,
    pending: Mutex<Pending>,
    admission: Semaphore,
}

struct Pending {
    flows: HashMap<String, Flow>,
    window: Instant,
    starts: u32,
}

struct Flow {
    state: Zeroizing<String>,
    nonce: Zeroizing<String>,
    verifier: Zeroizing<String>,
    expires_at: Instant,
}

impl Login {
    pub(super) fn new(provider: Provider) -> Self {
        Self {
            provider,
            pending: Mutex::new(Pending {
                flows: HashMap::new(),
                window: Instant::now(),
                starts: 0,
            }),
            admission: Semaphore::new(4),
        }
    }

    async fn take_flow(&self, cookie: &str, state: &str) -> Option<Flow> {
        self.pending
            .lock()
            .await
            .take_flow(cookie, state, Instant::now())
    }
}

impl Pending {
    fn take_flow(&mut self, cookie: &str, state: &str, now: Instant) -> Option<Flow> {
        let flow = self.flows.get(cookie)?;
        if flow.expires_at <= now {
            self.flows.remove(cookie);
            return None;
        }
        if !bool::from(flow.state.as_bytes().ct_eq(state.as_bytes())) {
            return None;
        }
        self.flows.remove(cookie)
    }
}

#[derive(Serialize, ToSchema)]
struct Configuration {
    enabled: bool,
}

#[derive(Serialize, ToSchema)]
struct Authorization {
    authorization_url: String,
}

#[utoipa::path(get, path = "/api/v1/auth/oidc/config", security(()),
    responses((status = 200, body = Configuration)))]
async fn config(State(state): State<App>) -> Json<Configuration> {
    Json(Configuration {
        enabled: state.oidc.is_some(),
    })
}

#[utoipa::path(post, path = "/api/v1/auth/oidc/start", security(()),
    request_body = serde_json::Value,
    responses((status = 200, body = Authorization), (status = 403, body = ErrorBody),
              (status = 429, body = ErrorBody)))]
async fn start(State(state): State<App>, request: Request) -> ApiResult<Response> {
    let login = state.oidc.as_ref().ok_or_else(unavailable)?;
    let _permit = login.admission.try_acquire().map_err(|_| busy())?;
    let old_cookie = cookie(request.headers(), FLOW_COOKIE);
    require_empty_request(&state, request).await?;

    let mut pending = login.pending.lock().await;
    let now = Instant::now();
    if now.duration_since(pending.window) >= Duration::from_secs(60) {
        pending.window = now;
        pending.starts = 0;
    }
    pending.flows.retain(|_, flow| flow.expires_at > now);
    if pending.starts >= MAX_STARTS_PER_MINUTE || pending.flows.len() >= MAX_PENDING {
        return Err(busy());
    }
    let id = random_value()?;
    let flow = Flow {
        state: Zeroizing::new(random_value()?),
        nonce: Zeroizing::new(random_value()?),
        verifier: Zeroizing::new(random_value()?),
        expires_at: now + Duration::from_secs(FLOW_SECONDS),
    };
    let authorization_url = login
        .provider
        .authorize(&flow.state, &flow.nonce, &flow.verifier)
        .to_string();
    if let Some(old_cookie) = old_cookie {
        pending.flows.remove(&old_cookie);
    }
    pending.flows.insert(id.clone(), flow);
    pending.starts += 1;
    let mut response = Json(Authorization { authorization_url }).into_response();
    set_cookie(&mut response, FLOW_COOKIE, &id, FLOW_SECONDS, "Lax");
    Ok(response)
}

#[derive(Deserialize)]
struct CallbackQuery {
    state: String,
    code: Option<String>,
    error: Option<String>,
    iss: Option<String>,
}

#[utoipa::path(get, path = "/auth/oidc/callback", security(()),
    responses((status = 303, description = "Redirect to the sign-in result")))]
pub(super) async fn callback(State(state): State<App>, request: Request) -> Response {
    let failed = || axum::response::Redirect::to("/?oidc=failed").into_response();
    if request.method() != Method::GET {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    let Some(login) = &state.oidc else {
        return failed();
    };
    let Ok(_permit) = login.admission.try_acquire() else {
        return failed();
    };
    if request.uri().query().is_none_or(|query| query.len() > 8192) {
        return failed();
    }
    let Ok(Query(input)) = Query::<CallbackQuery>::try_from_uri(request.uri()) else {
        return failed();
    };
    let Some(cookie) = cookie(request.headers(), FLOW_COOKIE) else {
        return failed();
    };
    let Some(flow) = login.take_flow(&cookie, &input.state).await else {
        return failed();
    };
    let ticket = complete(&state.store, &login.provider, input, &flow).await;
    let mut response = match ticket {
        Some(ticket) => {
            let mut response = axum::response::Redirect::to("/?oidc=complete").into_response();
            set_cookie(
                &mut response,
                TICKET_COOKIE,
                &ticket,
                TICKET_SECONDS,
                "Strict",
            );
            response
        }
        None => {
            let _ = state.store.record_oidc_denial().await;
            let mut response = failed();
            set_cookie(&mut response, TICKET_COOKIE, "", 0, "Strict");
            response
        }
    };
    set_cookie(&mut response, FLOW_COOKIE, "", 0, "Lax");
    response
}

async fn complete(
    store: &Store,
    provider: &Provider,
    input: CallbackQuery,
    flow: &Flow,
) -> Option<Zeroizing<String>> {
    if input.error.is_some()
        || input
            .iss
            .as_deref()
            .is_some_and(|issuer| issuer != provider.issuer())
    {
        return None;
    }
    let code = Zeroizing::new(input.code?);
    if code.is_empty() || code.len() > 4096 || code.chars().any(char::is_control) {
        return None;
    }
    let subject = provider
        .authenticate(&code, &flow.nonce, &flow.verifier)
        .await
        .ok()?;
    store
        .create_oidc_ticket(provider.issuer(), &subject)
        .await
        .ok()
        .flatten()
}

#[utoipa::path(post, path = "/api/v1/auth/oidc/session", security(()),
    request_body = serde_json::Value,
    responses((status = 201, body = IssuedCredential), (status = 401, body = ErrorBody),
              (status = 403, body = ErrorBody), (status = 429, body = ErrorBody)))]
async fn session(State(state): State<App>, request: Request) -> ApiResult<Response> {
    let login = state.oidc.as_ref().ok_or_else(unavailable)?;
    let _permit = login.admission.try_acquire().map_err(|_| busy())?;
    let ticket = cookie(request.headers(), TICKET_COOKIE).map(Zeroizing::new);
    require_empty_request(&state, request).await?;
    let mut response = match ticket {
        Some(ticket) => match state
            .store
            .redeem_oidc_ticket(login.provider.issuer(), &ticket)
            .await?
        {
            Some(credential) => (StatusCode::CREATED, Json(credential)).into_response(),
            None => access::authentication_required().into_response(),
        },
        None => access::authentication_required().into_response(),
    };
    set_cookie(&mut response, TICKET_COOKIE, "", 0, "Strict");
    Ok(response)
}

async fn require_empty_request(state: &App, request: Request) -> ApiResult<()> {
    let mut origins = request.headers().get_all(header::ORIGIN).iter();
    if origins.next().map(HeaderValue::as_bytes) != Some(state.origin.as_bytes())
        || origins.next().is_some()
    {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "invalid_origin",
            "Use the configured ADPath origin.",
        ));
    }
    let Json(input) = tokio::time::timeout(
        Duration::from_secs(5),
        Json::<serde_json::Value>::from_request(request, state),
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
        ApiError::request(error.status(), "An empty JSON object is required.".into())
    })?;
    if !input.as_object().is_some_and(serde_json::Map::is_empty) {
        return Err(ApiError::request(
            StatusCode::BAD_REQUEST,
            "An empty JSON object is required.".into(),
        ));
    }
    Ok(())
}

fn busy() -> ApiError {
    ApiError::new(
        StatusCode::TOO_MANY_REQUESTS,
        "login_rate_limited",
        "Retry login shortly.",
    )
}

fn unavailable() -> ApiError {
    ApiError::new(
        StatusCode::NOT_FOUND,
        "not_found",
        "API route was not found.",
    )
}

fn random_value() -> ApiResult<String> {
    let mut bytes = [0_u8; 32];
    getrandom::fill(&mut bytes).map_err(|_| ApiError::internal())?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

fn cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    let mut values = headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|header| header.to_str().ok())
        .flat_map(|header| header.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .filter_map(|(key, value)| (key == name).then_some(value));
    let value = values.next()?;
    if value.len() > 64 || values.next().is_some() {
        return None;
    }
    Some(value.to_owned())
}

fn set_cookie(response: &mut Response, name: &str, value: &str, lifetime: u64, same_site: &str) {
    let mut header = HeaderValue::from_str(&format!(
        "{name}={value}; Max-Age={lifetime}; Path=/; Secure; HttpOnly; SameSite={same_site}"
    ))
    .expect("server-generated sign-in cookies use ASCII");
    header.set_sensitive(true);
    response.headers_mut().append(header::SET_COOKIE, header);
}

pub(super) fn routes(enabled: bool) -> Router<App> {
    let mut router = Router::new().route("/auth/oidc/config", get(config));
    if enabled {
        router = router.merge(
            Router::new()
                .route("/auth/oidc/start", post(start))
                .route("/auth/oidc/session", post(session))
                .layer(DefaultBodyLimit::max(1024)),
        );
    }
    router
}

#[derive(OpenApi)]
#[openapi(paths(config))]
struct ConfigurationDocument;

#[derive(OpenApi)]
#[openapi(paths(start, callback, session))]
struct LoginDocument;

pub(super) fn describe(document: &mut utoipa::openapi::OpenApi, enabled: bool) {
    document.merge(ConfigurationDocument::openapi());
    if enabled {
        document.merge(LoginDocument::openapi());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_flow_requires_its_cookie_and_state_and_is_single_use() {
        let now = Instant::now();
        let mut pending = Pending {
            flows: HashMap::new(),
            window: now,
            starts: 0,
        };
        for (id, expires_at) in [("valid", now + Duration::from_secs(1)), ("expired", now)] {
            pending.flows.insert(
                id.into(),
                Flow {
                    state: Zeroizing::new("expected-state".into()),
                    nonce: Zeroizing::new("nonce".into()),
                    verifier: Zeroizing::new("verifier".into()),
                    expires_at,
                },
            );
        }
        assert!(
            pending
                .take_flow("other-cookie", "expected-state", now)
                .is_none()
        );
        assert!(pending.take_flow("valid", "other-state", now).is_none());
        assert!(
            pending
                .take_flow("expired", "expected-state", now)
                .is_none()
        );
        assert!(pending.take_flow("valid", "expected-state", now).is_some());
        assert!(pending.take_flow("valid", "expected-state", now).is_none());
    }
}
