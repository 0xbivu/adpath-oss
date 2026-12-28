use std::convert::Infallible;

use axum::body::Body;

use super::*;
use crate::{project_bundle::ProjectBundle, store::RestoreReceipt};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Destination {
    destination: Option<String>,
}

pub(super) fn project_routes() -> Router<App> {
    Router::new().route("/bundle", get(export_bundle))
}

pub(super) fn admin_routes() -> Router<App> {
    Router::new().route(
        "/project-bundles/restore",
        post(restore).layer(from_fn(access::admin_only)),
    )
}

#[utoipa::path(get, path = "/api/v1/projects/{project}/bundle",
    params(("project" = String, Path)),
    responses(
        (status = 200, description = "Portable project bundle JSON attachment", content_type = "application/json"),
        (status = 401, body = ErrorBody), (status = 404, body = ErrorBody),
        (status = 413, body = ErrorBody), (status = 503, body = ErrorBody)
    ))]
async fn export_bundle(
    State(state): State<App>,
    Path(project): Path<String>,
) -> ApiResult<Response> {
    let permit = state.admit()?;
    let limits = state.limits;
    let bundle = state.store.export_project_bundle(&project, limits).await?;
    let (bytes, permit) = parse_with_permit(permit, move || bundle.encode(limits)).await?;
    let length = HeaderValue::from(bytes.len());
    let stream = futures_util::stream::try_unfold(
        (Bytes::from(bytes), permit),
        |(mut bytes, permit)| async move {
            if bytes.is_empty() {
                return Ok::<_, Infallible>(None);
            }
            let chunk = bytes.split_to(bytes.len().min(32 * 1024));
            Ok(Some((chunk, (bytes, permit))))
        },
    );
    Ok((
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            ),
            (
                header::CONTENT_DISPOSITION,
                HeaderValue::from_static("attachment; filename=\"adpath-project.json\""),
            ),
            (header::CONTENT_LENGTH, length),
        ],
        Body::from_stream(stream),
    )
        .into_response())
}

#[utoipa::path(post, path = "/api/v1/project-bundles/restore",
    params(("destination" = Option<String>, Query, description = "Unused project ID. Defaults to the ID in the bundle.")),
    request_body(description = "ADPath project bundle v1", content(("application/json"))),
    responses(
        (status = 201, body = RestoreReceipt), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 408, body = ErrorBody), (status = 409, body = ErrorBody),
        (status = 413, body = ErrorBody), (status = 415, body = ErrorBody), (status = 503, body = ErrorBody)
    ))]
async fn restore(
    State(state): State<App>,
    Extension(principal): Extension<Principal>,
    query: Result<Query<Destination>, QueryRejection>,
    request: Request,
) -> ApiResult<(StatusCode, Json<RestoreReceipt>)> {
    let Query(query) = query?;
    if !matches!(
        import_content_type(request.headers()),
        Ok(ImportMedia::Json)
    ) {
        return Err(ApiError::request(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "Send project bundles as application/json.".into(),
        ));
    }
    let permit = state.admit()?;
    let bytes = tokio::time::timeout(UPLOAD_TIMEOUT, Bytes::from_request(request, &state))
        .await
        .map_err(|_| {
            ApiError::new(
                StatusCode::REQUEST_TIMEOUT,
                "upload_timeout",
                "The upload did not finish within the time limit.",
            )
        })?
        .map_err(|error| ApiError::request(error.status(), error.body_text()))?;
    let limits = state.limits;
    let (bundle, _permit) =
        parse_with_permit(permit, move || ProjectBundle::decode(&bytes, limits)).await?;
    let receipt = state
        .store
        .restore_bundle_as(bundle, query.destination.as_deref(), principal.username())
        .await?;
    Ok((StatusCode::CREATED, Json(receipt)))
}

#[derive(OpenApi)]
#[openapi(paths(export_bundle, restore))]
pub(super) struct BundlesDocument;
