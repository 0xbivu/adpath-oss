use std::io;

use axum::body::Body;
use tokio::io::AsyncReadExt;

use super::*;
use crate::report_render::{Format, Options, RenderError};

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct Download {
    format: Format,
    #[serde(default)]
    options: Options,
}

pub(super) fn routes() -> Router<App> {
    Router::new().route(
        "/analysis/runs/{run}/report",
        post(download).layer(DefaultBodyLimit::max(4096)),
    )
}

#[utoipa::path(post, path = "/api/v1/projects/{project}/datasets/{dataset}/analysis/runs/{run}/report",
    params(("project" = String, Path), ("dataset" = String, Path), ("run" = i64, Path)),
    request_body = Download,
    responses(
        (status = 200, description = "Formatted saved-run report", content((String = "text/html"), ([u8] = "application/pdf"))),
        (status = 400, body = ErrorBody), (status = 401, body = ErrorBody), (status = 404, body = ErrorBody),
        (status = 413, body = ErrorBody), (status = 500, body = ErrorBody), (status = 503, body = ErrorBody),
        (status = 504, body = ErrorBody)
    ))]
async fn download(
    State(state): State<App>,
    Extension(store): Extension<Store>,
    Path((project, dataset, run)): Path<(String, String, String)>,
    body: Result<Json<Download>, JsonRejection>,
) -> ApiResult<Response> {
    let Json(request) = body?;
    let sequence = projections::run_sequence(&run)?;
    attachment(
        &state.renderer,
        &store,
        &project,
        &dataset,
        sequence,
        request.format,
        request.options,
    )
    .await
}

pub(super) async fn attachment(
    renderer: &Renderer,
    store: &Store,
    project: &str,
    dataset: &str,
    sequence: i64,
    format: Format,
    options: Options,
) -> ApiResult<Response> {
    let report = renderer
        .render(store, project, dataset, Some(sequence), format, options)
        .await?;
    let filename = format!(
        "attachment; filename=\"adpath-run-{}.{}\"",
        report.sequence,
        format.extension()
    );
    let disposition = HeaderValue::from_str(&filename).map_err(|_| ApiError::internal())?;
    let length = HeaderValue::from(report.length);
    let stream = futures_util::stream::try_unfold(report, |mut report| async {
        let mut chunk = vec![0; 32 * 1024];
        let bytes = report.file.read(&mut chunk).await?;
        if bytes == 0 {
            return Ok::<_, io::Error>(None);
        }
        chunk.truncate(bytes);
        Ok(Some((Bytes::from(chunk), report)))
    });
    Ok((
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static(format.content_type()),
            ),
            (header::CONTENT_DISPOSITION, disposition),
            (header::CONTENT_LENGTH, length),
        ],
        Body::from_stream(stream),
    )
        .into_response())
}

impl From<RenderError> for ApiError {
    fn from(error: RenderError) -> Self {
        let (status, code) = match error {
            RenderError::Store(error) => return error.into(),
            RenderError::Invalid(_) => (StatusCode::BAD_REQUEST, "invalid_report"),
            RenderError::TooLarge => (StatusCode::PAYLOAD_TOO_LARGE, "resource_limit"),
            RenderError::Busy => (StatusCode::SERVICE_UNAVAILABLE, "renderer_busy"),
            RenderError::Unavailable => (StatusCode::SERVICE_UNAVAILABLE, "renderer_unavailable"),
            RenderError::Timeout => (StatusCode::GATEWAY_TIMEOUT, "renderer_timeout"),
            RenderError::Failed => (StatusCode::INTERNAL_SERVER_ERROR, "render_failed"),
        };
        Self::new(status, code, error.to_string())
    }
}

#[derive(OpenApi)]
#[openapi(paths(download))]
pub(super) struct ReportsDocument;
