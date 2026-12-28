use super::*;
use crate::store::{FindingsPage, FindingsQuery, ReviewSummary, RunSummary};

pub(super) fn routes() -> Router<App> {
    Router::new()
        .route("/analysis/summary", get(summary))
        .route("/analysis/runs/{run}/findings", get(findings))
        .route("/analysis/runs/{run}/review-summary", get(review_summary))
        .route("/analysis/runs/{run}/report-data", get(report_for_run))
}

#[utoipa::path(get, path = "/api/v1/projects/{project}/datasets/{dataset}/analysis/summary",
    params(("project" = String, Path), ("dataset" = String, Path)), responses((status = 200, body = Option<RunSummary>)))]
async fn summary(
    State(state): State<App>,
    Path((project, dataset)): Path<(String, String)>,
) -> ApiResult<Json<Option<RunSummary>>> {
    Ok(Json(
        state.store.latest_run_summary(&project, &dataset).await?,
    ))
}

#[utoipa::path(get, path = "/api/v1/projects/{project}/datasets/{dataset}/analysis/runs/{run}/findings",
    params(("project" = String, Path), ("dataset" = String, Path), ("run" = i64, Path), FindingsQuery),
    responses((status = 200, body = FindingsPage), (status = 400, body = ErrorBody), (status = 404, body = ErrorBody)))]
async fn findings(
    State(state): State<App>,
    Path((project, dataset, run)): Path<(String, String, String)>,
    query: Result<Query<FindingsQuery>, QueryRejection>,
) -> ApiResult<Json<FindingsPage>> {
    let Query(query) = query?;
    Ok(Json(
        state
            .store
            .page_findings(&project, &dataset, run_sequence(&run)?, &query)
            .await?,
    ))
}

#[utoipa::path(get, path = "/api/v1/projects/{project}/datasets/{dataset}/analysis/runs/{run}/review-summary",
    params(("project" = String, Path), ("dataset" = String, Path), ("run" = i64, Path)),
    responses((status = 200, body = ReviewSummary), (status = 400, body = ErrorBody), (status = 404, body = ErrorBody)))]
async fn review_summary(
    State(state): State<App>,
    Path((project, dataset, run)): Path<(String, String, String)>,
) -> ApiResult<Json<ReviewSummary>> {
    Ok(Json(
        state
            .store
            .run_review_summary(&project, &dataset, run_sequence(&run)?)
            .await?,
    ))
}

pub(super) fn run_sequence(value: &str) -> ApiResult<i64> {
    match value.parse() {
        Ok(sequence) if sequence > 0 => Ok(sequence),
        _ => Err(ValidationError::Invalid(
            "analysis run must be a positive sequence number".into(),
        )
        .into()),
    }
}

#[utoipa::path(get, path = "/api/v1/projects/{project}/datasets/{dataset}/analysis/runs/{run}/report-data",
    params(("project" = String, Path), ("dataset" = String, Path), ("run" = i64, Path)),
    responses((status = 200, body = ReportData), (status = 404, body = ErrorBody)))]
async fn report_for_run(
    State(state): State<App>,
    Path((project, dataset, run)): Path<(String, String, String)>,
) -> ApiResult<Json<ReportData>> {
    let _permit = state.admit()?;
    Ok(Json(
        ReportData::load_run(&state.store, &project, &dataset, run_sequence(&run)?).await?,
    ))
}

#[derive(OpenApi)]
#[openapi(paths(summary, findings, review_summary, report_for_run))]
pub(super) struct ProjectionsDocument;
