use super::*;
use crate::store::AnalysisJob;

pub(super) fn routes() -> Router<App> {
    Router::new()
        .route(
            "/jobs",
            get(list).merge(
                post(submit)
                    .layer(DefaultBodyLimit::max(16 * 1024))
                    .layer(from_fn(access::require_assessment_access)),
            ),
        )
        .route(
            "/jobs/{job}",
            get(status).merge(
                axum::routing::delete(cancel).layer(from_fn(access::require_assessment_access)),
            ),
        )
        .route("/jobs/{job}/result", get(result))
}

#[utoipa::path(post, path = "/api/v1/projects/{project}/datasets/{dataset}/jobs",
    params(("project" = String, Path), ("dataset" = String, Path)), request_body = Policy,
    responses((status = 202, body = AnalysisJob), (status = 409, body = ErrorBody)))]
async fn submit(
    Extension(store): Extension<Store>,
    Extension(principal): Extension<Principal>,
    Path((project, dataset)): Path<(String, String)>,
    body: Result<Json<Policy>, JsonRejection>,
) -> ApiResult<(StatusCode, Json<AnalysisJob>)> {
    let Principal::Account(account) = principal else {
        return Err(ApiError::internal());
    };
    let Json(policy) = body?;
    let job = store
        .submit_analysis_job(&project, &dataset, &account, &policy)
        .await?;
    Ok((StatusCode::ACCEPTED, Json(job)))
}

#[utoipa::path(get, path = "/api/v1/projects/{project}/datasets/{dataset}/jobs",
    params(("project" = String, Path), ("dataset" = String, Path)), responses((status = 200, body = [AnalysisJob])))]
async fn list(
    State(state): State<App>,
    Path((project, dataset)): Path<(String, String)>,
) -> ApiResult<Json<Vec<AnalysisJob>>> {
    Ok(Json(state.store.analysis_jobs(&project, &dataset).await?))
}

#[utoipa::path(get, path = "/api/v1/projects/{project}/datasets/{dataset}/jobs/{job}",
    params(("project" = String, Path), ("dataset" = String, Path), ("job" = String, Path)), responses((status = 200, body = AnalysisJob)))]
async fn status(
    State(state): State<App>,
    Path((project, dataset, job)): Path<(String, String, String)>,
) -> ApiResult<Json<AnalysisJob>> {
    Ok(Json(
        state.store.analysis_job(&project, &dataset, &job).await?,
    ))
}

#[utoipa::path(delete, path = "/api/v1/projects/{project}/datasets/{dataset}/jobs/{job}",
    params(("project" = String, Path), ("dataset" = String, Path), ("job" = String, Path)), responses((status = 202, body = AnalysisJob)))]
async fn cancel(
    State(state): State<App>,
    Extension(principal): Extension<Principal>,
    Path((project, dataset, job)): Path<(String, String, String)>,
) -> ApiResult<(StatusCode, Json<AnalysisJob>)> {
    let Principal::Account(account) = principal else {
        return Err(ApiError::internal());
    };
    Ok((
        StatusCode::ACCEPTED,
        Json(
            state
                .store
                .cancel_analysis_job(&project, &dataset, &job, Some(&account.username))
                .await?,
        ),
    ))
}

#[utoipa::path(get, path = "/api/v1/projects/{project}/datasets/{dataset}/jobs/{job}/result",
    params(("project" = String, Path), ("dataset" = String, Path), ("job" = String, Path)), responses((status = 200, body = Run), (status = 409, body = ErrorBody)))]
async fn result(
    State(state): State<App>,
    Path((project, dataset, job)): Path<(String, String, String)>,
) -> ApiResult<Json<Run>> {
    let _permit = state.admit()?;
    Ok(Json(
        state
            .store
            .analysis_job_result(&project, &dataset, &job)
            .await?,
    ))
}

#[derive(OpenApi)]
#[openapi(
    paths(submit, list, status, cancel, result),
    components(schemas(AnalysisJob))
)]
pub(super) struct JobsDocument;
