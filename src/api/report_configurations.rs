use utoipa::IntoParams;

use super::*;
use crate::store::report_configurations::{Configuration, ConfigurationInput, ConfigurationPage};

#[derive(Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
struct ConfigurationQuery {
    after: Option<String>,
    limit: Option<u32>,
}

#[derive(Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
struct VersionQuery {
    before: Option<i64>,
    limit: Option<u32>,
}

pub(super) fn routes() -> Router<App> {
    Router::new()
        .route("/report-configurations", get(list))
        .route(
            "/report-configurations/{id}",
            put(save)
                .layer(DefaultBodyLimit::max(4096))
                .layer(from_fn(access::require_assessment_access)),
        )
        .route("/report-configurations/{id}/versions", get(versions))
        .route(
            "/report-configurations/{id}/versions/{version}/render",
            post(render),
        )
}

#[utoipa::path(get, path = "/api/v1/projects/{project}/datasets/{dataset}/report-configurations",
    params(("project" = String, Path), ("dataset" = String, Path), ConfigurationQuery),
    responses((status = 200, body = ConfigurationPage<String>), (status = 404, body = ErrorBody)))]
async fn list(
    Extension(store): Extension<Store>,
    Path((project, dataset)): Path<(String, String)>,
    query: Result<Query<ConfigurationQuery>, QueryRejection>,
) -> ApiResult<Json<ConfigurationPage<String>>> {
    let Query(query) = query?;
    Ok(Json(
        store
            .report_configurations(
                &project,
                &dataset,
                query.after.as_deref().unwrap_or(""),
                query.limit.unwrap_or(50),
            )
            .await?,
    ))
}

#[utoipa::path(put, path = "/api/v1/projects/{project}/datasets/{dataset}/report-configurations/{id}",
    params(("project" = String, Path), ("dataset" = String, Path), ("id" = String, Path)),
    request_body = ConfigurationInput,
    responses((status = 201, body = Configuration), (status = 403, body = ErrorBody),
      (status = 404, body = ErrorBody), (status = 409, body = ErrorBody)))]
async fn save(
    Extension(store): Extension<Store>,
    Extension(principal): Extension<Principal>,
    Path((project, dataset, id)): Path<(String, String, String)>,
    input: Result<Json<ConfigurationInput>, JsonRejection>,
) -> ApiResult<(StatusCode, Json<Configuration>)> {
    let Json(input) = input?;
    let saved = store
        .save_report_configuration(&project, &dataset, &id, input, principal.username())
        .await?;
    Ok((StatusCode::CREATED, Json(saved)))
}

#[utoipa::path(get, path = "/api/v1/projects/{project}/datasets/{dataset}/report-configurations/{id}/versions",
    params(("project" = String, Path), ("dataset" = String, Path), ("id" = String, Path), VersionQuery),
    responses((status = 200, body = ConfigurationPage<i64>), (status = 404, body = ErrorBody)))]
async fn versions(
    Extension(store): Extension<Store>,
    Path((project, dataset, id)): Path<(String, String, String)>,
    query: Result<Query<VersionQuery>, QueryRejection>,
) -> ApiResult<Json<ConfigurationPage<i64>>> {
    let Query(query) = query?;
    Ok(Json(
        store
            .report_configuration_versions(
                &project,
                &dataset,
                &id,
                query.before,
                query.limit.unwrap_or(50),
            )
            .await?,
    ))
}

#[utoipa::path(post, path = "/api/v1/projects/{project}/datasets/{dataset}/report-configurations/{id}/versions/{version}/render",
    params(("project" = String, Path), ("dataset" = String, Path), ("id" = String, Path), ("version" = i64, Path)),
    responses((status = 200, description = "Formatted report from the saved configuration version",
        content((String = "text/html"), ([u8] = "application/pdf"))), (status = 404, body = ErrorBody)))]
async fn render(
    State(state): State<App>,
    Extension(store): Extension<Store>,
    Path((project, dataset, id, version)): Path<(String, String, String, i64)>,
) -> ApiResult<Response> {
    let saved = store
        .report_configuration(&project, &dataset, &id, version)
        .await?;
    reports::attachment(
        &state.renderer,
        &store,
        &project,
        &dataset,
        saved.run,
        saved.format,
        saved.options,
    )
    .await
}

#[derive(OpenApi)]
#[openapi(paths(list, save, versions, render))]
pub(super) struct ReportConfigurationsDocument;
