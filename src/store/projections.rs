use std::collections::BTreeMap;

use crate::analysis::{Finding, Policy, RuleId, Severity, Summary};

use super::*;

#[derive(Debug, Serialize, ToSchema)]
pub struct RunSummary {
    pub sequence: i64,
    pub recorded_at: String,
    pub policy: Policy,
    pub summary: Summary,
}

#[derive(Debug, Deserialize, IntoParams)]
#[serde(default, deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct FindingsQuery {
    pub limit: u32,
    pub after: Option<String>,
    pub severity: Option<Severity>,
    pub rule: Option<RuleId>,
}

impl Default for FindingsQuery {
    fn default() -> Self {
        Self {
            limit: 50,
            after: None,
            severity: None,
            rule: None,
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct CurrentReview {
    pub sequence: i64,
    pub recorded_at: String,
    pub status: Status,
    pub owner: Option<String>,
    pub due: Option<chrono::NaiveDate>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ProjectedFinding {
    pub finding: Finding,
    pub review: Option<CurrentReview>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct FindingsPage {
    pub run: i64,
    pub items: Vec<ProjectedFinding>,
    pub next: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ReviewSummary {
    pub run: i64,
    pub by_status: BTreeMap<String, i64>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Cursor {
    project: String,
    dataset: String,
    run: i64,
    severity: Option<Severity>,
    rule: Option<RuleId>,
    score: u8,
    id: String,
}

#[derive(sqlx::FromRow)]
struct FindingRow {
    finding: String,
    review_sequence: Option<i64>,
    reviewed_at: Option<String>,
    review: Option<String>,
}

impl Store {
    pub(super) async fn project_run(
        &self,
        connection: &mut sqlx::AnyConnection,
        sequence: i64,
        assessment: &Assessment,
    ) -> Result<()> {
        sqlx::query("INSERT INTO analysis_run_summaries (run_sequence, policy, summary) VALUES ($1, $2, $3)")
            .bind(sequence).bind(serde_json::to_string(&assessment.policy)?)
            .bind(serde_json::to_string(&assessment.summary)?).execute(&mut *connection).await?;
        let sql = match self.backend {
            Backend::Sqlite => "INSERT INTO analysis_run_findings (run_sequence, id, score, severity, rule, record)
                SELECT run.sequence, json_extract(item.value, '$.id'), json_extract(item.value, '$.risk.score'),
                       json_extract(item.value, '$.risk.severity'), json_extract(item.value, '$.rule'), item.value
                FROM analysis_runs AS run, json_each(run.assessment, '$.findings') AS item WHERE run.sequence = $1",
            Backend::Postgres => "INSERT INTO analysis_run_findings (run_sequence, id, score, severity, rule, record)
                SELECT run.sequence, item.value ->> 'id', (item.value -> 'risk' ->> 'score')::bigint,
                       item.value -> 'risk' ->> 'severity', item.value ->> 'rule', item.value::text
                FROM analysis_runs AS run, json_array_elements(run.assessment::json -> 'findings') AS item WHERE run.sequence = $1",
        };
        sqlx::query(sql).bind(sequence).execute(connection).await?;
        Ok(())
    }

    pub async fn latest_run_summary(
        &self,
        project: &str,
        dataset: &str,
    ) -> Result<Option<RunSummary>> {
        self.manifest(project, dataset).await?;
        let row: Option<(i64, String, String, String)> = sqlx::query_as(
            "SELECT run.sequence, run.recorded_at, projection.policy, projection.summary FROM (
                SELECT sequence, recorded_at FROM analysis_runs WHERE project = $1 AND dataset = $2 ORDER BY sequence DESC LIMIT 1
             ) AS run JOIN analysis_run_summaries projection ON projection.run_sequence = run.sequence",
        ).bind(project).bind(dataset).fetch_optional(&self.pool).await?;
        row.map(|(sequence, recorded_at, policy, summary)| {
            Ok(RunSummary {
                sequence,
                recorded_at,
                policy: serde_json::from_str(&policy)?,
                summary: serde_json::from_str(&summary)?,
            })
        })
        .transpose()
    }

    pub(super) async fn require_run(&self, project: &str, dataset: &str, run: i64) -> Result<()> {
        let exists: Option<i64> = sqlx::query_scalar("SELECT sequence FROM analysis_runs WHERE project = $1 AND dataset = $2 AND sequence = $3")
            .bind(project).bind(dataset).bind(run).fetch_optional(&self.pool).await?;
        exists
            .map(|_| ())
            .ok_or(StoreError::Missing("analysis run"))
    }

    pub async fn page_findings(
        &self,
        project: &str,
        dataset: &str,
        run: i64,
        page: &FindingsQuery,
    ) -> Result<FindingsPage> {
        self.require_run(project, dataset, run).await?;
        if !(1..=200).contains(&page.limit) {
            return Err(ValidationError::Invalid("findings limit must be 1–200".into()).into());
        }
        let (score, id) = match &page.after {
            None => (256, String::new()),
            Some(after) => decode_cursor(after, project, dataset, run, page)?,
        };
        let severity = page.severity.map(|value| enum_name(&value)).transpose()?;
        let rule = page.rule.map(|value| enum_name(&value)).transpose()?;
        // Limit the indexed finding scan before reading review records or decoding JSON.
        let rows: Vec<FindingRow> = sqlx::query_as(
            "SELECT page.record AS finding, review.sequence AS review_sequence, review.recorded_at AS reviewed_at, review.record AS review FROM (
                SELECT id, score, record FROM analysis_run_findings WHERE run_sequence = $3
                AND (score < $4 OR (score = $4 AND id > $5))
                AND (CAST($6 AS TEXT) IS NULL OR severity = $6) AND (CAST($7 AS TEXT) IS NULL OR rule = $7)
                ORDER BY score DESC, id LIMIT $8
             ) AS page
             LEFT JOIN analysis_current_reviews current_review ON current_review.project = $1 AND current_review.dataset = $2 AND current_review.finding = page.id
             LEFT JOIN reviews review ON review.sequence = current_review.sequence
             ORDER BY page.score DESC, page.id",
        ).bind(project).bind(dataset).bind(run).bind(score).bind(id).bind(severity.as_deref()).bind(rule.as_deref())
            .bind(i64::from(page.limit) + 1).fetch_all(&self.pool).await?;
        let has_next = rows.len() > page.limit as usize;
        let items: Vec<_> = rows
            .into_iter()
            .take(page.limit as usize)
            .map(|row| {
                let projected = match (row.review_sequence, row.reviewed_at, row.review) {
                    (Some(sequence), Some(recorded_at), Some(review)) => {
                        let review: Review = serde_json::from_str(&review)?;
                        Some(CurrentReview {
                            sequence,
                            recorded_at,
                            status: review.status,
                            owner: review.owner,
                            due: review.due,
                        })
                    }
                    _ => None,
                };
                Ok(ProjectedFinding {
                    finding: serde_json::from_str(&row.finding)?,
                    review: projected,
                })
            })
            .collect::<Result<_>>()?;
        let next = items
            .last()
            .filter(|_| has_next)
            .map(|last| {
                serde_json::to_string(&Cursor {
                    project: project.to_owned(),
                    dataset: dataset.to_owned(),
                    run,
                    severity: page.severity,
                    rule: page.rule,
                    score: last.finding.risk.score,
                    id: last.finding.id.clone(),
                })
            })
            .transpose()?;
        Ok(FindingsPage { run, items, next })
    }

    pub async fn run_review_summary(
        &self,
        project: &str,
        dataset: &str,
        run: i64,
    ) -> Result<ReviewSummary> {
        self.require_run(project, dataset, run).await?;
        let counts: Vec<(String, i64)> = sqlx::query_as(
            "SELECT COALESCE(current_review.status, 'open'), COUNT(*) FROM analysis_run_findings finding
             LEFT JOIN analysis_current_reviews current_review ON current_review.project = $1 AND current_review.dataset = $2 AND current_review.finding = finding.id
             WHERE finding.run_sequence = $3 GROUP BY COALESCE(current_review.status, 'open')",
        ).bind(project).bind(dataset).bind(run).fetch_all(&self.pool).await?;
        let mut by_status = [
            "open",
            "in_progress",
            "resolved",
            "false_positive",
            "risk_accepted",
        ]
        .into_iter()
        .map(|status| (status.to_owned(), 0))
        .collect::<BTreeMap<_, _>>();
        by_status.extend(counts);
        Ok(ReviewSummary { run, by_status })
    }
}

fn decode_cursor(
    after: &str,
    project: &str,
    dataset: &str,
    run: i64,
    page: &FindingsQuery,
) -> Result<(i64, String)> {
    let invalid =
        || ValidationError::Invalid("findings cursor does not match this run and filters".into());
    if after.len() > 1024 {
        return Err(invalid().into());
    }
    let cursor: Cursor = serde_json::from_str(after).map_err(|_| invalid())?;
    // The cursor size bounds the composite finding ID, which can hold two directory IDs.
    if (
        cursor.project.as_str(),
        cursor.dataset.as_str(),
        cursor.run,
        cursor.severity,
        cursor.rule,
    ) != (project, dataset, run, page.severity, page.rule)
        || cursor.id.is_empty()
        || cursor.id.contains('\0')
    {
        return Err(invalid().into());
    }
    Ok((i64::from(cursor.score), cursor.id))
}

#[cfg(test)]
mod tests;
