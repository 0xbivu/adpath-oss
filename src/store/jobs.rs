use crate::analysis::Policy;

use super::{
    access::{audit, now, random_hex},
    *,
};

const JOB_FIELDS: &str = "id, project, dataset, requester, state, submitted_at, started_at, finished_at, cancel_requested, run_sequence, failure_code";
const REQUESTER_AUTHORIZED: &str =
    "EXISTS (SELECT 1 FROM projects p WHERE p.id = analysis_jobs.project AND p.archived = 0)
AND EXISTS (
    SELECT 1 FROM access_accounts a WHERE a.username = analysis_jobs.requester
    AND a.revision = analysis_jobs.requester_revision AND a.active = 1 AND (
        a.administrator = 1 OR EXISTS (
            SELECT 1 FROM access_memberships m WHERE m.username = a.username
            AND m.project = analysis_jobs.project AND m.role = 'analyst'
        )
    )
)";
const AVAILABLE: &str = "(state = 'queued' OR (state = 'running' AND lease_until <= $1))";
const JOB_LEASE_SECONDS: i64 = 90;

#[derive(Debug, Serialize, ToSchema)]
pub struct AnalysisJob {
    pub id: String,
    pub project: String,
    pub dataset: String,
    pub requester: String,
    pub state: String,
    pub submitted_at: i64,
    pub started_at: Option<i64>,
    pub finished_at: Option<i64>,
    pub cancel_requested: bool,
    pub run_sequence: Option<i64>,
    pub failure_code: Option<String>,
}

#[derive(sqlx::FromRow)]
pub(crate) struct ClaimedJob {
    pub id: String,
    pub project: String,
    pub dataset: String,
    pub claim: String,
    pub requester: String,
    pub policy: String,
}

fn decode_job(row: AnyRow) -> sqlx::Result<AnalysisJob> {
    Ok(AnalysisJob {
        id: row.try_get("id")?,
        project: row.try_get("project")?,
        dataset: row.try_get("dataset")?,
        requester: row.try_get("requester")?,
        state: row.try_get("state")?,
        submitted_at: row.try_get("submitted_at")?,
        started_at: row.try_get("started_at")?,
        finished_at: row.try_get("finished_at")?,
        cancel_requested: row.try_get::<i64, _>("cancel_requested")? == 1,
        run_sequence: row.try_get("run_sequence")?,
        failure_code: row.try_get("failure_code")?,
    })
}

impl Store {
    pub async fn submit_analysis_as_operator(
        &self,
        project: &str,
        dataset: &str,
        requester: &str,
        policy: &Policy,
    ) -> Result<AnalysisJob> {
        validate_id(requester)?;
        let store = self.pin_project(project).await?;
        let (administrator, revision): (i64, i64) = sqlx::query_as(
            "SELECT administrator, revision FROM access_accounts WHERE username = $1 AND active = 1",
        ).bind(requester).fetch_optional(&self.pool).await?.ok_or(StoreError::Missing("active requester"))?;
        let account = AccountPrincipal {
            username: requester.into(),
            administrator: administrator == 1,
            project: None,
            operation_scope: None,
            credential: String::new(),
            revision,
        };
        store
            .enqueue_analysis_job(project, dataset, &account, policy, None)
            .await
    }

    pub(crate) async fn submit_analysis_job(
        &self,
        project: &str,
        dataset: &str,
        account: &AccountPrincipal,
        policy: &Policy,
    ) -> Result<AnalysisJob> {
        self.enqueue_analysis_job(project, dataset, account, policy, Some(&account.username))
            .await
    }

    async fn enqueue_analysis_job(
        &self,
        project: &str,
        dataset: &str,
        account: &AccountPrincipal,
        policy: &Policy,
        actor: Option<&str>,
    ) -> Result<AnalysisJob> {
        validate_id(project)?;
        validate_id(dataset)?;
        if account
            .project
            .as_deref()
            .is_some_and(|scope| scope != project)
            || matches!(
                account.operation_scope,
                Some(ProjectTokenScope::Read | ProjectTokenScope::Review)
            )
        {
            return Err(StoreError::Missing("authorized requester"));
        }
        policy.validate()?;
        let policy = serde_json::to_string(policy)?;
        let mut tx = self.pool.begin().await?;
        if self.lock_project(&mut tx, project).await? != 0 {
            return Err(StoreError::Conflict(
                "analysis jobs require an active project",
            ));
        }
        let active: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM analysis_jobs WHERE project = $1 AND state IN ('queued', 'running')")
            .bind(project).fetch_one(&mut *tx).await?;
        if active >= 128 {
            return Err(StoreError::Conflict(
                "project has reached its active assessment job limit",
            ));
        }
        let id = random_hex::<16>()?;
        let sql = format!("INSERT INTO analysis_jobs (id, project, dataset, requester, requester_revision, policy, state, submitted_at)
            SELECT $1, s.project, s.id, a.username, a.revision, $2, 'queued', $3 FROM snapshots s
            CROSS JOIN access_accounts a WHERE s.project = $4 AND s.id = $5 AND a.username = $6 AND a.revision = $7 AND a.active = 1
            AND (a.administrator = 1 OR EXISTS (SELECT 1 FROM access_memberships m WHERE m.username = a.username AND m.project = s.project AND m.role = 'analyst'))
            RETURNING {JOB_FIELDS}");
        let job = sqlx::query(AssertSqlSafe(sql))
            .bind(id)
            .bind(policy)
            .bind(now())
            .bind(project)
            .bind(dataset)
            .bind(&account.username)
            .bind(account.revision)
            .try_map(decode_job)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or(StoreError::Missing("snapshot or authorized requester"))?;
        audit(
            &mut tx,
            actor,
            "queue_analysis",
            Some(&job.id),
            Some(project),
        )
        .await?;
        tx.commit().await?;
        Ok(job)
    }

    pub async fn analysis_jobs(&self, project: &str, dataset: &str) -> Result<Vec<AnalysisJob>> {
        self.manifest(project, dataset).await?;
        let sql = format!(
            "SELECT {JOB_FIELDS} FROM analysis_jobs WHERE project = $1 AND dataset = $2 ORDER BY submitted_at DESC, id DESC LIMIT 100"
        );
        Ok(sqlx::query(AssertSqlSafe(sql))
            .bind(project)
            .bind(dataset)
            .try_map(decode_job)
            .fetch_all(&self.pool)
            .await?)
    }

    pub async fn analysis_job(
        &self,
        project: &str,
        dataset: &str,
        id: &str,
    ) -> Result<AnalysisJob> {
        validate_id(id)?;
        let sql = format!(
            "SELECT {JOB_FIELDS} FROM analysis_jobs WHERE project = $1 AND dataset = $2 AND id = $3"
        );
        sqlx::query(AssertSqlSafe(sql))
            .bind(project)
            .bind(dataset)
            .bind(id)
            .try_map(decode_job)
            .fetch_optional(&self.pool)
            .await?
            .ok_or(StoreError::Missing("analysis job"))
    }

    pub async fn cancel_analysis_job(
        &self,
        project: &str,
        dataset: &str,
        id: &str,
        actor: Option<&str>,
    ) -> Result<AnalysisJob> {
        validate_id(id)?;
        let mut tx = self.pool.begin().await?;
        let sql = format!("UPDATE analysis_jobs SET cancel_requested = 1,
            state = CASE WHEN state = 'queued' THEN 'cancelled' ELSE state END,
            finished_at = CASE WHEN state = 'queued' THEN $4 ELSE finished_at END
            WHERE project = $1 AND dataset = $2 AND id = $3 AND state IN ('queued', 'running') AND cancel_requested = 0
            RETURNING {JOB_FIELDS}");
        let job = sqlx::query(AssertSqlSafe(sql))
            .bind(project)
            .bind(dataset)
            .bind(id)
            .bind(now())
            .try_map(decode_job)
            .fetch_optional(&mut *tx)
            .await?;
        if let Some(job) = job {
            audit(&mut tx, actor, "cancel_analysis", Some(id), Some(project)).await?;
            tx.commit().await?;
            return Ok(job);
        }
        tx.rollback().await?;
        self.analysis_job(project, dataset, id).await
    }

    pub async fn analysis_job_result(&self, project: &str, dataset: &str, id: &str) -> Result<Run> {
        let job = self.analysis_job(project, dataset, id).await?;
        let sequence = job
            .run_sequence
            .ok_or(StoreError::Conflict("analysis job has no saved result"))?;
        self.analysis_run(project, dataset, sequence).await
    }

    pub(crate) async fn claim_analysis_job(&self) -> Result<Option<ClaimedJob>> {
        let timestamp = now();
        self.retire_unavailable_jobs(timestamp).await?;
        let claim = random_hex::<16>()?;
        let sql = format!("UPDATE analysis_jobs SET state = 'running', claim = $2, lease_until = $3,
            started_at = COALESCE(started_at, $1) WHERE id = (
                SELECT id FROM analysis_jobs WHERE cancel_requested = 0 AND {AVAILABLE} AND ({REQUESTER_AUTHORIZED})
                ORDER BY submitted_at, id LIMIT 1
            ) AND cancel_requested = 0 AND {AVAILABLE} AND ({REQUESTER_AUTHORIZED})
            RETURNING id, project, dataset, claim, requester, policy");
        Ok(sqlx::query_as(AssertSqlSafe(sql))
            .bind(timestamp)
            .bind(claim)
            .bind(timestamp + JOB_LEASE_SECONDS)
            .fetch_optional(&self.pool)
            .await?)
    }

    async fn retire_unavailable_jobs(&self, timestamp: i64) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        let sql = format!("UPDATE analysis_jobs SET state = CASE WHEN cancel_requested = 1 THEN 'cancelled' ELSE 'failed' END,
            failure_code = CASE WHEN cancel_requested = 1 THEN NULL ELSE 'authorization_changed' END,
            finished_at = $1, claim = NULL, lease_until = NULL
            WHERE id IN (SELECT id FROM analysis_jobs WHERE {AVAILABLE} AND (cancel_requested = 1 OR NOT ({REQUESTER_AUTHORIZED}))
                ORDER BY submitted_at, id LIMIT 32)
            AND {AVAILABLE} AND (cancel_requested = 1 OR NOT ({REQUESTER_AUTHORIZED}))
            RETURNING id, project, requester, state");
        let retired: Vec<(String, String, String, String)> = sqlx::query_as(AssertSqlSafe(sql))
            .bind(timestamp)
            .fetch_all(&mut *tx)
            .await?;
        for (id, project, requester, state) in retired {
            let action = if state == "cancelled" {
                "analysis_cancelled"
            } else {
                "analysis_failed"
            };
            audit(&mut tx, Some(&requester), action, Some(&id), Some(&project)).await?;
        }
        tx.commit().await?;
        Ok(())
    }

    pub(crate) async fn renew_analysis_job(&self, job: &ClaimedJob) -> Result<bool> {
        let timestamp = now();
        let sql = format!("UPDATE analysis_jobs SET lease_until = $4 WHERE id = $1 AND claim = $2
            AND state = 'running' AND lease_until > $3 AND cancel_requested = 0 AND {REQUESTER_AUTHORIZED}");
        let renewed = sqlx::query(AssertSqlSafe(sql))
            .bind(&job.id)
            .bind(&job.claim)
            .bind(timestamp)
            .bind(timestamp + JOB_LEASE_SECONDS)
            .execute(&self.pool)
            .await?
            .rows_affected()
            != 0;
        if !renewed {
            self.stop_analysis_job(job).await?;
        }
        Ok(renewed)
    }

    async fn stop_analysis_job(&self, job: &ClaimedJob) -> Result<()> {
        // A worker whose lease is already expired must leave recovery to the next claimant.
        let mut tx = self.pool.begin().await?;
        let sql = format!("UPDATE analysis_jobs SET state = CASE WHEN cancel_requested = 1 THEN 'cancelled' ELSE 'failed' END,
            failure_code = CASE WHEN cancel_requested = 1 THEN NULL ELSE 'authorization_changed' END,
            finished_at = $3, claim = NULL, lease_until = NULL WHERE id = $1 AND claim = $2
            AND lease_until > $3 AND state = 'running' AND (cancel_requested = 1 OR NOT ({REQUESTER_AUTHORIZED})) RETURNING state");
        let outcome: Option<String> = sqlx::query_scalar(AssertSqlSafe(sql))
            .bind(&job.id)
            .bind(&job.claim)
            .bind(now())
            .fetch_optional(&mut *tx)
            .await?;
        if let Some(state) = outcome {
            let action = if state == "cancelled" {
                "analysis_cancelled"
            } else {
                "analysis_failed"
            };
            audit(
                &mut tx,
                Some(&job.requester),
                action,
                Some(&job.id),
                Some(&job.project),
            )
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    pub(crate) async fn complete_analysis_job(
        &self,
        job: &ClaimedJob,
        result: std::result::Result<Assessment, &'static str>,
    ) -> Result<()> {
        let (state, failure) = match &result {
            Ok(_) => ("succeeded", None),
            Err(code) => ("failed", Some(*code)),
        };
        let mut tx = self.pool.begin().await?;
        match self.lock_project(&mut tx, &job.project).await {
            Err(StoreError::Missing(_)) => return Ok(()),
            result => {
                result?;
            }
        }
        let sql = format!("UPDATE analysis_jobs SET state = $4, failure_code = $5, finished_at = $3, claim = NULL, lease_until = NULL
            WHERE id = $1 AND claim = $2 AND lease_until > $3 AND state = 'running' AND cancel_requested = 0 AND {REQUESTER_AUTHORIZED}");
        let changed = sqlx::query(AssertSqlSafe(sql))
            .bind(&job.id)
            .bind(&job.claim)
            .bind(now())
            .bind(state)
            .bind(failure)
            .execute(&mut *tx)
            .await?
            .rows_affected();
        if changed == 0 {
            tx.rollback().await?;
            return self.stop_analysis_job(job).await;
        }
        if let Ok(assessment) = result {
            let (sequence, _) = self
                .insert_run(&mut tx, &job.project, &job.dataset, &assessment)
                .await?;
            sqlx::query("UPDATE analysis_jobs SET run_sequence = $2 WHERE id = $1")
                .bind(&job.id)
                .bind(sequence)
                .execute(&mut *tx)
                .await?;
        }
        let action = if state == "succeeded" {
            "analysis_succeeded"
        } else {
            "analysis_failed"
        };
        audit(
            &mut tx,
            Some(&job.requester),
            action,
            Some(&job.id),
            Some(&job.project),
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests;
