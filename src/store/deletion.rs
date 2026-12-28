use super::*;

#[derive(Debug, Clone)]
pub(super) struct ProjectInstance {
    id: String,
    generation: String,
}

impl Store {
    /// Bind project operations to the current instance of this project ID.
    pub async fn pin_project(&self, id: &str) -> Result<Self> {
        validate_id(id)?;
        if let Some(scope) = &self.project_instance {
            if scope.id != id {
                return Err(StoreError::Missing("project"));
            }
            self.check_project_instance().await?;
            return Ok(self.clone());
        }
        let generation = sqlx::query_scalar("SELECT instance FROM projects WHERE id = $1")
            .bind(id)
            .fetch_optional(&self.pool)
            .await?
            .ok_or(StoreError::Missing("project"))?;
        let mut store = self.clone();
        store.project_instance = Some(ProjectInstance {
            id: id.into(),
            generation,
        });
        Ok(store)
    }

    pub(crate) async fn check_project_instance(&self) -> Result<()> {
        let Some(scope) = &self.project_instance else {
            return Ok(());
        };
        let current: Option<i64> = sqlx::query_scalar(
            "SELECT CAST(1 AS BIGINT) FROM projects WHERE id = $1 AND instance = $2",
        )
        .bind(&scope.id)
        .bind(&scope.generation)
        .fetch_optional(&self.pool)
        .await?;
        current.ok_or(StoreError::Missing("project"))?;
        Ok(())
    }

    pub(super) async fn lock_project(
        &self,
        tx: &mut sqlx::Transaction<'_, Any>,
        id: &str,
    ) -> Result<i64> {
        // Acquire the project write lock first, before touching dependent rows on either database.
        let query = match &self.project_instance {
            Some(scope) if scope.id == id => sqlx::query_scalar(
                "UPDATE projects SET archived = archived WHERE id = $1 AND instance = $2 RETURNING archived",
            )
            .bind(id)
            .bind(&scope.generation),
            Some(_) => return Err(StoreError::Missing("project")),
            None => sqlx::query_scalar(
                "UPDATE projects SET archived = archived WHERE id = $1 RETURNING archived",
            )
            .bind(id),
        };
        query
            .fetch_optional(&mut **tx)
            .await?
            .ok_or(StoreError::Missing("project"))
    }

    pub async fn delete_project(&self, project: &str, confirmation: &str) -> Result<()> {
        self.delete_project_as(project, confirmation, None).await
    }

    pub(crate) async fn delete_project_as(
        &self,
        project: &str,
        confirmation: &str,
        actor: Option<&str>,
    ) -> Result<()> {
        validate_id(project)?;
        if confirmation != project {
            return Err(
                ValidationError::Invalid("confirmation must match the project ID".into()).into(),
            );
        }
        let store = self.pin_project(project).await?;
        let mut tx = self.pool.begin().await?;
        store.lock_project(&mut tx, project).await?;
        // Existing cascade rules remove finding, summary, review projection and scoped token rows.
        for sql in [
            "DELETE FROM analysis_jobs WHERE project = $1",
            "DELETE FROM reviews WHERE project = $1",
            "DELETE FROM analysis_runs WHERE project = $1",
            "DELETE FROM relationships WHERE project = $1",
            "DELETE FROM entities WHERE project = $1",
            "DELETE FROM snapshots WHERE project = $1",
            "DELETE FROM access_memberships WHERE project = $1",
            "DELETE FROM projects WHERE id = $1",
        ] {
            sqlx::query(sql).bind(project).execute(&mut *tx).await?;
        }
        access::audit(&mut tx, actor, "delete_project", None, Some(project)).await?;
        tx.commit().await?;
        Ok(())
    }
}
