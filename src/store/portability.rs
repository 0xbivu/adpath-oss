use std::collections::BTreeMap;

use super::*;
use crate::{
    model::Limits,
    project_bundle::{BundledReview, BundledSnapshot, ProjectBundle},
};

#[derive(Debug, Serialize, ToSchema)]
pub struct RestoreReceipt {
    pub project: Project,
    pub snapshots: usize,
    pub run_sequences: BTreeMap<i64, i64>,
    pub review_sequences: BTreeMap<i64, i64>,
}

impl Store {
    /// Read one project's portable records from a stable database snapshot.
    pub async fn export_project_bundle(
        &self,
        project: &str,
        limits: Limits,
    ) -> Result<ProjectBundle> {
        let mut tx = self.workspace_read().await?;
        let details = sqlx::query(
            "SELECT id, title, organization, scope, archived FROM projects WHERE id = $1",
        )
        .bind(project)
        .try_map(decode_project)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(StoreError::Missing("project"))?;
        self.check_bundle_budget(&mut tx, project, limits).await?;
        let manifests: Vec<Manifest> = sqlx::query_as(
            "SELECT id, name, captured_at, source, source_format, sha256, input_bytes, entity_count, relationship_count
             FROM snapshots WHERE project = $1 ORDER BY id",
        )
        .bind(project)
        .fetch_all(&mut *tx)
        .await?;
        let mut snapshots = Vec::with_capacity(manifests.len());
        for provenance in manifests {
            let dataset = &provenance.id;
            let snapshot = Self::read_snapshot(&mut tx, project, &provenance).await?;
            let runs = sqlx::query_as(
                "SELECT sequence, recorded_at, assessment FROM analysis_runs
                 WHERE project = $1 AND dataset = $2 ORDER BY sequence",
            )
            .bind(project)
            .bind(dataset)
            .fetch_all(&mut *tx)
            .await?
            .into_iter()
            .map(decode_run)
            .collect::<Result<Vec<_>>>()?;
            let rows: Vec<(i64, String, String, String)> = sqlx::query_as(
                "SELECT sequence, finding, recorded_at, record FROM reviews
                 WHERE project = $1 AND dataset = $2 ORDER BY sequence",
            )
            .bind(project)
            .bind(dataset)
            .fetch_all(&mut *tx)
            .await?;
            let reviews = rows
                .into_iter()
                .map(|(sequence, finding, recorded_at, json)| {
                    Ok(BundledReview {
                        sequence,
                        finding,
                        recorded_at,
                        review: serde_json::from_str(&json)?,
                    })
                })
                .collect::<Result<Vec<_>>>()?;
            snapshots.push(BundledSnapshot {
                provenance,
                snapshot,
                runs,
                reviews,
            });
        }
        tx.commit().await?;
        Ok(ProjectBundle::new(details, snapshots))
    }

    async fn check_bundle_budget(
        &self,
        connection: &mut sqlx::AnyConnection,
        project: &str,
        limits: Limits,
    ) -> Result<()> {
        let (entities, relationships): (i64, i64) = sqlx::query_as(
            "SELECT CAST(COALESCE(SUM(entity_count), 0) AS BIGINT),
                    CAST(COALESCE(SUM(relationship_count), 0) AS BIGINT)
             FROM snapshots WHERE project = $1",
        )
        .bind(project)
        .fetch_one(&mut *connection)
        .await?;
        if entities > limits.entities as i64 || relationships > limits.relationships as i64 {
            return Err(ValidationError::Limit("project bundle record count").into());
        }
        let mut remaining = limits.bytes as i64;
        // Measure saved text in the database before decoding a project's large histories.
        for (table, columns) in [
            (
                "snapshots",
                &[
                    "id",
                    "name",
                    "source",
                    "source_format",
                    "captured_at",
                    "sha256",
                ][..],
            ),
            ("entities", &["record"][..]),
            ("relationships", &["record"][..]),
            ("analysis_runs", &["recorded_at", "assessment"][..]),
            ("reviews", &["recorded_at", "finding", "record"][..]),
        ] {
            let size = columns
                .iter()
                .map(|column| match self.backend {
                    Backend::Sqlite => format!("length(CAST({column} AS BLOB))"),
                    Backend::Postgres => format!("octet_length({column})"),
                })
                .collect::<Vec<_>>()
                .join(" + ");
            let query = format!(
                "SELECT CAST(COALESCE(SUM({size}), 0) AS BIGINT) FROM {table} WHERE project = $1"
            );
            let bytes: i64 = sqlx::query_scalar(AssertSqlSafe(query))
                .bind(project)
                .fetch_one(&mut *connection)
                .await?;
            remaining = remaining
                .checked_sub(bytes)
                .filter(|remaining| *remaining >= 0)
                .ok_or(ValidationError::Limit("project bundle size"))?;
        }
        Ok(())
    }

    /// Decode and restore a portable project into an unused destination.
    pub async fn restore_project_bundle(
        &self,
        bytes: Vec<u8>,
        destination: Option<&str>,
        limits: Limits,
    ) -> Result<RestoreReceipt> {
        let bundle = tokio::task::spawn_blocking(move || ProjectBundle::decode(&bytes, limits))
            .await
            .map_err(std::io::Error::other)??;
        self.restore_bundle_as(bundle, destination, None).await
    }

    pub(crate) async fn restore_bundle_as(
        &self,
        bundle: ProjectBundle,
        destination: Option<&str>,
        actor: Option<&str>,
    ) -> Result<RestoreReceipt> {
        let mut project = bundle.manifest.project;
        if let Some(destination) = destination {
            validate_id(destination)?;
            project.id = destination.to_owned();
        }
        let mut tx = self.pool.begin().await?;
        sqlx::query(
            "INSERT INTO projects (id, title, organization, scope, archived) VALUES ($1, $2, $3, $4, 0)",
        )
        .bind(&project.id)
        .bind(&project.title)
        .bind(&project.organization)
        .bind(&project.scope)
        .execute(&mut *tx)
        .await
        .map_err(|error| constraint(error, "the restore project ID is already in use"))?;

        let mut all_runs = Vec::with_capacity(bundle.manifest.run_count);
        let mut all_reviews = Vec::with_capacity(bundle.manifest.review_count);
        for BundledSnapshot {
            snapshot,
            provenance,
            runs,
            reviews,
        } in bundle.snapshots
        {
            let dataset = snapshot.id.clone();
            let preview = Preview {
                id: snapshot.id.clone(),
                name: snapshot.name.clone(),
                source: snapshot.source.clone(),
                format: provenance.source_format,
                sha256: provenance.sha256,
                input_bytes: provenance
                    .input_bytes
                    .try_into()
                    .map_err(|_| ValidationError::Limit("original import size"))?,
                entities: snapshot.entities.len(),
                relationships: snapshot.relationships.len(),
            };
            self.insert_snapshot(&mut tx, &project.id, &Import { snapshot, preview })
                .await?;
            all_runs.extend(runs.into_iter().map(|run| (dataset.clone(), run)));
            all_reviews.extend(reviews.into_iter().map(|review| (dataset.clone(), review)));
        }
        // Sequences are global within each table, so preserve order across snapshots.
        all_runs.sort_unstable_by_key(|(_, run)| run.sequence);
        all_reviews.sort_unstable_by_key(|(_, review)| review.sequence);
        let mut run_sequences = BTreeMap::new();
        let mut review_sequences = BTreeMap::new();
        for (dataset, run) in all_runs {
            let sequence = sqlx::query_scalar(
                "INSERT INTO analysis_runs (project, dataset, recorded_at, assessment)
                 VALUES ($1, $2, $3, $4) RETURNING sequence",
            )
            .bind(&project.id)
            .bind(&dataset)
            .bind(&run.recorded_at)
            .bind(serde_json::to_string(&run.assessment)?)
            .fetch_one(&mut *tx)
            .await?;
            self.project_run(&mut tx, sequence, &run.assessment).await?;
            run_sequences.insert(run.sequence, sequence);
        }
        for (dataset, event) in all_reviews {
            let sequence = sqlx::query_scalar(
                "INSERT INTO reviews (project, dataset, finding, recorded_at, record)
                 VALUES ($1, $2, $3, $4, $5) RETURNING sequence",
            )
            .bind(&project.id)
            .bind(&dataset)
            .bind(&event.finding)
            .bind(event.recorded_at)
            .bind(serde_json::to_string(&event.review)?)
            .fetch_one(&mut *tx)
            .await?;
            Self::put_review_projection(
                &mut tx,
                &project.id,
                &dataset,
                &event.finding,
                sequence,
                event.review.status,
            )
            .await?;
            review_sequences.insert(event.sequence, sequence);
        }
        if project.archived {
            sqlx::query("UPDATE projects SET archived = 1 WHERE id = $1")
                .bind(&project.id)
                .execute(&mut *tx)
                .await?;
        }
        access::audit(&mut tx, actor, "restore_project", None, Some(&project.id)).await?;
        tx.commit().await?;
        Ok(RestoreReceipt {
            project,
            snapshots: bundle.manifest.snapshot_count,
            run_sequences,
            review_sequences,
        })
    }
}
