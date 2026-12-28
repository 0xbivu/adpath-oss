mod access;
mod audit;
mod deletion;
mod imports;
mod jobs;
mod oidc;
mod portability;
mod projections;
pub(crate) mod report_configurations;

use std::{fmt::Write as _, fs, path::Path};

use chrono::{DateTime, Utc};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sqlx::{
    Any, AnyPool, AssertSqlSafe, Row,
    any::{AnyConnectOptions, AnyPoolOptions, AnyRow},
};
use utoipa::{IntoParams, ToSchema};

pub use access::{
    AccountPage, AccountPageQuery, AccountPrincipal, AccountSummary, AuditEvent, IssuedCredential,
    LoginOutcome, ProjectMember, ProjectRole, ProjectToken, ProjectTokenScope, PrunedHistory,
};
pub use audit::{AuditEntry, AuditHistoryQuery, AuditPage};
pub(crate) use imports::{ImportCancellation, PreparedImport};
pub use jobs::AnalysisJob;
pub(crate) use jobs::ClaimedJob;
pub(crate) use oidc::validate_oidc_issuer;
pub use portability::RestoreReceipt;
pub use projections::{
    CurrentReview, FindingsPage, FindingsQuery, ProjectedFinding, ReviewSummary, RunSummary,
};

use crate::{
    analysis::Assessment,
    import::{Import, Preview},
    model::{Entity, Relationship, Snapshot, ValidationError, validate_id, validate_text},
};

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("{0} was not found")]
    Missing(&'static str),
    #[error("{0}")]
    Conflict(&'static str),
    #[error(transparent)]
    Invalid(#[from] ValidationError),
    #[error(transparent)]
    Sql(#[from] sqlx::Error),
    #[error(transparent)]
    Migrate(#[from] sqlx::migrate::MigrateError),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}

pub type Result<T> = std::result::Result<T, StoreError>;

const SNAPSHOT_MANIFEST: &str = "SELECT id, name, captured_at, source, source_format, sha256, input_bytes, entity_count, relationship_count
                                FROM snapshots WHERE project = $1 AND id = $2";

#[derive(Debug, Clone)]
pub struct Store {
    pool: AnyPool,
    backend: Backend,
    project_instance: Option<deletion::ProjectInstance>,
}

struct SnapshotMetadata<'a> {
    id: &'a str,
    name: &'a str,
    source: &'a str,
    captured_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Backend {
    Sqlite,
    Postgres,
}

#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct Project {
    pub id: String,
    pub title: String,
    pub organization: String,
    pub scope: String,
    #[serde(default)]
    pub archived: bool,
}

impl Project {
    pub(crate) fn validate(&self) -> std::result::Result<(), ValidationError> {
        validate_id(&self.id)?;
        validate_text("project title", &self.title, 200)?;
        validate_text("organization", &self.organization, 200)?;
        validate_text("scope", &self.scope, 5_000)?;
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub id: String,
    pub name: String,
    pub captured_at: String,
    pub source: String,
    pub source_format: String,
    pub sha256: String,
    pub input_bytes: i64,
    pub entity_count: i64,
    pub relationship_count: i64,
}

#[derive(Debug, Clone, Deserialize, IntoParams, ToSchema)]
#[serde(default, deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct PageQuery {
    pub after: String,
    pub limit: u32,
    pub q: String,
    pub kind: String,
}

impl Default for PageQuery {
    fn default() -> Self {
        Self {
            after: String::new(),
            limit: 50,
            q: String::new(),
            kind: String::new(),
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct EntityPage {
    pub items: Vec<Entity>,
    pub next: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct Neighborhood {
    pub entities: Vec<Entity>,
    pub relationships: Vec<Relationship>,
    pub complete: bool,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct Run {
    pub sequence: i64,
    pub recorded_at: String,
    pub assessment: Assessment,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Open,
    InProgress,
    Resolved,
    FalsePositive,
    RiskAccepted,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct Review {
    pub status: Status,
    pub note: String,
    pub owner: Option<String>,
    pub due: Option<chrono::NaiveDate>,
}

impl Review {
    pub(crate) fn validate(&self) -> std::result::Result<(), ValidationError> {
        validate_text("review note", &self.note, 5_000)?;
        if let Some(owner) = &self.owner {
            validate_text("review owner", owner, 200)?;
        }
        Ok(())
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ReviewEvent {
    pub sequence: i64,
    pub recorded_at: String,
    pub review: Review,
}

impl Store {
    pub async fn open(file: &Path) -> Result<Self> {
        protect_database_file(file)?;
        sqlx::any::install_default_drivers();
        let pool = AnyPoolOptions::new()
            .max_connections(4)
            .after_connect(|connection, _| {
                Box::pin(async move {
                    sqlx::query("PRAGMA foreign_keys = ON")
                        .execute(connection)
                        .await?;
                    Ok(())
                })
            })
            .connect_with(sqlite_options(file, "")?)
            .await?;
        // WAL mode persists in the database and applies to later connections.
        sqlx::query("PRAGMA journal_mode = WAL")
            .execute(&pool)
            .await?;
        sqlx::migrate!().run(&pool).await?;
        Ok(Self {
            pool,
            backend: Backend::Sqlite,
            project_instance: None,
        })
    }

    pub async fn open_postgres(url: &str) -> Result<Self> {
        let mut options: AnyConnectOptions = url.parse()?;
        if !matches!(options.database_url.scheme(), "postgres" | "postgresql") {
            return Err(
                ValidationError::Invalid("expected a PostgreSQL connection URL".into()).into(),
            );
        }
        if !options
            .database_url
            .query_pairs()
            .any(|(name, _)| matches!(name.as_ref(), "sslmode" | "ssl-mode"))
        {
            options
                .database_url
                .query_pairs_mut()
                .append_pair("sslmode", "verify-full");
        }
        sqlx::any::install_default_drivers();
        let pool = AnyPoolOptions::new()
            .max_connections(4)
            .connect_with(options)
            .await?;
        sqlx::migrate!("./migrations/postgres").run(&pool).await?;
        Ok(Self {
            pool,
            backend: Backend::Postgres,
            project_instance: None,
        })
    }

    pub async fn create_project(&self, project: &Project) -> Result<()> {
        self.create_project_as(project, None).await
    }

    pub(crate) async fn create_project_as(
        &self,
        project: &Project,
        actor: Option<&str>,
    ) -> Result<()> {
        project.validate()?;
        let mut tx = self.pool.begin().await?;
        sqlx::query("INSERT INTO projects (id, title, organization, scope, archived) VALUES ($1, $2, $3, $4, $5)")
            .bind(&project.id).bind(&project.title).bind(&project.organization)
            .bind(&project.scope).bind(i64::from(project.archived)).execute(&mut *tx).await
            .map_err(|error| constraint(error, "a project with this ID already exists"))?;
        access::audit(&mut tx, actor, "create_project", None, Some(&project.id)).await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn update_project(&self, project: &Project) -> Result<()> {
        self.update_project_as(project, None).await
    }

    pub(crate) async fn update_project_as(
        &self,
        project: &Project,
        actor: Option<&str>,
    ) -> Result<()> {
        project.validate()?;
        let mut tx = self.pool.begin().await?;
        self.lock_project(&mut tx, &project.id).await?;
        let changed = sqlx::query(
            "UPDATE projects SET title = $1, organization = $2, scope = $3, archived = $4 WHERE id = $5",
        )
        .bind(&project.title)
        .bind(&project.organization)
        .bind(&project.scope)
        .bind(i64::from(project.archived))
        .bind(&project.id)
        .execute(&mut *tx)
        .await?;
        if changed.rows_affected() == 0 {
            return Err(StoreError::Missing("project"));
        }
        if project.archived {
            sqlx::query(
                "UPDATE analysis_jobs SET cancel_requested = 1,
                state = CASE WHEN state = 'queued' THEN 'cancelled' ELSE state END,
                finished_at = CASE WHEN state = 'queued' THEN $2 ELSE finished_at END
                WHERE project = $1 AND state IN ('queued', 'running') AND cancel_requested = 0",
            )
            .bind(&project.id)
            .bind(access::now())
            .execute(&mut *tx)
            .await?;
        }
        let action = if project.archived {
            "archive_project"
        } else {
            "update_project"
        };
        access::audit(&mut tx, actor, action, None, Some(&project.id)).await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn project(&self, id: &str) -> Result<Project> {
        sqlx::query("SELECT id, title, organization, scope, archived FROM projects WHERE id = $1")
            .bind(id)
            .try_map(decode_project)
            .fetch_optional(&self.pool)
            .await?
            .ok_or(StoreError::Missing("project"))
    }

    pub async fn projects(&self) -> Result<Vec<Project>> {
        Ok(
            sqlx::query(
                "SELECT id, title, organization, scope, archived FROM projects ORDER BY id",
            )
            .try_map(decode_project)
            .fetch_all(&self.pool)
            .await?,
        )
    }

    pub async fn import(&self, project: &str, import: &Import) -> Result<()> {
        self.import_as(project, import, None).await
    }

    pub(crate) async fn import_as(
        &self,
        project: &str,
        import: &Import,
        actor: Option<&str>,
    ) -> Result<()> {
        let mut transaction = self.pool.begin().await?;
        self.insert_snapshot(&mut transaction, project, import)
            .await?;
        access::audit(
            &mut transaction,
            actor,
            "import_snapshot",
            Some(&import.snapshot.id),
            Some(project),
        )
        .await?;
        transaction.commit().await?;
        Ok(())
    }

    pub async fn seed_project(&self, project: &Project, imports: &[&Import]) -> Result<()> {
        project.validate()?;
        let mut transaction = self.pool.begin().await?;
        sqlx::query("INSERT INTO projects (id, title, organization, scope, archived) VALUES ($1, $2, $3, $4, 0)")
            .bind(&project.id).bind(&project.title).bind(&project.organization)
            .bind(&project.scope).execute(&mut *transaction).await
            .map_err(|error| constraint(error, "demo requires an unused project ID"))?;
        for import in imports {
            self.insert_snapshot(&mut transaction, &project.id, import)
                .await?;
        }
        transaction.commit().await?;
        Ok(())
    }

    async fn insert_snapshot(
        &self,
        transaction: &mut sqlx::Transaction<'_, Any>,
        project: &str,
        import: &Import,
    ) -> Result<()> {
        let snapshot = &import.snapshot;
        self.insert_snapshot_header(
            transaction,
            project,
            &import.preview,
            SnapshotMetadata {
                id: &snapshot.id,
                name: &snapshot.name,
                source: &snapshot.source,
                captured_at: snapshot.captured_at,
            },
            (snapshot.entities.len(), snapshot.relationships.len()),
        )
        .await?;
        for batch in snapshot.entities.chunks(128) {
            Self::insert_entity_batch(transaction, project, &snapshot.id, batch).await?;
        }
        for batch in snapshot.relationships.chunks(128) {
            Self::insert_relationship_batch(transaction, project, &snapshot.id, batch).await?;
        }
        Ok(())
    }

    async fn insert_snapshot_header(
        &self,
        transaction: &mut sqlx::Transaction<'_, Any>,
        project: &str,
        preview: &Preview,
        snapshot: SnapshotMetadata<'_>,
        counts: (usize, usize),
    ) -> Result<()> {
        if self.lock_project(transaction, project).await? != 0 {
            return Err(StoreError::Conflict("imports require an active project"));
        }
        let sql = "INSERT INTO snapshots
            (id, name, captured_at, source, source_format, sha256, input_bytes, entity_count, relationship_count, project)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)";
        sqlx::query(sql)
            .bind(snapshot.id)
            .bind(snapshot.name)
            .bind(snapshot.captured_at.to_rfc3339())
            .bind(snapshot.source)
            .bind(&preview.format)
            .bind(&preview.sha256)
            .bind(preview.input_bytes as i64)
            .bind(counts.0 as i64)
            .bind(counts.1 as i64)
            .bind(project)
            .execute(&mut **transaction)
            .await
            .map_err(|error| constraint(error, "this snapshot ID already exists in the project"))?;
        Ok(())
    }

    async fn insert_entity_batch(
        transaction: &mut sqlx::Transaction<'_, Any>,
        project: &str,
        dataset: &str,
        batch: &[Entity],
    ) -> Result<()> {
        let mut sql =
            String::from("INSERT INTO entities (project, dataset, id, name, kind, record) VALUES ");
        push_rows(&mut sql, batch.len(), 6);
        let mut insert = sqlx::query(AssertSqlSafe(sql));
        for entity in batch {
            insert = insert
                .bind(project)
                .bind(dataset)
                .bind(&entity.id)
                .bind(&entity.name)
                .bind(enum_name(&entity.kind)?)
                .bind(serde_json::to_string(entity)?);
        }
        insert.execute(&mut **transaction).await?;
        Ok(())
    }

    async fn insert_relationship_batch(
        transaction: &mut sqlx::Transaction<'_, Any>,
        project: &str,
        dataset: &str,
        batch: &[Relationship],
    ) -> Result<()> {
        let mut sql = String::from(
            "INSERT INTO relationships (project, dataset, id, source, target, kind, record) VALUES ",
        );
        push_rows(&mut sql, batch.len(), 7);
        let mut insert = sqlx::query(AssertSqlSafe(sql));
        for edge in batch {
            insert = insert
                .bind(project)
                .bind(dataset)
                .bind(&edge.id)
                .bind(&edge.from)
                .bind(&edge.to)
                .bind(enum_name(&edge.kind)?)
                .bind(serde_json::to_string(edge)?);
        }
        insert.execute(&mut **transaction).await?;
        Ok(())
    }

    pub async fn datasets(&self, project: &str) -> Result<Vec<Manifest>> {
        self.project(project).await?;
        Ok(sqlx::query_as("SELECT id, name, captured_at, source, source_format, sha256, input_bytes, entity_count, relationship_count
                          FROM snapshots WHERE project = $1 ORDER BY captured_at DESC, id")
            .bind(project).fetch_all(&self.pool).await?)
    }

    pub async fn manifest(&self, project: &str, dataset: &str) -> Result<Manifest> {
        sqlx::query_as(SNAPSHOT_MANIFEST)
            .bind(project)
            .bind(dataset)
            .fetch_optional(&self.pool)
            .await?
            .ok_or(StoreError::Missing("snapshot"))
    }

    pub async fn snapshot(
        &self,
        project: &str,
        dataset: &str,
        limits: crate::model::Limits,
    ) -> Result<Snapshot> {
        // Check bounds against the same database view as the loaded evidence.
        let mut tx = self.workspace_read().await?;
        let manifest: Manifest = sqlx::query_as(SNAPSHOT_MANIFEST)
            .bind(project)
            .bind(dataset)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or(StoreError::Missing("snapshot"))?;
        if manifest.input_bytes > limits.bytes as i64
            || manifest.entity_count > limits.entities as i64
            || manifest.relationship_count > limits.relationships as i64
        {
            return Err(ValidationError::Limit("stored snapshot size").into());
        }
        let snapshot = Self::read_snapshot(&mut tx, project, &manifest).await?;
        tx.commit().await?;
        self.check_project_instance().await?;
        Ok(snapshot)
    }

    async fn workspace_read(&self) -> Result<sqlx::Transaction<'static, Any>> {
        let mut tx = self.pool.begin().await?;
        if self.backend == Backend::Postgres {
            sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
                .execute(&mut *tx)
                .await?;
        }
        Ok(tx)
    }

    async fn read_snapshot(
        connection: &mut sqlx::AnyConnection,
        project: &str,
        manifest: &Manifest,
    ) -> Result<Snapshot> {
        let entities = decode_rows(
            sqlx::query_scalar(
                "SELECT record FROM entities WHERE project = $1 AND dataset = $2 ORDER BY id",
            )
            .bind(project)
            .bind(&manifest.id)
            .fetch_all(&mut *connection)
            .await?,
        )?;
        let relationships = decode_rows(
            sqlx::query_scalar(
                "SELECT record FROM relationships WHERE project = $1 AND dataset = $2 ORDER BY id",
            )
            .bind(project)
            .bind(&manifest.id)
            .fetch_all(&mut *connection)
            .await?,
        )?;
        let captured_at = manifest
            .captured_at
            .parse::<DateTime<Utc>>()
            .map_err(|_| ValidationError::Invalid("invalid stored capture time".into()))?;
        Ok(Snapshot {
            schema_version: 1,
            id: manifest.id.clone(),
            name: manifest.name.clone(),
            captured_at,
            source: manifest.source.clone(),
            entities,
            relationships,
        })
    }

    pub async fn entities(
        &self,
        project: &str,
        dataset: &str,
        page: &PageQuery,
    ) -> Result<EntityPage> {
        validate_page(page)?;
        self.manifest(project, dataset).await?;
        let escaped = page
            .q
            .replace('!', "!!")
            .replace('%', "!%")
            .replace('_', "!_");
        let like = match self.backend {
            Backend::Sqlite => "LIKE",
            Backend::Postgres => "ILIKE",
        };
        let sql = format!(
            "SELECT record FROM entities WHERE project = $1 AND dataset = $2 AND id > $3
             AND ($4 = '' OR kind = $4)
             AND (name {like} $5 ESCAPE '!' OR id {like} $5 ESCAPE '!') ORDER BY id LIMIT $6",
        );
        let mut items: Vec<Entity> = decode_rows(
            sqlx::query_scalar(AssertSqlSafe(sql))
                .bind(project)
                .bind(dataset)
                .bind(&page.after)
                .bind(&page.kind)
                .bind(format!("%{escaped}%"))
                .bind(i64::from(page.limit) + 1)
                .fetch_all(&self.pool)
                .await?,
        )?;
        let next = if items.len() > page.limit as usize {
            items.pop();
            items.last().map(|item| item.id.clone())
        } else {
            None
        };
        Ok(EntityPage { items, next })
    }

    pub async fn neighborhood(
        &self,
        project: &str,
        dataset: &str,
        id: &str,
        page: &PageQuery,
    ) -> Result<Neighborhood> {
        validate_page(page)?;
        let root = sqlx::query_scalar::<_, String>(
            "SELECT record FROM entities WHERE project = $1 AND dataset = $2 AND id = $3",
        )
        .bind(project)
        .bind(dataset)
        .bind(id)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(StoreError::Missing("entity"))?;
        let mut relationships: Vec<Relationship> = decode_rows(sqlx::query_scalar(
            "SELECT record FROM (
               SELECT id, record FROM relationships WHERE project = $1 AND dataset = $2 AND source = $3 AND ($4 = '' OR kind = $4)
               UNION ALL
               SELECT id, record FROM relationships WHERE project = $1 AND dataset = $2 AND target = $3 AND source <> target AND ($4 = '' OR kind = $4)
             ) AS adjacent ORDER BY id LIMIT $5")
            .bind(project).bind(dataset).bind(id).bind(&page.kind)
            .bind(i64::from(page.limit) + 1).fetch_all(&self.pool).await?)?;
        let complete = relationships.len() <= page.limit as usize;
        relationships.truncate(page.limit as usize);
        let neighbors = relationships
            .iter()
            .map(|edge| {
                if edge.from == id {
                    edge.to.as_str()
                } else {
                    edge.from.as_str()
                }
            })
            .filter(|&neighbor| neighbor != id)
            .collect::<std::collections::BTreeSet<_>>();
        let mut entities = vec![serde_json::from_str(&root)?];
        if !neighbors.is_empty() {
            let mut sql = String::from(
                "SELECT record FROM entities WHERE project = $1 AND dataset = $2 AND id IN ",
            );
            push_parameters(&mut sql, 3..3 + neighbors.len());
            sql.push_str(" ORDER BY id");
            let mut query = sqlx::query_scalar(AssertSqlSafe(sql))
                .bind(project)
                .bind(dataset);
            for neighbor in neighbors {
                query = query.bind(neighbor);
            }
            entities.extend(decode_rows::<Entity>(query.fetch_all(&self.pool).await?)?);
        }
        Ok(Neighborhood {
            entities,
            relationships,
            complete,
        })
    }

    pub async fn save_run(
        &self,
        project: &str,
        dataset: &str,
        assessment: &Assessment,
    ) -> Result<i64> {
        Ok(self
            .persist_run(project, dataset, assessment, None)
            .await?
            .0)
    }

    pub async fn record_run(
        &self,
        project: &str,
        dataset: &str,
        assessment: Assessment,
    ) -> Result<Run> {
        self.record_run_as(project, dataset, assessment, None).await
    }

    pub(crate) async fn record_run_as(
        &self,
        project: &str,
        dataset: &str,
        assessment: Assessment,
        actor: Option<&str>,
    ) -> Result<Run> {
        let (sequence, recorded_at) = self
            .persist_run(project, dataset, &assessment, actor)
            .await?;
        Ok(Run {
            sequence,
            recorded_at,
            assessment,
        })
    }

    async fn persist_run(
        &self,
        project: &str,
        dataset: &str,
        assessment: &Assessment,
        actor: Option<&str>,
    ) -> Result<(i64, String)> {
        let mut tx = self.pool.begin().await?;
        self.lock_project(&mut tx, project).await?;
        let run = self
            .insert_run(&mut tx, project, dataset, assessment)
            .await?;
        access::audit(
            &mut tx,
            actor,
            "run_assessment",
            Some(&run.0.to_string()),
            Some(project),
        )
        .await?;
        tx.commit().await?;
        Ok(run)
    }

    async fn insert_run(
        &self,
        connection: &mut sqlx::AnyConnection,
        project: &str,
        dataset: &str,
        assessment: &Assessment,
    ) -> Result<(i64, String)> {
        let (sequence, recorded_at) = sqlx::query_as("INSERT INTO analysis_runs (project, dataset, assessment) VALUES ($1, $2, $3) RETURNING sequence, recorded_at")
            .bind(project).bind(dataset).bind(serde_json::to_string(assessment)?).fetch_one(&mut *connection).await?;
        self.project_run(connection, sequence, assessment).await?;
        Ok((sequence, recorded_at))
    }

    pub async fn latest_run(&self, project: &str, dataset: &str) -> Result<Option<Run>> {
        let row: Option<(i64, String, String)> = sqlx::query_as(
            "SELECT sequence, recorded_at, assessment FROM analysis_runs WHERE project = $1 AND dataset = $2 ORDER BY sequence DESC LIMIT 1")
            .bind(project).bind(dataset).fetch_optional(&self.pool).await?;
        row.map(decode_run).transpose()
    }

    pub async fn analysis_run(&self, project: &str, dataset: &str, sequence: i64) -> Result<Run> {
        let row = sqlx::query_as(
            "SELECT sequence, recorded_at, assessment FROM analysis_runs
             WHERE project = $1 AND dataset = $2 AND sequence = $3",
        )
        .bind(project)
        .bind(dataset)
        .bind(sequence)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(StoreError::Missing("analysis run"))?;
        decode_run(row)
    }

    pub(crate) async fn analysis_run_for_render(
        &self,
        project: &str,
        dataset: &str,
        sequence: Option<i64>,
        max_bytes: i64,
    ) -> Result<Run> {
        let sql = match self.backend {
            Backend::Sqlite => "SELECT sequence, recorded_at,
                CASE WHEN length(CAST(assessment AS BLOB)) <= $4 THEN assessment END
                FROM analysis_runs WHERE project = $1 AND dataset = $2
                AND sequence = COALESCE($3, (SELECT MAX(sequence) FROM analysis_runs WHERE project = $1 AND dataset = $2))",
            Backend::Postgres => "SELECT sequence, recorded_at,
                CASE WHEN octet_length(assessment) <= $4 THEN assessment END
                FROM analysis_runs WHERE project = $1 AND dataset = $2
                AND sequence = COALESCE($3, (SELECT MAX(sequence) FROM analysis_runs WHERE project = $1 AND dataset = $2))",
        };
        let (sequence, recorded_at, data): (i64, String, Option<String>) = sqlx::query_as(sql)
            .bind(project)
            .bind(dataset)
            .bind(sequence)
            .bind(max_bytes)
            .fetch_optional(&self.pool)
            .await?
            .ok_or(StoreError::Missing("analysis run"))?;
        let data = data.ok_or(ValidationError::Limit("formatted report input size"))?;
        decode_run((sequence, recorded_at, data))
    }

    pub async fn save_review(
        &self,
        project: &str,
        dataset: &str,
        finding: &str,
        review: &Review,
    ) -> Result<i64> {
        self.save_review_as(project, dataset, finding, review, None)
            .await
    }

    pub(crate) async fn save_review_as(
        &self,
        project: &str,
        dataset: &str,
        finding: &str,
        review: &Review,
        actor: Option<&str>,
    ) -> Result<i64> {
        review.validate()?;
        let mut tx = self.pool.begin().await?;
        self.lock_project(&mut tx, project).await?;
        // Check only the indexed findings of the latest run for this snapshot.
        let sequence: i64 = sqlx::query_scalar(
            "INSERT INTO reviews (project, dataset, finding, record)
             SELECT $3, $4, $1, $2 WHERE EXISTS (
                SELECT 1 FROM analysis_run_findings WHERE id = $1 AND run_sequence = (
                    SELECT sequence FROM analysis_runs WHERE project = $3 AND dataset = $4 ORDER BY sequence DESC LIMIT 1
                )
             ) RETURNING sequence",
        ).bind(finding).bind(serde_json::to_string(review)?).bind(project).bind(dataset)
            .fetch_optional(&mut *tx).await?.ok_or(StoreError::Missing("finding in latest analysis"))?;
        Self::put_review_projection(&mut tx, project, dataset, finding, sequence, review.status)
            .await?;
        access::audit(
            &mut tx,
            actor,
            "record_finding_review",
            Some(&sequence.to_string()),
            Some(project),
        )
        .await?;
        tx.commit().await?;
        Ok(sequence)
    }

    async fn put_review_projection(
        connection: &mut sqlx::AnyConnection,
        project: &str,
        dataset: &str,
        finding: &str,
        sequence: i64,
        status: Status,
    ) -> Result<()> {
        sqlx::query(
            "INSERT INTO analysis_current_reviews (project, dataset, finding, sequence, status)
           VALUES ($1, $2, $3, $4, $5) ON CONFLICT (project, dataset, finding) DO UPDATE SET
              sequence = excluded.sequence, status = excluded.status
           WHERE analysis_current_reviews.sequence < excluded.sequence",
        )
        .bind(project)
        .bind(dataset)
        .bind(finding)
        .bind(sequence)
        .bind(enum_name(&status)?)
        .execute(connection)
        .await?;
        Ok(())
    }

    pub async fn reviews(
        &self,
        project: &str,
        dataset: &str,
        finding: &str,
    ) -> Result<Vec<ReviewEvent>> {
        self.manifest(project, dataset).await?;
        let rows: Vec<(i64, String, String)> = sqlx::query_as(
            "SELECT sequence, recorded_at, record FROM reviews WHERE project = $1 AND dataset = $2 AND finding = $3
             ORDER BY sequence DESC LIMIT 100")
            .bind(project).bind(dataset).bind(finding).fetch_all(&self.pool).await?;
        rows.into_iter()
            .map(|(sequence, recorded_at, json)| {
                Ok(ReviewEvent {
                    sequence,
                    recorded_at,
                    review: serde_json::from_str(&json)?,
                })
            })
            .collect()
    }

    pub async fn restore(input: &Path, destination: &Path) -> Result<()> {
        if !fs::symlink_metadata(input)?.is_file() {
            return Err(ValidationError::Invalid(
                "restore requires a regular ADPath backup file".into(),
            )
            .into());
        }
        sqlx::any::install_default_drivers();
        let source = AnyPoolOptions::new()
            .max_connections(1)
            .connect_with(sqlite_options(input, "?mode=ro&immutable=1")?)
            .await?;
        let integrity: String = sqlx::query_scalar("PRAGMA integrity_check")
            .fetch_one(&source)
            .await?;
        if integrity != "ok" {
            return Err(ValidationError::Invalid("backup integrity check failed".into()).into());
        }
        sqlx::query("SELECT id, scope FROM projects LIMIT 1")
            .execute(&source)
            .await?;
        sqlx::query("SELECT checksum FROM _sqlx_migrations WHERE success = 1 LIMIT 1")
            .fetch_one(&source)
            .await?;
        let result = backup_sqlite(&source, destination).await;
        source.close().await;
        result
    }

    pub async fn backup(&self, destination: &Path) -> Result<()> {
        if self.backend == Backend::Postgres {
            return Err(StoreError::Conflict(
                "use PostgreSQL backup tools for this database",
            ));
        }
        backup_sqlite(&self.pool, destination).await
    }
}

async fn backup_sqlite(pool: &AnyPool, destination: &Path) -> Result<()> {
    let mut file = tempfile::Builder::new()
        .prefix(".adpath-backup-")
        .tempfile_in(
            destination
                .parent()
                .filter(|dir| !dir.as_os_str().is_empty())
                .unwrap_or(Path::new(".")),
        )?;
    let temporary = file
        .path()
        .to_str()
        .ok_or_else(|| ValidationError::Invalid("backup path must be UTF-8".into()))?;
    sqlx::query("VACUUM INTO $1")
        .bind(temporary)
        .execute(pool)
        .await?;
    file.as_file_mut().sync_all()?;
    file.persist_noclobber(destination)
        .map_err(|error| error.error)?;
    Ok(())
}

fn sqlite_options(file: &Path, query: &str) -> Result<AnyConnectOptions> {
    let absolute = std::path::absolute(file)?;
    let path = absolute
        .to_str()
        .ok_or_else(|| ValidationError::Invalid("SQLite database path must be UTF-8".into()))?;
    let path = utf8_percent_encode(path, NON_ALPHANUMERIC);
    Ok(format!("sqlite:{path}{query}").parse()?)
}

fn decode_run((sequence, recorded_at, assessment): (i64, String, String)) -> Result<Run> {
    Ok(Run {
        sequence,
        recorded_at,
        assessment: serde_json::from_str(&assessment)?,
    })
}

fn decode_project(row: AnyRow) -> sqlx::Result<Project> {
    Ok(Project {
        id: row.try_get("id")?,
        title: row.try_get("title")?,
        organization: row.try_get("organization")?,
        scope: row.try_get("scope")?,
        archived: row.try_get::<i64, _>("archived")? != 0,
    })
}

fn push_rows(sql: &mut String, rows: usize, columns: usize) {
    for row in 0..rows {
        if row > 0 {
            sql.push_str(", ");
        }
        let first = row * columns + 1;
        push_parameters(sql, first..first + columns);
    }
}

fn push_parameters(sql: &mut String, parameters: std::ops::Range<usize>) {
    sql.push('(');
    for (position, parameter) in parameters.enumerate() {
        if position > 0 {
            sql.push_str(", ");
        }
        write!(sql, "${parameter}").expect("writing into a String cannot fail");
    }
    sql.push(')');
}

fn validate_page(page: &PageQuery) -> Result<()> {
    if !(1..=200).contains(&page.limit)
        || page.q.len() > 128
        || page.kind.len() > 40
        || page.after.len() > 128
        || [&page.q, &page.kind, &page.after]
            .iter()
            .any(|value| value.contains('\0'))
    {
        return Err(ValidationError::Invalid(
            "page limit must be 1–200 and filters must fit their length limits".into(),
        )
        .into());
    }
    Ok(())
}

fn enum_name(value: &impl Serialize) -> Result<String> {
    let serialized = serde_json::to_value(value)?;
    serialized
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| ValidationError::Invalid("expected a string enum".into()).into())
}

fn decode_rows<T: DeserializeOwned>(rows: Vec<String>) -> Result<Vec<T>> {
    rows.iter()
        .map(|json| Ok(serde_json::from_str(json)?))
        .collect()
}

fn constraint(error: sqlx::Error, message: &'static str) -> StoreError {
    if error
        .as_database_error()
        .is_some_and(|error| error.is_unique_violation())
    {
        StoreError::Conflict(message)
    } else {
        error.into()
    }
}

fn protect_database_file(file: &Path) -> Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    match options.open(file) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            let metadata = fs::symlink_metadata(file)?;
            if !metadata.is_file() {
                return Err(
                    ValidationError::Invalid("database must be a regular file".into()).into(),
                );
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if metadata.permissions().mode() & 0o077 != 0 {
                    return Err(ValidationError::Invalid(
                        "database permissions must restrict access to its owner (chmod 600)".into(),
                    )
                    .into());
                }
            }
        }
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

#[cfg(test)]
mod tests;
