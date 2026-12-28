use super::*;
use crate::report_render::{Format, Options};

#[cfg(test)]
mod tests;

const MAX_SAFE_INTEGER: i64 = 9_007_199_254_740_991;

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct ConfigurationInput {
    pub expected_version: i64,
    pub name: String,
    pub run: i64,
    pub format: Format,
    #[serde(default)]
    pub options: Options,
}

#[derive(Serialize, ToSchema)]
pub(crate) struct Configuration {
    pub id: String,
    pub version: i64,
    pub name: String,
    pub run: i64,
    pub format: Format,
    pub options: Options,
    pub recorded_at: String,
    pub author: Option<String>,
}

#[derive(Serialize, ToSchema)]
pub(crate) struct ConfigurationPage<C: Serialize> {
    pub items: Vec<Configuration>,
    pub next: Option<C>,
}

#[derive(Serialize, Deserialize)]
struct Rendering {
    format: Format,
    options: Options,
}

#[derive(sqlx::FromRow)]
struct Row {
    id: String,
    version: i64,
    name: String,
    run_sequence: i64,
    rendering: String,
    recorded_at: String,
    author: Option<String>,
}

impl Row {
    fn configuration(self) -> Result<Configuration> {
        let Rendering { format, options } = serde_json::from_str(&self.rendering)?;
        Ok(Configuration {
            id: self.id,
            version: self.version,
            name: self.name,
            run: self.run_sequence,
            format,
            options,
            recorded_at: self.recorded_at,
            author: self.author,
        })
    }
}

fn page_limit(limit: u32) -> Result<i64> {
    if !(1..=200).contains(&limit) {
        return Err(
            ValidationError::Invalid("report configuration limit must be 1–200".into()).into(),
        );
    }
    Ok(i64::from(limit) + 1)
}

impl Store {
    pub(crate) async fn report_configurations(
        &self,
        project: &str,
        dataset: &str,
        after: &str,
        limit: u32,
    ) -> Result<ConfigurationPage<String>> {
        let query_limit = page_limit(limit)?;
        if !after.is_empty() {
            validate_id(after)?;
        }
        self.manifest(project, dataset).await?;
        let mut rows = sqlx::query_as::<_, Row>(
            "SELECT saved.id, saved.version, saved.name, saved.run_sequence, saved.rendering, saved.recorded_at, saved.author
             FROM (
                SELECT id, MAX(version) AS version FROM report_configuration_versions
                WHERE project = $1 AND dataset = $2 AND id > $3 GROUP BY id ORDER BY id LIMIT $4
             ) latest JOIN report_configuration_versions saved
             ON saved.project = $1 AND saved.dataset = $2 AND saved.id = latest.id AND saved.version = latest.version
             ORDER BY saved.id",
        )
        .bind(project).bind(dataset).bind(after).bind(query_limit).fetch_all(&self.pool).await?;
        let has_next = rows.len() > limit as usize;
        rows.truncate(limit as usize);
        Ok(ConfigurationPage {
            next: rows.last().filter(|_| has_next).map(|row| row.id.clone()),
            items: rows
                .into_iter()
                .map(Row::configuration)
                .collect::<Result<_>>()?,
        })
    }

    pub(crate) async fn report_configuration_versions(
        &self,
        project: &str,
        dataset: &str,
        id: &str,
        before: Option<i64>,
        limit: u32,
    ) -> Result<ConfigurationPage<i64>> {
        validate_id(id)?;
        let query_limit = page_limit(limit)?;
        if before.is_some_and(|version| !(1..=MAX_SAFE_INTEGER).contains(&version)) {
            return Err(
                ValidationError::Invalid("invalid report configuration cursor".into()).into(),
            );
        }
        self.manifest(project, dataset).await?;
        let mut rows = sqlx::query_as::<_, Row>(
            "SELECT id, version, name, run_sequence, rendering, recorded_at, author FROM report_configuration_versions
             WHERE project = $1 AND dataset = $2 AND id = $3 AND version < $4 ORDER BY version DESC LIMIT $5",
        )
        .bind(project).bind(dataset).bind(id).bind(before.unwrap_or(i64::MAX)).bind(query_limit)
        .fetch_all(&self.pool).await?;
        if before.is_none() && rows.is_empty() {
            return Err(StoreError::Missing("report configuration"));
        }
        let has_next = rows.len() > limit as usize;
        rows.truncate(limit as usize);
        Ok(ConfigurationPage {
            next: rows.last().filter(|_| has_next).map(|row| row.version),
            items: rows
                .into_iter()
                .map(Row::configuration)
                .collect::<Result<_>>()?,
        })
    }

    pub(crate) async fn report_configuration(
        &self,
        project: &str,
        dataset: &str,
        id: &str,
        version: i64,
    ) -> Result<Configuration> {
        validate_id(id)?;
        if !(1..=MAX_SAFE_INTEGER).contains(&version) {
            return Err(
                ValidationError::Invalid("invalid report configuration version".into()).into(),
            );
        }
        sqlx::query_as::<_, Row>(
            "SELECT id, version, name, run_sequence, rendering, recorded_at, author FROM report_configuration_versions
             WHERE project = $1 AND dataset = $2 AND id = $3 AND version = $4",
        )
        .bind(project).bind(dataset).bind(id).bind(version)
        .fetch_optional(&self.pool).await?
        .ok_or(StoreError::Missing("report configuration version"))?
        .configuration()
    }

    pub(crate) async fn save_report_configuration(
        &self,
        project: &str,
        dataset: &str,
        id: &str,
        input: ConfigurationInput,
        actor: Option<&str>,
    ) -> Result<Configuration> {
        validate_id(id)?;
        let name = input.name.trim();
        validate_text("report configuration name", name, 200)?;
        if !(1..=MAX_SAFE_INTEGER).contains(&input.run)
            || !(0..MAX_SAFE_INTEGER).contains(&input.expected_version)
        {
            return Err(ValidationError::Invalid(
                "invalid saved run or report configuration version".into(),
            )
            .into());
        }
        input
            .options
            .validate()
            .map_err(|error| ValidationError::Invalid(error.into()))?;
        let rendering = serde_json::to_string(&Rendering {
            format: input.format,
            options: input.options,
        })?;
        let mut tx = self.pool.begin().await?;
        if self.lock_project(&mut tx, project).await? != 0 {
            return Err(StoreError::Conflict("An active project is required."));
        }
        let row = sqlx::query_as::<_, Row>(
            "INSERT INTO report_configuration_versions (project, dataset, id, version, name, run_sequence, rendering, author)
             SELECT $1, $2, $3, $4, $5, $6, $7, $8
             WHERE EXISTS (
                SELECT 1 FROM analysis_runs
                WHERE project = $1 AND dataset = $2 AND sequence = $6
             ) AND COALESCE((
                SELECT MAX(version) FROM report_configuration_versions WHERE project = $1 AND dataset = $2 AND id = $3
             ), 0) = $9
             ON CONFLICT (project, dataset, id, version) DO NOTHING
             RETURNING id, version, name, run_sequence, rendering, recorded_at, author",
        )
        .bind(project).bind(dataset).bind(id).bind(input.expected_version + 1).bind(name).bind(input.run)
        .bind(rendering).bind(actor).bind(input.expected_version).fetch_optional(&mut *tx).await?;
        let Some(row) = row else {
            tx.rollback().await?;
            self.require_run(project, dataset, input.run).await?;
            return Err(StoreError::Conflict(
                "The report configuration changed. Reload its latest version.",
            ));
        };
        let saved = row.configuration()?;
        access::audit(
            &mut tx,
            actor,
            "save_report_configuration",
            Some(id),
            Some(project),
        )
        .await?;
        tx.commit().await?;
        Ok(saved)
    }
}
