use super::*;

#[derive(Debug, Deserialize, IntoParams)]
#[serde(default, deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct AuditHistoryQuery {
    pub limit: u32,
    pub after: Option<String>,
    pub project: Option<String>,
    pub actor: Option<String>,
    pub action: Option<String>,
    pub result: Option<String>,
}

impl Default for AuditHistoryQuery {
    fn default() -> Self {
        Self {
            limit: 50,
            after: None,
            project: None,
            actor: None,
            action: None,
            result: None,
        }
    }
}

#[derive(Serialize, sqlx::FromRow, ToSchema)]
pub struct AuditEntry {
    pub event_id: String,
    #[serde(flatten)]
    #[sqlx(flatten)]
    pub event: AuditEvent,
}

#[derive(Serialize, ToSchema)]
pub struct AuditPage {
    pub items: Vec<AuditEntry>,
    pub next: Option<String>,
}

#[derive(Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Filters<'a> {
    project: Option<&'a str>,
    actor: Option<&'a str>,
    action: Option<&'a str>,
    result: Option<&'a str>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Cursor<'a> {
    recorded_at: i64,
    event_id: String,
    #[serde(borrow)]
    filters: Filters<'a>,
}

impl Store {
    pub async fn audit_history(&self, page: &AuditHistoryQuery) -> Result<AuditPage> {
        if !(1..=200).contains(&page.limit) {
            return Err(ValidationError::Invalid("audit limit must be 1–200".into()).into());
        }
        let filters = Filters {
            project: page.project.as_deref(),
            actor: page.actor.as_deref(),
            action: page.action.as_deref(),
            result: page.result.as_deref(),
        };
        for value in [filters.project, filters.actor, filters.action]
            .into_iter()
            .flatten()
        {
            validate_id(value)?;
        }
        if filters.result.is_some_and(|result| {
            !matches!(result, "succeeded" | "denied" | "failed" | "cancelled")
        }) {
            return Err(ValidationError::Invalid("unknown audit result".into()).into());
        }
        let (recorded_at, event_id) = match page.after.as_deref() {
            Some(after) => decode_cursor(after, &filters)?,
            None => (i64::MAX, String::new()),
        };
        // Emit exact predicates for supplied filters so both databases can use their indexes.
        let mut sql = String::from(
            "SELECT id AS event_id, actor, action, subject, project, result, recorded_at
             FROM access_audit WHERE (recorded_at, id) < ($1, $2)",
        );
        let mut values = Vec::new();
        for (column, value) in [
            ("project", filters.project),
            ("actor", filters.actor),
            ("action", filters.action),
            ("result", filters.result),
        ] {
            if let Some(value) = value {
                values.push(value);
                write!(sql, " AND {column} = ${}", values.len() + 3)
                    .expect("writing to a String cannot fail");
            }
        }
        sql.push_str(" ORDER BY recorded_at DESC, id DESC LIMIT $3");
        let mut query = sqlx::query_as::<_, AuditEntry>(AssertSqlSafe(sql))
            .bind(recorded_at)
            .bind(event_id)
            .bind(i64::from(page.limit) + 1);
        for value in values {
            query = query.bind(value);
        }
        let mut items = query.fetch_all(&self.pool).await?;
        let has_next = items.len() > page.limit as usize;
        items.truncate(page.limit as usize);
        let next = items
            .last()
            .filter(|_| has_next)
            .map(|last| {
                serde_json::to_string(&Cursor {
                    recorded_at: last.event.recorded_at,
                    event_id: last.event_id.clone(),
                    filters,
                })
            })
            .transpose()?;
        Ok(AuditPage { items, next })
    }
}

fn decode_cursor(after: &str, filters: &Filters<'_>) -> Result<(i64, String)> {
    let invalid = || ValidationError::Invalid("audit cursor does not match these filters".into());
    if after.len() > 1024 {
        return Err(invalid().into());
    }
    let cursor: Cursor<'_> = serde_json::from_str(after).map_err(|_| invalid())?;
    if &cursor.filters != filters
        || cursor.recorded_at < 0
        || cursor.event_id.len() != 32
        || !cursor
            .event_id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(invalid().into());
    }
    Ok((cursor.recorded_at, cursor.event_id))
}
