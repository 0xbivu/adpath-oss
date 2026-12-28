use std::{
    fmt::Write as _,
    time::{SystemTime, UNIX_EPOCH},
};

use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier, password_hash::SaltString};
use sha2::{Digest, Sha256};
use tokio::sync::OwnedSemaphorePermit;
use zeroize::Zeroizing;

use super::*;

#[derive(Clone, Copy, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProjectRole {
    Analyst,
    Reviewer,
    Viewer,
}

#[derive(Clone, Copy, Debug, Serialize, ToSchema, clap::ValueEnum)]
#[serde(rename_all = "snake_case")]
pub enum ProjectTokenScope {
    Read,
    Review,
    Assessment,
    Membership,
}

impl ProjectTokenScope {
    pub fn name(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Review => "review",
            Self::Assessment => "assessment",
            Self::Membership => "membership",
        }
    }

    fn from_name(name: &str) -> Option<Self> {
        match name {
            "read" => Some(Self::Read),
            "review" => Some(Self::Review),
            "assessment" => Some(Self::Assessment),
            "membership" => Some(Self::Membership),
            _ => None,
        }
    }
}

impl ProjectRole {
    fn from_name(name: &str) -> Option<Self> {
        match name {
            "analyst" => Some(Self::Analyst),
            "reviewer" => Some(Self::Reviewer),
            "viewer" => Some(Self::Viewer),
            _ => None,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Analyst => "analyst",
            Self::Reviewer => "reviewer",
            Self::Viewer => "viewer",
        }
    }
}

#[derive(Clone, Serialize, ToSchema)]
pub struct AccountPrincipal {
    pub username: String,
    pub administrator: bool,
    pub project: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operation_scope: Option<ProjectTokenScope>,
    #[serde(skip)]
    pub(crate) credential: String,
    #[serde(skip)]
    pub(crate) revision: i64,
}

#[derive(Serialize, ToSchema)]
pub struct AccountSummary {
    pub username: String,
    pub administrator: bool,
    pub active: bool,
}

#[derive(Serialize, ToSchema)]
pub struct ProjectMember {
    pub username: String,
    pub role: ProjectRole,
}

#[derive(Serialize, ToSchema)]
pub struct ProjectToken {
    pub id: String,
    pub username: String,
    pub operation_scope: ProjectTokenScope,
    pub expires_at: i64,
    pub revoked_at: Option<i64>,
    pub active: bool,
}

#[derive(Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct AccountPageQuery {
    pub after: Option<String>,
    pub limit: Option<u32>,
}

#[derive(Serialize, ToSchema)]
pub struct AccountPage<T> {
    pub items: Vec<T>,
    pub next: Option<String>,
}

impl AccountPageQuery {
    fn bounds(&self) -> Result<(&str, u32)> {
        if let Some(after) = &self.after {
            validate_id(after)?;
        }
        let limit = self.limit.unwrap_or(50);
        if !(1..=200).contains(&limit) {
            return Err(ValidationError::Invalid("account page limit must be 1–200".into()).into());
        }
        Ok((self.after.as_deref().unwrap_or_default(), limit))
    }
}

impl<T> AccountPage<T> {
    fn from_rows(mut items: Vec<T>, limit: u32, key: impl FnOnce(&T) -> &str) -> Self {
        let next = if items.len() > limit as usize {
            items.pop();
            items.last().map(|item| key(item).to_owned())
        } else {
            None
        };
        Self { items, next }
    }
}

#[derive(Serialize, ToSchema)]
pub struct IssuedCredential {
    pub id: String,
    pub token: String,
    pub expires_at: i64,
}

pub enum LoginOutcome {
    Issued(IssuedCredential),
    Denied,
    Throttled,
}

#[derive(Serialize, sqlx::FromRow, ToSchema)]
pub struct AuditEvent {
    pub actor: Option<String>,
    pub action: String,
    pub subject: Option<String>,
    pub project: Option<String>,
    pub result: String,
    pub recorded_at: i64,
}

#[derive(Serialize)]
pub struct PrunedHistory {
    pub credentials: u64,
    pub jobs: u64,
    pub audit_events: u64,
}

impl Store {
    pub async fn accounts_configured(&self) -> Result<bool> {
        Ok(sqlx::query_scalar::<_, String>(
            "SELECT username FROM access_accounts WHERE administrator = 1",
        )
        .fetch_optional(&self.pool)
        .await?
        .is_some())
    }

    pub async fn create_account(
        &self,
        username: &str,
        password: Zeroizing<String>,
        administrator: bool,
    ) -> Result<()> {
        self.create_account_as(username, password, administrator, None, None)
            .await
    }

    pub(crate) async fn list_accounts(
        &self,
        page: &AccountPageQuery,
    ) -> Result<AccountPage<AccountSummary>> {
        let (after, limit) = page.bounds()?;
        let rows = sqlx::query("SELECT username, administrator, active FROM access_accounts WHERE username > $1 ORDER BY username LIMIT $2")
            .bind(after).bind(i64::from(limit) + 1)
            .try_map(|row: AnyRow| Ok(AccountSummary {
                username: row.try_get("username")?,
                administrator: row.try_get::<i64, _>("administrator")? != 0,
                active: row.try_get::<i64, _>("active")? != 0,
            }))
            .fetch_all(&self.pool).await?;
        Ok(AccountPage::from_rows(rows, limit, |item| &item.username))
    }

    pub(crate) async fn list_project_members(
        &self,
        project: &str,
        page: &AccountPageQuery,
    ) -> Result<AccountPage<ProjectMember>> {
        validate_id(project)?;
        let (after, limit) = page.bounds()?;
        self.project(project).await?;
        let rows = sqlx::query("SELECT username, role FROM access_memberships WHERE project = $1 AND username > $2 ORDER BY username LIMIT $3")
            .bind(project).bind(after).bind(i64::from(limit) + 1)
            .try_map(|row: AnyRow| Ok(ProjectMember {
                username: row.try_get("username")?,
                role: ProjectRole::from_name(row.try_get("role")?).ok_or_else(|| sqlx::Error::Protocol("unknown project role".into()))?,
            }))
            .fetch_all(&self.pool).await?;
        Ok(AccountPage::from_rows(rows, limit, |item| &item.username))
    }

    pub(crate) async fn create_account_as(
        &self,
        username: &str,
        password: Zeroizing<String>,
        administrator: bool,
        actor: Option<&str>,
        permit: Option<OwnedSemaphorePermit>,
    ) -> Result<()> {
        validate_id(username)?;
        let hash = password_hash(password, permit).await?;
        let mut tx = self.pool.begin().await?;
        let inserted = if administrator {
            sqlx::query("INSERT INTO access_accounts (username, password_hash, administrator) VALUES ($1, $2, 1)")
                .bind(username).bind(hash).execute(&mut *tx).await
                .map_err(|error| constraint(error, "administrator already initialized"))?
        } else {
            sqlx::query("INSERT INTO access_accounts (username, password_hash, administrator)
                         SELECT $1, $2, 0 FROM access_accounts WHERE administrator = 1 AND active = 1")
                .bind(username).bind(hash).execute(&mut *tx).await
                .map_err(|error| constraint(error, "account username already exists"))?
        };
        if inserted.rows_affected() == 0 {
            return Err(StoreError::Conflict("initialize the administrator first"));
        }
        audit(
            &mut tx,
            actor,
            if administrator {
                "initialize_administrator"
            } else {
                "create_account"
            },
            Some(username),
            None,
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn reset_account_password(
        &self,
        username: &str,
        password: Zeroizing<String>,
    ) -> Result<()> {
        self.reset_account_password_as(username, password, None, None)
            .await
    }

    pub(crate) async fn reset_account_password_as(
        &self,
        username: &str,
        password: Zeroizing<String>,
        actor: Option<&str>,
        permit: Option<OwnedSemaphorePermit>,
    ) -> Result<()> {
        validate_id(username)?;
        let hash = password_hash(password, permit).await?;
        let mut tx = self.pool.begin().await?;
        let result = sqlx::query(
            "UPDATE access_accounts SET password_hash = $2, revision = revision + 1,
            active = CASE WHEN administrator = 1 THEN 1 ELSE active END
            WHERE username = $1 AND (administrator = 0 OR $3 = 1)",
        )
        .bind(username)
        .bind(hash)
        .bind(i64::from(actor.is_none()))
        .execute(&mut *tx)
        .await?;
        if result.rows_affected() == 0 {
            return Err(StoreError::Missing("account"));
        }
        audit(&mut tx, actor, "reset_password", Some(username), None).await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn set_account_active(&self, username: &str, active: bool) -> Result<()> {
        self.set_account_active_as(username, active, None).await
    }

    pub(crate) async fn set_account_active_as(
        &self,
        username: &str,
        active: bool,
        actor: Option<&str>,
    ) -> Result<()> {
        validate_id(username)?;
        let mut tx = self.pool.begin().await?;
        let result = sqlx::query(
            "UPDATE access_accounts SET active = $2, revision = revision + 1
                                  WHERE username = $1 AND administrator = 0",
        )
        .bind(username)
        .bind(i64::from(active))
        .execute(&mut *tx)
        .await?;
        if result.rows_affected() == 0 {
            return Err(StoreError::Missing("non-administrator account"));
        }
        audit(
            &mut tx,
            actor,
            if active {
                "enable_account"
            } else {
                "disable_account"
            },
            Some(username),
            None,
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn grant_project_access(
        &self,
        project: &str,
        username: &str,
        role: ProjectRole,
    ) -> Result<()> {
        self.grant_project_access_as(project, username, role, None)
            .await
    }

    pub(crate) async fn grant_project_access_as(
        &self,
        project: &str,
        username: &str,
        role: ProjectRole,
        actor: Option<&str>,
    ) -> Result<()> {
        validate_id(project)?;
        validate_id(username)?;
        let mut tx = self.pool.begin().await?;
        self.lock_project(&mut tx, project).await?;
        let result = sqlx::query(
            "INSERT INTO access_memberships (id, project, username, role)
            SELECT $1, p.id, a.username, $4 FROM projects p CROSS JOIN access_accounts a
            WHERE p.id = $2 AND a.username = $3 AND a.administrator = 0
            ON CONFLICT (project, username) DO UPDATE SET role = excluded.role",
        )
        .bind(random_hex::<16>()?)
        .bind(project)
        .bind(username)
        .bind(role.name())
        .execute(&mut *tx)
        .await?;
        if result.rows_affected() == 0 {
            return Err(StoreError::Missing("project or non-administrator account"));
        }
        audit(&mut tx, actor, role.name(), Some(username), Some(project)).await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn remove_project_access(&self, project: &str, username: &str) -> Result<()> {
        self.remove_project_access_as(project, username, None).await
    }

    pub(crate) async fn remove_project_access_as(
        &self,
        project: &str,
        username: &str,
        actor: Option<&str>,
    ) -> Result<()> {
        validate_id(project)?;
        validate_id(username)?;
        let mut tx = self.pool.begin().await?;
        self.lock_project(&mut tx, project).await?;
        let result =
            sqlx::query("DELETE FROM access_memberships WHERE project = $1 AND username = $2")
                .bind(project)
                .bind(username)
                .execute(&mut *tx)
                .await?;
        if result.rows_affected() == 0 {
            return Err(StoreError::Missing("project membership"));
        }
        audit(
            &mut tx,
            actor,
            "remove_membership",
            Some(username),
            Some(project),
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn login(
        &self,
        username: &str,
        password: Zeroizing<String>,
        permit: OwnedSemaphorePermit,
    ) -> Result<LoginOutcome> {
        let timestamp = now();
        let permit_login = sqlx::query("INSERT INTO access_login_window (singleton, window_start, attempts)
            VALUES (1, $1, 1) ON CONFLICT (singleton) DO UPDATE SET
              window_start = CASE WHEN access_login_window.window_start <= $1 - 60 THEN $1 ELSE access_login_window.window_start END,
              attempts = CASE WHEN access_login_window.window_start <= $1 - 60 THEN 1 ELSE access_login_window.attempts + 1 END
            WHERE access_login_window.window_start <= $1 - 60 OR access_login_window.attempts < 30")
            .bind(timestamp).execute(&self.pool).await?;
        if permit_login.rows_affected() == 0 {
            return Ok(LoginOutcome::Throttled);
        }
        if password.len() > 1024 || validate_id(username).is_err() {
            return Ok(LoginOutcome::Denied);
        }
        let account: Option<(String, i64)> = sqlx::query_as(
            "SELECT password_hash, revision FROM access_accounts WHERE username = $1 AND active = 1",
        ).bind(username).fetch_optional(&self.pool).await?;
        let revision = tokio::task::spawn_blocking(move || -> Result<Option<i64>> {
            let _permit = permit;
            let argon = Argon2::default();
            if let Some((hash, revision)) = account {
                let hash = PasswordHash::new(&hash).map_err(|_| hashing_error())?;
                return Ok(argon
                    .verify_password(password.as_bytes(), &hash)
                    .is_ok()
                    .then_some(revision));
            }
            // Spend the same Argon2 work for unknown and inactive accounts.
            let salt = SaltString::encode_b64(&[0; 16]).map_err(|_| hashing_error())?;
            argon
                .hash_password(password.as_bytes(), &salt)
                .map_err(|_| hashing_error())?;
            Ok(None)
        })
        .await
        .map_err(std::io::Error::other)??;
        let Some(revision) = revision else {
            audit(
                &mut *self.pool.acquire().await?,
                None,
                "login_denied",
                None,
                None,
            )
            .await?;
            return Ok(LoginOutcome::Denied);
        };
        let credential = issue(8)?;
        let mut tx = self.pool.begin().await?;
        let inserted = sqlx::query("INSERT INTO access_credentials (id, digest, username, revision, expires_at)
            SELECT $1, $2, username, revision, $3 FROM access_accounts WHERE username = $4 AND active = 1 AND revision = $5")
            .bind(&credential.id).bind(digest(&credential.token)).bind(credential.expires_at)
            .bind(username).bind(revision).execute(&mut *tx).await?;
        if inserted.rows_affected() == 0 {
            return Ok(LoginOutcome::Denied);
        }
        audit(
            &mut tx,
            Some(username),
            "login_succeeded",
            Some(&credential.id),
            None,
        )
        .await?;
        tx.commit().await?;
        Ok(LoginOutcome::Issued(credential))
    }

    pub async fn issue_project_token(
        &self,
        project: &str,
        username: &str,
        hours: u32,
        scope: ProjectTokenScope,
    ) -> Result<IssuedCredential> {
        validate_id(project)?;
        validate_id(username)?;
        if !(1..=720).contains(&hours) {
            return Err(
                ValidationError::Invalid("token lifetime must be 1–720 hours".into()).into(),
            );
        }
        let credential = issue(hours)?;
        let mut tx = self.pool.begin().await?;
        self.lock_project(&mut tx, project).await?;
        let inserted = sqlx::query("INSERT INTO access_credentials (id, digest, username, revision, membership, expires_at, operation_scope)
            SELECT $1, $2, a.username, a.revision, m.id, $3, $6 FROM access_accounts a
            JOIN access_memberships m ON m.username = a.username WHERE a.username = $4 AND m.project = $5 AND a.active = 1")
            .bind(&credential.id).bind(digest(&credential.token)).bind(credential.expires_at)
            .bind(username).bind(project).bind(scope.name()).execute(&mut *tx).await?;
        if inserted.rows_affected() == 0 {
            return Err(StoreError::Missing("active project membership"));
        }
        audit(
            &mut tx,
            None,
            "issue_project_token",
            Some(&credential.id),
            Some(project),
        )
        .await?;
        tx.commit().await?;
        Ok(credential)
    }

    pub async fn list_project_tokens(
        &self,
        project: &str,
        page: &AccountPageQuery,
    ) -> Result<AccountPage<ProjectToken>> {
        validate_id(project)?;
        let (after, limit) = page.bounds()?;
        self.project(project).await?;
        let rows = sqlx::query(
            "SELECT c.id, c.username, c.operation_scope, c.expires_at, c.revoked_at,
                    CAST(CASE WHEN c.expires_at > $3 AND c.revoked_at IS NULL
                        AND a.active = 1 AND a.revision = c.revision THEN 1 ELSE 0 END AS BIGINT) AS active
             FROM access_memberships m JOIN access_credentials c ON c.membership = m.id
             JOIN access_accounts a ON a.username = c.username
             WHERE m.project = $1 AND c.id > $2 ORDER BY c.id LIMIT $4",
        )
        .bind(project)
        .bind(after)
        .bind(now())
        .bind(i64::from(limit) + 1)
        .try_map(|row: AnyRow| {
            Ok(ProjectToken {
                id: row.try_get("id")?,
                username: row.try_get("username")?,
                operation_scope: ProjectTokenScope::from_name(row.try_get("operation_scope")?)
                    .ok_or_else(|| sqlx::Error::Protocol("unknown project token scope".into()))?,
                expires_at: row.try_get("expires_at")?,
                revoked_at: row.try_get("revoked_at")?,
                active: row.try_get::<i64, _>("active")? != 0,
            })
        })
        .fetch_all(&self.pool)
        .await?;
        Ok(AccountPage::from_rows(rows, limit, |item| &item.id))
    }

    pub(crate) async fn revoke_project_token_as(
        &self,
        project: &str,
        credential: &str,
        actor: &str,
    ) -> Result<()> {
        validate_id(project)?;
        validate_id(credential)?;
        let mut tx = self.pool.begin().await?;
        self.lock_project(&mut tx, project).await?;
        let result = sqlx::query(
            "UPDATE access_credentials SET revoked_at = $2 WHERE id = $1 AND revoked_at IS NULL
             AND membership IN (SELECT id FROM access_memberships WHERE project = $3)",
        )
        .bind(credential)
        .bind(now())
        .bind(project)
        .execute(&mut *tx)
        .await?;
        if result.rows_affected() == 0 {
            return Err(StoreError::Missing(
                "project token available for revocation",
            ));
        }
        audit(
            &mut tx,
            Some(actor),
            "revoke_credential",
            Some(credential),
            Some(project),
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn authenticate(&self, secret: &str) -> Result<Option<AccountPrincipal>> {
        if secret.len() != 64 || !secret.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Ok(None);
        }
        let row: Option<(String, i64, Option<String>, String, i64, String)> = sqlx::query_as(
            "SELECT a.username, a.administrator, m.project, c.id, a.revision, c.operation_scope FROM access_credentials c
             JOIN access_accounts a ON a.username = c.username
             LEFT JOIN access_memberships m ON m.id = c.membership
             WHERE c.digest = $1 AND c.expires_at > $2 AND c.revoked_at IS NULL
             AND a.active = 1 AND a.revision = c.revision AND (c.membership IS NULL OR m.id IS NOT NULL)",
        ).bind(digest(secret)).bind(now()).fetch_optional(&self.pool).await?;
        Ok(row.map(
            |(username, administrator, project, credential, revision, scope)| AccountPrincipal {
                username,
                administrator: administrator == 1 && project.is_none(),
                operation_scope: project.as_ref().map(|_| {
                    ProjectTokenScope::from_name(&scope).unwrap_or(ProjectTokenScope::Read)
                }),
                project,
                credential,
                revision,
            },
        ))
    }

    pub async fn revoke_access_token(
        &self,
        credential: &str,
        account: Option<&AccountPrincipal>,
    ) -> Result<()> {
        validate_id(credential)?;
        let actor = account.map(|principal| principal.username.as_str());
        let mut tx = self.pool.begin().await?;
        let result = sqlx::query(
            "UPDATE access_credentials SET revoked_at = $2 WHERE id = $1 AND revoked_at IS NULL
                                  AND (CAST($3 AS TEXT) IS NULL OR username = $3)",
        )
        .bind(credential)
        .bind(now())
        .bind(actor)
        .execute(&mut *tx)
        .await?;
        if result.rows_affected() == 0 {
            return Err(StoreError::Missing("active credential"));
        }
        audit(
            &mut tx,
            actor,
            "revoke_credential",
            Some(credential),
            account.and_then(|principal| principal.project.as_deref()),
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    pub(crate) async fn membership_role(
        &self,
        account: &AccountPrincipal,
        project: &str,
    ) -> Result<Option<ProjectRole>> {
        let role: Option<String> = sqlx::query_scalar(
            "SELECT m.role FROM access_memberships m JOIN access_accounts a ON a.username = m.username
             JOIN access_credentials c ON c.username = m.username
             WHERE m.project = $1 AND m.username = $2 AND c.id = $3
               AND c.expires_at > $4 AND c.revoked_at IS NULL AND a.active = 1 AND a.revision = c.revision
               AND (c.membership IS NULL OR c.membership = m.id)",
        )
        .bind(project)
        .bind(&account.username)
        .bind(&account.credential)
        .bind(now())
        .fetch_optional(&self.pool)
        .await?;
        Ok(role.as_deref().and_then(ProjectRole::from_name))
    }

    pub(crate) async fn project_list_for(
        &self,
        account: &AccountPrincipal,
    ) -> Result<Vec<Project>> {
        if account.administrator {
            return self.projects().await;
        }
        Ok(sqlx::query(
            "SELECT p.id, p.title, p.organization, p.scope, p.archived FROM projects p
            JOIN access_memberships m ON m.project = p.id
            JOIN access_accounts a ON a.username = m.username
            JOIN access_credentials c ON c.username = m.username
            WHERE m.username = $1 AND (CAST($2 AS TEXT) IS NULL OR p.id = $2)
              AND c.id = $3 AND c.expires_at > $4 AND c.revoked_at IS NULL
              AND a.active = 1 AND a.revision = c.revision
              AND (c.membership IS NULL OR c.membership = m.id)
            ORDER BY p.id",
        )
        .bind(&account.username)
        .bind(account.project.as_deref())
        .bind(&account.credential)
        .bind(now())
        .try_map(decode_project)
        .fetch_all(&self.pool)
        .await?)
    }

    pub async fn access_audit(&self, limit: u32) -> Result<Vec<AuditEvent>> {
        Ok(sqlx::query_as(
            "SELECT actor, action, subject, project, result, recorded_at FROM access_audit
            ORDER BY recorded_at DESC, id DESC LIMIT $1",
        )
        .bind(i64::from(limit.clamp(1, 200)))
        .fetch_all(&self.pool)
        .await?)
    }

    pub async fn prune_access_history(
        &self,
        older_than_days: u32,
        include_audit: bool,
    ) -> Result<PrunedHistory> {
        if !(1..=3650).contains(&older_than_days) {
            return Err(ValidationError::Invalid("retention must be 1–3650 days".into()).into());
        }
        let cutoff = now() - i64::from(older_than_days) * 86_400;
        let mut tx = self.pool.begin().await?;
        let credentials =
            sqlx::query("DELETE FROM access_credentials WHERE expires_at < $1 OR revoked_at < $1")
                .bind(cutoff)
                .execute(&mut *tx)
                .await?
                .rows_affected();
        let jobs = sqlx::query("DELETE FROM analysis_jobs WHERE finished_at < $1 AND state IN ('succeeded', 'failed', 'cancelled')")
            .bind(cutoff).execute(&mut *tx).await?.rows_affected();
        let audit_events = if include_audit {
            sqlx::query("DELETE FROM access_audit WHERE recorded_at < $1")
                .bind(cutoff)
                .execute(&mut *tx)
                .await?
                .rows_affected()
        } else {
            0
        };
        audit(&mut tx, None, "prune_history", None, None).await?;
        tx.commit().await?;
        Ok(PrunedHistory {
            credentials,
            jobs,
            audit_events,
        })
    }
}

async fn password_hash(
    password: Zeroizing<String>,
    permit: Option<OwnedSemaphorePermit>,
) -> Result<String> {
    if password.len() > 1024 || password.chars().count() < 15 {
        return Err(ValidationError::Invalid(
            "password must contain at least 15 characters and at most 1024 bytes".into(),
        )
        .into());
    }
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let mut salt = [0; 16];
        getrandom::fill(&mut salt)
            .map_err(|_| std::io::Error::other("secure random source unavailable"))?;
        let salt = SaltString::encode_b64(&salt).map_err(|_| hashing_error())?;
        Ok(Argon2::default()
            .hash_password(password.as_bytes(), &salt)
            .map_err(|_| hashing_error())?
            .to_string())
    })
    .await
    .map_err(std::io::Error::other)?
}

fn hashing_error() -> std::io::Error {
    std::io::Error::other("password hashing failed")
}

pub(super) fn issue(hours: u32) -> Result<IssuedCredential> {
    Ok(IssuedCredential {
        id: random_hex::<16>()?,
        token: random_hex::<32>()?,
        expires_at: now() + i64::from(hours) * 3600,
    })
}

pub(super) fn digest(secret: &str) -> String {
    format!("{:x}", Sha256::digest(secret.as_bytes()))
}

pub(super) fn random_hex<const N: usize>() -> Result<String> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes)
        .map_err(|_| std::io::Error::other("secure random source unavailable"))?;
    let mut hex = String::with_capacity(N * 2);
    for byte in bytes {
        write!(hex, "{byte:02x}").expect("writing to a String cannot fail");
    }
    Ok(hex)
}

pub(super) fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

pub(super) async fn audit(
    connection: &mut sqlx::AnyConnection,
    actor: Option<&str>,
    action: &str,
    subject: Option<&str>,
    project: Option<&str>,
) -> Result<()> {
    let result = match action {
        "login_denied" | "oidc_login_denied" => "denied",
        "analysis_failed" => "failed",
        "analysis_cancelled" => "cancelled",
        _ => "succeeded",
    };
    sqlx::query("INSERT INTO access_audit (id, actor, action, subject, project, recorded_at, result) VALUES ($1, $2, $3, $4, $5, $6, $7)")
        .bind(random_hex::<16>()?).bind(actor).bind(action).bind(subject).bind(project).bind(now()).bind(result)
        .execute(connection).await?;
    Ok(())
}
