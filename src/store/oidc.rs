use super::*;

impl Store {
    pub(crate) async fn record_oidc_denial(&self) -> Result<()> {
        access::audit(
            &mut *self.pool.acquire().await?,
            None,
            "oidc_login_denied",
            None,
            None,
        )
        .await
    }

    pub async fn link_oidc_account(
        &self,
        username: &str,
        issuer: &str,
        subject: &str,
    ) -> Result<()> {
        validate_id(username)?;
        validate_oidc_issuer(issuer)?;
        validate_oidc_subject(subject)?;
        let mut tx = self.pool.begin().await?;
        let inserted = sqlx::query(
            "INSERT INTO access_oidc_bindings (issuer, subject, username)
             SELECT $1, $2, username FROM access_accounts WHERE username = $3",
        )
        .bind(issuer)
        .bind(subject)
        .bind(username)
        .execute(&mut *tx)
        .await
        .map_err(|error| {
            constraint(
                error,
                "the account or provider subject is already linked for this issuer",
            )
        })?;
        if inserted.rows_affected() == 0 {
            return Err(StoreError::Missing("account"));
        }
        access::audit(&mut tx, None, "link_oidc_account", Some(username), None).await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn unlink_oidc_account(&self, username: &str, issuer: &str) -> Result<()> {
        validate_id(username)?;
        validate_oidc_issuer(issuer)?;
        let mut tx = self.pool.begin().await?;
        // Invalidate existing credentials, including any issued while removal was in progress.
        sqlx::query("UPDATE access_accounts SET revision = revision + 1 WHERE username = $1")
            .bind(username)
            .execute(&mut *tx)
            .await?;
        let removed =
            sqlx::query("DELETE FROM access_oidc_bindings WHERE issuer = $1 AND username = $2")
                .bind(issuer)
                .bind(username)
                .execute(&mut *tx)
                .await?;
        if removed.rows_affected() == 0 {
            return Err(StoreError::Missing("OIDC account binding"));
        }
        access::audit(&mut tx, None, "unlink_oidc_account", Some(username), None).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Issue a one-time exchange ticket after the provider's ID token has been verified.
    pub(crate) async fn create_oidc_ticket(
        &self,
        issuer: &str,
        subject: &str,
    ) -> Result<Option<zeroize::Zeroizing<String>>> {
        validate_oidc_issuer(issuer)?;
        if validate_oidc_subject(subject).is_err() {
            return Ok(None);
        }
        let now = access::now();
        let ticket = zeroize::Zeroizing::new(access::random_hex::<32>()?);
        let mut tx = self.pool.begin().await?;
        sqlx::query("DELETE FROM access_oidc_tickets WHERE expires_at <= $1")
            .bind(now)
            .execute(&mut *tx)
            .await?;
        let inserted = sqlx::query(
            "INSERT INTO access_oidc_tickets (digest, issuer, subject, username, revision, expires_at)
             SELECT $1, binding.issuer, binding.subject, account.username, account.revision, $2
             FROM access_oidc_bindings binding JOIN access_accounts account USING (username)
             WHERE binding.issuer = $3 AND binding.subject = $4 AND account.active = 1",
        )
        .bind(access::digest(&ticket))
        .bind(now + 60)
        .bind(issuer)
        .bind(subject)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok((inserted.rows_affected() != 0).then_some(ticket))
    }

    /// Consume the browser's exchange ticket and issue a normal, revocable account session.
    pub(crate) async fn redeem_oidc_ticket(
        &self,
        issuer: &str,
        ticket: &str,
    ) -> Result<Option<IssuedCredential>> {
        if ticket.len() != 64 || !ticket.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Ok(None);
        }
        let mut tx = self.pool.begin().await?;
        let pending: Option<(String, String, i64, i64)> = sqlx::query_as(
            "DELETE FROM access_oidc_tickets WHERE digest = $1 AND issuer = $2
             RETURNING username, subject, revision, expires_at",
        )
        .bind(access::digest(ticket))
        .bind(issuer)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((username, subject, revision, expires_at)) = pending else {
            tx.commit().await?;
            return Ok(None);
        };
        if expires_at <= access::now() {
            tx.commit().await?;
            return Ok(None);
        }
        let credential = access::issue(8)?;
        let issued = sqlx::query(
            "INSERT INTO access_credentials (id, digest, username, revision, expires_at)
             SELECT $1, $2, account.username, account.revision, $3
             FROM access_oidc_bindings binding JOIN access_accounts account USING (username)
             WHERE binding.issuer = $4 AND binding.subject = $5 AND account.username = $6
             AND account.revision = $7 AND account.active = 1",
        )
        .bind(&credential.id)
        .bind(access::digest(&credential.token))
        .bind(credential.expires_at)
        .bind(issuer)
        .bind(subject)
        .bind(&username)
        .bind(revision)
        .execute(&mut *tx)
        .await?;
        if issued.rows_affected() == 0 {
            access::audit(&mut tx, None, "oidc_login_denied", None, None).await?;
            tx.commit().await?;
            return Ok(None);
        }
        access::audit(
            &mut tx,
            Some(&username),
            "oidc_login_succeeded",
            Some(&credential.id),
            None,
        )
        .await?;
        tx.commit().await?;
        Ok(Some(credential))
    }
}

pub(crate) fn validate_oidc_issuer(issuer: &str) -> Result<()> {
    let invalid = || {
        ValidationError::Invalid(
            "OIDC issuer must be an HTTPS URL without user information, a query, or a fragment"
                .into(),
        )
    };
    issuer
        .strip_prefix("https://")
        .and_then(|remainder| remainder.split('/').next())
        .filter(|authority| !authority.is_empty() && !authority.contains('@'))
        .ok_or_else(invalid)?;
    if issuer.len() > 2048
        || issuer.contains('\\')
        || issuer.bytes().any(|byte| !byte.is_ascii_graphic())
    {
        return Err(invalid().into());
    }
    let url = url::Url::parse(issuer).map_err(|_| invalid())?;
    if url.host().is_none() || url.query().is_some() || url.fragment().is_some() {
        return Err(invalid().into());
    }
    Ok(())
}

fn validate_oidc_subject(subject: &str) -> Result<()> {
    if subject.is_empty()
        || subject.len() > 255
        || subject
            .bytes()
            .any(|b| !b.is_ascii() || b.is_ascii_control())
    {
        return Err(ValidationError::Invalid(
            "OIDC subject must contain 1–255 ASCII characters without control characters".into(),
        )
        .into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binding_inputs_are_bounded_and_issuer_requires_https() {
        for issuer in [
            "http://issuer.example.test",
            "https:///issuer.example.test",
            "https://@issuer.example.test",
            "https://user@issuer.example.test",
            "https://issuer.example.test/?other=issuer",
            "https://issuer.example.test/#other",
            "https://issuer.example.test\\elsewhere",
            " https://issuer.example.test",
        ] {
            assert!(validate_oidc_issuer(issuer).is_err(), "{issuer}");
        }
        assert!(validate_oidc_issuer("https://identity.example.test:8443/SomeTenant").is_ok());
        for subject in ["", "line\nbreak", "unicode-é", &"c".repeat(256)] {
            assert!(validate_oidc_subject(subject).is_err());
        }
        assert!(validate_oidc_subject("opaque+provider / subject").is_ok());
    }

    #[tokio::test]
    async fn expired_tickets_are_consumed_or_pruned_without_issuing_sessions() {
        let temp = tempfile::tempdir().unwrap();
        let store = Store::open(&temp.path().join("workspace.sqlite"))
            .await
            .unwrap();
        store
            .create_account(
                "owner",
                zeroize::Zeroizing::new("synthetic local account passphrase".into()),
                true,
            )
            .await
            .unwrap();
        let issuer = "https://issuer.example.test";
        let subject = "synthetic";
        store
            .link_oidc_account("owner", issuer, subject)
            .await
            .unwrap();
        let expired = store
            .create_oidc_ticket(issuer, subject)
            .await
            .unwrap()
            .unwrap();
        let abandoned = store
            .create_oidc_ticket(issuer, subject)
            .await
            .unwrap()
            .unwrap();
        sqlx::query("UPDATE access_oidc_tickets SET expires_at = $1")
            .bind(access::now())
            .execute(&store.pool)
            .await
            .unwrap();
        assert!(
            store
                .redeem_oidc_ticket(issuer, &expired)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .create_oidc_ticket(issuer, subject)
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            store
                .redeem_oidc_ticket(issuer, &abandoned)
                .await
                .unwrap()
                .is_none()
        );
        let remaining: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM access_oidc_tickets")
            .fetch_one(&store.pool)
            .await
            .unwrap();
        assert_eq!(remaining, 1);
    }
}
