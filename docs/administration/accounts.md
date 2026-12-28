# Account mode

Account mode gives each operator an individual login and limits access to assigned projects. Run the administration commands as the local operating-system account authorized to manage the database. They use the SQLite or PostgreSQL connection selected for the CLI.

```sh
adpath access init administrator
adpath access add-user analyst
adpath --project nexuscorp access grant analyst analyst
adpath serve --accounts
```

Create or import the project before granting access. The role argument is `analyst`, `reviewer` or `viewer`. Passwords are entered twice through the terminal during initialization, account creation and `access reset-password`. Passwords require at least 15 characters and at most 1024 bytes. Only one initial administrator can be created. Account mode can use an existing assessment database. Once initialized, the database requires `--accounts` at server startup.

Recover the original administrator from the trusted local CLI with `adpath access reset-password administrator`. Resetting the administrator password re-enables that account and invalidates its current credentials.

An API client signs in with the credentials at `POST /api/v1/auth/login`. The returned bearer expires after eight hours and can be revoked at `DELETE /api/v1/auth/session`. The browser's existing token field can accept a session or project token. Account mode applies a database-wide limit of 30 login attempts per minute and permits one password verification at a time per process. Password hashes use Argon2id. [OWASP password storage guidance](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)

## Project automation

Use `adpath --project nexuscorp access issue analyst --hours 24 --output nexuscorp.token` to write a read-only credential into a new private file. The command prints its ID and expiration. Use `--scope assessment` when an analyst's automation needs to import snapshots or submit jobs. A token can exercise only operations its current project role permits. Send its contents as the bearer token. Revoke it with `adpath access revoke <id>`. Tokens expire within 720 hours. Removing a membership with `adpath --project nexuscorp access remove analyst` deletes the associated project tokens. Password changes and account state changes invalidate existing credentials.

Use `adpath --project nexuscorp access tokens --json` to look up token IDs, account names, scopes and current status. `--limit` selects the page size. `--after` continues from the returned `next` ID. Administrators can also list and revoke tokens through the scoped account-mode API. [Project token API](../api/account-access.md#project-api-tokens)

`adpath access audit --json` returns recent audit events. Use `adpath access audit-history --project-filter nexuscorp --action run_assessment --json` to page through recorded synchronous assessments for one project. Pass the returned `next` string as `--after` with the same filters. The command also supports `--actor`, `--result` and `--limit`. A null actor represents a trusted local operation or an unauthenticated event. Keep database backups and token files owner-restricted. [Audit history API](../api/account-access.md#audit-history)

Run `adpath access prune --older-than-days 90` to apply a retention period to expired or revoked credentials and terminal job records. Saved assessments and queued or running jobs are retained. Add `--include-audit` only when the organization's audit policy permits removing older events. The command reports what it removed and records the operation in the remaining audit history.

## OIDC account bindings

Local database administrators can configure bindings for optional provider sign-in. Obtain the exact issuer and subject for the registered OIDC application from the identity provider administrator. Subject identifiers are opaque and case sensitive. [OpenID Connect Core](https://openid.net/specs/openid-connect-core-1_0.html#ClaimStability)

```sh
adpath access oidc-link analyst --issuer https://id.example.internal/tenant --subject 'provider-subject'
adpath access oidc-unlink analyst --issuer https://id.example.internal/tenant
```

Create the local account before linking it. Each issuer and subject pair belongs to one local account, and each account can have one subject per issuer. To change a binding, remove it and then add the replacement. Removal invalidates all current credentials for that account, including password sessions and project API tokens. The audit history records the local account affected by each successful change. [OIDC contract](../contracts/OIDC.md)

### Verify provider configuration

`adpath access oidc-check` validates HTTPS discovery and the published signing keys and prints the redirect URI to register. Create a JSON configuration file for the provider.

```json
{
  "issuer": "https://id.example.internal/tenant",
  "client_id": "adpath",
  "client_authentication": "client_secret_basic",
  "client_secret_file": "oidc-secret"
}
```

```sh
adpath access oidc-check --config oidc.json --public-origin https://assessments.example.internal
```

Use an owner-only file for the secret on Unix. Relative secret and CA paths are resolved from the configuration file. Supported client authentication settings are `none`, `client_secret_basic` and `client_secret_post`. The secret file is required for the latter two. Use `ca_file` for an additional PEM trust anchor and `additional_endpoint_origins` to approve provider endpoints under specific HTTPS origins beyond the issuer. The check validates an exact issuer match and bounds discovery and key downloads.

Register the redirect URI printed by the check and start account mode behind the HTTPS proxy.

```sh
adpath serve --accounts --public-origin https://assessments.example.internal --oidc-config oidc.json
```

`ADPATH_OIDC_CONFIG` also accepts the path. Keep passwords available for local administration and recovery. Each ADPath process keeps its pending browser sign-ins in memory for up to five minutes, so a restart abandons those attempts. Route the start and callback to the same instance. Signing keys are read from the discovered key endpoint on each successful code exchange so a provider can rotate keys. The backend endpoints are documented in the [OIDC contract](../contracts/OIDC.md). Browser interface integration is tracked separately.

## HTTPS proxy

The listener remains loopback-only. A same-host HTTPS reverse proxy can forward to `127.0.0.1:7878` and preserve the public `Host` header. Start the API with the exact external origin.

```sh
adpath serve --accounts --public-origin https://assessments.example.internal
```

Configure HTTPS at the proxy and avoid logging authorization headers or request bodies. Suppress logging on the exact `/auth/oidc/callback` route to keep authorization codes and state out of proxy access and error logs. The included Nginx configuration does this. The API validates the configured Host and browser Origin directly. The account routes and permission matrix are documented in [Account access API](../api/account-access.md).
