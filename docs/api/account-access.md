# Account access API

This contract extends [REST API v1](../contracts/API_CONTRACT.md) for `adpath serve --accounts`. The existing standalone bearer endpoints and response shapes remain available in the default profile. Account mode requires an initialized administrator in the selected database and uses the same loopback listener.

| Method | Path | Input and successful response |
| --- | --- | --- |
| POST | `/api/v1/auth/login` | `{username, password}` → `{token, id, expires_at}`, HTTP 201 |
| GET | `/api/v1/auth/me` | Bearer → `{username, administrator, project, operation_scope?}`, HTTP 200. User sessions have a null project. Project tokens show their project and operation scope. |
| DELETE | `/api/v1/auth/session` | Bearer → HTTP 204. Revokes the credential used for this request. |
| GET | `/api/v1/auth/audit?limit=50` | Administrator bearer → latest audit events, HTTP 200. Limit accepts 1–200. |
| GET | `/api/v1/auth/audit/history` | Administrator bearer → `{items, next}`, HTTP 200. Supports filtered pagination. |
| GET | `/api/v1/auth/oidc/config` | Public in account mode → `{enabled: boolean}`, HTTP 200. |
| POST | `/api/v1/auth/oidc/start` | Same-origin `{}` → `{authorization_url}`, HTTP 200, and a short-lived flow cookie. |
| GET | `/auth/oidc/callback` | Provider redirect → HTTP 303 to the fixed completion or failure location. |
| POST | `/api/v1/auth/oidc/session` | Same-origin `{}` and callback ticket cookie → the standard session credential, HTTP 201. |

Timestamps on credentials are Unix seconds. The server accepts the returned token in `Authorization: Bearer <token>`. Login returns HTTP 401 for invalid credentials and HTTP 429 with `Retry-After` when admission is exhausted. Password login and session endpoints exist only in account mode.

The OIDC start, callback and exchange routes are enabled by an administrator's provider configuration. Both OIDC POSTs require an exact Origin and an empty JSON object. The callback responds with `/?oidc=complete` or `/?oidc=failed`. A missing, stale or consumed ticket returns HTTP 401. OIDC sessions use the local account permissions and the existing revocation endpoint. [OIDC contract](../contracts/OIDC.md)

| Operation | Administrator | Analyst | Reviewer | Viewer |
| --- | --- | --- | --- | --- |
| Create or update a project | Yes | | | |
| Read project data, compare snapshots and model hypothetical changes | Yes | Assigned projects | Assigned projects | Assigned projects |
| Preview imports, persist imports and run assessments | Yes | Assigned projects | | |
| Write finding review events | Yes | Assigned projects | Assigned projects | |

Authorization runs before handlers load project data or read upload bodies. The project list returns only projects visible to the current principal. HTTP 404 hides out-of-scope projects. HTTP 403 indicates insufficient permission for an operation in a visible project. A project token uses the intersection of its operation scope and the current membership role and expires at the recorded time. The `read` scope is the default. The `review` and `assessment` scopes add their corresponding write operations where the current role permits them. The `membership` scope uses the full project role. CLI administrators issue scoped tokens using the configured database.

## Project permissions

`GET /api/v1/projects/{project}/capabilities` returns HTTP 200 with the current caller's effective project permissions in account or standalone mode.

| Boolean field | Permission |
| --- | --- |
| `assess` | Preview and import datasets, and run assessments |
| `review` | Write finding review events |
| `administer` | Perform administrator-only project operations |

Refresh these values when selecting a project. Use the project's `archived` field to identify actions that require an active project. Each operation still checks authorization and project state when requested. Missing or invalid credentials return `401`. A missing or out-of-scope project returns `404`.

## Account administration

These routes require an administrator session in account mode. The administrator is initialized and recovered through the trusted local CLI. Account creation, state changes and password resets through the API apply to non-administrator accounts. Requests carry passwords only in the JSON body. Responses and audit records exclude passwords, password hashes and credential secrets.

| Method and path | Input | Success |
| --- | --- | --- |
| `GET /api/v1/auth/users` | Optional `after` username and `limit` | `200` with `{items, next}`. Each item contains `username`, `administrator`, `active`. |
| `POST /api/v1/auth/users` | `{username, password}` | `201` with the created account summary. |
| `PATCH /api/v1/auth/users/{username}` | `{active}` | `204`. This invalidates that account's existing sessions and project tokens. |
| `PUT /api/v1/auth/users/{username}/password` | `{password}` | `204`. This invalidates that account's existing sessions and project tokens. |
| `GET /api/v1/projects/{project}/members` | Optional `after` username and `limit` | `200` with `{items, next}`. Items contain `username` and `role`. |
| `PUT /api/v1/projects/{project}/members/{username}` | `{role}` with `analyst`, `reviewer` or `viewer` | `204`. Grants or changes the user's project role. |
| `DELETE /api/v1/projects/{project}/members/{username}` | No body | `204`. Removes membership and its scoped project tokens. |

Use the last returned username (`next`) as `after` on the same collection. The default `limit` is 50 and the maximum is 200. A null `next` marks the last available page. Invalid inputs return `400`, missing or invalid credentials return `401`, and insufficient role returns `403`. A missing account, project or membership returns `404`. A duplicate username returns `409`. Requests can retry password operations after an HTTP `429`. Account mutations use the existing password policy and audit the authenticated administrator.

The server authorizes writes before reading the body. Requests that include JSON have a 10-second upload deadline and a size limit of 16 KiB for account updates or 4 KiB for membership updates. A missed deadline returns `408`. An oversized body returns `413`, and an unsupported media type returns `415`.

## Project API tokens

| Method and path | Input | Success |
| --- | --- | --- |
| `GET /api/v1/projects/{project}/tokens` | Optional `after` token ID and `limit` | `200` with `{items, next}`. Each item contains `id`, `username`, `operation_scope`, `expires_at`, `revoked_at` and `active`. |
| `DELETE /api/v1/projects/{project}/tokens/{id}` | No body | `204`. Revokes the token and records the administrator, project and token ID in the audit history. |

Both endpoints require an administrator session. The inventory contains retained tokens for memberships in the selected project and excludes bearer secrets and digests. `active` reflects expiry, revocation and the owning account's current revision and state. The token still follows the current project role. Expiry and revocation times use Unix seconds. `revoked_at` is null until explicit revocation. As with account pagination, the limit defaults to 50 and is capped at 200. Pass the returned `next` as `after` to continue. A null `next` marks the last page. Revocation returns `404` for a missing token, a token in a different project or an already revoked token. Issue new tokens through the local CLI. [Project automation](../administration/accounts.md#project-automation)

## Audit history

The history endpoint accepts `limit` from 1 to 200, with a default of 50. Optional `project`, `actor`, `action` and `result` filters use exact matches and can be combined. Result values are `succeeded`, `denied`, `failed` and `cancelled`. Each item contains `event_id`, `actor`, `action`, `subject`, `project`, `result` and `recorded_at`. Timestamps are Unix seconds. Results are sorted newest first with descending event ID as a stable tie breaker.

Use the returned `next` string as a URL-encoded `after` query parameter with the same filters. A null `next` marks the end of the available records. Each page reflects the history retained when the request runs. Invalid filters or a cursor reused with different filters return HTTP 400. Authentication failures return HTTP 401 and non-administrator callers receive HTTP 403.

Successful synchronous assessment and finding review writes record `run_assessment` and `record_finding_review`, with the saved run or review sequence as the subject. For these events, API writes identify the authenticated account and trusted local writes have a null actor. Audit entries retain metadata such as the actor, action and outcome. Passwords, bearer secrets, assessment payloads and review notes stay out of audit events. [OWASP Logging Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html)
