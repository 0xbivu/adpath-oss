# REST API v1

All URLs below are relative to `/api/v1`. An actual server OpenAPI document is served at `GET /api/v1/openapi.json`.

The standalone server binds to `127.0.0.1`. All API routes take `Authorization: Bearer <local token>`. Use same-origin requests and keep the token session-local. The HTML shell and bundled assets are served from the same origin without authentication. Errors have the form `{"error":{"code":"validation_error","message":"Readable error"}}`. HTTP 400 is invalid input, 401 missing or invalid token, 403 invalid request authority or origin, 404 nonexistent scoped data, 408 upload timeout, 409 a conflict, 413 oversized input, 415 unsupported media type, and 503 busy.

## Projects and datasets

| Method and path | Body and response |
| --- | --- |
| GET /projects | Array of Project records |
| POST /projects | Project → Project, 201 |
| GET /projects/{project} | Project |
| PUT /projects/{project} | Project → Project. Body ID must match path ID |
| DELETE /projects/{project}?confirm={project} | Permanent deletion → 204. Exact confirmation and administrator or local operator access required |
| GET /projects/{project}/datasets | Array of Manifest records |
| POST /projects/{project}/imports/preview | Authorized dataset body → Preview |
| POST /projects/{project}/imports | Authorized dataset body → Preview, 201 |
| GET /projects/{project}/datasets/{dataset} | Manifest |
| GET /projects/{project}/datasets/{dataset}/export | Native Snapshot v1 |

Project has `id, title, organization, scope, archived`. The archive flag defaults to false and prevents new imports. Manifest has `id, name, captured_at, source, source_format, sha256, input_bytes, entity_count, relationship_count`. Preview has `id, name, source, format, sha256, input_bytes, entities, relationships`. Dates are RFC 3339 strings. Send native JSON and the supported external JSON envelopes as `application/json`, native CSV as `text/csv`, and native ZIP or an [Entra inventory bundle](ENTRA_BUNDLE.md) as `application/zip`. Use the declared format in Preview and Manifest to interpret the normalized source. The platform acquires upload capacity before reading the body. The bundle contract lists the specific `error.code` values used for bundle validation.

The offline [Entra directory role adapter](ENTRA_DIRECTORY_ROLES.md) uses `application/json` and the existing preview and import routes. Use its structured error codes for tenant, scope and reference validation.

Permanent deletion retains administrative audit events and makes the project ID available for a later restore. Restore creates a fresh project instance with no memberships or queued jobs from the previous instance. [Deletion and restore behavior](../api/project-deletion.md)

## Dataset operations

The paths below start at `/projects/{project}/datasets/{dataset}`.

| Method and path | Body and response |
| --- | --- |
| GET /entities?after=&limit=50&q=&kind= | `{items: Entity[], next: string or null}`. Order by ID. |
| GET /entities/{entity}/neighborhood?limit=50&kind= | `{entities: Entity[], relationships: Relationship[], complete: boolean}`. Both directions. |
| GET /analysis | Latest Run or JSON null |
| POST /analysis | Policy object, including an empty object for defaults → Run, 201 |
| GET /analysis/summary | Latest RunSummary or JSON null |
| GET /analysis/runs/{run}/findings | Scoped, filtered page of saved findings and current review projections |
| GET /analysis/runs/{run}/review-summary | Current review counts for findings in the selected run |
| GET /analysis/runs/{run}/report-data | Complete ReportData from the specified saved run |
| POST /paths | `{from, to, options?: {max_depth, max_paths, max_work, kinds}}` → SearchResult |
| POST /simulate | `{relationships: string[], policy?: Policy}` → Comparison |
| GET /findings/{finding}/reviews | Latest 100 ReviewEvent records, newest first |
| POST /findings/{finding}/reviews | Review → `{sequence: number}`, 201 |
| GET /report-data | ReportData from the latest stored run |

Use URL encoding for IDs in paths. Entity and relationship types are listed in DATA_MODEL.md. A finding ID has a pipe separator. The optional page limit is 1–200. An empty `kind` includes all kinds.

`POST /projects/{project}/compare` takes `{baseline, current, policy?: Policy}` and returns Comparison. Comparison has `baseline, current, entities, relationships, new_findings, resolved_findings, recurring_findings, findings_with_score_changes, privileged_before, privileged_after`. The entity and relationship changes each have arrays of stable IDs `added, removed, changed`. Both datasets are assessed with the same specified policy.

`GET /rules` returns the rule registry. Rule entries have `id, version, title, environment, required_data, impact, remediation, review, reference, base_score`.

### Analysis and review types

- Policy accepts `disabled_rules` as rule ID strings, `stale_days` (default 90) and `severity_adjustments` as a map of rule IDs to integers (default empty). The optional `conflicting_access` array and `max_conflict_findings` configure separation-of-duties rules.
- Initial execution is synchronous with bounded admission. Future durable enterprise jobs must distinguish `queued, running, succeeded, failed, cancelled`. A completed result must state applicable limits. Partial results must never be described as exhaustive.
- Run has `sequence, recorded_at, assessment`. Assessment has `policy, summary, findings`. Summary has `entities, relationships, explicitly_privileged, privileged_classification_present, observed_relationships, membership_cycles, access_components, by_severity, hybrid_evidence`. The hybrid evidence summary is present when both directory environments supplied usable SID data. Older saved analyses can also omit it.
- Finding has `id, rule, rule_version, title, subject, target, relationship, evidence, explanation, risk, confidence, impact, remediation, review`. Optional values serialize as null. Evidence is a list of strings. Risk has `base, criticality_bonus, policy_adjustment, score, severity`. Severity is `critical, high, medium, low, informational`. Confidence is `high` or `medium`.
- SearchResult has `paths` (each has ordered `entities` IDs and ordered `relationships` records), `examined_edges, complete, limits_reached`. Limits include `depth, paths, work`.
- Review has `status, note, owner, due`. Status is `open, in_progress, resolved, false_positive, risk_accepted`. Owner and due date are nullable. ReviewEvent adds `sequence, recorded_at, review`.

Enterprise bootstrap, sessions and role scopes are specified in [the enterprise access contract](ENTERPRISE_ACCESS.md). Those interfaces remain under implementation.

The [assessment projection contract](ASSESSMENT_PROJECTIONS.md) covers response fields, cursor behavior, current review semantics and the fallback for older v1 servers. It also specifies the planned exposure routes.
