# Assessment projections and exposure endpoints

Assessment projections are available in both deployment profiles. All paths below start at `/api/v1/projects/{project}` and use the existing project-scoped authorization. The separate exposure routes are planned. [Enterprise access contract](ENTERPRISE_ACCESS.md)

## Small summaries and finding pages

| Method and path | Response |
| --- | --- |
| GET `/datasets/{dataset}/analysis/summary` | Latest `{sequence, recorded_at, policy, summary}` or JSON null if the snapshot has no saved run |
| GET `/datasets/{dataset}/analysis/runs/{run}/findings` | `{run, items, next}` with each item shaped as `{finding, review}` |
| GET `/datasets/{dataset}/analysis/runs/{run}/review-summary` | `{run, by_status}` with counts for `open`, `in_progress`, `resolved`, `false_positive` and `risk_accepted` |
| GET `/datasets/{dataset}/analysis/runs/{run}/report-data` | `{project, dataset, run}` with the complete assessment for the requested run |

Use the positive run sequence from the summary. The findings request accepts `limit` from 1 to 200 (default 50), `severity` and `rule` as serialized identifiers, and `after` as a cursor. Omit unused filters. The order is descending score, then ascending finding ID. A null `next` marks the final page. Pass each returned cursor unchanged through URL query encoding. Reset the cursor on a project, dataset, run or filter change. Invalid queries or cursor mismatches return HTTP 400. An absent or inaccessible snapshot or run returns the existing scoped HTTP 404.

The `review` property is null until a review exists for that finding ID and snapshot. Otherwise it contains `sequence, recorded_at, status, owner, due`. Review summary returns all five keys, including zero counts, and counts unreviewed findings as open. Each request reads the current review state for its scoped snapshot. The saved finding values and evidence stay pinned to the original run, including when a new assessment is saved between requests. Review notes and review history remain available through the existing review endpoint.

Use authenticated `GET /api/v1/openapi.json` to identify supported projections. Keep the complete `/analysis` and latest `/report-data` routes as fallbacks for older servers. A 404 for a pinned run on a server with the route is a scoped failure. Keep the selected run through the export and use that run's `report-data`. A legacy latest-run response can only satisfy a selected export if its returned sequence still matches that selection. If the sequence has changed, the user can select the newer run explicitly. Mark current review data with its retrieval time when included alongside pinned evidence. [Report schema](REPORT_SCHEMA.md)

Migration 0005 adds indexed summaries, run findings and current reviews on both databases. It backfills saved assessments and the latest review event by sequence. New runs and reviews maintain the projections in the transaction that writes their source data. Stop pre-0005 writers before migration and take a protected backup. An older writer cannot maintain the new projection tables. A full export still reads the complete saved assessment. [Platform verification and measurements](../api/assessment-projections.md)

## Recorded exposure and simulation

| Method and path | Body and response |
| --- | --- |
| POST /datasets/{dataset}/reachability | `{origin, options?}` → SearchResult |
| POST /compare/exposure | `{baseline, current, origin, options?}` → ExposureComparison |
| POST /datasets/{dataset}/simulate/exposure | `{relationships, origin, options?}` → ExposureComparison |

Options have `max_depth, max_results, max_work, kinds, high_value_only` with the Rust core defaults and limits. These routes use the existing core functions, retain the recorded evidence for each path, and disclose truncation. Comparison suppresses unsupported new or lost exposure conclusions when the opposite search is incomplete. Simulation evaluates a hypothetical copy of the source graph. [Graph semantics](GRAPH_MODEL.md)
