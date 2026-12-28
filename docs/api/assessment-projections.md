# Assessment projections

These reads are available in standalone and account mode. They use the same project authorization as the complete assessment and report data. Paths are relative to `/api/v1/projects/{project}/datasets/{dataset}`.

| Method and path | Response |
| --- | --- |
| GET `/analysis/summary` | Latest `{sequence, recorded_at, policy, summary}` or JSON null |
| GET `/analysis/runs/{run}/findings` | `{run, items, next}`. Each item is `{finding, review}`. |
| GET `/analysis/runs/{run}/review-summary` | `{run, by_status}` with counts for `open`, `in_progress`, `resolved`, `false_positive` and `risk_accepted` |
| GET `/analysis/runs/{run}/report-data` | Complete `{project, dataset, run}` from the specified run for technical exports |

`run` is the positive sequence number returned by the summary. The findings page accepts `limit` from 1 to 200 (default 50), `severity`, `rule`, and `after`. Pass the returned `next` string through URL encoding as `after` with the same project, dataset, run and filters. Ordering is descending risk score, then ascending finding ID. Use the new summary sequence to switch to a later run. Filters use the existing serialized severity and rule identifiers.

A finding's `review` is null until a review exists for its ID in that snapshot. Otherwise it has `sequence, recorded_at, status, owner, due`. It reflects the current workflow state at the time of the page request. A finding without a review counts as open. The technical finding record stays pinned to its run. A completed assessment in a different project or snapshot returns HTTP 404. Invalid pagination input returns HTTP 400.

The migration projects prior saved runs and latest reviews into indexed tables. New runs and review changes write their projections in the same transaction as the source. Interactive reads use those tables. The full `/analysis` and `/report-data` routes retain their existing responses for reports and exports.

## Platform verification

The full saved-run response and the three projection requests were measured over loopback using the same synthetic saved run. The original release binary wrote each run before the migration. The candidate debug binary upgraded the database and served the responses. The workstation ran Linux x86-64 with an Intel Core i5-10210U and 11,783 MiB RAM. PostgreSQL 18.6 used a local Unix socket. No CPU or memory cap was applied. The size total combines the summary, first 50 findings, and review counts. Upgrade times are single `adpath doctor` observations including startup.

| Backend | Findings | Complete run bytes | Projection bytes | Upgrade time | Projection tables and indexes |
| --- | ---: | ---: | ---: | ---: | ---: |
| SQLite | 4,000 | 3,481,446 | 46,172 | 0.164 s | 5,255,168 bytes |
| PostgreSQL | 4,000 | 3,481,446 | 46,172 | 0.215 s | 6,135,808 bytes |
| SQLite | 56,000 | 48,734,455 | 46,183 | 1.768 s | 73,015,296 bytes |
| PostgreSQL | 56,000 | 48,734,455 | 46,183 | 3.322 s | 84,312,064 bytes |

Both larger databases returned 50 findings on each of two consecutive pages with 100 unique IDs, applied a high-severity filter, and counted all 56,000 findings as open. The projection payload was 99.91% smaller for this workload. The indexed records add disk usage. The browser integration and an independent browser measurement are tracked under [Projection benchmarks](../../benchmarks/README.md).

Generate these two synthetic inputs with `python3 scripts/generate-synthetic.py --cohorts 1000 --output /tmp/qa-projections-small.json` and the equivalent command with `--cohorts 14000` and a different output path. Import and assess them with the binary before migration `0005`, then upgrade with `adpath doctor` and compare the raw HTTP responses from the complete and projected paths.
