# Project portability bundle v1

ADPath's project bundle carries one assessment project, its normalized snapshots, their original provenance, saved runs and finding review history. The v1 codec is in `adpath::project_bundle`.

## File structure

UTF-8 JSON has a `manifest` object and a `snapshots` array. The manifest requires `format: "adpath_project_bundle_v1"`, the existing `project` object and `snapshot_count`, `run_count`, and `review_count`. The counts cover the entire file. An empty project uses zero counts and an empty array. Use the [synthetic manifest](../../tests/fixtures/project-bundle-v1/manifest.json) as a fixture.

Each snapshot entry requires four fields.

| Field | Contents |
| --- | --- |
| `snapshot` | An immutable [native snapshot v1](DATA_MODEL.md) with normalized entities, relationships and evidence |
| `provenance` | The captured `Manifest` from the REST API. ID, name, capture time, source and counts must agree with the snapshot. `source_format`, input byte count and the lowercase SHA-256 describe the original submitted source bytes. |
| `runs` | Every retained saved `Run` for this snapshot, including source `sequence`, `recorded_at` and the frozen `Assessment` |
| `reviews` | Every retained review event for this snapshot, with source `sequence`, exact `finding` ID, `recorded_at` and the existing `Review` object |

The file retains enough metadata to reconstruct the [saved report input](REPORT_SCHEMA.md) for each run. Current v1 scope excludes renderer files, report configuration storage, live jobs, accounts, project access grants, session credentials, authentication configuration, audit logs and raw source files. The recorded digest is preserved as provenance. Verification against original uploaded bytes requires those source files.

## Codec and validation

Call `ProjectBundle::new` to build a manifest from a project and its `BundledSnapshot` values. `encode(self, Limits)` validates and returns bounded bytes. `decode(&[u8], Limits)` checks the entire file before returning the validated bundle. The same configured byte cap applies to import and export. Entity and relationship caps are cumulative across the project. v1 decodes the complete bundle in memory within these limits. It does not execute analysis to regenerate historical results.

Snapshots are sorted by ID, entities and relationships by their normalized IDs, and saved runs and review events by source sequence. Finding order and content stay as saved. Run and review sequences must be positive and unique in their respective namespaces across the bundle. Event times must be RFC 3339. Findings and review events can reference only their own snapshot. A review may refer to a finding preserved in an older run even if the finding disappeared from the latest run. Historical assessment summaries must agree with the supplied snapshot counts and findings by severity.

Unknown bundle and manifest fields and versions fail validation. Untrusted data receives the same field and graph checks as native imports. The codec treats saved findings and review text as historical assessor data. It has no write, network, or credential side effects.

| Code | Meaning |
| --- | --- |
| `project_bundle_schema` | Malformed JSON or bundle structure |
| `project_bundle_version` | Unsupported manifest format |
| `project_bundle_counts` | Manifest or saved assessment counts disagree with the supplied records |
| `project_bundle_provenance` | The provenance is malformed or disagrees with the native snapshot |
| `project_bundle_history` | A serialized finding or event lacks valid historical metadata |
| `project_bundle_duplicate` | A snapshot, sequence or per-run finding identity occurs more than once |
| `project_bundle_reference` | A finding or review refers outside its snapshot or to an absent record |

The usual `validation_error` and `resource_limit` classifications also apply. Version compatibility is explicit through `format`. Schema errors include JSON location without echoing assessor values.

## Platform restore and conflict behavior

Export through a project-scoped read over a consistent database view. Serialize only the allowed project and snapshot rows. Protect the output as assessment data. Restore requires the existing permission to create a project and uses exactly the authenticated target workspace. Validation must complete before writing. The destination project ID must be unused. Treat an existing ID or concurrent creation as a conflict and preserve the existing project.

Restore project data, evidence, historic assessments, finding review history and current projections in one transaction. Preserve snapshot and finding IDs and original timestamps. Allocate destination run and review sequences in the order of their respective source sequences. Destination database-wide IDs can already be assigned to other projects. Return source-to-destination sequence maps in the success receipt so a saved report selection can follow its original run. Rebuild latest-run and current-review lookups using the restored order. Apply the saved archive status before commit and include the platform's successful restore audit event in the transaction. Any error leaves the destination unchanged.

Independent acceptance should export a real synthetic project with multiple snapshots and two runs, restore to SQLite and PostgreSQL, and verify provenance, reviewed historical findings, pinned report metadata and a conflicting destination. Exercise interrupted restore and preservation of other projects. The core codec tests run with `cargo test --locked --test project_bundle`.
