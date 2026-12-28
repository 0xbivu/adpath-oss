# Project bundles

The versioned JSON bundle moves one project between ADPath workspaces on SQLite or PostgreSQL. It carries normalized snapshots with their original import provenance, saved assessments, and finding review history. It preserves the project's archive state. Use workspace database backups to retain accounts, access grants, authentication state, jobs, and audit history. [Bundle format and limits](../contracts/PROJECT_BUNDLE.md) · [Database backups](../administration/storage.md#backup-and-restore)

## CLI

```sh
adpath --project nexuscorp projects export --output nexuscorp.json
adpath --json projects restore --input nexuscorp.json --destination nexuscorp-copy
```

Export writes to standard output when `--output` is omitted. A specified output path must be unused. A successful file export is published atomically. Restore uses the original project ID when `--destination` is omitted and requires an unused ID. The JSON receipt contains the restored `project`, its `snapshots` count and the `run_sequences` and `review_sequences` maps. The receipt keys are the original sequence numbers and the values are the new database sequence numbers. Use the mapped run value for a pinned report.

A restore into a freed project ID creates a new project instance. The bundle's saved assessments and review history are restored. Jobs, memberships and scoped credentials must be created separately. [Permanent project deletion](project-deletion.md)

## REST API

| Method and path | Access | Success |
| --- | --- | --- |
| `GET /api/v1/projects/{project}/bundle` | Project read access | `200` JSON attachment |
| `POST /api/v1/project-bundles/restore` | Administrator or local operator | `201` JSON restore receipt |

Send the bundle in the request body as `application/json`. An optional `destination` query parameter selects the new project ID. Restored projects begin with the workspace's normal administrator access and can receive project grants after restore. The successful restore audit event records the target project and authenticated actor where an account is present.

The API returns `400` for an invalid bundle or project ID, `401` for missing or invalid authentication, `403` for insufficient restore privileges, and `404` for a missing or unreadable export project. A restore upload that takes more than 60 seconds returns `408`. An occupied destination returns `409`. The operation publishes the project and its history in one transaction after validation. A failed restore leaves the destination unchanged.

The configurable byte, entity and relationship limits apply to the complete bundle. The same settings also control ordinary dataset imports. `413` indicates a bundle exceeds those limits, `415` indicates the restore media type is unsupported, and `503` indicates that the configured workers are busy. Bundle v1 is validated in memory. Export is a consistent read, and its response is a `no-store` attachment. Keep the downloaded file subject to the same access and retention controls as the original assessment.
