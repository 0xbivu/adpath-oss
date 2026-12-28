# Permanent project deletion

On a trusted host, repeat the selected project ID with `--confirm`. Use the same database or configuration options as for the assessment.

```sh
adpath --project nexuscorp projects delete --confirm nexuscorp
```

The CLI returns a success message after commit. With `--json` the result is `{"project":"nexuscorp","deleted":true}`.

`DELETE /api/v1/projects/{project}?confirm={project}` requires a current administrator session in account mode or the local operator token in standalone mode. URL-encode both identifiers. The request takes no body. A successful response is HTTP 204. Missing, malformed or mismatched confirmation returns 400 for an authorized administrator with an existing project. Unauthenticated calls return 401. Project members without administrator privileges receive 403. A missing project or a project outside the caller's scope returns 404.

Deletion works for active and archived projects. SQLite and PostgreSQL remove snapshots, entities, relationships, saved runs, findings, review history, queued and running jobs, memberships and their scoped credentials in one transaction. The same transaction records `delete_project` with the project ID and the authenticated administrator, when applicable. Previous audit records, global accounts and sessions, and other projects remain available. A failure rolls back the entire change.

The workspace can restore a previously saved bundle to the freed ID. Restoration creates a new project instance. Requests authorized against the deleted instance cannot write to or return data from the replacement. Removed jobs cannot publish results, and scoped credentials need to be issued again. Use the restore receipt's run and review sequence mappings for references to restored data. [Project bundles](project-bundles.md)

Migration 0010 assigns instance IDs to existing projects. Snapshot size checks and evidence reads use the same database snapshot so a concurrent restore cannot mix the old manifest with replacement records.

Deletion removes database records from the live workspace. Copies in backups, exported bundles and downloaded reports follow their own retention policy. Storage snapshots, transaction logs and recoverable disk pages are outside this operation.
