# Dataset uploads

Send the file bytes as the request body to `POST /api/v1/projects/{project}/imports/preview` or `POST /api/v1/projects/{project}/imports`. Authenticate with the local bearer token. Both endpoints return the same preview metadata. The import endpoint persists the validated snapshot and returns HTTP 201.

| Content-Type | Dataset format |
| --- | --- |
| `application/json` | Native snapshot v1, supported Microsoft Graph v1.0 inventory envelope, or SharpHound v6 directory inventory and memberships envelope |
| `text/csv` | Native CSV v1 |
| `application/zip` | Native ZIP v1 or [Entra inventory bundle v1](../contracts/ENTRA_BUNDLE.md) |

File structure and data requirements are in [the data model](../contracts/DATA_MODEL.md). The server checks the format declared by `Content-Type` and uses the same core importer as the CLI. Preview includes `format`, `sha256`, `input_bytes`, and entity and relationship counts.

The server acquires a worker slot before reading the body. Import and preview return HTTP 503 when all slots are in use. The body must finish within 60 seconds or the server returns HTTP 408. The existing `--max-import-mib` limit applies to the request body. The core applies a decompressed size limit to ZIP snapshots. HTTP 413 indicates a configured size or count limit and HTTP 415 indicates an unsupported or mismatched media type.

The CLI and HTTP handlers copy inputs to a private bounded spool. Native JSON and Entra bundles use the staged decoders. Preview discards decoded records after validation. A successful import loads the staged entity and relationship records in bounded batches and publishes the snapshot and its audit event in one transaction. Late validation or storage failure leaves no visible snapshot. Native CSV, native ZIP and single-export JSON continue through the existing buffered adapters. [Streaming decoder contract](../contracts/STREAMING_IMPORT.md)
