# ADPath security model

## Trust boundaries

The standalone application trusts the operating-system account that owns its files. The dashboard and API use a new bearer token for each process. The token file is created in a private temporary directory. Unix file creation restricts token and database access to the owner. All local API requests authenticate before handlers run. The server accepts connections only on IPv4 loopback and checks the actual HTTP Host and any browser Origin. The browser shell uses a restrictive content security policy and the API sets no-store caching. The build embeds local frontend assets.

A standalone token grants access to every local project. Database scoping by project and snapshot prevents accidental cross-project data reuse. Use [account mode](docs/administration/accounts.md) for multiple users and project-level authorization.

## Threats and safeguards

| Threat | Standalone safeguard | Verification status |
| --- | --- | --- |
| Unauthenticated local client | Per-launch random bearer token and constant-time comparison | Loopback smoke checks passed |
| Cross-origin browser requests | Exact Host and Origin checks, browser fetch-site policy and no cross-origin API grant | Incorrect Host and Origin rejected in smoke test |
| Malformed or oversized imports | Input byte and record limits, typed schema, explicit references and transactional writes | Native validator, CSV and ZIP tests passed |
| Archive extraction and decompression abuse | Exact single entry, no filesystem extraction, limited expansion and validated headers | Traversal name and expanded-size rejection tested |
| Cross-project data selection | Composite keys, scoped queries and tests with distinct projects | Cross-project reads rejected in SQLite and PostgreSQL verification |
| Resource use from graph traversal | Bounded depth, results and examined edges with completeness metadata | Core and independent oracle tests |
| Assessment data leakage | Local defaults, no external services, no tracing of upload bodies or access tokens | Checked in code, full audit pending |
| Backup overwrite | Copy uses an exclusive destination and restore checks SQLite integrity | Repeated backup and restore refused to overwrite in smoke test |

The source digest distinguishes input byte streams. Evidence status attests to what the supplied export records. Digests and declarations carry no independent proof about the live directory. Local backups and reports may contain sensitive assessment data. File permissions and operator-controlled storage remain part of the boundary.

The Linux team deployment keeps PostgreSQL on a private Unix socket. ADPath listens on loopback and verifies the configured public origin when served through the documented HTTPS proxy. Isolated PostgreSQL tests covered authentication, overlapping jobs, recovery and restart. Review the [deployment and sizing limits](KNOWN_LIMITATIONS.md) before sharing a deployment.

## Import admission and dependency review

The application limits concurrent imports before reading upload bodies. Parsing retains its worker permit until the parser stops. The workspace lockfile selects the bundled SQLite version. Review dependencies and deployment configuration when building a release. The locked date library has a published maintenance advisory. [RustSec advisory](https://rustsec.org/advisories/RUSTSEC-2026-0543.html)

## Durable job and account boundary

Account mode uses revocable bearer credentials and project authorization before the application reads a protected request or buffers an import. The database records the account and project for each durable job. Workers recheck authorization and lease ownership. The final write checks the lease again before publishing a result. The account-mode marker survives administrator disablement to preserve the authorization boundary. A trusted administrator can recover the account through the CLI.

Permanent deletion takes the project write lock before removing dependent records and writing its audit event. Import commits, assessment publication, review and membership writes also take the project lock. The API binds authorized requests to a persistent project instance so a deletion followed by restoration of the same ID invalidates in-flight requests. A worker completing a deleted job cannot save an assessment after its claim has disappeared. Database deletion leaves separately held exports and backups subject to their existing retention policy. [Deletion contract](docs/api/project-deletion.md)

## External inventory

Microsoft Graph inventories use caller-supplied JSON pages and check paging markers offline. The importer's tenant namespace comes from the supplied envelope. Application registrations and service principals remain separate directory objects. Their imported inventory properties convey no grants, links or paths. The normalization allowlist excludes credential material and permission manifests.

The separate Entra membership adapter accepts explicit direct member pages and resolves them through exact same-tenant directory object IDs. It excludes pagination URLs from evidence and checks every relationship before returning the snapshot for persistence. Imported membership evidence reflects the supplied export and its declared scope.

The Entra ZIP adapter requires matching tenant declarations across all four exports and the bundle manifest. It validates the complete bundle before handing a snapshot to persistence. The submitted files and declared counts establish the evidence boundary. Neither proves live tenant provenance or completeness.

Native JSON and Entra ZIP imports stage provisional records until validation succeeds and the scoped transaction commits. A rejected record, cancellation or late validation failure discards the staged writes. ZIP uploads use a private, seekable input while the archive is verified and decoded.

Project bundles contain sensitive assessment snapshots and history. The codec checks their limits and internal references. It preserves original source digests as declared provenance and treats saved assessments as historical data. A restore needs project-creation authorization, an unused project ID and a transaction covering the restored records and audit event. The bundle carries no account permissions or session credentials.
