# ADPath architecture

ADPath is a modular Rust package with a binary and a library. Keep module boundaries between models, ingestion, storage, graph, assessment, policy, comparison, report data and HTTP. Add workspace crates as those boundaries need independent compilation or ownership. Graph and analysis have no database, HTTP or UI dependencies.

```mermaid
flowchart LR
  F[Authorized exports] --> I[Bounded importer]
  I --> S[Project-scoped immutable snapshots]
  S --> G[Directed identity graph]
  S --> A[Rules and risk scoring]
  A --> R[Stored analysis and review history]
  G --> C[CLI and REST API]
  S --> C
  R --> C
  C --> U[Embedded web UI and offline reports]
```

The foundation uses normalized, scoped SQLite records with one transaction per import. CLI and Axum serve the same engines. All services remain local. Account mode adds session authentication and durable job processing. The storage layer supports both SQLite and PostgreSQL.

The [Entra inventory bundle](docs/contracts/ENTRA_BUNDLE.md) uses the shared ZIP entry reader and Graph inventory adapters. It validates all four source exports and produces one native snapshot before the platform can store it. It adds no storage schema or deployment dependency.

The [Entra membership adapter](docs/contracts/ENTRA_MEMBERSHIP.md) validates direct group member exports against their matching tenant inventory. The resulting edges use the existing graph model and retain page and record provenance.

The [Entra directory role adapter](docs/contracts/ENTRA_DIRECTORY_ROLES.md) combines supplied tenant-wide Graph assignments with role definitions and matching inventory objects. It uses the existing directory role graph type and preserves Graph's nullable privilege flag and each role record's provenance.

The [staged import decoders](docs/contracts/STREAMING_IMPORT.md) separate typed record emission from final validation and commit. The core validates the input and returns the final provenance and counts. The platform owns staged writes, rollback and atomic visibility across SQLite and PostgreSQL.

The [project portability codec](docs/contracts/PROJECT_BUNDLE.md) shares the native snapshot and saved assessment formats. It validates the historical references, original provenance and project-wide limits before returning data for a transactional restore. Database ID allocation and project authorization belong to the platform.

Project deletion and restoration share the existing project scope. Each database assigns a fresh instance identifier when a project is created or restored. A project write serializes on its current project row. Long-lived requests use the instance they were authorized against, and workers must still hold their job claim to save results. Snapshot reads use a consistent database view for size limits and evidence. [Lifecycle API](docs/api/project-deletion.md)

## Source layout

| Area | Current source |
| --- | --- |
| Core domain, import, graph, rules and comparison | `src/model.rs`, `src/import.rs`, `src/graph.rs`, `src/analysis.rs`, `src/compare.rs`, `docs/contracts/` |
| Web interface and renderer | `frontend/`, reporting engine and documentation |
| Quality, workloads and deployment packaging | `tests/`, `datasets/`, `benchmarks/`, CI and deployment files |
| Persistence, API, CLI, embedding and authentication | `src/store.rs`, `src/api.rs`, `src/main.rs`, `src/report_data.rs`, `migrations/`, `build.rs` |

The portable library is already used by the application and independent tests. Keep the shared package until a structural split yields a verified benefit.
