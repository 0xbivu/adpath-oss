# ADPath product specification

ADPath is 0xbivu's MIT-licensed, offline identity security assessment platform. It analyzes authorized imported Active Directory, Entra ID and hybrid evidence.

## Foundation acceptance

An assessor can create a local project, validate and import immutable snapshots, query their identities and relationships, run deterministic rules, review current findings, trace recorded directed access, compare snapshots, simulate record removal and export assessment data. The same core must back CLI, API, UI and reports. Missing evidence and bounded search must be visible in results.

## Release acceptance

Both deployment profiles require independent verification. The standalone profile uses a local SQLite database and serves a bundled interface. The enterprise profile requires PostgreSQL, project-level authorization, account lifecycle management, audit logging, background jobs, backup and tested deployment. Reporting requires offline export, PDF inspection and tested data provenance. See [supported deployment and assessment limits](../KNOWN_LIMITATIONS.md).

## Scope map

- Ingestion covers versioned native formats, named directory-export adapters, secure archives, typed normalization, transactional snapshots and traceable evidence.
- The assessment engine covers observed identity access, bounded graph queries, rule-driven findings, explicit confidence, configurable risk, snapshot comparison and hypothetical remediation.
- The standalone app exposes these capabilities through a Rust CLI and a native executable with an embedded browser interface. The enterprise deployment adds authenticated team workflows using PostgreSQL and durable processing.
- Reports use saved runs, include supporting evidence and disclose coverage. Technical and executive exports, multi-page local PDF, other structured document formats, and image exports require representative verification before release.
- Independent acceptance includes both deployment profiles, cross-project isolation, real browser testing, safe import and rendering, audit, performance measurements, licensing and release artifacts.
