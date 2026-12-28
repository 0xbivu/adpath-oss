# ADPath threat model

The standalone application handles sensitive directory exports, evidence references, findings, analyst comments, and reports. It uses an owner-restricted SQLite database and a local bearer token. The desktop account and operating system are trusted for protection of physical storage, file access, and the current session; reports and backups remain sensitive outside the application.

| Boundary | Security properties to verify |
| --- | --- |
| Native dataset to importer | Validate the schema, references and relationship semantics. Preserve provenance, reject unsupported content and enforce input limits. |
| Archive to importer | Enforce archive member and expanded limits, supported names and types, and deterministic validation. Verify ambiguous and incomplete archives with synthetic fixtures. |
| Browser to standalone API | Validate loopback request authority and origin, enforce bearer authentication, constrain content loading and avoid caching sensitive responses. |
| Application to SQLite | Use scoped queries, transactional import and owner-restricted files. Verify isolation, backup and restore from synthetic data. |
| Analysis and report output | Preserve uncertainty and provenance. Render data as text and verify downloaded reports remain local. |
| Enterprise principal to project | Enforce server-side membership and role checks on reads, writes, downloads and background jobs. Verify account lifecycle and audit events after integration. |
| Build to distributed artifact | Audit locked dependencies and review the artifact inventory, checksum and build provenance before distribution. |

The standalone role model trusts any holder of the session token as the workstation operator. The local storage tests verify project keying and lookup boundaries. Testing access between distinct principals requires the enterprise authentication implementation. The separate issue records track verified findings and pending checks.
