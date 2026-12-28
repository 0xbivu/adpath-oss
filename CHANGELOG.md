# Changelog

## 0.1.0 — Public preview

- Implemented validated snapshots, typed observed-access traces, evidence-backed rules, explainable risk scoring, snapshot comparison and simulated relationship removal.
- Implemented scoped SQLite persistence, transactional imports, analysis history, review events, backup/restore, a native CLI and a loopback authenticated REST API.
- Added native CSV and single-member ZIP parsing and an offline Microsoft Graph v1.0 user inventory adapter.
- Added SharpHound v6 inventory and explicit membership normalization, bounded recorded-access reachability, sensitive entitlement review and declarative separation-of-duties policy.
- Added exposure comparison across snapshots and on a hypothetical graph, with explicit conditions for reporting new or removed reachability.
- Added stable SID corroboration for hybrid identity evidence, numeric SID validation and Microsoft Graph v1.0 group inventories.
- Verified the upgraded SQLite and PostgreSQL platform with the bundled browser app and real NexusCorp A4 and Letter reports.
- Integrated account-scoped durable assessment jobs, restart recovery, CLI job commands and cooperative rule cancellation.
- Added the Linux enterprise Compose profile and browser account sign-in candidate.
- Added browser controls for queued analysis jobs, their saved results and cancellation state.
- Added bounded enterprise container retries during PostgreSQL startup and verified persistence through a shared restart.
- Added offline Microsoft Graph v1.0 application and service-principal inventories, including managed identities.
- Added a bounded, versioned Entra ZIP bundle that preserves source record locations across four inventory collections from one tenant.
- Added the administrator audit event view and scope-aware controls for read, review and assessment tokens.
- Added indexed assessment summary and paged findings endpoints, current-review counts and run-pinned report data on SQLite and PostgreSQL.
- Integrated browser projections and run-pinned exports, fixed cursor replay for composite finding IDs, and added paginated administrator audit history.
- Added staged core decoding interfaces for native JSON and Entra inventory ZIP, with bounded input and final validation before publication.
- Added a versioned project bundle codec with original snapshot provenance and saved run and review history.
- Added offline import of direct Entra group memberships, with same-tenant object matching and per-record evidence.
- Added offline import of tenant-wide Entra directory role assignments, with exact role definition and principal IDs and source privilege flags.
- Added filtered browser audit history, bounded report previews, complete run downloads and the callable local renderer.
- Added explicit, audited permanent project deletion for the CLI and API on SQLite and PostgreSQL. Requests and jobs started before deletion cannot write into a restored project.
