# Independent verification

Run the following from the repository root.

```sh
cargo fmt --all --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace --all-targets
```

The native ground-truth fixture exercises seven evidence-based rules, fixed thresholds, policy adjustments, deterministic serialization, direction and search limits. The property test compares transitive membership with a Boolean closure oracle across generated graphs with cycles, self-memberships and unverified records. The two synthetic NexusCorp captures exercise the retest, persistent findings and removal of a previously recorded access path.

The SQLite tests create temporary databases. They verify concurrent duplicate import, atomic snapshot persistence, review scoping with colliding IDs across projects, pagination, backup recovery and owner-only permissions on Unix. Application-level project authorization requires a separate test with multiple users when the enterprise API exists.

The quality workflow builds the Rust and frontend workspaces and audits the locked dependencies. Verify actual browser behavior against a local build serving the real API before accepting frontend changes. Review PDF pages rendered locally with the approved synthetic datasets. Run verification against the source revision you intend to deploy and record the commands and environment.

## PostgreSQL integration

After integrating a PostgreSQL-capable binary, run the independent storage verification.

```sh
cargo build --locked --bin adpath
scripts/test-postgres-container.sh target/debug/adpath
```

The runner starts a disposable PostgreSQL 17 container bound to a randomly assigned host loopback port. It uses a fresh test database and synthetic records, then verifies migrations across CLI invocations, scoped project data, analysis, reviews and an archived project. It checks a backup and restore with the PostgreSQL tools, then compares the saved report from both databases. These checks cover the storage backend. The live job check below verifies access and work recovery through the actual account API.

## Live PostgreSQL job cancellation and recovery

Run this check on Linux with Docker, Python and `pexpect`. The CLI build must contain the NexusCorp demo data. The runner creates and removes its own PostgreSQL 17 container and generates fixture passwords for the database and accounts.

```sh
python3 scripts/verify-postgres-jobs.py target/debug/adpath
```

The test cancels a queued job, revokes a queued requester's access, and checks that a viewer cannot cancel a running job. An administrator then cancels the running job through the API. A PostgreSQL table lock in the disposable fixture keeps the snapshot read pending so the test can observe the running state on a small input. The saved-run count must remain zero after cancellation and loss of access.

The recovery check kills the fixture server after a job is claimed and starts another instance. It waits for the original database lease to expire and requires exactly one saved assessment, with the expected NexusCorp finding. The lease takes about 90 seconds to expire. The final check observes two simultaneous running jobs, then verifies a distinct saved run for each. Each test run uses a fresh database. The runner also dumps and restores the recovered workspace into a new database and compares project visibility, the recovered job and report data after restored viewer sign-in.

## Assessment projection migration and pagination

Build a binary from before migration 0005 and a second binary with the projection routes. Run the independent checks through the public HTTP API.

```sh
python3 scripts/verify-assessment-projections.py ./adpath-before-0005 ./adpath-platform
```

The SQLite check creates a temporary database. To run the same check on PostgreSQL, set `ADPATH_TEST_POSTGRES_URL` to a fresh disposable test database and add `--postgres`. The runner writes synthetic runs and review history with the old binary, then starts the candidate against the same database. It verifies tied-score ordering across page boundaries, filtering, cursor scoping, review counts and run-pinned reports after a newer run and service restart. Add `--long-conflict-ids` to verify maximum-length finding identifiers.

## Entra bundle verification

Use the bundled test fixture from a checkout with the Entra archive decoder.

```sh
python3 scripts/verify-entra-bundle.py target/debug/adpath tests/fixtures/entra-bundle-v1
```

Set `ADPATH_TEST_POSTGRES_URL` to an empty disposable database and add `--postgres` for the PostgreSQL check. The runner verifies CLI and API preview parity, source provenance, byte limits, a rejected tenant mismatch, and the resulting stored inventory.

## Optional OIDC verification

The loopback HTTPS provider and Chromium harness use separate synthetic accounts and a disposable CA. The provider check can run before browser sign-in endpoints are available. [Fixture and commands](OIDC.md)
