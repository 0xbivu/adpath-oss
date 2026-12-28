# Database configuration

ADPath opens SQLite by default. Use `--database` or `ADPATH_DATABASE` to select a SQLite file. SQLite uses WAL and restricts file permissions to the owner on Unix. The existing SQLite migration history applies to databases created before PostgreSQL support.

Use an explicit runtime configuration file to save database paths, project defaults and resource limits. [Runtime configuration](configuration.md)

Set `ADPATH_POSTGRES_URL` to use PostgreSQL with the same CLI commands and `/api/v1` endpoints. Supply the URL through your service environment. Set only one database option. Use a dedicated database owned by the ADPath database role so startup can apply versioned migrations. Multiple processes can open the same PostgreSQL database and SQLx locks migration execution.

```sh
export ADPATH_POSTGRES_URL='postgresql://adpath@db.example.internal/adpath?sslrootcert=/etc/adpath/database-ca.pem'
adpath --json doctor
adpath serve
```

PostgreSQL defaults to `sslmode=verify-full`, which checks the server certificate and hostname. An explicit `sslmode` in the URL overrides that default. For a PostgreSQL Unix socket with peer authentication, use a URL such as `postgresql:///adpath?host=/run/postgresql&sslmode=disable`. [PostgreSQL certificate verification](https://www.postgresql.org/docs/current/libpq-ssl.html), [PostgreSQL peer authentication](https://www.postgresql.org/docs/current/auth-peer.html)

PostgreSQL migration 0011 rebuilds the entity kind index to improve relationship import throughput. The index build holds a write lock on `entities`, so allow time for startup to finish when upgrading a large workspace. [PostgreSQL index creation](https://www.postgresql.org/docs/17/sql-createindex.html)

The HTTP service listens on loopback. The default profile uses a local bearer token. Use account mode to assign project permissions in either database. [Account mode](accounts.md)

## Backup and restore

For SQLite, `adpath backup --output workspace-backup.sqlite` writes a consistent copy. `adpath --database restored.sqlite restore --input workspace-backup.sqlite` restores to a new file. Both commands require an unused destination path.

For PostgreSQL, use the server's backup tooling with an authorized database role. Preserve the database migration table in the backup. Restore to a new database and point `ADPATH_POSTGRES_URL` to that database for verification. Configure connection details using PostgreSQL client settings or a service entry. [PostgreSQL SQL dump documentation](https://www.postgresql.org/docs/current/backup-dump.html)

For one project, `adpath projects export` and `adpath projects restore` carry assessment data and retained history between SQLite and PostgreSQL. [Project bundle commands and API](../api/project-bundles.md)
