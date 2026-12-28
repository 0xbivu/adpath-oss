# Deploy the shared PostgreSQL profile

The enterprise Compose profile runs PostgreSQL and ADPath on the same Linux host. PostgreSQL uses a private shared Unix socket. The application role owns the assessment database. ADPath listens on host loopback and an HTTPS reverse proxy serves clients. The application keeps user authorization inside ADPath and checks the public Host and browser Origin.

## Configure the database

Store the PostgreSQL administrator password, application password and application connection URL in separate files in a protected directory outside the checkout. Export their absolute paths as `ADPATH_DB_ADMIN_PASSWORD_FILE`, `ADPATH_DB_APP_PASSWORD_FILE` and `ADPATH_DATABASE_URL_FILE`. Allow the PostgreSQL container user to read the application password secret and UID 10001 to read the connection URL secret. Construct the URL using the application password, percent-encoded as a URI user-info value.

```text
postgresql://adpath:PERCENT_ENCODED_PASSWORD@localhost/adpath?host=/var/run/postgresql&sslmode=disable
```

Here `sslmode=disable` applies to the private Unix socket. Remote PostgreSQL connections use verified TLS by default. The database volume persists across Compose restarts. The initialization script creates the application role only on a fresh database volume. [Official PostgreSQL image documentation](https://hub.docker.com/_/postgres)

## Initialize and start

Set `ADPATH_PUBLIC_ORIGIN` to the HTTPS origin served by your proxy. `ADPATH_PORT` defaults to `7878` and `ADPATH_WORKERS` defaults to `2`. Build and initialize the administrator before starting the API.

```sh
export ADPATH_PUBLIC_ORIGIN=https://assessments.example.internal
docker compose -f config/compose.enterprise.yml build --build-arg CARGO_BUILD_JOBS=1
docker compose -f config/compose.enterprise.yml up -d --wait database
docker compose -f config/compose.enterprise.yml run --rm adpath access init administrator
docker compose -f config/compose.enterprise.yml up -d adpath
```

Configure the proxy to preserve the original Host, and use a certificate trusted by the clients. The [NGINX example](../../config/enterprise.nginx.conf) uses loopback port `7878` and the default upload limit. If you change the origin, port or upload limit, apply the corresponding proxy settings. Manage accounts through the [account administration commands](accounts.md). To submit and monitor background assessments, use the [job API](../api/analysis-jobs.md).

## Restart the stack

Use `docker compose -f config/compose.enterprise.yml restart adpath database` to restart both existing containers. ADPath retries a failed start up to ten times while the database socket becomes available. If startup remains unsuccessful, inspect `docker compose -f config/compose.enterprise.yml logs adpath database`. Once the database has recovered or the configuration is corrected, use the following commands to start in readiness order. [Docker restart policies](https://docs.docker.com/engine/containers/start-containers-automatically/)

```sh
docker compose -f config/compose.enterprise.yml up -d --wait database
docker compose -f config/compose.enterprise.yml up -d adpath
```

Use `up -d` to apply Compose configuration changes to existing containers. A restart uses the containers' current configuration.

## Back up and recover

Back up the application database with `pg_dump` and keep the resulting artifact and its encryption keys in your organization's protected storage. Preserve ADPath's migration records and account data. Restore with `pg_restore` to a clean PostgreSQL database, configure its credentials, and verify `adpath doctor`, account access, snapshot inventory and a known assessment report before switching the proxy. Use `docker compose down` to stop services while retaining the named data volume. [PostgreSQL dump and restore](https://www.postgresql.org/docs/17/backup-dump.html)
