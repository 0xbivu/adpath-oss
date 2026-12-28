# Standalone deployment

## Native binary

Build the web application before compiling Rust. The Rust build embeds the resulting web assets and the bundled synthetic NexusCorp captures.

```sh
npm --prefix frontend ci
npm --prefix frontend run build
cargo build --release --locked --bin adpath
target/release/adpath doctor
target/release/adpath demo
target/release/adpath serve
```

Open the loopback address printed by the server. Read the bearer token from the owner-restricted session file identified at startup. Use `--database` to select a database and `serve --port` to select a local port. The SQLite file is persistent. A new server session creates a new token.

## Docker Compose on Linux

The standalone image builds the application locally and runs it as UID and GID 10001. Compose uses host networking to retain the server's loopback binding, mounts the working database on a named volume and uses a temporary filesystem for the session token. Use a Linux workstation running Docker Engine with host networking. [Docker host networking documentation](https://docs.docker.com/engine/network/drivers/host/)

```sh
docker compose up --build -d
docker compose exec -T adpath adpath doctor
docker compose exec -T adpath adpath demo
docker compose logs adpath
```

Open `http://127.0.0.1:7878`. To retrieve the token, use `docker compose exec -T adpath cat` with the exact token-file path printed in the service logs. Keep that token in the local operator session. Set `ADPATH_PORT` before starting Compose to select another host loopback port.

Stop with `docker compose down`. The `workspace` volume retains the SQLite data. Run backup and restore against a separate owner-restricted destination using the bundled CLI. [Docker volume documentation](https://docs.docker.com/engine/storage/volumes/)

The default Compose service uses SQLite. The enterprise deployment guide in the ADPath source repository covers shared access with PostgreSQL, accounts and background jobs.

## Native packages

The manually dispatched native workflow builds one binary per runner platform and checks it with the synthetic demo. Each package includes a checksum, dependency inventories and a license inventory. Release downloads list the platforms verified for that version. [CycloneDX Rust tooling](https://github.com/CycloneDX/cyclonedx-rust-cargo) · [npm SBOM command](https://docs.npmjs.com/cli/v11/commands/npm-sbom/)
