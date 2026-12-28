# Runtime configuration

Select a JSON file with `adpath --config-file /path/to/adpath.json …` or set `ADPATH_CONFIG`. ADPath reads only the selected file. The file must be regular, at most 16 KiB, and use `schema_version` 1. Unknown fields cause a configuration error. Each other field is optional.

```json
{
  "schema_version": 1,
  "database": "assessment.sqlite",
  "project": "nexuscorp",
  "max_import_mib": 32,
  "max_entities": 100000,
  "max_relationships": 250000,
  "serve": {
    "port": 7878,
    "workers": 1,
    "accounts": false
  }
}
```

```sh
adpath --config-file adpath.json doctor
adpath --config-file adpath.json serve --workers 2
```

An explicit flag takes precedence over its environment variable, then the file, then the built-in default. `ADPATH_DATABASE`, `ADPATH_PROJECT`, and `ADPATH_OIDC_CONFIG` continue to set their corresponding options. Relative `database` and `serve.oidc_config` paths in the JSON are interpreted from the file's directory. Relative paths supplied as command-line or environment values resolve from the current directory.

`max_import_mib` accepts 1 to 512. Entity and relationship limits must be positive, and worker counts range from 1 to 16. `serve.port` accepts 0 to let the operating system choose a free port. The server binds to loopback. `serve.public_origin` configures the external HTTPS origin and requires account mode, which can be enabled by `serve.accounts` or `--accounts`. `serve.oidc_config` selects the separate provider configuration and requires the public HTTPS origin. [Account setup and OIDC](accounts.md)

For PostgreSQL, omit `database` and use `ADPATH_POSTGRES_URL` or `ADPATH_POSTGRES_URL_FILE`. Keep database credentials and OIDC secrets in the existing service environment or secret files. Use `RUST_LOG` to control diagnostic verbosity. [Database settings](storage.md)
