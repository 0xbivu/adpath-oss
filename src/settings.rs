use std::path::PathBuf;

use adpath::{import::read_bounded, model::validate_id};
use anyhow::{Context, Result, ensure};
use clap::{ArgMatches, parser::ValueSource};
use serde::Deserialize;

use super::{Cli, Command};

pub(super) const MAX_IMPORT_MIB: u32 = 512;
pub(super) const MAX_WORKERS: u8 = 16;
const MAX_FILE_BYTES: usize = 16 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    schema_version: u32,
    database: Option<PathBuf>,
    project: Option<String>,
    max_import_mib: Option<u32>,
    max_entities: Option<u32>,
    max_relationships: Option<u32>,
    #[serde(default)]
    serve: ServeSettings,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ServeSettings {
    port: Option<u16>,
    workers: Option<u8>,
    accounts: Option<bool>,
    public_origin: Option<String>,
    oidc_config: Option<PathBuf>,
}

pub(super) async fn apply(cli: &mut Cli, args: &ArgMatches) -> Result<()> {
    if let Some(file) = cli.config_file.as_deref() {
        let content = read_bounded(file, MAX_FILE_BYTES)
            .await
            .with_context(|| format!("read ADPath configuration at {}", file.display()))?;
        let mut config: Settings = serde_json::from_slice(&content)
            .with_context(|| format!("parse ADPath configuration at {}", file.display()))?;
        config.validate()?;
        if let Some(directory) = file.parent() {
            config.database = config.database.map(|path| directory.join(path));
            config.serve.oidc_config = config.serve.oidc_config.map(|path| directory.join(path));
        }
        if cli.database.is_none() {
            cli.database = config.database;
        }
        set_default(args, "project", &mut cli.project, config.project);
        set_default(
            args,
            "max_import_mib",
            &mut cli.max_import_mib,
            config.max_import_mib,
        );
        set_default(
            args,
            "max_entities",
            &mut cli.max_entities,
            config.max_entities,
        );
        set_default(
            args,
            "max_relationships",
            &mut cli.max_relationships,
            config.max_relationships,
        );
        if let (
            Command::Serve {
                port,
                workers,
                accounts,
                public_origin,
                oidc_config,
            },
            Some(serve_args),
        ) = (&mut cli.command, args.subcommand_matches("serve"))
        {
            set_default(serve_args, "port", port, config.serve.port);
            set_default(serve_args, "workers", workers, config.serve.workers);
            set_default(serve_args, "accounts", accounts, config.serve.accounts);
            if public_origin.is_none() {
                *public_origin = config.serve.public_origin;
            }
            if oidc_config.is_none() {
                *oidc_config = config.serve.oidc_config;
            }
        }
    }
    if let Command::Serve {
        accounts,
        public_origin,
        oidc_config,
        ..
    } = &cli.command
    {
        ensure!(
            public_origin.is_none() || *accounts,
            "a public HTTPS origin requires account mode"
        );
        ensure!(
            oidc_config.is_none() || public_origin.is_some(),
            "OIDC requires a public HTTPS origin"
        );
    }
    Ok(())
}

impl Settings {
    fn validate(&self) -> Result<()> {
        ensure!(
            self.schema_version == 1,
            "ADPath configuration requires schema_version 1"
        );
        if let Some(project) = &self.project {
            validate_id(project).context("invalid project in ADPath configuration")?;
        }
        ensure!(
            self.max_import_mib
                .is_none_or(|size| (1..=MAX_IMPORT_MIB).contains(&size)),
            "configuration max_import_mib must be between 1 and {MAX_IMPORT_MIB}"
        );
        ensure!(
            self.max_entities != Some(0),
            "configuration max_entities must be positive"
        );
        ensure!(
            self.max_relationships != Some(0),
            "configuration max_relationships must be positive"
        );
        ensure!(
            self.serve
                .workers
                .is_none_or(|workers| (1..=MAX_WORKERS).contains(&workers)),
            "configuration serve.workers must be between 1 and {MAX_WORKERS}"
        );
        Ok(())
    }
}

fn set_default<T>(args: &ArgMatches, field: &str, value: &mut T, configured: Option<T>) {
    if let Some(configured) = configured
        && args.value_source(field) == Some(ValueSource::DefaultValue)
    {
        *value = configured;
    }
}

#[cfg(test)]
mod tests {
    use clap::{CommandFactory, FromArgMatches};

    use super::*;

    #[tokio::test]
    async fn settings_supply_defaults_while_explicit_arguments_take_precedence() {
        let temp = tempfile::tempdir().unwrap();
        let file = temp.path().join("adpath.json");
        std::fs::write(
            &file,
            r#"{
                "schema_version": 1,
                "database": "configured.sqlite",
                "project": "configured",
                "max_import_mib": 2,
                "max_entities": 123,
                "serve": {"accounts": true, "port": 0, "workers": 3, "oidc_config": "provider.json"}
            }"#,
        )
        .unwrap();
        let args = Cli::command()
            .mut_arg("project", |arg| arg.env(None::<&str>))
            .mut_subcommand("serve", |command| {
                command.mut_arg("oidc_config", |arg| arg.env(None::<&str>))
            })
            .try_get_matches_from([
                "adpath",
                "--config-file",
                file.to_str().unwrap(),
                "--database",
                "override.sqlite",
                "serve",
                "--public-origin",
                "https://example.test",
                "--workers",
                "2",
                "--max-import-mib",
                "1",
            ])
            .unwrap();
        let mut cli = Cli::from_arg_matches(&args).unwrap();
        apply(&mut cli, &args).await.unwrap();
        assert_eq!(cli.project, "configured");
        assert_eq!(cli.database.unwrap(), PathBuf::from("override.sqlite"));
        assert_eq!(cli.max_import_mib, 1);
        assert_eq!(cli.max_entities, 123);
        let Command::Serve {
            accounts,
            port,
            workers,
            oidc_config,
            ..
        } = cli.command
        else {
            panic!("expected serve command");
        };
        assert!(accounts);
        assert_eq!(port, 0);
        assert_eq!(workers, 2);
        assert_eq!(oidc_config.unwrap(), temp.path().join("provider.json"));
    }
}
