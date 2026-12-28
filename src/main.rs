#![forbid(unsafe_code)]

mod settings;

use std::{
    fmt::Write as _,
    io::Write as _,
    net::Ipv4Addr,
    path::{Path, PathBuf},
    sync::Arc,
};

use adpath::{
    analysis::{self, Policy},
    api,
    compare::{Comparison, simulate_removal},
    graph::{Graph, SearchOptions},
    import::{Import, read_bounded},
    model::Limits,
    report_data::ReportData,
    report_render::{self, Renderer},
    store::{
        AccountPageQuery, AuditEvent, AuditHistoryQuery, PageQuery, Project, ProjectRole,
        ProjectTokenScope, Review, Store, StoreError,
    },
};
use anyhow::{Context, Result, anyhow, bail};
use clap::{Args, CommandFactory, FromArgMatches, Parser, Subcommand, ValueEnum};
use serde::Serialize;
use tokio::{
    net::TcpListener,
    sync::{Semaphore, watch},
};
use zeroize::Zeroizing;

const DEMO_BASELINE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/nexuscorp-baseline.json"));
const DEMO_CURRENT: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/nexuscorp-current.json"));

#[derive(Debug, Parser)]
#[command(version, about, subcommand_required = true)]
struct Cli {
    /// Read runtime defaults from an explicitly selected JSON file.
    #[arg(long, global = true, env = "ADPATH_CONFIG")]
    config_file: Option<PathBuf>,
    /// Path to the standalone SQLite database.
    /// Set ADPATH_POSTGRES_URL to use PostgreSQL instead.
    #[arg(long, global = true, env = "ADPATH_DATABASE")]
    database: Option<PathBuf>,
    /// Project for dataset operations.
    #[arg(
        long,
        global = true,
        default_value = "nexuscorp",
        env = "ADPATH_PROJECT"
    )]
    project: String,
    #[arg(long, global = true)]
    json: bool,
    #[arg(long, global = true, default_value_t = 32, value_parser = clap::value_parser!(u32).range(1..=i64::from(settings::MAX_IMPORT_MIB)))]
    max_import_mib: u32,
    #[arg(long, global = true, default_value_t = 100_000, value_parser = clap::value_parser!(u32).range(1..))]
    max_entities: u32,
    #[arg(long, global = true, default_value_t = 250_000, value_parser = clap::value_parser!(u32).range(1..))]
    max_relationships: u32,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Show the installed version.
    Version,
    /// Check the runtime and configured database.
    Doctor,
    /// Launch the local web application and REST API.
    Serve {
        #[arg(long, default_value_t = 7878)]
        port: u16,
        #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u8).range(1..=i64::from(settings::MAX_WORKERS)))]
        workers: u8,
        /// Require persisted accounts and sessions for API access.
        #[arg(long)]
        accounts: bool,
        /// HTTPS origin of a same-host reverse proxy that preserves Host.
        #[arg(long)]
        public_origin: Option<String>,
        /// Enable optional provider sign-in using this configuration file.
        #[arg(long, env = "ADPATH_OIDC_CONFIG")]
        oidc_config: Option<PathBuf>,
    },
    /// Manage account mode from the trusted local database CLI.
    Access {
        #[command(subcommand)]
        command: Access,
    },
    /// Queue, inspect or cancel background assessments from the local CLI.
    Jobs {
        #[command(subcommand)]
        command: Jobs,
    },
    /// Seed a project with fictional NexusCorp snapshots.
    Demo {
        #[arg(long, requires = "current_file")]
        baseline_file: Option<PathBuf>,
        #[arg(long, requires = "baseline_file")]
        current_file: Option<PathBuf>,
    },
    /// Create, inspect, archive, export or restore assessment projects.
    Projects {
        #[command(subcommand)]
        command: Projects,
    },
    /// List, export or inspect identities in imported snapshots.
    Datasets {
        #[command(subcommand)]
        command: Datasets,
    },
    /// Validate or import an authorized dataset.
    Import {
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        preview: bool,
    },
    /// Run and save an evidence-based assessment.
    Analyze {
        #[command(flatten)]
        dataset: Dataset,
        #[arg(long)]
        policy: Option<PathBuf>,
    },
    /// Show findings from the latest assessment.
    Findings {
        #[command(flatten)]
        dataset: Dataset,
    },
    /// Find paths through recorded access relationships.
    Paths {
        #[command(flatten)]
        dataset: Dataset,
        #[arg(long)]
        from: String,
        #[arg(long)]
        to: String,
        #[arg(long, default_value_t = 8)]
        max_depth: usize,
        #[arg(long, default_value_t = 5)]
        max_paths: usize,
        #[arg(long, default_value_t = 25_000)]
        max_work: usize,
    },
    /// List observed transitive group memberships.
    Memberships {
        #[command(flatten)]
        dataset: Dataset,
        #[arg(long)]
        from: String,
        #[arg(long, default_value_t = 25_000)]
        max_work: usize,
    },
    /// Compare two snapshots using the same policy.
    Compare {
        #[arg(long)]
        baseline: String,
        #[arg(long)]
        current: String,
        #[arg(long)]
        policy: Option<PathBuf>,
    },
    /// Model removal of relationships on a hypothetical copy.
    Simulate {
        #[command(flatten)]
        dataset: Dataset,
        #[arg(long, required = true)]
        relationship: Vec<String>,
        #[arg(long)]
        policy: Option<PathBuf>,
    },
    /// Append a review of a finding.
    Review {
        #[command(flatten)]
        dataset: Dataset,
        #[arg(long)]
        finding: String,
        /// JSON file containing status, note and optional owner and due date.
        #[arg(long)]
        input: PathBuf,
    },
    /// Export a saved assessment as JSON or generate a formatted report.
    Report {
        #[command(flatten)]
        dataset: Dataset,
        /// Select a saved analysis run. Defaults to the latest run.
        #[arg(long, value_parser = clap::value_parser!(i64).range(1..))]
        run: Option<i64>,
        #[arg(long, value_enum, default_value_t = ReportFormat::Json)]
        format: ReportFormat,
        #[command(flatten)]
        options: report_render::Options,
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Write a consistent SQLite backup to a new file.
    Backup {
        #[arg(long)]
        output: PathBuf,
    },
    /// Restore a trusted ADPath backup into a new database file.
    Restore {
        #[arg(long)]
        input: PathBuf,
    },
    /// Print the installed rule registry.
    Rules,
    /// Generate shell completions.
    Completions { shell: clap_complete::Shell },
}

#[derive(Debug, Clone, ValueEnum)]
enum ReportFormat {
    Json,
    Html,
    Pdf,
}

#[derive(Debug, Subcommand)]
enum Access {
    /// Initialize the administrator with an interactive password.
    Init { username: String },
    /// Create a user with an interactive password.
    AddUser { username: String },
    /// Change an account password and invalidate its credentials.
    ResetPassword { username: String },
    /// Bind an existing local account to an exact OIDC issuer and subject.
    OidcLink {
        username: String,
        #[arg(long)]
        issuer: String,
        #[arg(long)]
        subject: String,
    },
    /// Verify provider discovery, HTTPS trust and signing keys for optional OIDC.
    OidcCheck {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        public_origin: String,
    },
    /// Remove an OIDC binding and invalidate all credentials for the account.
    OidcUnlink {
        username: String,
        #[arg(long)]
        issuer: String,
    },
    /// Toggle a non-administrator account's access.
    SetActive {
        username: String,
        #[arg(value_enum)]
        state: AccountState,
    },
    /// Assign a role in the selected project.
    Grant {
        username: String,
        #[arg(value_enum)]
        role: Role,
    },
    /// Remove a project membership and its scoped tokens.
    Remove { username: String },
    /// Issue a project API credential into a new private file.
    Issue {
        username: String,
        #[arg(long, value_enum, default_value = "read")]
        scope: ProjectTokenScope,
        #[arg(long, default_value_t = 24, value_parser = clap::value_parser!(u32).range(1..=720))]
        hours: u32,
        #[arg(long)]
        output: PathBuf,
    },
    /// Revoke a credential by its ID.
    Revoke { id: String },
    /// List retained project token metadata and its current status.
    Tokens {
        #[arg(long)]
        after: Option<String>,
        #[arg(long, default_value_t = 50, value_parser = clap::value_parser!(u32).range(1..=200))]
        limit: u32,
    },
    /// Show recent account and credential audit events.
    Audit {
        #[arg(long, default_value_t = 50, value_parser = clap::value_parser!(u32).range(1..=200))]
        limit: u32,
    },
    /// Page through audit events using exact filters.
    AuditHistory {
        #[arg(long, default_value_t = 50, value_parser = clap::value_parser!(u32).range(1..=200))]
        limit: u32,
        #[arg(long)]
        after: Option<String>,
        #[arg(long)]
        project_filter: Option<String>,
        #[arg(long)]
        actor: Option<String>,
        #[arg(long)]
        action: Option<String>,
        #[arg(long, value_parser = ["succeeded", "denied", "failed", "cancelled"])]
        result: Option<String>,
    },
    /// Remove old credentials and terminal job records.
    Prune {
        #[arg(long, value_parser = clap::value_parser!(u32).range(1..=3650))]
        older_than_days: u32,
        /// Apply the same retention period to audit records.
        #[arg(long)]
        include_audit: bool,
    },
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum AccountState {
    Enabled,
    Disabled,
}

#[derive(Debug, Subcommand)]
enum Jobs {
    Submit {
        #[command(flatten)]
        dataset: Dataset,
        #[arg(long)]
        requester: String,
        #[arg(long)]
        policy: Option<PathBuf>,
    },
    List {
        #[command(flatten)]
        dataset: Dataset,
    },
    Status {
        #[command(flatten)]
        dataset: Dataset,
        #[arg(long)]
        job: String,
    },
    Cancel {
        #[command(flatten)]
        dataset: Dataset,
        #[arg(long)]
        job: String,
    },
    Result {
        #[command(flatten)]
        dataset: Dataset,
        #[arg(long)]
        job: String,
        #[arg(long)]
        output: Option<PathBuf>,
    },
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum Role {
    Analyst,
    Reviewer,
    Viewer,
}

impl From<Role> for ProjectRole {
    fn from(role: Role) -> Self {
        match role {
            Role::Analyst => Self::Analyst,
            Role::Reviewer => Self::Reviewer,
            Role::Viewer => Self::Viewer,
        }
    }
}

#[derive(Debug, Args)]
struct Dataset {
    #[arg(long)]
    dataset: String,
}

#[derive(Debug, Subcommand)]
enum Projects {
    List,
    Create {
        #[arg(long)]
        title: String,
        #[arg(long)]
        organization: String,
        #[arg(long)]
        scope: String,
    },
    Archive {
        #[arg(long)]
        reopen: bool,
    },
    /// Permanently delete the selected project and its data, preserving audit events.
    Delete {
        /// Repeat the selected project ID to confirm deletion.
        #[arg(long, value_name = "PROJECT_ID")]
        confirm: String,
    },
    /// Export the selected project and its saved assessment history as a JSON bundle.
    Export {
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Restore a portable project bundle into an unused project ID.
    Restore {
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        destination: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum Datasets {
    List,
    Export {
        #[command(flatten)]
        dataset: Dataset,
        #[arg(long)]
        output: Option<PathBuf>,
    },
    Entities {
        #[command(flatten)]
        dataset: Dataset,
        #[arg(long, default_value = "")]
        q: String,
        #[arg(long, default_value = "")]
        kind: String,
        #[arg(long, default_value = "")]
        after: String,
        #[arg(long, default_value_t = 50)]
        limit: u32,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Cli::command().get_matches();
    let mut cli = Cli::from_arg_matches(&args).unwrap_or_else(|error| error.exit());
    settings::apply(&mut cli, &args).await?;
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "warn".into()),
        )
        .init();

    if matches!(cli.command, Command::Version) {
        return emit(
            cli.json,
            &serde_json::json!({ "version": env!("CARGO_PKG_VERSION") }),
            || format!("ADPath {}", env!("CARGO_PKG_VERSION")),
        );
    }
    if let Command::Completions { shell } = cli.command {
        clap_complete::generate(shell, &mut Cli::command(), "adpath", &mut std::io::stdout());
        return Ok(());
    }
    if matches!(cli.command, Command::Rules) {
        return emit(cli.json, &analysis::rules(), || {
            analysis::rules()
                .iter()
                .map(|rule| format!("{:?}  {}", rule.id, rule.title))
                .collect::<Vec<_>>()
                .join("\n")
        });
    }
    if let Command::Access {
        command:
            Access::OidcCheck {
                ref config,
                ref public_origin,
            },
    } = cli.command
    {
        let provider = adpath::oidc::check_provider(config, public_origin).await?;
        return emit(cli.json, &provider, || {
            format!(
                "Verified OIDC issuer {} with {} published keys. Register redirect URI {}.",
                provider.issuer, provider.public_keys, provider.redirect_uri
            )
        });
    }

    let (store, file) = if let Some(url) = postgres_url().await? {
        if cli.database.is_some() {
            bail!("choose either a PostgreSQL URL or the SQLite --database option");
        }
        if matches!(
            cli.command,
            Command::Backup { .. } | Command::Restore { .. }
        ) {
            bail!("use PostgreSQL backup and restore tools with ADPATH_POSTGRES_URL");
        }
        let store = Store::open_postgres(&url)
            .await
            .context("open ADPath PostgreSQL database")?;
        (store, None)
    } else {
        let file = match cli.database {
            Some(file) => file,
            None => default_database()?,
        };
        if let Command::Restore { input } = &cli.command {
            Store::restore(input, &file).await?;
            return emit(cli.json, &serde_json::json!({ "restored": file }), || {
                format!("Restored {}", file.display())
            });
        }
        let store = Store::open(&file)
            .await
            .with_context(|| format!("open ADPath database at {}", file.display()))?;
        (store, Some(file))
    };
    let limits = Limits {
        bytes: cli.max_import_mib as usize * 1024 * 1024,
        entities: cli.max_entities as usize,
        relationships: cli.max_relationships as usize,
    };
    let project = &cli.project;
    let json = cli.json;

    match cli.command {
        Command::Doctor => {
            store.projects().await?;
            let mut details = serde_json::json!({
                "version": env!("CARGO_PKG_VERSION"),
                "embedded_frontend": api::frontend_available(), "embedded_demo": demo_available(),
            });
            let storage = if let Some(file) = file {
                details["database"] = serde_json::json!(file);
                details["sqlite"] = "ready".into();
                format!("SQLite ready at {}", file.display())
            } else {
                details["postgresql"] = "ready".into();
                "PostgreSQL ready".into()
            };
            emit(json, &details, || {
                format!(
                    "{storage}\nEmbedded frontend: {}\nEmbedded NexusCorp snapshots: {}",
                    api::frontend_available(),
                    demo_available()
                )
            })
        }
        Command::Serve {
            port,
            workers,
            accounts,
            public_origin,
            oidc_config,
        } => {
            serve(
                store,
                limits,
                port,
                workers.into(),
                accounts,
                public_origin.as_deref(),
                oidc_config.as_deref(),
            )
            .await
        }
        Command::Access { command } => access_command(&store, project, json, command).await,
        Command::Jobs { command } => jobs_command(&store, project, json, command).await,
        Command::Demo {
            baseline_file,
            current_file,
        } => {
            let (baseline, current) = match (baseline_file, current_file) {
                (Some(baseline), Some(current)) => (
                    read_bounded(&baseline, limits.bytes).await?,
                    read_bounded(&current, limits.bytes).await?,
                ),
                _ if demo_available() => (DEMO_BASELINE.to_vec(), DEMO_CURRENT.to_vec()),
                _ => bail!(
                    "this build has no embedded NexusCorp snapshots. Supply --baseline-file and --current-file"
                ),
            };
            let baseline = Import::parse(&baseline, limits)?;
            let current = Import::parse(&current, limits)?;
            let details = Project {
                id: project.clone(),
                title: "NexusCorp identity assessment".into(),
                organization: "NexusCorp".into(),
                scope: "Fictional Active Directory and Entra ID snapshots".into(),
                archived: false,
            };
            store.seed_project(&details, &[&baseline, &current]).await?;
            let previews = [baseline.preview, current.preview];
            emit(json, &previews, || {
                format!(
                    "Imported {} and {} into {project}.",
                    previews[0].id, previews[1].id
                )
            })
        }
        Command::Projects { command } => match command {
            Projects::List => {
                let projects = store.projects().await?;
                emit(json, &projects, || {
                    projects
                        .iter()
                        .map(|item| {
                            format!(
                                "{}\t{}\t{}{}",
                                item.id,
                                item.organization,
                                item.title,
                                if item.archived { " (archived)" } else { "" }
                            )
                        })
                        .collect::<Vec<_>>()
                        .join("\n")
                })
            }
            Projects::Create {
                title,
                organization,
                scope,
            } => {
                let details = Project {
                    id: project.clone(),
                    title,
                    organization,
                    scope,
                    archived: false,
                };
                store.create_project(&details).await?;
                emit(json, &details, || format!("Created project {project}."))
            }
            Projects::Archive { reopen } => {
                let store = store.pin_project(project).await?;
                let mut details = store.project(project).await?;
                details.archived = !reopen;
                store.update_project(&details).await?;
                emit(json, &details, || {
                    format!(
                        "{} project {project}.",
                        if reopen { "Reopened" } else { "Archived" }
                    )
                })
            }
            Projects::Delete { confirm } => {
                store.delete_project(project, &confirm).await?;
                emit(
                    json,
                    &serde_json::json!({ "project": project, "deleted": true }),
                    || format!("Deleted project {project} permanently."),
                )
            }
            Projects::Export { output } => {
                let bundle = store
                    .export_project_bundle(project, limits)
                    .await?
                    .encode(limits)?;
                write_output(output.as_deref(), |writer| {
                    writer.write_all(&bundle)?;
                    Ok(())
                })
            }
            Projects::Restore { input, destination } => {
                let bytes = read_bounded(&input, limits.bytes).await?;
                let receipt = store
                    .restore_project_bundle(bytes, destination.as_deref(), limits)
                    .await?;
                emit(json, &receipt, || {
                    format!(
                        "Restored project {} with {} snapshots, {} runs and {} reviews.",
                        receipt.project.id,
                        receipt.snapshots,
                        receipt.run_sequences.len(),
                        receipt.review_sequences.len(),
                    )
                })
            }
        },
        Command::Datasets { command } => match command {
            Datasets::List => {
                let datasets = store.datasets(project).await?;
                emit(json, &datasets, || {
                    datasets
                        .iter()
                        .map(|item| {
                            format!(
                                "{}\t{}\t{} entities\t{} relationships",
                                item.id,
                                item.captured_at,
                                item.entity_count,
                                item.relationship_count
                            )
                        })
                        .collect::<Vec<_>>()
                        .join("\n")
                })
            }
            Datasets::Export { dataset, output } => {
                let snapshot = store.snapshot(project, &dataset.dataset, limits).await?;
                write_json(&snapshot, output.as_deref())
            }
            Datasets::Entities {
                dataset,
                q,
                kind,
                after,
                limit,
            } => {
                let page = store
                    .entities(
                        project,
                        &dataset.dataset,
                        &PageQuery {
                            q,
                            kind,
                            after,
                            limit,
                        },
                    )
                    .await?;
                emit(json, &page, || {
                    let mut lines: Vec<_> = page
                        .items
                        .iter()
                        .map(|item| format!("{}\t{:?}\t{}", item.id, item.kind, item.name))
                        .collect();
                    if let Some(next) = &page.next {
                        lines.push(format!("More results: --after {next}"));
                    }
                    lines.join("\n")
                })
            }
        },
        Command::Import { input, preview } => {
            let result = store.import_file(project, &input, limits, preview).await?;
            emit(json, &result, || {
                format!(
                    "{} {}\n{} entities, {} relationships\nSHA-256 {}",
                    if preview { "Validated" } else { "Imported" },
                    result.id,
                    result.entities,
                    result.relationships,
                    result.sha256
                )
            })
        }
        Command::Analyze { dataset, policy } => {
            let store = store.pin_project(project).await?;
            let snapshot = store.snapshot(project, &dataset.dataset, limits).await?;
            let assessment = analysis::assess(&snapshot, &read_policy(policy.as_deref()).await?)?;
            let run = store
                .record_run(project, &dataset.dataset, assessment)
                .await?;
            emit(json, &run, || {
                format!(
                    "Analysis {} recorded {} findings across {} identities.",
                    run.sequence,
                    run.assessment.findings.len(),
                    run.assessment.summary.entities
                )
            })
        }
        Command::Findings { dataset } => {
            let run = store
                .latest_run(project, &dataset.dataset)
                .await?
                .ok_or(StoreError::Missing("saved analysis. Run analyze first"))?;
            emit(json, &run.assessment.findings, || {
                if run.assessment.findings.is_empty() {
                    return "No findings in the latest run.".into();
                }
                run.assessment
                    .findings
                    .iter()
                    .map(|item| {
                        format!(
                            "{:?}\t{}\t{}\t{}",
                            item.risk.severity, item.risk.score, item.id, item.title
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            })
        }
        Command::Paths {
            dataset,
            from,
            to,
            max_depth,
            max_paths,
            max_work,
        } => {
            let snapshot = store.snapshot(project, &dataset.dataset, limits).await?;
            let result = Graph::new(&snapshot).paths(
                &from,
                &to,
                &SearchOptions {
                    max_depth,
                    max_paths,
                    max_work,
                    ..SearchOptions::default()
                },
            )?;
            emit(json, &result, || {
                let mut lines: Vec<_> = result
                    .paths
                    .iter()
                    .map(|path| path.entities.join(" → "))
                    .collect();
                if lines.is_empty() {
                    lines.push("No recorded access path was found.".into());
                }
                if !result.complete {
                    lines.push(format!(
                        "Search incomplete. Limits reached: {}",
                        result.limits_reached.join(", ")
                    ));
                }
                lines.join("\n")
            })
        }
        Command::Memberships {
            dataset,
            from,
            max_work,
        } => {
            let snapshot = store.snapshot(project, &dataset.dataset, limits).await?;
            let (groups, complete) = Graph::new(&snapshot).transitive_groups(&from, max_work)?;
            emit(
                json,
                &serde_json::json!({ "groups": groups, "complete": complete }),
                || {
                    let mut lines = groups;
                    if lines.is_empty() {
                        lines.push("No recorded group memberships were found.".into());
                    }
                    if !complete {
                        lines.push("Search incomplete. Work limit reached.".into());
                    }
                    lines.join("\n")
                },
            )
        }
        Command::Compare {
            baseline,
            current,
            policy,
        } => {
            let store = store.pin_project(project).await?;
            let before = store.snapshot(project, &baseline, limits).await?;
            let after = store.snapshot(project, &current, limits).await?;
            let comparison =
                Comparison::new(&before, &after, &read_policy(policy.as_deref()).await?)?;
            emit(json, &comparison, || summarize_comparison(&comparison))
        }
        Command::Simulate {
            dataset,
            relationship,
            policy,
        } => {
            let snapshot = store.snapshot(project, &dataset.dataset, limits).await?;
            let comparison = simulate_removal(
                &snapshot,
                &relationship,
                &read_policy(policy.as_deref()).await?,
            )?;
            emit(json, &comparison, || summarize_comparison(&comparison))
        }
        Command::Review {
            dataset,
            finding,
            input,
        } => {
            let store = store.pin_project(project).await?;
            let review: Review = serde_json::from_slice(&read_bounded(&input, 16_384).await?)?;
            let sequence = store
                .save_review(project, &dataset.dataset, &finding, &review)
                .await?;
            emit(json, &serde_json::json!({ "sequence": sequence }), || {
                format!("Recorded review {sequence}.")
            })
        }
        Command::Report {
            dataset,
            run,
            output,
            format,
            options,
        } => {
            let format = match format {
                ReportFormat::Json => {
                    if options != report_render::Options::default() {
                        bail!("report layout options require --format html or --format pdf");
                    }
                    let report = match run {
                        Some(sequence) => {
                            ReportData::load_run(&store, project, &dataset.dataset, sequence)
                                .await?
                        }
                        None => ReportData::load(&store, project, &dataset.dataset).await?,
                    };
                    return write_json(&report, output.as_deref());
                }
                ReportFormat::Html => report_render::Format::Html,
                ReportFormat::Pdf => report_render::Format::Pdf,
            };
            Renderer::default()
                .render(&store, project, &dataset.dataset, run, format, options)
                .await?
                .write(output.as_deref())
                .await
                .context("write the formatted report")
        }
        Command::Backup { output } => {
            store.backup(&output).await?;
            emit(json, &serde_json::json!({ "backup": output }), || {
                format!("Backup saved to {}.", output.display())
            })
        }
        Command::Version
        | Command::Completions { .. }
        | Command::Restore { .. }
        | Command::Rules => unreachable!("handled before opening the database"),
    }
}

async fn postgres_url() -> Result<Option<Zeroizing<String>>> {
    let inline = std::env::var_os("ADPATH_POSTGRES_URL");
    let file = std::env::var_os("ADPATH_POSTGRES_URL_FILE");
    match (inline, file) {
        (Some(_), Some(_)) => {
            bail!("choose either ADPATH_POSTGRES_URL or ADPATH_POSTGRES_URL_FILE")
        }
        (Some(value), None) => {
            Ok(Some(Zeroizing::new(value.into_string().map_err(|_| {
                anyhow!("ADPATH_POSTGRES_URL must be UTF-8")
            })?)))
        }
        (None, Some(path)) => {
            let content = Zeroizing::new(read_bounded(Path::new(&path), 8192).await?);
            let url = std::str::from_utf8(&content)
                .context("PostgreSQL URL file must contain UTF-8 text")?
                .trim_end_matches(['\r', '\n']);
            Ok(Some(Zeroizing::new(url.to_owned())))
        }
        (None, None) => Ok(None),
    }
}

fn default_database() -> Result<PathBuf> {
    let dirs = directories::ProjectDirs::from("", "0xbivu", "ADPath")
        .ok_or_else(|| anyhow!("set --database to choose a local database path"))?;
    let directory = dirs.data_local_dir();
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(directory)?;
    Ok(directory.join("adpath.sqlite"))
}

fn demo_available() -> bool {
    !DEMO_BASELINE.is_empty() && !DEMO_CURRENT.is_empty()
}

async fn read_policy(path: Option<&Path>) -> Result<Policy> {
    match path {
        Some(path) => Ok(serde_json::from_slice(&read_bounded(path, 16_384).await?)?),
        None => Ok(Policy::default()),
    }
}

fn emit(json: bool, value: &impl Serialize, human: impl FnOnce() -> String) -> Result<()> {
    if json {
        return write_json(value, None);
    }
    writeln!(std::io::stdout().lock(), "{}", human())?;
    Ok(())
}

fn write_json(value: &impl Serialize, destination: Option<&Path>) -> Result<()> {
    write_output(destination, |output| {
        serde_json::to_writer_pretty(&mut *output, value)?;
        output.write_all(b"\n")?;
        Ok(())
    })
}

fn write_output(
    destination: Option<&Path>,
    write: impl FnOnce(&mut dyn std::io::Write) -> Result<()>,
) -> Result<()> {
    match destination {
        Some(destination) => {
            let directory = destination
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            let mut file = tempfile::NamedTempFile::new_in(directory)?;
            write(file.as_file_mut())?;
            file.as_file().sync_all()?;
            file.persist_noclobber(destination)
                .map_err(|error| error.error)?;
        }
        None => write(&mut std::io::stdout().lock())?,
    }
    Ok(())
}

fn summarize_comparison(comparison: &Comparison) -> String {
    format!(
        "{} → {}\nEntities: {} added, {} removed, {} changed\nRelationships: {} added, {} removed, {} changed\nFindings: {} new, {} resolved, {} recurring",
        comparison.baseline,
        comparison.current,
        comparison.entities.added.len(),
        comparison.entities.removed.len(),
        comparison.entities.changed.len(),
        comparison.relationships.added.len(),
        comparison.relationships.removed.len(),
        comparison.relationships.changed.len(),
        comparison.new_findings.len(),
        comparison.resolved_findings.len(),
        comparison.recurring_findings.len(),
    )
}

async fn access_command(store: &Store, project: &str, json: bool, command: Access) -> Result<()> {
    match command {
        Access::OidcCheck { .. } => unreachable!("handled before opening the database"),
        Access::Init { username } => {
            store
                .create_account(&username, prompt_password()?, true)
                .await?
        }
        Access::AddUser { username } => {
            store
                .create_account(&username, prompt_password()?, false)
                .await?
        }
        Access::ResetPassword { username } => {
            store
                .reset_account_password(&username, prompt_password()?)
                .await?
        }
        Access::OidcLink {
            username,
            issuer,
            subject,
        } => {
            store
                .link_oidc_account(&username, &issuer, &subject)
                .await?
        }
        Access::OidcUnlink { username, issuer } => {
            store.unlink_oidc_account(&username, &issuer).await?
        }
        Access::SetActive { username, state } => {
            store
                .set_account_active(&username, matches!(state, AccountState::Enabled))
                .await?
        }
        Access::Grant { username, role } => {
            store
                .grant_project_access(project, &username, role.into())
                .await?
        }
        Access::Remove { username } => store.remove_project_access(project, &username).await?,
        Access::Issue {
            username,
            scope,
            hours,
            output,
        } => {
            let store = store.pin_project(project).await?;
            let directory = output
                .parent()
                .filter(|path| !path.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            let mut file = tempfile::NamedTempFile::new_in(directory)?;
            let mut credential = store
                .issue_project_token(project, &username, hours, scope)
                .await?;
            let token = Zeroizing::new(std::mem::take(&mut credential.token));
            let save = || -> Result<()> {
                file.write_all(token.as_bytes())?;
                file.as_file().sync_all()?;
                file.persist_noclobber(&output)
                    .map_err(|error| error.error)?;
                Ok(())
            };
            if let Err(error) = save() {
                store
                    .revoke_access_token(&credential.id, None)
                    .await
                    .context("could not revoke a credential after its file write failed")?;
                return Err(error).context("save private credential file");
            }
            return emit(
                json,
                &serde_json::json!({
                    "id": credential.id, "expires_at": credential.expires_at, "file": output
                }),
                || {
                    format!(
                        "Credential {} saved to {}.",
                        credential.id,
                        output.display()
                    )
                },
            );
        }
        Access::Revoke { id } => store.revoke_access_token(&id, None).await?,
        Access::Tokens { after, limit } => {
            let page = store
                .list_project_tokens(
                    project,
                    &AccountPageQuery {
                        after,
                        limit: Some(limit),
                    },
                )
                .await?;
            return emit(json, &page, || {
                let mut lines: Vec<_> = page
                    .items
                    .iter()
                    .map(|token| {
                        format!(
                            "{}\t{}\t{}\t{}\t{}",
                            token.id,
                            token.username,
                            token.operation_scope.name(),
                            token.expires_at,
                            if token.active { "active" } else { "inactive" }
                        )
                    })
                    .collect();
                if let Some(next) = &page.next {
                    lines.push(format!("Next token ID {next}"));
                }
                lines.join("\n")
            });
        }
        Access::Audit { limit } => {
            let events = store.access_audit(limit).await?;
            return emit(json, &events, || {
                events.iter().map(audit_line).collect::<Vec<_>>().join("\n")
            });
        }
        Access::AuditHistory {
            limit,
            after,
            project_filter,
            actor,
            action,
            result,
        } => {
            let page = store
                .audit_history(&AuditHistoryQuery {
                    limit,
                    after,
                    project: project_filter,
                    actor,
                    action,
                    result,
                })
                .await?;
            return emit(json, &page, || {
                let mut lines: Vec<_> = page
                    .items
                    .iter()
                    .map(|entry| format!("{}\t{}", entry.event_id, audit_line(&entry.event)))
                    .collect();
                if let Some(next) = &page.next {
                    lines.push(format!("Next cursor {next}"));
                }
                lines.join("\n")
            });
        }
        Access::Prune {
            older_than_days,
            include_audit,
        } => {
            let removed = store
                .prune_access_history(older_than_days, include_audit)
                .await?;
            return emit(json, &removed, || {
                format!(
                    "Removed {} credentials, {} job records and {} audit events.",
                    removed.credentials, removed.jobs, removed.audit_events
                )
            });
        }
    }
    emit(json, &serde_json::json!({"updated": true}), || {
        "Access settings updated.".into()
    })
}

fn audit_line(event: &AuditEvent) -> String {
    format!(
        "{}\t{}\t{}\t{}\t{}\t{}",
        event.recorded_at,
        event.actor.as_deref().unwrap_or("local operator"),
        event.action,
        event.result,
        event.subject.as_deref().unwrap_or(""),
        event.project.as_deref().unwrap_or("")
    )
}

fn prompt_password() -> Result<Zeroizing<String>> {
    let password = Zeroizing::new(rpassword::prompt_password("Password: ")?);
    let confirmation = Zeroizing::new(rpassword::prompt_password("Confirm password: ")?);
    if *password != *confirmation {
        bail!("passwords do not match");
    }
    Ok(password)
}

async fn jobs_command(store: &Store, project: &str, json: bool, command: Jobs) -> Result<()> {
    let status = match command {
        Jobs::Submit {
            dataset,
            requester,
            policy,
        } => {
            let policy = read_policy(policy.as_deref()).await?;
            store
                .submit_analysis_as_operator(project, &dataset.dataset, &requester, &policy)
                .await?
        }
        Jobs::Status { dataset, job } => {
            store.analysis_job(project, &dataset.dataset, &job).await?
        }
        Jobs::Cancel { dataset, job } => {
            store
                .cancel_analysis_job(project, &dataset.dataset, &job, None)
                .await?
        }
        Jobs::List { dataset } => {
            let entries = store.analysis_jobs(project, &dataset.dataset).await?;
            return emit(json, &entries, || {
                entries
                    .iter()
                    .map(|job| format!("{}\t{}\t{}", job.id, job.state, job.requester))
                    .collect::<Vec<_>>()
                    .join("\n")
            });
        }
        Jobs::Result {
            dataset,
            job,
            output,
        } => {
            let result = store
                .analysis_job_result(project, &dataset.dataset, &job)
                .await?;
            return write_json(&result, output.as_deref());
        }
    };
    emit(json, &status, || {
        format!("{}\t{}\t{}", status.id, status.state, status.requester)
    })
}

async fn serve(
    store: Store,
    limits: Limits,
    port: u16,
    workers: usize,
    accounts: bool,
    public_origin: Option<&str>,
    oidc_config: Option<&Path>,
) -> Result<()> {
    match (accounts, store.accounts_configured().await?) {
        (true, false) => bail!("initialize account mode with adpath access init"),
        (false, true) => {
            bail!("this database is configured for account mode. Start the server with --accounts")
        }
        _ => {}
    }
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await?;
    let port = listener.local_addr()?.port();
    if accounts {
        let admission = Arc::new(Semaphore::new(workers));
        let provider = if let Some(config) = oidc_config {
            let origin = public_origin.context("OIDC requires --public-origin")?;
            Some(
                adpath::oidc::load_provider(config, origin)
                    .await
                    .context("load OIDC provider")?,
            )
        } else {
            None
        };
        let router = api::accounts_router_with_oidc(
            store.clone(),
            limits,
            port,
            admission.clone(),
            public_origin,
            provider,
        )?;
        let (stop, closing) = watch::channel(false);
        let signal = stop.clone();
        let worker = tokio::spawn(adpath::jobs::run_workers(
            store, limits, admission, workers, closing,
        ));
        println!("ADPath listening on http://127.0.0.1:{port}");
        if let Some(origin) = public_origin {
            println!("Account proxy origin: {origin}");
        }
        std::io::stdout().flush()?;
        let result = axum::serve(listener, router)
            .with_graceful_shutdown(async move {
                shutdown().await;
                signal.send_replace(true);
            })
            .await;
        stop.send_replace(true);
        worker.await.context("join assessment workers")?;
        return Ok(result?);
    }
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes)
        .map_err(|error| anyhow!("could not obtain a local access token: {error}"))?;
    let mut token = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(token, "{byte:02x}")?;
    }

    let session = tempfile::Builder::new()
        .prefix("adpath-session-")
        .tempdir()?;
    let token_file = session.path().join("token");
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(&token_file)?.write_all(token.as_bytes())?;
    println!("ADPath listening on http://127.0.0.1:{port}");
    println!("Local access token file: {}", token_file.display());
    std::io::stdout().flush()?;
    axum::serve(listener, api::router(store, limits, port, token, workers))
        .with_graceful_shutdown(shutdown())
        .await?;
    session.close()?;
    Ok(())
}

async fn shutdown() {
    #[cfg(unix)]
    {
        if let Ok(mut terminate) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            tokio::select! {
                _ = terminate.recv() => {}
                _ = tokio::signal::ctrl_c() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}
