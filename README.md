# ADPath

ADPath is a local-first identity security assessment tool for Active Directory and Microsoft Entra ID. It imports authorized directory snapshots, traces recorded access, explains findings with evidence, and compares assessments over time.

Version 0.1.0 is a public preview. Try the bundled NexusCorp demonstration before using your own data, and review the [supported formats and limits](KNOWN_LIMITATIONS.md).

![ADPath assessment dashboard displaying the fictional NexusCorp baseline](docs/ui/screenshots/dashboard.png)

## Run the standalone build

Use Rust 1.94 or newer, Node.js 24, npm and a C toolchain. Build from the repository root.

```sh
npm --prefix frontend ci
npm --prefix frontend run build
cargo build --locked
target/debug/adpath --database ./assessment.sqlite demo
target/debug/adpath --database ./assessment.sqlite analyze --dataset nexuscorp-baseline
target/debug/adpath --database ./assessment.sqlite serve
```

Open the loopback address printed by the server. Read the token from the private file named in the startup output and enter it in the browser. Protect the database and token file with your local operating-system account. For a CLI-only build, Rust can build without the frontend bundle.

## Run an assessment from the CLI

```sh
target/debug/adpath --database ./assessment.sqlite findings --dataset nexuscorp-baseline
target/debug/adpath --database ./assessment.sqlite paths --dataset nexuscorp-baseline --from ad.user.support --to ad.group.platform
target/debug/adpath --database ./assessment.sqlite compare --baseline nexuscorp-baseline --current nexuscorp-current
target/debug/adpath --database ./assessment.sqlite report --dataset nexuscorp-baseline --format json --output assessment.json
```

Pass `--help` to inspect local flags and subcommands. The report JSON includes the actual saved assessment, scope, policy and source manifest. Access traces depend on observed relationships and the documented inference rules. The reported limits qualify complete coverage.

## Project documentation

- Select the [standalone installation](docs/deployment/standalone.md) or the [PostgreSQL team deployment](docs/administration/enterprise.md).
- See [report formats](docs/reporting/README.md) and [native PDF requirements](docs/reporting/headless.md).
- Import schemas, graph semantics, rules, security and API types are in the [contracts](docs/contracts/).
- Project lifecycle commands are documented in the [bundle guide](docs/api/project-bundles.md) and [permanent deletion guide](docs/api/project-deletion.md).
- Review the [threat model](SECURITY_MODEL.md), [testing guide](docs/testing/README.md) and [known limitations](KNOWN_LIMITATIONS.md).
- Contribute using the [contribution guide](CONTRIBUTING.md). ADPath is distributed under the [MIT license](LICENSE).
