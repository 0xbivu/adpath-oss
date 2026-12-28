# ADPath web interface

The application runs on the same origin as the local Rust service. Build the browser assets with Node 22.12 or later, then build the Rust executable with the generated assets present.

```sh
npm --prefix frontend ci
npm --prefix frontend run build
cargo build --locked
cargo run --locked -- serve
```

Open the loopback address printed by the server and use its local access token. The browser holds the token in memory until sign-out or reload. Only the theme preference persists in browser storage.

For a database with configured accounts, start the server with `adpath serve --accounts` and choose **Sign in with an account**. Sign-out revokes the account session. Use the access-token mode for a project token and **Disconnect token** to leave that browser session while keeping the automation credential available. The server scopes the project list and enforces project role permissions. Only administrators see project creation and settings controls.

On servers with the project capabilities endpoint, the browser checks the selected project's permissions before showing controls for import, assessment, saved-report changes and finding reviews. Switching projects refreshes the permissions. The server checks access again for each operation. [Project permissions](../api/account-access.md)

When the account server enables OpenID Connect over HTTPS, **Continue with single sign-on** opens the configured identity provider. ADPath returns to the workspace for the linked local account. Signing out ends the ADPath session. The identity provider manages its own session.

Administrators can open **Accounts** on servers that advertise account management. Create a user, select a username to reset its password or change its state, and use **Project roles** to manage access to the project selected in the workspace header. Password resets and state changes revoke the account's existing sessions and project tokens. Removing a project role revokes its scoped tokens.

Administrators can open **Audit log** on servers that advertise account audit. The table shows event time in UTC, action, result, actor, subject and project when supplied. Servers with audit history support 50 records per page and exact filters for project ID, actor, action and result. **Refresh events** returns to the first page with the applied filters. Older servers show the latest 50 events.

The sidebar identifies the scope of read, review and assessment tokens. Read tokens can inspect saved results and review history. Review tokens can also save finding reviews, and assessment tokens can import snapshots and run assessments. The server checks the current project membership for each operation. Membership tokens and older servers without explicit scope information rely on the server's role checks.

When the account server advertises the durable jobs endpoints, the dashboard has an **Analysis jobs** panel for the selected snapshot. Queue an assessment, follow its status, and open the saved run for a successful job. The panel refreshes while work is active. Cancel requests remain pending until the server reports a terminal state. Account servers without the jobs endpoints and standalone servers run assessments directly.

Create or select a project. In **Data sources**, preview and import an authorized snapshot. The platform API accepts supported JSON adapters, native CSV, and native ZIP containing one `snapshot.json`. Select a snapshot and run the default assessment. Snapshot coverage includes hybrid SID evidence when the saved run supplies it. Open a finding directly from the dashboard, or use **Security findings** to search, filter, page through results, inspect evidence and save a review. Use **Graph explorer** for filtered relationships and **Access paths** for a directed trace through verified access relationships. **Remediation** models relationship removal on a hypothetical snapshot. **Snapshot comparison** runs both sides with the same default policy. Open a result group to page through its changes.

On servers that advertise assessment projections, the dashboard loads the saved-run summary, the five highest-scoring findings and current workflow counts. **Security findings** pages through saved findings with server-side severity and rule filters. Text search covers the current page. Older servers continue to use the full latest run, with text search across its findings.

The graph loads one bounded neighborhood at a time. Use identity search or select an identity and explore its neighborhood. Node and relationship details are also available through labeled form controls. Switch layouts or themes without changing the dataset. A dashed relationship indicates evidence marked unknown. Export the visible neighborhood as SVG or PNG.

## Development fixtures

```sh
cd frontend
npm ci
npx vite --mode fixtures --host 127.0.0.1
```

Fixture mode runs only in the Vite development server and marks the UI and reports as synthetic. It includes a stable fictional organization, two snapshots, and scripted access results. The production bundle uses the typed REST adapter, including the authoritative report-data endpoint.

[Synthetic dashboard screenshot](screenshots/dashboard.png) · [Synthetic graph screenshot](screenshots/graph.png)

## Verification

```sh
npm --prefix frontend run build
ADPATH_CHROMIUM=/usr/bin/chromium npm --prefix frontend run test:e2e
```

Set `ADPATH_CHROMIUM` to an installed Chromium executable, or install Playwright Chromium with `cd frontend && npx playwright install chromium`. The browser suite uses one worker. It checks two themes, mobile layout and keyboard navigation, direct access to finding evidence, accessible graph controls, report exports, and review, comparison and remediation flows.

To run against actual embedded Rust assets, start a server on a disposable SQLite database and set `ADPATH_TEST_URL` to the printed loopback URL and `ADPATH_TEST_TOKEN_FILE` to the printed token file path. Run the same browser command. The live test creates a synthetic project to verify the upload and analysis workflow. It uses the token only in memory. Run the test against a disposable local workspace because the test creates a project. Use the [reporting guide](../reporting/README.md) to include NexusCorp PDF acceptance.

Set `ADPATH_TEST_IMPORT_MEDIA=1` to include native CSV and ZIP upload verification against the platform import API. This optional test uses Python 3 to construct the synthetic ZIP fixture.

Set `ADPATH_TEST_PROJECTIONS=1` to verify projections against a current bundled standalone server. The browser test imports the same generated snapshot into two disposable projects, checks filter and project cursor resets, saves a review, and verifies a JSON report export while a later run is written. The dataset generator requires Python 3. Run the test against a disposable database.

For the account-mode suite, seed and analyze NexusCorp in a disposable database and create a second project. Initialize an administrator and a viewer with the `access` CLI, then grant the viewer role only on `nexuscorp`. Start the account server on loopback. Set `ADPATH_TEST_URL` and point `ADPATH_TEST_ACCOUNT_FILE` at an owner-only JSON file with `administrator` and `viewer` objects. Each object holds the matching test `username` and `password`. To verify that disconnect preserves a scoped token, set `ADPATH_TEST_PROJECT_TOKEN_FILE` to a disposable NexusCorp project token file issued for the viewer. Run the same browser test command.

Set `ADPATH_TEST_ASYNC_JOBS=1` for a candidate with the durable jobs API. The account suite then verifies an actual queued assessment, its saved result, and the scope of the selected snapshot. A controlled browser test checks the distinction between a cancellation request and cancelled status.

Set `ADPATH_TEST_AUDIT=1` on a server with the account audit endpoint to verify administrator access, viewer denial, refresh and accessibility at phone width. To verify an explicit read token, issue the viewer token with `--scope read` and set `ADPATH_TEST_TOKEN_SCOPES=1`. To also verify the different write controls, grant a disposable account the analyst role on `nexuscorp`, issue project tokens using `--scope review` and `--scope assessment`, and save them as `review` and `assessment` in the owner-only directory specified by `ADPATH_TEST_TOKEN_SCOPE_DIR`.

Set `ADPATH_TEST_AUDIT_HISTORY=1` for a candidate with paginated history and audited finding reviews. The test creates 52 synthetic review events on the disposable NexusCorp baseline, verifies exact filters, continuation and reset, and checks that a viewer cannot fetch audit history.

Set `ADPATH_TEST_ADMINISTRATION=1` on a candidate with the account and membership routes. The browser test creates a disposable user, grants and changes a role, verifies password and session revocation, disables and re-enables the user, then removes project access.

For the single sign-on browser suite, use the disposable HTTPS provider and two separate projects in [the OIDC testing guide](../testing/OIDC.md). Set `ADPATH_TEST_URL` to the HTTPS loopback origin and `ADPATH_TEST_OIDC_FILE` to the generated private `provider.json`. Use project IDs `analyst-fixture` and `viewer-fixture` for the linked test users. Trust the fixture CA in the test browser and set `NODE_EXTRA_CA_CERTS` to its PEM path for the test runner. Run the same browser command. The tests exercise provider sign-in, local project scope, sign-out, an unlinked account and a missing callback ticket. Set `ADPATH_TEST_OIDC_DISABLED=1` in a regular account-mode test run over HTTPS to check that the sign-in option is hidden when the backend disables it.
