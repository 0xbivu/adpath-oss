# Saved report configurations

Saved configurations extend the [report interface](../contracts/REPORT_SCHEMA.md) and use the same `format` and `options` as the [formatted report download](../api/report-downloads.md).

A configuration belongs to one project and dataset. Each immutable version retains the selected saved run, display name, output format, renderer options, recorded time in UTC, and the author when operating in account mode. The runtime looks up current project metadata using the existing `ReportData` adapter. A saved version can be rendered after later analyses or configuration changes.

| Method and relative path | Contract |
| --- | --- |
| GET `/report-configurations` | `{items, next}` containing the latest version of each configuration, ordered by ID. Optional `after` and `limit`. |
| PUT `/report-configurations/{id}` | Append `{expected_version, name, run, format, options}`. Use zero for creation or the latest version read for an update. Returns the saved version with HTTP 201. A stale version returns HTTP 409. |
| GET `/report-configurations/{id}/versions` | `{items, next}` containing immutable versions in descending order. Optional numeric `before` and `limit`. |
| POST `/report-configurations/{id}/versions/{version}/render` | Renders the exact stored run, format and options. Returns the normal HTML or PDF attachment. |

Paths are relative to `/api/v1/projects/{project}/datasets/{dataset}`. Each version returns `{id, version, name, run, format, options, recorded_at, author}`. Page size defaults to 50 with a maximum of 200. Use `next` unchanged as the next `after` or `before`, respectively. Project readers can list and render. Writes require the existing assessment permission and an active project. Scoped requests use the existing project boundary. A run in a different dataset or project cannot be saved.

Migrations `0009_saved_report_configurations.sql` create a version table keyed by project, dataset, configuration ID and version. A composite foreign key binds every version to a saved run in that project and dataset. Project deletion removes these versions with their runs. The version check and write run in the transaction that locks the authorized project instance. If that instance is deleted and restored under the same ID, a request authorized against the former instance returns HTTP 404. Project bundle v1 restores runs and leaves saved configuration history out of the bundle. [Project lifecycle](../api/project-deletion.md)

Set `ADPATH_TEST_REPORT_CONFIGURATIONS=1` in the [disposable account browser setup](../ui/README.md#verification) to exercise save, reload, historical HTML, permission checks, and conflicting updates. Set `ADPATH_TEST_CONFIGURATION_PDF=1` to render the newer version as a PDF and verify its pinned run and page size with Poppler. Install the [local renderer prerequisites](headless.md) before enabling the PDF case.

For the HTML-only Compose reporting profile, set `ADPATH_TEST_CONFIGURATION_PDF_UNAVAILABLE=1` with the saved-configuration tests enabled. The test checks the server's `renderer_unavailable` response, the browser message and a successful download of the original HTML version after the failed PDF request.
