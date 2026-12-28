# Headless report renderer

`npm --prefix frontend run build` builds `frontend/dist/renderer/report-renderer.mjs` alongside the browser app. The native build embeds the bundle when it is available. It contains React's HTML renderer, the report template and print CSS. The helper needs Node 22.12 or later and no installed npm packages at runtime.

HTML uses the bundled template. PDF currently supports Linux with Chromium that supports CSS page margin boxes, Bubblewrap with permission to create network and PID namespaces, and installed system fonts. Tested with Chromium 156. Run the renderer as an unprivileged user. Chromium runs with its sandbox enabled in a fresh profile under a private temporary directory. The isolated process has no external network interfaces. Report HTML is static and its content security policy permits inline styles and embedded images. The bundled render path starts on demand and exits after each request.

The packaged enterprise Compose overlay supports server-rendered HTML. Use the native Linux renderer described here for full A4 and Letter PDFs. [Enterprise reporting deployment](../deployment/enterprise-reporting.md)

## CLI and API

```sh
adpath report --dataset nexuscorp-baseline --run 1 --format pdf --page-size letter --output assessment.pdf
adpath report --dataset nexuscorp-baseline --run 1 --format html --report-type executive --output summary.html
```

The CLI defaults to the latest saved run and JSON output. Use `--run` to pin any format to a specific saved run. With no `--output`, the file goes to standard output. An explicit output path must be new. Use `--brand` and `--assessor` for formatted report display names.

Send an authenticated `POST /api/v1/projects/{project}/datasets/{dataset}/analysis/runs/{run}/report` with `Content-Type: application/json`. The body is `{"format":"pdf","options":{"page_size":"Letter","report_type":"technical"}}`. The endpoint accepts `pdf` or `html` and returns an attachment on success. It checks access to the project, dataset and selected run before rendering. The renderer uses private temporary files and limits each input and output to 64 MiB. A server prepares or transfers one formatted report at a time. A busy renderer or unavailable runtime returns HTTP 503. A renderer timeout returns HTTP 504. The existing JSON report-data endpoints remain available. [Report download API](../api/report-downloads.md)

The server looks up `node` on its trusted PATH. Set `ADPATH_REPORT_NODE` to an absolute Node executable path to override it. For PDF, provision Chromium, Bubblewrap and fonts in the same runtime. Deployments without the rendering dependencies can still use browser export and the saved-run JSON endpoints. The native renderer has a 150-second outer process deadline.

## Subprocess contract

Run `node /absolute/path/to/report-renderer.mjs` with one UTF-8 JSON object on standard input, then close the input stream. Treat any nonzero exit as failure and discard output from failed or cancelled invocations.

| Request field | Value |
| --- | --- |
| `version` | Integer `1` |
| `format` | `html` or `pdf` |
| `run_sequence` | Positive JavaScript-safe integer identifying the requested saved run |
| `report_data` | The existing serialized `{project, dataset, run}` loaded for the caller's authorized project, dataset and run |
| `options.page_size` | `A4` by default, or `Letter` |
| `options.report_type` | `technical` by default, or `executive` |
| `options.brand` | Optional display name up to 200 characters. Blank uses the project organization. |
| `options.assessor` | Optional display name up to 200 characters |

`options` may be omitted. The renderer rejects unknown options and a mismatch between `run_sequence` and `report_data.run.sequence`. Technical reports include saved findings and their evidence. Executive reports include the executive summary, risk charts, scope, methodology and provenance. Both preserve the selected run sequence, recorded time, policy and dataset provenance. Browser features that take supplemental evidence or graphics use their existing preview workflow.

On exit 0, standard output is the complete file, with MIME type `text/html; charset=utf-8` or `application/pdf` according to the requested format. Requests and returned files are limited to 64 MiB. On exit 1 the renderer emits one JSON diagnostic on standard error with `code` and `message` and no file bytes. It keeps Chromium diagnostics and assessment content out of that diagnostic.

| Error code | Meaning |
| --- | --- |
| `INVALID_INPUT` | Invalid JSON, options, report data or selected run |
| `INPUT_TOO_LARGE` | Request exceeded 64 MiB |
| `RENDERER_UNAVAILABLE` | Missing runtime, unsupported platform for PDF, or invalid runtime configuration |
| `TIMEOUT` | Chromium exceeded the rendering deadline |
| `OUTPUT_TOO_LARGE` | Generated HTML or PDF exceeded 64 MiB |
| `RENDER_FAILED` | Isolated browser startup, PDF production or local I/O failed |

These environment values come from the installation or the caller's trusted configuration.

| Environment variable | Default |
| --- | --- |
| `ADPATH_REPORT_CHROMIUM` | `/usr/bin/chromium`, PDF only |
| `ADPATH_REPORT_BWRAP` | `/usr/bin/bwrap`, PDF only |
| `ADPATH_REPORT_TIMEOUT_MS` | `30000` ms for Chromium, from 1000 to 120000 ms |

The helper removes its Chromium workspace on normal completion and handled failures, including an internal timeout. The platform caller should own a private temporary directory per invocation, set the helper's `TMPDIR` to it, and remove it after the helper exits. This covers cancellation or an outer kill during request decoding or HTML generation. Chromium uses a short path inside the sandbox so nested host paths do not exceed the browser's Unix socket limit. Bound concurrent renders and apply an overall subprocess deadline in the CLI or API. Validate access and load the matching output from `ReportData::load_run` before starting the renderer. Pass the wire object through stdin and keep executable paths and runtime settings out of user-supplied options.

## Reproduce the NexusCorp exports

Run from the repository root with an integrated `adpath` binary available on `PATH`. The test reads one saved assessment and renders both page sizes without a running ADPath server.

```sh
npm --prefix frontend run build
adpath_report_test=$(mktemp -d)
adpath --database "$adpath_report_test/nexuscorp.sqlite" demo
adpath --database "$adpath_report_test/nexuscorp.sqlite" analyze --dataset nexuscorp-baseline
adpath --database "$adpath_report_test/nexuscorp.sqlite" report --dataset nexuscorp-baseline --format json > "$adpath_report_test/saved-report.json"
ADPATH_TEST_REPORT_PDF=1 ADPATH_TEST_SAVED_REPORT_FILE="$adpath_report_test/saved-report.json" \
ADPATH_TEST_REPORT_OUTPUT_DIR="$adpath_report_test" npm --prefix frontend run test:renderer
```

The PDF checks use Poppler's `pdfinfo`, `pdffonts` and `pdftotext`. They verify A4 and Letter, consecutive page numbering, font embedding, page text bounds and long synthetic evidence. Running `npm --prefix frontend run test:renderer` on its own checks the HTML, validation and timeout behavior.
