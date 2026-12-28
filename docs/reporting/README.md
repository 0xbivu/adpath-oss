# Assessment reports

Select an analyzed snapshot and open **Reports**. The technical, executive, access path, individual finding, remediation, identity exposure, snapshot comparison, retest, compliance mapping and custom report views all start from the saved assessment returned by the API. The report editor accepts client branding, an assessor name, and optionally a local PNG or JPEG logo. After entering both identity IDs, a technical or access path report can include the observed trace returned by the engine. The report carries forward the engine's search limits and includes hybrid SID evidence when present in the saved run. Comparison and retest reports require another snapshot and use the default comparison policy. A custom report controls the inclusion of detailed findings and evidence. Compliance reports accept analyst-supplied control IDs paired with catalog rule IDs, one comma-separated pair per line. The output lists matching findings for each control.

The report editor shows the saved run it will export. With assessment projections available, the individual finding picker loads one page at a time. The editor uses the displayed run for previews and exports even when a later assessment is saved. Reopen **Reports** after refreshing the assessment to use a newer run.

Use **Download saved run JSON** to download the complete machine-readable assessment directly. The configured report's **JSON** export also includes its report type, selected scope and supplemental sections. On large runs the technical preview renders up to 50 detailed findings and labels the preview sample. **Print preview / Save PDF** prints the visible sample. Use the headless renderer with the full saved data to generate a complete PDF.

Use **Saved report configurations** to keep the technical or executive renderer options for the displayed run. Select a saved configuration to view its version history and download an earlier HTML or PDF. **Save new version** uses the current renderer options and selected run. Earlier versions keep their original options and run.

The enterprise Compose reporting profile provides server-rendered HTML. Saved PDF versions require a native Linux server with the PDF renderer installed. If server PDF is unavailable, download an available HTML version for the desired run and print it locally. [Native renderer setup](headless.md#cli-and-api)

Choose A4 or Letter, then preview the document. Use the browser's **Print / Save PDF** dialog to save a local PDF. Use Chromium's CSS page settings and disable the browser's extra headers and footers when printing. The report supplies its own headers, footers, page numbering and confidentiality label. In testing, Chromium embedded the system fonts.

DOCX, HTML and Markdown downloads are produced locally. HTML includes its own layout and print styles. JSON exports structured report data with findings limited to the selected report scope. CSV exports a tabular findings view for report types that include detailed findings. The original directory snapshot can be exported separately from **Data sources**. Graph explorer exports its visible neighborhood as PNG or SVG.

Report contents are assessment evidence and may be sensitive. The frontend renders imported text as plain text, links to applicable HTTPS references from the rule catalog, and handles CSV cells beginning with spreadsheet formula markers as text.

## Review and reproduction

Run the browser tests in [the frontend guide](../ui/README.md) and inspect the generated `assessment-a4.pdf` and `assessment-letter.pdf` files under `frontend/test-results`. To inspect page dimensions, embedded fonts, text and rendered pages locally:

```sh
pdfinfo assessment-a4.pdf
pdffonts assessment-a4.pdf
pdftotext -layout assessment-a4.pdf assessment-a4.txt
pdftoppm -scale-to 1200 -png assessment-a4.pdf assessment-a4
```

The browser workflow generates PDFs through local printing. The [headless renderer](headless.md) uses the same templates and styles for technical and executive reports. Compliance reports use the analyst’s explicit control mappings. Persisted report configurations and report version history require platform storage and a versioned contract.

## Generate NexusCorp sample reports

The sample uses the fictional NexusCorp baseline and the observed access trace from `ad.user.support` to `ad.computer.files`.

To reproduce, use an embedded build with the NexusCorp fixture assets present. Seed and analyze a disposable database before starting the server.

```sh
adpath --database /tmp/adpath-report-review.sqlite demo
adpath --database /tmp/adpath-report-review.sqlite analyze --dataset nexuscorp-baseline
adpath --database /tmp/adpath-report-review.sqlite serve --port 0
```

Set `ADPATH_TEST_URL` and `ADPATH_TEST_TOKEN_FILE` using the startup output. In another terminal, run the live browser suite with the sample check enabled. Its output includes both PDFs.

```sh
ADPATH_TEST_NEXUSCORP=1 ADPATH_CHROMIUM=/usr/bin/chromium npm --prefix frontend run test:e2e
```
