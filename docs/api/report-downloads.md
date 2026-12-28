# Formatted report downloads

`POST /api/v1/projects/{project}/datasets/{dataset}/analysis/runs/{run}/report` generates an HTML or PDF attachment from a saved run. It uses the same bearer authentication and project read permissions as the run's `report-data` route. A missing or out-of-scope run returns HTTP 404. The request identifies the run explicitly, so saving a newer analysis leaves the download tied to the original run.

```json
{
  "format": "pdf",
  "options": {
    "page_size": "A4",
    "report_type": "technical",
    "brand": "NexusCorp",
    "assessor": "Internal security"
  }
}
```

The format is `pdf` or `html`. Options are optional. Page sizes are `A4` and `Letter`. Report types are `technical` and `executive`. Brand and assessor display names accept up to 200 UTF-16 code units each. The defaults are A4, technical report, the saved project's organization and an empty assessor field.

HTTP 200 returns the complete file with its content type, length and an attachment filename that includes the run sequence. HTTP 400 indicates invalid options. HTTP 413 indicates a size limit. HTTP 503 indicates the renderer is busy or unavailable. HTTP 504 indicates a deadline. Other renderer failures receive a generic HTTP 500 response; process diagnostics stay outside the API response. [Renderer setup](../reporting/headless.md#cli-and-api)

The supplied enterprise reporting image supports HTML. A PDF request to that image returns HTTP 503 with `renderer_unavailable`. Native Linux installations with the sandbox prerequisites support both sizes of PDF. [Enterprise deployment](../deployment/enterprise-reporting.md) · [Native renderer setup](../reporting/headless.md)
