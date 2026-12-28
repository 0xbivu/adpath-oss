# Enterprise report rendering

The optional reporting image adds Node.js for server-rendered HTML. Use the PostgreSQL enterprise setup and select the reporting overlay for each Compose command. For a new deployment, build the image, start the database and initialize the administrator before starting the API. [Enterprise setup](../administration/enterprise.md)

```sh
export COMPOSE_FILE=config/compose.enterprise.yml:config/compose.enterprise-reporting.yml
docker compose build --build-arg CARGO_BUILD_JOBS=1
docker compose up -d --wait database
docker compose run --rm adpath access init administrator
docker compose up -d adpath
```

For an existing deployment, use the same project and run `docker compose up --build -d adpath` with the overlay selected. Generate HTML from an existing saved run. Replace the project, dataset and sequence with the assessment to export.

```sh
docker compose run --rm --no-deps -T adpath --project nexuscorp report \
  --dataset nexuscorp-baseline --run 1 --format html > nexuscorp-run-1.html
```

The authenticated report endpoint can also generate the attachment from that saved run. [Report download API](../api/report-downloads.md)

The service runs as UID and GID 10001 with a read-only root filesystem, dropped capabilities and `no-new-privileges`. Server PDF requests to this image receive HTTP 503 with `renderer_unavailable`. In the container CLI, a PDF request exits with an unavailable-renderer error. Use a native Linux installation with Chromium, Bubblewrap and the required sandbox isolation for A4 and Letter PDF export. Client-side printing is available from the report editor. [Native renderer requirements](../reporting/headless.md) · [Browser printing](../reporting/README.md)
