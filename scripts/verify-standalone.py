#!/usr/bin/env python3
"""Verify the real standalone ADPath binary against disposable synthetic data."""

import argparse
from contextlib import contextmanager
import http.client
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import time
from urllib.parse import quote


BASELINE = "nexuscorp-baseline"
CURRENT = "nexuscorp-current"
PROJECT = "/api/v1/projects/nexuscorp"
DATASET = f"{PROJECT}/datasets/{BASELINE}"
FINDING = "guest_privileged_grant|entra.edge.partner-admin"


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def cli(binary, database, *arguments):
    result = subprocess.run(
        [binary, "--database", database, "--json", *arguments],
        capture_output=True,
        text=True,
        timeout=30,
    )
    require(result.returncode == 0, f"{arguments[0]} failed: {result.stderr}")
    return json.loads(result.stdout)


@contextmanager
def server(binary, workspace, database, workers):
    startup_log = workspace / "standalone.log"
    with startup_log.open("w", encoding="utf-8") as log:
        started = time.perf_counter()
        process = subprocess.Popen(
            [
                binary, "--database", database, "--max-import-mib", "1",
                "serve", "--port", "0", "--workers", str(workers),
            ],
            stdout=log,
            stderr=subprocess.STDOUT,
            env={**os.environ, "TMPDIR": str(workspace)},
        )
        try:
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline and process.poll() is None:
                startup = startup_log.read_text(encoding="utf-8")
                port = re.search(r"^ADPath listening on http://127\.0\.0\.1:(\d+)$", startup, re.M)
                session = re.search(r"^Local access token file: (.+)$", startup, re.M)
                if port and session:
                    token_file = Path(session.group(1)).resolve()
                    require(token_file.is_relative_to(workspace), "session file outside test directory")
                    if os.name == "posix":
                        require(
                            stat.S_IMODE(token_file.stat().st_mode) == 0o600,
                            "bearer token file permissions exceed owner access",
                        )
                    status_path = Path(f"/proc/{process.pid}/status")
                    rss = None
                    if status_path.is_file():
                        match = re.search(r"^VmRSS:\s+(\d+) kB$", status_path.read_text(), re.M)
                        if match:
                            rss = int(match.group(1))
                    yield int(port.group(1)), token_file, {
                        "startup_observed_ms": 1000 * (time.perf_counter() - started),
                        "idle_rss_kib": rss,
                    }
                    break
                time.sleep(0.05)
            else:
                raise AssertionError("ADPath server did not announce its loopback address and token file")
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)


def verify_http(port, token, baseline_bytes, require_frontend, measurements):
    checks = []

    def request(method, path, expected=200, *, authorization=token, data=None, headers=None):
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=12)
        request_headers = {}
        if authorization is not None:
            request_headers["Authorization"] = f"Bearer {authorization}"
        if data is not None:
            request_headers["Content-Type"] = "application/json"
            if not isinstance(data, bytes):
                data = json.dumps(data).encode()
        request_headers.update(headers or {})
        start = time.perf_counter()
        try:
            connection.request(method, path, body=data, headers=request_headers)
            response = connection.getresponse()
            content = response.read()
        finally:
            connection.close()
        measurements.append({
            "method": method, "path": path, "status": response.status,
            "duration_ms": 1000 * (time.perf_counter() - start),
        })
        require(response.status == expected, f"{method} {path}: expected {expected}, got {response.status}")
        if content and "application/json" in response.getheader("Content-Type", ""):
            decoded = json.loads(content)
            if expected >= 400:
                require("error" in decoded, f"{method} {path}: missing structured error")
            return decoded, response
        return content, response

    preview_path = f"{PROJECT}/imports/preview"
    request("GET", "/api/v1/projects", 401, authorization=None)
    request("GET", "/api/v1/projects", 401, authorization="synthetic-invalid-token")
    request("GET", "/api/v1/projects", 403, headers={"Origin": "https://qa.example"})
    request("GET", "/api/v1/projects", 403, headers={"Host": "qa.example"})
    request("POST", preview_path, 415, data=b"{}", headers={"Content-Type": "text/plain"})
    request("POST", preview_path, 413, data=baseline_bytes + b" " * (1024 * 1024))
    request("POST", preview_path, 400, data={"schema_version": 2})
    preview, _ = request("POST", preview_path, data=baseline_bytes)
    require(preview["id"] == BASELINE, "preview returned the wrong dataset")
    checks.append("local bearer, origin and host boundaries, upload limits and import validation")

    manifest, response = request("GET", DATASET)
    require(response.getheader("Cache-Control") == "no-store", "assessment API cache header")
    require(manifest["id"] == BASELINE and manifest["sha256"] == preview["sha256"], "import provenance")
    page, _ = request("GET", f"{DATASET}/entities?limit=2&kind=user")
    require(len(page["items"]) == 2 and page["next"], "identity pagination cursor")
    require(all(item["kind"] == "user" for item in page["items"]), "identity type filter")
    graph, _ = request("GET", f"{DATASET}/entities/ad.user.support/neighborhood?limit=2")
    require(bool(graph["relationships"]) and len(graph["relationships"]) <= 2, "graph neighborhood")
    paths, _ = request("POST", f"{DATASET}/paths", data={
        "from": "ad.user.support", "to": "ad.computer.files",
    })
    require(paths["complete"] and len(paths["paths"]) == 1, "synthetic access trace")
    require(len(paths["paths"][0]["relationships"]) == 3, "unexpected access trace length")
    checks.append("import provenance, identity pagination, neighborhoods and paths")

    run, _ = request("POST", f"{DATASET}/analysis", 201, data={})
    report, _ = request("GET", f"{DATASET}/report-data")
    require(report["dataset"]["id"] == BASELINE, "report dataset scope")
    require(report["run"]["sequence"] == run["sequence"], "report references the saved run")
    require(all(item["evidence"] for item in report["run"]["assessment"]["findings"]), "missing finding evidence")
    review_path = f"{DATASET}/findings/{quote(FINDING, safe='')}/reviews"
    review = {"status": "resolved", "note": "Synthetic retest completed"}
    event, _ = request("POST", review_path, 201, data=review)
    history, _ = request("GET", review_path)
    require(history[0]["sequence"] == event["sequence"], "review event was not persisted")
    comparison, _ = request("POST", f"{PROJECT}/compare", data={"baseline": BASELINE, "current": CURRENT})
    require(FINDING in comparison["resolved_findings"], "guest finding missing from resolved set")
    simulated, _ = request("POST", f"{DATASET}/simulate", data={"relationships": ["entra.edge.partner-admin"]})
    require(FINDING in simulated["resolved_findings"], "simulation missing expected result")
    request("GET", f"{PROJECT}/datasets/{CURRENT}/analysis")
    api_doc, _ = request("GET", "/api/v1/openapi.json")
    require("/api/v1/projects/{project}/compare" in api_doc["paths"], "OpenAPI missing comparison route")
    checks.append("analysis persistence, report data, finding reviews, comparison, simulation and OpenAPI")

    request("POST", "/api/v1/projects", 201, data={
        "id": "empty", "title": "Empty QA project", "organization": "Synthetic", "scope": "Storage boundary",
    })
    request("GET", f"/api/v1/projects/empty/datasets/{BASELINE}", 404)
    request("GET", f"/api/v1/projects/empty/datasets/{BASELINE}/report-data", 404)
    request("GET", f"/api/v1/projects/empty/datasets/{BASELINE}/entities", 404)
    checks.append("dataset isolation through project-scoped lookups")

    if require_frontend:
        document, _ = request("GET", "/", authorization=None)
        require(b"<html" in document, "standalone HTML entry point")
        for path in ("/assets/adpath.js", "/assets/adpath.css"):
            asset, _ = request("GET", path, authorization=None)
            require(len(asset) > 100, f"empty embedded web asset {path}")
        checks.append("embedded web HTML, JavaScript and CSS")

    return checks


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--api-only", action="store_true", help="allow a build without embedded web assets")
    parser.add_argument("--browser-output", type=Path, help="run the browser smoke and save synthetic exports")
    parser.add_argument("--workers", type=int, default=1, metavar="1-16",
                        help="server worker count (default 1)")
    parser.add_argument("--measurements", type=Path, help="save local startup, idle RSS and HTTP timings")
    args = parser.parse_args()
    if not 1 <= args.workers <= 16:
        parser.error("--workers must be between 1 and 16")
    if args.api_only and args.browser_output:
        parser.error("--browser-output requires an embedded frontend")
    binary = args.binary.resolve(strict=True)
    baseline_bytes = (Path(__file__).resolve().parent.parent / "datasets/nexuscorp/baseline.json").read_bytes()
    with tempfile.TemporaryDirectory(prefix="adpath-qa-") as directory:
        workspace = Path(directory)
        database = workspace / "adpath.sqlite"
        doctor = cli(binary, database, "doctor")
        require(doctor["sqlite"] == "ready" and doctor["embedded_demo"], "embedded demo availability")
        require(args.api_only or doctor["embedded_frontend"], "embedded production frontend")
        demo = cli(binary, database, "demo")
        require([entry["id"] for entry in demo] == [BASELINE, CURRENT], "embedded demo snapshot IDs")
        snapshots = cli(binary, database, "datasets", "list")
        require({item["id"] for item in snapshots} == {BASELINE, CURRENT}, "persisted demo snapshots")
        cli(binary, database, "analyze", "--dataset", BASELINE)
        report = cli(binary, database, "report", "--dataset", BASELINE, "--format", "json")
        require(report["dataset"]["id"] == BASELINE, "headless CLI report data")
        backup = workspace / "backup.sqlite"
        cli(binary, database, "backup", "--output", backup)
        restored = workspace / "restored.sqlite"
        cli(binary, restored, "restore", "--input", backup)
        require(cli(binary, restored, "datasets", "list") == snapshots, "CLI restore snapshot inventory")
        with server(binary, workspace, database, args.workers) as (port, token_file, metrics):
            token = token_file.read_text(encoding="utf-8").strip()
            http_timings = []
            checks = verify_http(port, token, baseline_bytes, not args.api_only, http_timings)
            if args.measurements:
                with args.measurements.open("x", encoding="utf-8") as output:
                    json.dump({**metrics, "requests": http_timings}, output, indent=2)
                    output.write("\n")
            if args.browser_output:
                harness = Path(__file__).resolve().parent.parent / "tests/e2e/standalone.mjs"
                subprocess.run(
                    ["node", harness, f"http://127.0.0.1:{port}", token_file, args.browser_output],
                    check=True,
                    timeout=120,
                )
                checks.append("browser sign-in, embedded graph and offline report exports")
        print(json.dumps({
            "passed": ["CLI doctor, demo, analysis, report data, backup and restore", *checks],
            "embedded_frontend_checked": not args.api_only,
        }, indent=2))


if __name__ == "__main__":
    main()
