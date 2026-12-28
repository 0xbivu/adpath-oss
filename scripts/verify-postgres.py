#!/usr/bin/env python3
"""Verify the PostgreSQL-backed CLI using an isolated test database."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile
from uuid import uuid4


BASELINE = "nexuscorp-baseline"
CURRENT = "nexuscorp-current"
FINDING = "guest_privileged_grant|entra.edge.partner-admin"


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    args = parser.parse_args()
    binary = args.binary.resolve(strict=True)
    url = os.environ.get("ADPATH_TEST_POSTGRES_URL")
    if not url:
        parser.error("set ADPATH_TEST_POSTGRES_URL to an isolated QA database")
    environment = {**os.environ, "ADPATH_POSTGRES_URL": url}
    environment.pop("ADPATH_DATABASE", None)
    prefix = f"qa-{uuid4().hex[:16]}"
    fixtures = Path(__file__).resolve().parent.parent / "datasets/nexuscorp"

    def cli(project, *arguments, success=True):
        result = subprocess.run(
            [binary, "--project", project, "--json", *arguments],
            env=environment,
            text=True,
            capture_output=True,
            timeout=30,
        )
        require((result.returncode == 0) == success, f"unexpected result for {arguments[0]}")
        if success:
            return json.loads(result.stdout)
        return result.stderr

    north = f"{prefix}-north"
    south = f"{prefix}-south"
    require(cli(north, "doctor")["postgresql"] == "ready", "PostgreSQL backend unavailable")
    for project, baseline in ((north, fixtures / "baseline.json"), (south, fixtures / "current.json")):
        cli(
            project, "projects", "create", "--title", f"Synthetic {project}",
            "--organization", "NexusCorp QA", "--scope", "Disposable PostgreSQL QA",
        )
        cli(project, "import", "--input", baseline)
    cli(north, "import", "--input", fixtures / "current.json")
    require("already exists" in cli(north, "import", "--input", fixtures / "baseline.json", success=False),
            "duplicate PostgreSQL dataset was not rejected")
    require(
        [row["id"] for row in cli(south, "datasets", "list")] == [CURRENT],
        "project storage scope did not restrict dataset lookup",
    )
    cli(south, "datasets", "export", "--dataset", BASELINE, success=False)
    cli(north, "analyze", "--dataset", BASELINE)
    north_report = cli(north, "report", "--dataset", BASELINE, "--format", "json")
    require(north_report["project"]["id"] == north, "report project mismatch")
    require(north_report["dataset"]["id"] == BASELINE, "report snapshot mismatch")
    require(any(finding["id"] == FINDING for finding in north_report["run"]["assessment"]["findings"]),
            "expected finding absent from persisted assessment")
    cli(south, "report", "--dataset", CURRENT, "--format", "json", success=False)
    comparison = cli(north, "compare", "--baseline", BASELINE, "--current", CURRENT)
    require(FINDING in comparison["resolved_findings"], "PostgreSQL retest mismatch")

    with tempfile.TemporaryDirectory(prefix="adpath-pg-qa-") as workspace:
        note = Path(workspace) / "review.json"
        note.write_text(json.dumps({"status": "resolved", "note": "Synthetic review"}))
        result = cli(north, "review", "--dataset", BASELINE, "--finding", FINDING, "--input", note)
        require(result["sequence"] > 0, "review was not saved")

    cli(south, "projects", "archive")
    require("active project" in cli(south, "import", "--input", fixtures / "baseline.json", success=False),
            "archived project accepted an import")
    projects = {project["id"]: project for project in cli(north, "projects", "list")}
    require(projects[south]["archived"] and not projects[north]["archived"], "project state mismatch")
    print(json.dumps({
        "passed": ["migrate, reconnect", "project scoping", "atomic import and duplicate handling",
                   "persisted analysis, report data and retest", "finding review and archived project"],
        "synthetic_projects": [north, south],
    }, indent=2))


if __name__ == "__main__":
    main()
