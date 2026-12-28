"""Measure two synthetic assessment jobs in isolated PostgreSQL projects."""
import argparse
import json
import os
from pathlib import Path
import re
import runpy
import secrets
import subprocess
import sys
import tempfile
import time

import pexpect

ROOT = Path(__file__).resolve().parents[1]
cohorts = 2000
dataset = f"qa-scale-{cohorts}"
fixture = runpy.run_path(str(ROOT / "scripts/verify-postgres-jobs.py"))


def measure(binary, directory, container, url):
    env = {key: value for key, value in os.environ.items() if not key.startswith("ADPATH_")}
    env["ADPATH_POSTGRES_URL"] = url
    snapshot = directory / "dataset.json"
    generator = runpy.run_path(str(ROOT / "scripts/generate-synthetic.py"))
    generator["write_dataset"](snapshot, cohorts)

    def cli(project, *args):
        return json.loads(subprocess.check_output(
            [binary, "--json", "--project", project, *args], env=env, timeout=120
        ))

    password = secrets.token_urlsafe(24)
    with pexpect.spawn(str(binary), ["access", "init", "qa-admin"], env=env, encoding="utf-8",
                       echo=False, timeout=20) as terminal:
        for prompt in ("Password:", "Confirm password:"):
            terminal.expect_exact(prompt)
            terminal.sendline(password)
        terminal.expect(pexpect.EOF)
    assert terminal.exitstatus == 0

    projects = ("qa-north", "qa-south")
    imports = {}
    for project in projects:
        cli(project, "projects", "create", "--title", project, "--organization", "NexusCorp",
            "--scope", "Synthetic two-worker capacity sample")
        start = time.monotonic()
        receipt = cli(project, "import", "--input", str(snapshot))
        imports[project] = round(time.monotonic() - start, 3)
        assert receipt["entities"] == 7 * cohorts and receipt["relationships"] == 6 * cohorts
    jobs = {project: cli(project, "jobs", "submit", "--dataset", dataset, "--requester", "qa-admin")
            for project in projects}
    routes = {project: f"/api/v1/projects/{project}/datasets/{dataset}/jobs/{job['id']}"
              for project, job in jobs.items()}
    start = time.monotonic()
    with fixture["server"](binary, env, directory / "service.log") as (process, port):
        start_s = round(time.monotonic() - start, 3)
        token = fixture["request"](port, "POST", "/api/v1/auth/login", 201,
                                   body={"username": "qa-admin", "password": password})["token"]
        observed_overlap = False
        marks = {}

        def completion():
            nonlocal observed_overlap
            records = {key: fixture["request"](port, "GET", route, 200, token=token)
                       for key, route in routes.items()}
            states = {key: record["state"] for key, record in records.items()}
            assert all(state in {"queued", "running", "succeeded"} for state in states.values()), states
            observed_overlap |= list(states.values()) == ["running", "running"]
            for key, state in states.items():
                if state == "succeeded" and key not in marks:
                    marks[key] = round(time.monotonic() - start, 3)
            return records if len(marks) == len(routes) else None

        completed = fixture["until"](completion, 120, "PostgreSQL job capacity run timed out", interval=0.05)
        peak_rss = int(re.search(r"^VmHWM:\s+(\d+)", Path(f"/proc/{process.pid}/status").read_text(), re.M)[1])
        sequences = set()
        for key, route in routes.items():
            result = fixture["request"](port, "GET", route + "/result", 200, token=token)
            assert result["sequence"] == completed[key]["run_sequence"]
            sequences.add(result["sequence"])
            assessment = result["assessment"]
            assert assessment["summary"]["entities"] == 7 * cohorts
            assert assessment["summary"]["relationships"] == 6 * cohorts
            assert len(assessment["findings"]) == 4 * cohorts
        assert len(sequences) == len(projects)
    database_bytes = fixture["database_integer"](container, "SELECT pg_database_size(current_database())")
    return {
        "postgres": subprocess.check_output(
            fixture["psql"](container), input="SHOW server_version;\n", text=True, timeout=10
        ).strip(),
        "logical_cpus": os.cpu_count(),
        "memory_kib": int(re.search(r"^MemTotal:\s+(\d+)", Path("/proc/meminfo").read_text(), re.M)[1]),
        "workers": 2,
        "projects": len(projects),
        "entities_per_project": 7 * cohorts,
        "relationships_per_project": 6 * cohorts,
        "findings_per_project": 4 * cohorts,
        "native_input_bytes_per_project": snapshot.stat().st_size,
        "cli_import_seconds_per_project": imports,
        "server_startup_seconds": start_s,
        "time_from_server_spawn_to_job_succeeded_seconds": marks,
        "observed_both_jobs_running": observed_overlap,
        "app_peak_rss_kib_through_job_completion": peak_rss,
        "postgres_database_bytes_after_jobs": database_bytes,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("--source", required=True, help="commit used to build the executable")
    parser.add_argument("--output", type=Path, required=True, help="new JSON benchmark result file")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="adpath-postgres-capacity-") as folder, fixture["database"]() as (container, url):
        result = {"source": args.source, **measure(args.binary, Path(folder), container, url)}
    with args.output.open("x", encoding="utf-8") as output:
        json.dump(result, output, indent=2)
        output.write("\n")
    print(json.dumps(result, indent=2))
