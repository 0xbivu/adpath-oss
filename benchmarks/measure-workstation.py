#!/usr/bin/env python3
"""Measure the native SQLite and Chromium workflows on a Linux workstation."""

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time


ROOT = Path(__file__).resolve().parent.parent


def metrics(pid):
    status = Path(f"/proc/{pid}/status").read_text()
    return {
        key: int(re.search(rf"^{field}:\s+(\d+) kB$", status, re.M)[1])
        for key, field in (("rss_kib", "VmRSS"), ("peak_rss_kib", "VmHWM"))
    }


def measure(binary, cohorts, workspace, browser_flags):
    env = {**os.environ, "TMPDIR": str(workspace)}
    env.pop("ADPATH_POSTGRES_URL", None)
    env.pop("ADPATH_POSTGRES_URL_FILE", None)
    dataset = workspace / "dataset.json"
    manifest = subprocess.check_output([
        sys.executable, ROOT / "scripts/generate-synthetic.py",
        "--cohorts", str(cohorts), "--output", dataset,
    ], text=True, env=env)
    expected = json.loads(manifest)
    command = [binary, "--database", workspace / "workstation.sqlite", "--project", "workstation"]
    dataset_id = f"qa-scale-{cohorts}"
    subprocess.run(command + [
        "projects", "create", "--title", "Workstation benchmark",
        "--organization", "Synthetic", "--scope", "Generated identities",
    ], check=True, stdout=subprocess.DEVNULL, env=env)

    operations = {}
    for name, args in (
        ("import", ["import", "--input", dataset]),
        ("analyze", ["analyze", "--dataset", dataset_id]),
    ):
        output = workspace / f"{name}.log"
        operations[name] = json.loads(subprocess.check_output([
            sys.executable, ROOT / "benchmarks/measure.py", "--stdout", output, "--",
            *command, *args,
        ], text=True, env=env))
    expected_counts = f'{expected["findings"]} findings across {expected["entities"]} identities.'
    if expected_counts not in (workspace / "analyze.log").read_text():
        raise AssertionError("unexpected assessment totals")

    log_path = workspace / "serve.log"
    with log_path.open("w") as log:
        started = time.perf_counter()
        with subprocess.Popen(command + ["serve", "--port", "0"], stdout=log,
                              stderr=subprocess.STDOUT, env=env) as server:
            try:
                while time.perf_counter() - started < 15 and server.poll() is None:
                    startup = log_path.read_text()
                    url = re.search(r"^ADPath listening on (http://127\.0\.0\.1:\d+)$", startup, re.M)
                    token = re.search(r"^Local access token file: (.+)$", startup, re.M)
                    if url and token:
                        break
                    time.sleep(0.025)
                else:
                    raise RuntimeError("local benchmark server did not start")

                startup_ms = (time.perf_counter() - started) * 1000
                idle = metrics(server.pid)
                browser = json.loads(subprocess.check_output([
                    "node", ROOT / "benchmarks/measure-findings-browser.mjs",
                    url[1], token[1], str(cohorts), *browser_flags,
                ], text=True, timeout=300 if browser_flags else 120))
                server_usage = metrics(server.pid)
            finally:
                if server.poll() is None:
                    server.terminate()
                    try:
                        server.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        server.kill()
                        server.wait()

    return {
        "fixture": expected,
        "operations": operations,
        "sqlite_bytes": (workspace / "workstation.sqlite").stat().st_size,
        "startup_observed_ms": startup_ms,
        "server_idle": idle,
        "server_after_browser": server_usage,
        "browser": browser,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--output", type=Path, required=True, help="new file for the actual measurements")
    parser.add_argument("--cohorts", nargs="+", type=int, default=[1000, 14000])
    parser.add_argument("--projections", action="store_true", help="measure paginated reads and verify full JSON export")
    parser.add_argument("--bounded-preview", action="store_true", help="measure bounded technical preview separately from direct export")
    args = parser.parse_args()
    browser_flags = ["--bounded-preview"] if args.bounded_preview else (["--projections"] if args.projections else [])
    if sys.platform != "linux":
        parser.error("this benchmark uses Linux procfs and process resource counters")
    if any(count < 26 for count in args.cohorts):
        parser.error("use at least 26 cohorts to exercise two full findings pages")

    if args.output.exists():
        parser.error("the measurement output already exists")

    binary = args.binary.resolve(strict=True)
    measurements = []
    for cohorts in args.cohorts:
        with tempfile.TemporaryDirectory(prefix="adpath-workstation-", dir=args.output.parent.resolve()) as directory:
            measurements.append(measure(binary, cohorts, Path(directory), browser_flags))
    with args.output.open("x", encoding="utf-8") as output:
        json.dump({"binary_bytes": binary.stat().st_size, "workloads": measurements}, output, indent=2)
        output.write("\n")
    if any("error" in item["browser"].get("full_export", {}) for item in measurements):
        raise SystemExit(f"Full export failed. See {args.output} for browsing and export results.")


if __name__ == "__main__":
    main()
