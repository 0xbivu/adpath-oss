#!/usr/bin/env python3
"""Verify projections after upgrading an isolated workspace from a pre-0005 binary."""

import argparse
from contextlib import contextmanager
import http.client
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
from urllib.parse import quote, urlencode


DATASET = "qa-scale-26"
ROOT = Path(__file__).resolve().parent.parent


@contextmanager
def serve(binary, database, environment, log_path):
    with log_path.open("w") as log, subprocess.Popen(
        [binary, *database, "serve", "--port", "0"],
        env=environment, stdout=log, stderr=subprocess.STDOUT,
    ) as process:
        try:
            for _ in range(200):
                if process.poll() is not None:
                    raise RuntimeError(f"QA server stopped during startup (exit {process.returncode})")
                log_text = log_path.read_text()
                listener = re.search(r"^ADPath listening on http://127\.0\.0\.1:(\d+)$", log_text, re.M)
                token_file = re.search(r"^Local access token file: (.+)$", log_text, re.M)
                if listener and token_file:
                    port = int(listener[1])
                    token = Path(token_file[1]).read_text().strip()
                    break
                time.sleep(0.05)
            else:
                raise TimeoutError("QA server did not begin listening")

            def get(path, status=200, **query):
                url = f"{path}?{urlencode(query)}" if query else path
                connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
                try:
                    connection.request("GET", url, headers={"Authorization": f"Bearer {token}"})
                    response = connection.getresponse()
                    content = response.read()
                    assert response.status == status, (path, query, response.status, status)
                    return json.loads(content)
                finally:
                    connection.close()

            yield get
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)


def project_route(project, dataset=DATASET):
    return f"/api/v1/projects/{project}/datasets/{dataset}"


def verify(old, candidate, workspace, postgres_url, long_conflict_ids):
    environment = dict(os.environ)
    for key in ("ADPATH_DATABASE", "ADPATH_POSTGRES_URL", "ADPATH_POSTGRES_URL_FILE"):
        environment.pop(key, None)
    if postgres_url:
        environment["ADPATH_POSTGRES_URL"] = postgres_url
    database = [] if postgres_url else ["--database", str(workspace / "legacy.sqlite")]

    def cli(binary, project, *arguments):
        return json.loads(subprocess.check_output(
            [binary, *database, "--project", project, "--json", *arguments],
            env=environment, text=True, timeout=30,
        ))

    def review(binary, project, status, owner):
        review_file = workspace / "review.json"
        review_file.write_text(json.dumps({"status": status, "owner": owner, "due": "2027-01-15",
                                           "note": "Synthetic review history"}))
        return cli(binary, project, "review", "--dataset", DATASET, "--finding", target,
                   "--input", review_file)

    seed = workspace / "seed.json"
    subprocess.run([sys.executable, ROOT / "scripts/generate-synthetic.py", "--cohorts", "26", "--output", seed],
                   check=True, stdout=subprocess.DEVNULL, timeout=10)
    for project in ("projection-north", "projection-south"):
        cli(old, project, "demo")
        cli(old, project, "import", "--input", seed)
    north = "projection-north"
    south = "projection-south"
    north_route = project_route(north)
    south_route = project_route(south)

    baseline = cli(old, north, "analyze", "--dataset", DATASET)
    older = baseline["sequence"]
    target = next(row["id"] for row in baseline["assessment"]["findings"] if row["rule"] == "guest_privileged_grant")
    review(old, north, "in_progress", "north-initial")
    resolved = review(old, north, "resolved", "north-current")
    other = cli(old, south, "analyze", "--dataset", DATASET)
    review(old, south, "false_positive", "south-current")
    policy = workspace / "policy.json"
    policy.write_text(json.dumps({"severity_adjustments": {"guest_privileged_grant": -10}}))
    most_recent = cli(old, north, "analyze", "--dataset", DATASET, "--policy", policy)
    assert most_recent["assessment"]["policy"] != baseline["assessment"]["policy"]

    history = f"{north_route}/findings/{quote(target, safe='')}/reviews"
    with serve(old, database, environment, workspace / "before-migration.log") as get:
        saved_current_report = get(f"{north_route}/report-data")
        histories = get(history)
    assert len(histories) == 2

    def run_url(route, sequence):
        return f"{route}/analysis/runs/{sequence}"

    saved = run_url(north_route, older)
    with serve(candidate, database, environment, workspace / "after-migration.log") as get:
        assert get(f"{north_route}/report-data") == saved_current_report
        assert get(history) == histories
        assert get(f"{project_route(north, 'nexuscorp-current')}/analysis/summary") is None
        summary = get(f"{north_route}/analysis/summary")
        assert summary == {"sequence": most_recent["sequence"], "recorded_at": most_recent["recorded_at"],
                           "policy": most_recent["assessment"]["policy"], "summary": most_recent["assessment"]["summary"]}

        def page_all(run, **filters):
            query = {"limit": 50, **filters}
            items = []
            for _ in range(4):
                page = get(f"{run}/findings", **query)
                items.extend(page["items"])
                if page["next"] is None:
                    return items
                query["after"] = page["next"]
            raise AssertionError("pagination did not reach the last page")

        ordered = sorted(baseline["assessment"]["findings"], key=lambda item: (-item["risk"]["score"], item["id"]))
        assert len(ordered) == 104
        assert ordered[49]["risk"]["score"] == ordered[50]["risk"]["score"]
        assert [row["finding"] for row in page_all(saved)] == ordered
        guest_severity = next(finding["risk"]["severity"] for finding in ordered if finding["id"] == target)
        for severity, rule in (
            ("high", None), (None, "guest_privileged_grant"), (guest_severity, "guest_privileged_grant"),
        ):
            filters = {key: value for key, value in (("severity", severity), ("rule", rule)) if value}
            expected = [finding for finding in ordered
                        if (severity is None or finding["risk"]["severity"] == severity)
                        and (rule is None or finding["rule"] == rule)]
            assert expected, filters
            assert [row["finding"] for row in page_all(saved, **filters)] == expected

        first = get(f"{saved}/findings", limit=1)
        cursor = first["next"]
        assert cursor
        get(f"{saved}/findings", status=400, severity="high", limit=1, after=cursor)
        get(f"{run_url(north_route, most_recent['sequence'])}/findings", status=400, after=cursor)
        get(f"{run_url(south_route, other['sequence'])}/findings", status=400, after=cursor)
        for bad_limit in (0, 201):
            get(f"{saved}/findings", status=400, limit=bad_limit)
        for route in (south_route, project_route(north, "nexuscorp-current")):
            for suffix in ("findings", "review-summary", "report-data"):
                get(f"{run_url(route, older)}/{suffix}", status=404)

        projection = next(row["review"] for row in page_all(saved) if row["finding"]["id"] == target)
        assert projection["sequence"] == resolved["sequence"]
        assert projection["status"] == "resolved" and projection["owner"] == "north-current"
        assert projection["due"] == "2027-01-15"
        assert get(f"{saved}/review-summary") == {
            "run": older, "by_status": {"open": 103, "resolved": 1, "in_progress": 0,
                                      "false_positive": 0, "risk_accepted": 0},
        }
        south_counts = get(f"{run_url(south_route, other['sequence'])}/review-summary")["by_status"]
        assert south_counts["false_positive"] == 1 and south_counts["resolved"] == 0

        report = get(f"{saved}/report-data")
        assert report["project"]["id"] == north and report["dataset"]["id"] == DATASET
        assert report["run"] == baseline
        update = review(candidate, north, "risk_accepted", "north-retained")
        revised = next(row["review"] for row in page_all(saved) if row["finding"]["id"] == target)
        assert revised["sequence"] == update["sequence"] and revised["status"] == "risk_accepted"
        assert get(f"{saved}/review-summary")["by_status"]["risk_accepted"] == 1
        assert get(f"{saved}/report-data") == report
        policy.write_text(json.dumps({"disabled_rules": ["guest_privileged_grant"]}))
        latest = cli(candidate, north, "analyze", "--dataset", DATASET, "--policy", policy)
        assert latest["assessment"]["policy"] != report["run"]["assessment"]["policy"]
        assert get(f"{north_route}/analysis/summary")["sequence"] == latest["sequence"]
        assert get(f"{north_route}/report-data")["run"] == latest
        assert get(f"{saved}/report-data") == report
        assert get(f"{run_url(north_route, latest['sequence'])}/review-summary")["by_status"]["risk_accepted"] == 0


    with serve(candidate, database, environment, workspace / "after-restart.log") as get:
        assert get(f"{saved}/report-data") == report
        assert get(f"{saved}/review-summary")["by_status"]["risk_accepted"] == 1
    print(f"{'PostgreSQL' if postgres_url else 'SQLite'} migration, projections, scoped cursors, and pinned reports passed.")

    if long_conflict_ids:
        users = ["u" * 127 + index for index in ("1", "2")]
        groups = ["qa-entitlement-one", "qa-entitlement-two"]
        dataset = "qa-long-policy-finding"
        fixture = workspace / "long-conflict.json"
        fixture.write_text(json.dumps({
            "schema_version": 1, "id": dataset, "name": "Synthetic entitlement conflict test",
            "captured_at": "2026-06-01T00:00:00Z", "source": "ADPath QA synthetic fixture",
            "entities": [
                {"id": identifier, "name": f"QA identity {index}", "kind": "user" if identifier in users else "group",
                 "environment": "active_directory", "authority": "qa.example", "evidence": "QA inventory"}
                for index, identifier in enumerate(users + groups)
            ],
            "relationships": [
                {"id": f"qa-grant-{user_index}-{group_index}", "from": user, "to": group,
                 "kind": "member_of", "status": "observed", "evidence": "QA direct recorded grant"}
                for user_index, user in enumerate(users)
                for group_index, group in enumerate(groups)
            ],
        }))
        policy.write_text(json.dumps({"conflicting_access": [{"id": "p" * 128, "first": groups[0], "second": groups[1]}]}))
        cli(candidate, north, "import", "--input", fixture)
        run = cli(candidate, north, "analyze", "--dataset", dataset, "--policy", policy)
        assert len(run["assessment"]["findings"]) == 2
        path = f"{run_url(project_route(north, dataset), run['sequence'])}/findings"
        with serve(candidate, database, environment, workspace / "long-cursor.log") as get:
            first_page = get(path, limit=1)
            assert len(first_page["items"]) == 1 and first_page["next"]
            first_id = first_page["items"][0]["finding"]["id"]
            assert len(first_id) > 256
            print(f"Replaying the issued cursor for a valid {len(first_id)}-character finding ID.", flush=True)
            second_page = get(path, limit=1, after=first_page["next"])
            assert len(second_page["items"]) == 1 and second_page["next"] is None
            assert second_page["items"][0]["finding"]["id"] != first_id


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("legacy", type=Path, help="executable built before migration 0005")
    parser.add_argument("candidate", type=Path, help="executable with assessment projections")
    parser.add_argument("--postgres", action="store_true", help="test with an empty disposable ADPATH_TEST_POSTGRES_URL database")
    parser.add_argument("--long-conflict-ids", action="store_true", help="replay a cursor for a maximum-length conflict ID")
    args = parser.parse_args()
    url = os.environ.get("ADPATH_TEST_POSTGRES_URL") if args.postgres else None
    if args.postgres and not url:
        parser.error("--postgres requires an empty disposable ADPATH_TEST_POSTGRES_URL database")
    with tempfile.TemporaryDirectory(prefix="adpath-projections-qa-") as directory:
        verify(args.legacy.resolve(strict=True), args.candidate.resolve(strict=True), Path(directory), url, args.long_conflict_ids)


if __name__ == "__main__":
    main()
