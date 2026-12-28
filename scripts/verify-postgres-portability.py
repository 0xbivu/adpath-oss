#!/usr/bin/env python3
"""Exercise restore and staged import transactions on disposable PostgreSQL."""

import argparse
import hashlib
import http.client
import json
import os
from pathlib import Path
import runpy
import secrets
import subprocess
import tempfile
import time

import pexpect


ROOT = Path(__file__).resolve().parent
BASELINE = "nexuscorp-baseline"
NEXUS = "/api/v1/projects/nexuscorp"
RESTORE = "/api/v1/project-bundles/restore?destination=qa-restored"


def verify(binary, container, url, workspace, fixture):
    env = {**os.environ, "ADPATH_POSTGRES_URL": url}
    for name in ("ADPATH_CONFIG", "ADPATH_DATABASE", "ADPATH_POSTGRES_URL_FILE", "ADPATH_PROJECT"):
        env.pop(name, None)
    password = secrets.token_urlsafe(24)

    def cli(*arguments):
        return subprocess.check_output([binary, "--project", "nexuscorp", "--json", *arguments], env=env, timeout=20)

    def sql(statement):
        return subprocess.check_output(fixture["psql"](container) + ["-c", statement], timeout=5).decode().strip()

    def account(command, username):
        with pexpect.spawn(str(binary), ["access", command, username], env=env,
                           encoding="utf-8", echo=False, timeout=15) as terminal:
            for prompt in ("Password:", "Confirm password:"):
                terminal.expect_exact(prompt)
                terminal.sendline(password)
            terminal.expect(pexpect.EOF)
        assert terminal.exitstatus == 0, f"account fixture {command} failed"

    def request(method, route, status, token=None, body=None):
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        if body is not None:
            headers["Content-Type"] = "application/json"
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
        try:
            connection.request(method, route, body=body, headers=headers)
            response = connection.getresponse()
            data = response.read()
            assert response.status == status, (method, route, response.status, status)
            return data
        finally:
            connection.close()

    cli("demo")
    cli("analyze", "--dataset", BASELINE)
    cli("analyze", "--dataset", BASELINE)
    account("init", "qa-admin")
    account("add-user", "qa-viewer")
    cli("access", "grant", "qa-viewer", "viewer")
    generated = workspace / "staged.json"
    runpy.run_path(str(ROOT / "generate-synthetic.py"))["write_dataset"](generated, 24)
    snapshot = json.loads(generated.read_bytes())
    snapshot["id"] = "qa-staged"
    bundle = cli("projects", "export")

    def assert_empty_restore():
        assert sql("SELECT count(*) FROM projects WHERE id = 'qa-restored'") == "0"
        for table in ("snapshots", "entities", "relationships", "analysis_runs", "reviews", "access_audit"):
            assert sql(f"SELECT count(*) FROM {table} WHERE project = 'qa-restored'") == "0"

    def assert_empty_import():
        for table, identifier in (("snapshots", "id"), ("entities", "dataset"), ("relationships", "dataset"),
                                  ("access_audit", "subject")):
            assert sql(f"SELECT count(*) FROM {table} WHERE project = 'nexuscorp' AND {identifier} = 'qa-staged'") == "0"

    with fixture["server"](binary, env, workspace / "server.log") as (_, port):
        def login(username):
            payload = json.dumps({"username": username, "password": password})
            return json.loads(request("POST", "/api/v1/auth/login", 201, body=payload))["token"]

        admin, viewer = login("qa-admin"), login("qa-viewer")
        request("POST", RESTORE, 403, viewer, bundle)
        request("POST", RESTORE, 400, admin, b"{}")
        assert_empty_restore()

        sql("ALTER TABLE analysis_runs ADD CONSTRAINT qa_restore_failure CHECK (project <> 'qa-restored')")
        request("POST", RESTORE, 500, admin, bundle)
        assert_empty_restore()
        sql("ALTER TABLE analysis_runs DROP CONSTRAINT qa_restore_failure")
        start = time.monotonic()
        receipt = json.loads(request("POST", RESTORE, 201, admin, bundle))
        restore_ms = (time.monotonic() - start) * 1000
        assert receipt["snapshots"] == 2 and len(receipt["run_sequences"]) == 2
        request("POST", RESTORE, 409, admin, bundle)
        assert sql("SELECT count(*) FROM access_audit WHERE project = 'qa-restored' AND action = 'restore_project'") == "1"
        original, restored = sorted((int(old), new) for old, new in receipt["run_sequences"].items())[0]
        report = f"/datasets/{BASELINE}/analysis/runs"
        source = json.loads(request("GET", f"{NEXUS}{report}/{original}/report-data", 200, admin))
        target = f"/api/v1/projects/qa-restored{report}/{restored}/report-data"
        copy = json.loads(request("GET", target, 200, admin))
        assert source["dataset"] == copy["dataset"]
        assert source["run"]["assessment"] == copy["run"]["assessment"]
        assert source["run"]["recorded_at"] == copy["run"]["recorded_at"]
        request("GET", target, 404, viewer)

        raw = json.dumps(snapshot).encode()
        imports = f"{NEXUS}/imports"
        request("POST", imports, 403, viewer, raw)
        request("POST", imports, 400, admin, raw + b" null")
        request("POST", f"{imports}/preview", 200, admin, raw)
        assert_empty_import()
        sql("ALTER TABLE relationships ADD CONSTRAINT qa_import_failure "
            "CHECK (dataset <> 'qa-staged' OR id <> 'qa000023.assignment')")
        request("POST", imports, 500, admin, raw)
        assert_empty_import()
        sql("ALTER TABLE relationships DROP CONSTRAINT qa_import_failure")
        start = time.monotonic()
        preview = json.loads(request("POST", imports, 201, admin, raw))
        import_ms = (time.monotonic() - start) * 1000
        assert preview["sha256"] == hashlib.sha256(raw).hexdigest()
        assert preview["input_bytes"] == len(raw)
        assert int(sql("SELECT count(*) FROM entities WHERE dataset = 'qa-staged'")) == len(snapshot["entities"])
        assert int(sql("SELECT count(*) FROM relationships WHERE dataset = 'qa-staged'")) == len(snapshot["relationships"])
        assert sql("SELECT count(*) FROM access_audit WHERE project = 'nexuscorp' AND subject = 'qa-staged'") == "1"
    print(f"PostgreSQL restore rollback and retry passed ({restore_ms:.1f} ms, {len(bundle)} bytes).")
    print(f"PostgreSQL staged import rollback and retry passed ({import_ms:.1f} ms, {len(raw)} bytes).")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=lambda path: Path(path).resolve())
    arguments = parser.parse_args()
    postgres = runpy.run_path(str(ROOT / "verify-postgres-jobs.py"))
    with tempfile.TemporaryDirectory(prefix="adpath-portability-") as directory, postgres["database"]() as database:
        verify(arguments.binary, *database, Path(directory), postgres)
