#!/usr/bin/env python3
"""Verify Entra bundle handling through a real ADPath CLI and local HTTP service."""

import argparse
import hashlib
import http.client
import io
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time
from zipfile import ZIP_DEFLATED, ZipFile


PROJECT = "/api/v1/projects/nexuscorp"
MEMBERS = ("manifest.json", "users.json", "groups.json", "applications.json", "service_principals.json")


def archive(members):
    buffer = io.BytesIO()
    with ZipFile(buffer, "w", ZIP_DEFLATED) as zipped:
        for member, content in members.items():
            zipped.writestr(member, content)
    return buffer.getvalue()


def verify(binary, fixture, workspace, postgres_url):
    environment = {key: value for key, value in os.environ.items()
                   if key not in ("ADPATH_POSTGRES_URL", "ADPATH_POSTGRES_URL_FILE", "ADPATH_DATABASE", "ADPATH_PROJECT")}
    workspace_path = [] if postgres_url else ["--database", str(workspace / "entra.sqlite")]
    if postgres_url:
        environment["ADPATH_POSTGRES_URL"] = postgres_url
    cli = [binary, *workspace_path, "--project", "nexuscorp", "--json"]
    subprocess.run([*cli, "demo"], env=environment, check=True, capture_output=True, timeout=20)

    fixture_data = {name: (fixture / name).read_bytes() for name in MEMBERS}
    manifest = json.loads(fixture_data["manifest.json"])
    assert manifest["format"] == "adpath_entra_bundle_v1"
    dataset = manifest["id"]
    expected_count = 6
    accepted = archive(fixture_data)
    rewrapped = archive(dict(reversed(list(fixture_data.items()))))
    group = json.loads(fixture_data["groups.json"])
    group["tenant_id"] = "different-qa-tenant"
    mismatched = archive({**fixture_data, "groups.json": json.dumps(group)})
    oversized = archive({**fixture_data, "users.json": fixture_data["users.json"] + b" " * (1024 * 1024)})
    assert len(oversized) < 1024 * 1024
    fixture_path = workspace / "entra.zip"
    fixture_path.write_bytes(accepted)
    cli_preview = json.loads(subprocess.check_output(
        [*cli, "import", "--input", fixture_path, "--preview"], env=environment, timeout=20,
    ))

    with (workspace / "listener.log").open("w") as log, subprocess.Popen(
        [*cli, "--max-import-mib", "1", "serve", "--port", "0"],
        env={**environment, "TMPDIR": str(workspace)}, stdout=log, stderr=subprocess.STDOUT,
    ) as process:
        try:
            for _ in range(200):
                assert process.poll() is None, "The bundle test server exited during startup"
                startup = (workspace / "listener.log").read_text()
                url = re.search(r"^ADPath listening on http://127\.0\.0\.1:(\d+)$", startup, re.M)
                credentials = re.search(r"^Local access token file: (.+)$", startup, re.M)
                if url and credentials:
                    break
                time.sleep(0.05)
            else:
                raise TimeoutError("The bundle test server did not start")
            token = Path(credentials[1]).read_text().strip()

            def request(method, path, status, body=None):
                headers = {"Authorization": f"Bearer {token}"}
                if body is not None:
                    headers["Content-Type"] = "application/zip"
                connection = http.client.HTTPConnection("127.0.0.1", int(url[1]), timeout=12)
                try:
                    connection.request(method, path, body=body, headers=headers)
                    response = connection.getresponse()
                    payload = response.read()
                    assert response.status == status, (method, path, response.status, status)
                    return json.loads(payload)
                finally:
                    connection.close()

            before = request("GET", f"{PROJECT}/datasets", 200)
            for rejected, status, code in ((mismatched, 400, "entra_bundle_tenant_mismatch"),
                                           (oversized, 413, "resource_limit")):
                body = request("POST", f"{PROJECT}/imports", status, rejected)
                assert body["error"]["code"] == code, body["error"]["code"]
                assert request("GET", f"{PROJECT}/datasets", 200) == before

            preview = request("POST", f"{PROJECT}/imports/preview", 200, accepted)
            assert preview == cli_preview
            assert preview["entities"] == expected_count and preview["relationships"] == 0
            assert preview["sha256"] == hashlib.sha256(accepted).hexdigest()
            rebound = request("POST", f"{PROJECT}/imports/preview", 200, rewrapped)
            assert rebound["sha256"] == hashlib.sha256(rewrapped).hexdigest()
            assert rebound["sha256"] != preview["sha256"]
            assert request("GET", f"{PROJECT}/datasets", 200) == before

            request("POST", f"{PROJECT}/imports", 201, accepted)
            exported = request("GET", f"{PROJECT}/datasets/{dataset}/export", 200)
            assert exported["relationships"] == [] and len(exported["entities"]) == expected_count
            entities = {item["id"].split(":")[-1]: item for item in exported["entities"]}
            assert len(entities) == expected_count
            for entity in entities.values():
                assert entity["authority"] == manifest["tenant_id"]
                assert entity["privileged"] is None and "(id " in entity["evidence"]
            assert "page 2 record 1" in entities["user-b"]["evidence"]
            assert "users.json" in entities["user-b"]["evidence"]
            app = entities["app-object"]
            principal = entities["principal-object"]
            assert (app["kind"], principal["kind"]) == ("application", "service_principal")
            assert app["properties"]["application_client_id"] == principal["properties"]["application_client_id"]
            assert set(app["properties"]) == {"directory_object_id", "application_client_id"}
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)
    print(f"{'PostgreSQL' if postgres_url else 'SQLite'} bundle preview, provenance, persistence and rejection passed.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("fixture", type=Path, help="directory containing the five synthetic bundle members")
    parser.add_argument("--postgres", action="store_true", help="use an empty disposable ADPATH_TEST_POSTGRES_URL database")
    args = parser.parse_args()
    database = os.environ.get("ADPATH_TEST_POSTGRES_URL") if args.postgres else None
    if args.postgres and not database:
        parser.error("--postgres requires an empty disposable ADPATH_TEST_POSTGRES_URL database")
    with tempfile.TemporaryDirectory(prefix="adpath-entra-") as directory:
        verify(args.binary.resolve(strict=True), args.fixture.resolve(strict=True), Path(directory), database)
