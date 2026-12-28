#!/usr/bin/env python3
"""Exercise live analysis cancellation and worker recovery on a disposable PostgreSQL database."""

import argparse
from contextlib import ExitStack, contextmanager
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import selectors
import subprocess
import tempfile
import time

import pexpect


POSTGRES_IMAGE = "postgres:17@sha256:d74eeac9a635390a49bc21bd49fccd973de707e2a53a76ac49b552b8712ec46f"
PG_USER = "adpath_qa"
DATASET = "nexuscorp-baseline"
JOB_ROUTE = f"/api/v1/projects/nexuscorp/datasets/{DATASET}/jobs"


def until(operation, timeout, description, interval=0.1):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = operation()
        if value:
            return value
        time.sleep(interval)
    raise TimeoutError(description)


@contextmanager
def database():
    container = f"adpath-jobs-qa-{secrets.token_hex(6)}"
    password = secrets.token_urlsafe(24)
    subprocess.run(
        ["docker", "run", "--detach", "--rm", "--name", container,
         "--publish", "127.0.0.1::5432", "--env", f"POSTGRES_USER={PG_USER}",
         "--env", "POSTGRES_PASSWORD", POSTGRES_IMAGE],
        env={**os.environ, "POSTGRES_PASSWORD": password},
        check=True, stdout=subprocess.DEVNULL, timeout=30,
    )
    try:
        until(
            lambda: subprocess.run(
                ["docker", "exec", container, "pg_isready", "--quiet", "--host", "127.0.0.1",
                 "--username", PG_USER], timeout=5,
            ).returncode == 0,
            30, "PostgreSQL startup timed out", interval=0.5,
        )
        address = subprocess.check_output(
            ["docker", "port", container, "5432/tcp"], text=True, timeout=5,
        ).strip()
        assert re.fullmatch(r"127\.0\.0\.1:\d+", address)
        yield container, f"postgresql://{PG_USER}:{password}@{address}/{PG_USER}?sslmode=disable"
    finally:
        subprocess.run(["docker", "stop", "--time", "5", container],
                       stdout=subprocess.DEVNULL, check=True, timeout=45)


def psql(container):
    return ["docker", "exec", "-i", container, "psql", "-XqAt", "-v", "ON_ERROR_STOP=1", "-U", PG_USER]


def database_integer(container, statement):
    return int(subprocess.check_output(
        psql(container) + ["-c", statement], timeout=5, text=True,
    ).strip())


@contextmanager
def pause_snapshot_loading(container):
    # Holding the snapshot read lets workers claim jobs and gives the test time
    # to observe the running state on a small fixture.
    with subprocess.Popen(psql(container), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          text=True) as query:
        try:
            query.stdin.write("BEGIN; LOCK TABLE snapshots IN ACCESS EXCLUSIVE MODE;\n\\echo locked\n")
            query.stdin.flush()
            with selectors.DefaultSelector() as reader:
                reader.register(query.stdout, selectors.EVENT_READ)
                assert reader.select(timeout=5), "snapshot fixture lock timed out"
                assert query.stdout.readline().strip() == "locked", "snapshot fixture lock failed"
            yield
        finally:
            query.stdin.close()
            query.wait(timeout=10)


@contextmanager
def server(binary, environment, log_path):
    with log_path.open("w") as log, subprocess.Popen(
        [binary, "serve", "--accounts", "--port", "0", "--workers", "2"],
        env=environment, stdout=log, stderr=subprocess.STDOUT,
    ) as process:
        def listener():
            if process.poll() is not None:
                raise RuntimeError(f"account server exited with code {process.returncode}")
            return re.search(r"^ADPath listening on http://127\.0\.0\.1:(\d+)$", log_path.read_text(), re.M)

        try:
            address = until(listener, 15, "account server did not listen")
            yield process, int(address[1])
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)


def request(port, method, path, status, token=None, body=None):
    headers = {}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if body is not None:
        headers["Content-Type"] = "application/json"
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        connection.request(method, path, json.dumps(body) if body is not None else None, headers)
        response = connection.getresponse()
        data = response.read()
        assert response.status == status, (method, path, response.status, status)
        return json.loads(data) if data else None
    finally:
        connection.close()


def job_in_state(port, token, job, state, timeout=10):
    path = f"{JOB_ROUTE}/{job['id']}"

    def matching_state():
        current = request(port, "GET", path, 200, token)
        if current["state"] == state:
            return current
        assert current["state"] in {"queued", "running"}, (current["state"], current["failure_code"])
        return None

    return until(matching_state, timeout, f"job did not reach {state}", interval=0.5)


def verify(binary, container, url, workspace):
    environment = {**os.environ, "ADPATH_POSTGRES_URL": url}
    for name in ("ADPATH_DATABASE", "ADPATH_POSTGRES_URL_FILE", "ADPATH_PROJECT"):
        environment.pop(name, None)
    passwords = {name: secrets.token_urlsafe(24) for name in ("qa-admin", "qa-viewer", "qa-disabled")}

    def cli(*arguments):
        output = subprocess.check_output(
            [binary, "--project", "nexuscorp", "--json", *arguments],
            env=environment, text=True, timeout=20,
        )
        return json.loads(output)

    def user(command, username):
        with pexpect.spawn(str(binary), ["access", command, username], env=environment,
                           encoding="utf-8", echo=False, timeout=15) as terminal:
            for prompt in ("Password:", "Confirm password:"):
                terminal.expect_exact(prompt)
                terminal.sendline(passwords[username])
            terminal.expect(pexpect.EOF)
        assert terminal.exitstatus == 0, f"account command {command} failed"

    def login(port, username):
        return request(port, "POST", "/api/v1/auth/login", 201,
                       body={"username": username, "password": passwords[username]})["token"]

    def enqueue(requester="qa-admin"):
        job = cli("jobs", "submit", "--dataset", DATASET, "--requester", requester)
        assert job["state"] == "queued"
        return job

    assert cli("doctor")["postgresql"] == "ready"
    cli("demo")
    assert database_integer(container, "SELECT count(*) FROM analysis_runs") == 0
    user("init", "qa-admin")
    user("add-user", "qa-viewer")
    user("add-user", "qa-disabled")
    cli("access", "grant", "qa-viewer", "viewer")
    cli("access", "grant", "qa-disabled", "analyst")

    queued = enqueue()
    cancelled = cli("jobs", "cancel", "--dataset", DATASET, "--job", queued["id"])
    assert cancelled["state"] == "cancelled" and cancelled["started_at"] is None
    unauthorized = enqueue("qa-disabled")
    cli("access", "set-active", "qa-disabled", "disabled")

    running = enqueue()
    with ExitStack() as processes:
        with pause_snapshot_loading(container):
            _, port = processes.enter_context(server(binary, environment, workspace / "cancellation.log"))
            administrator = login(port, "qa-admin")
            viewer = login(port, "qa-viewer")
            assert job_in_state(port, viewer, unauthorized, "failed")["failure_code"] == "authorization_changed"
            job_in_state(port, viewer, running, "running")
            path = f"{JOB_ROUTE}/{running['id']}"
            request(port, "DELETE", path, 403, viewer)
            accepted = request(port, "DELETE", path, 202, administrator)
            assert accepted["cancel_requested"]
            terminal = job_in_state(port, viewer, running, "cancelled")
            assert terminal["started_at"] is not None and terminal["run_sequence"] is None
        for job in (queued, running, unauthorized):
            request(port, "GET", f"{JOB_ROUTE}/{job['id']}/result", 409, viewer)
    assert database_integer(container, "SELECT count(*) FROM analysis_runs") == 0
    print("Queued and running cancellation passed. A disabled requester produced no saved run.", flush=True)

    interrupted = enqueue()
    with pause_snapshot_loading(container), server(binary, environment, workspace / "loss.log") as (worker, port):
        original_start = job_in_state(port, viewer, interrupted, "running")["started_at"]
        worker.kill()
        worker.wait(timeout=5)
        lease_deadline = database_integer(container, "SELECT lease_until FROM analysis_jobs WHERE state = 'running'")

    with server(binary, environment, workspace / "recovery.log") as (_, port):
        path = f"{JOB_ROUTE}/{interrupted['id']}"
        assert request(port, "GET", path, 200, viewer)["state"] == "running"
        request(port, "GET", f"{path}/result", 409, viewer)
        print("The worker was interrupted. Waiting for its original database lease to expire.", flush=True)
        recovered = job_in_state(port, viewer, interrupted, "succeeded", timeout=110)
        assert recovered["started_at"] == original_start
        assert recovered["finished_at"] >= lease_deadline
        result = request(port, "GET", f"{path}/result", 200, viewer)
        assert result["sequence"] == recovered["run_sequence"]
        assert any(finding["id"] == "guest_privileged_grant|entra.edge.partner-admin"
                   for finding in result["assessment"]["findings"])
    assert database_integer(container, "SELECT count(*) FROM analysis_runs") == 1
    print("A new worker recovered the job after lease expiry and saved exactly one assessment.", flush=True)

    parallel = [enqueue(), enqueue()]
    with ExitStack() as processes:
        with pause_snapshot_loading(container):
            _, port = processes.enter_context(server(binary, environment, workspace / "concurrent.log"))
            for job in parallel:
                job_in_state(port, viewer, job, "running")
        completed = [job_in_state(port, viewer, job, "succeeded") for job in parallel]
        assert len({job["run_sequence"] for job in completed}) == 2
        original_projects = request(port, "GET", "/api/v1/projects", 200, viewer)
        report_path = JOB_ROUTE.removesuffix("/jobs") + "/report-data"
        original_report = request(port, "GET", report_path, 200, viewer)
    assert database_integer(container, "SELECT count(*) FROM analysis_runs") == 3
    print("Two PostgreSQL workers ran concurrently and saved separate assessments.", flush=True)

    backup = workspace / "workspace.dump"
    with backup.open("wb") as output:
        subprocess.run(["docker", "exec", container, "pg_dump", "-U", PG_USER, "-Fc", PG_USER],
                       stdout=output, check=True, timeout=20)
    subprocess.run(["docker", "exec", container, "createdb", "-U", PG_USER, "qa_restored"],
                   check=True, timeout=10)
    with backup.open("rb") as source:
        subprocess.run(["docker", "exec", "-i", container, "pg_restore", "--exit-on-error", "-U", PG_USER,
                        "-d", "qa_restored"], stdin=source, check=True, timeout=20)
    restored_url = url.replace(f"/{PG_USER}?", "/qa_restored?")
    assert restored_url != url
    restored = {**environment, "ADPATH_POSTGRES_URL": restored_url}
    with server(binary, restored, workspace / "restored.log") as (_, port):
        restored_viewer = login(port, "qa-viewer")
        assert request(port, "GET", "/api/v1/projects", 200, restored_viewer) == original_projects
        assert request(port, "GET", path, 200, restored_viewer) == recovered
        assert request(port, "GET", f"{path}/result", 200, restored_viewer) == result
        assert request(port, "GET", report_path, 200, restored_viewer) == original_report
    print("Fresh PostgreSQL restore preserved projects, viewer access, completed jobs and report data.", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    args = parser.parse_args()
    binary = args.binary.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="adpath-jobs-qa-") as directory, database() as (container, url):
        verify(binary, container, url, Path(directory))


if __name__ == "__main__":
    main()
