#!/usr/bin/env python3
"""Disposable HTTPS OpenID Connect provider for local ADPath verification."""

import argparse
import base64
from contextlib import contextmanager
import hashlib
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import ssl
import subprocess
from threading import Thread
import time
from urllib.parse import parse_qs, urlencode, urlsplit

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa


CLIENT_ID = "adpath-qa"
KEY_ID = "adpath-qa-signing"
FLOW_TTL = 300
CODE_TTL = 60
FLOW_LIMIT = 64
CODE_LIMIT = 64


def provision_tls(workspace):
    workspace.mkdir(mode=0o700)
    (workspace / "leaf.ext").write_text(
        "subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n", encoding="ascii",
    )
    for arguments in (
        ("req", "-new", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
         "-subj", "/CN=ADPath OIDC QA CA", "-addext", "basicConstraints=critical,CA:TRUE",
         "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-keyout", "ca.key", "-out", "ca.pem"),
        ("req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=localhost",
         "-keyout", "leaf.key", "-out", "leaf.csr"),
        ("x509", "-req", "-in", "leaf.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
         "-CAcreateserial", "-days", "1", "-extfile", "leaf.ext", "-out", "leaf.pem"),
    ):
        subprocess.run(("openssl", *arguments), cwd=workspace, check=True, timeout=20,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def write_private(path, content):
    with open(path, 'x', encoding='utf-8', opener=lambda name, flags: os.open(name, flags, mode=0o600)) as output:
        output.write(content)


def validate_redirect(uri):
    parsed = urlsplit(uri)
    if (parsed.scheme != "https" or parsed.hostname != "127.0.0.1"
            or parsed.netloc != f"127.0.0.1:{parsed.port}" or parsed.port is None
            or parsed.path != "/auth/oidc/callback" or parsed.query or parsed.fragment):
        raise ValueError("Register an HTTPS callback at 127.0.0.1 with an explicit port")


def pkce_challenge(verifier):
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).decode("ascii").rstrip("=")


def single_values(encoded):
    values = parse_qs(encoded, keep_blank_values=True, max_num_fields=16, errors="strict")
    if any(len(items) != 1 for items in values.values()):
        raise ValueError("Repeated parameter")
    return {name: items[0] for name, items in values.items()}


class Provider(HTTPServer):
    def __init__(self, workspace, redirect_uri, port):
        validate_redirect(redirect_uri)
        provision_tls(workspace)
        self.redirect_uri = redirect_uri
        self.client_secret = secrets.token_urlsafe(32)
        self.signing_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.jwk = jwt.algorithms.RSAAlgorithm.to_jwk(self.signing_key.public_key(), as_dict=True)
        self.jwk.update({"kid": KEY_ID, "use": "sig", "alg": "RS256"})
        self.accounts = {
            name: {"username": name, "subject": f"Subject-{name}", "password": secrets.token_urlsafe(20)}
            for name in ("qa-analyst", "qa-viewer", "qa-unlinked")
        }
        self.flows = {}
        self.codes = {}
        super().__init__(("127.0.0.1", port), Handler)
        self.issuer = f"https://localhost:{self.server_port}"
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(workspace / "leaf.pem", workspace / "leaf.key")
        self.socket = context.wrap_socket(self.socket, server_side=True)
        self.manifest = workspace / "provider.json"
        secret_path = workspace / "client.secret"
        config_path = workspace / "adpath-oidc.json"
        write_private(secret_path, self.client_secret + "\n")
        write_private(config_path, json.dumps({
            "issuer": self.issuer, "client_id": CLIENT_ID, "client_authentication": "client_secret_basic",
            "client_secret_file": secret_path.name, "ca_file": "ca.pem",
        }, indent=2) + "\n")
        write_private(self.manifest, json.dumps({
            "issuer": self.issuer, "redirect_uri": redirect_uri, "client_id": CLIENT_ID,
            "client_secret_file": str(secret_path), "adpath_config": str(config_path),
            "ca": str(workspace / "ca.pem"), "tls_cert": str(workspace / "leaf.pem"),
            "tls_key": str(workspace / "leaf.key"), "accounts": self.accounts,
        }, indent=2) + "\n")

    def discovery(self):
        return {
            "issuer": self.issuer,
            "authorization_endpoint": f"{self.issuer}/authorize",
            "token_endpoint": f"{self.issuer}/token",
            "jwks_uri": f"{self.issuer}/jwks",
            "response_types_supported": ["code"],
            "response_modes_supported": ["query"],
            "subject_types_supported": ["public"],
            "scopes_supported": ["openid"],
            "grant_types_supported": ["authorization_code"],
            "id_token_signing_alg_values_supported": ["RS256"],
            "token_endpoint_auth_methods_supported": ["client_secret_basic"],
            "code_challenge_methods_supported": ["S256"],
            "authorization_response_iss_parameter_supported": True,
        }


class Handler(BaseHTTPRequestHandler):
    timeout = 10

    def log_message(self, _format, *_args):
        # OAuth requests and fixture credentials stay out of the test logs.
        return

    def respond(self, status, data=b"", content_type="application/json", **headers):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        for key, value in headers.items():
            self.send_header(key.replace("_", "-"), value)
        self.end_headers()
        self.wfile.write(data)

    def json_response(self, status, value, **headers):
        self.respond(status, json.dumps(value).encode("utf-8"), **headers)

    def do_GET(self):
        path = urlsplit(self.path)
        if path.path == "/.well-known/openid-configuration":
            self.json_response(200, self.server.discovery())
        elif path.path == "/jwks":
            self.json_response(200, {"keys": [self.server.jwk]})
        elif path.path == "/authorize":
            try:
                self.authorize(single_values(path.query))
            except ValueError:
                self.json_response(400, {"error": "invalid_request"})
        else:
            self.respond(404)

    def do_POST(self):
        path = urlsplit(self.path).path
        if path not in ("/authorize", "/token"):
            self.respond(404)
            return
        try:
            size = int(self.headers.get("Content-Length", ""))
            if not 0 < size <= 8192 or self.headers.get_content_type() != "application/x-www-form-urlencoded":
                raise ValueError("Invalid form")
            fields = single_values(self.rfile.read(size).decode("ascii"))
        except (ValueError, UnicodeError):
            self.json_response(400, {"error": "invalid_request"})
            return
        if path == "/authorize":
            self.sign_in(fields)
        else:
            self.exchange(fields)

    def authorize(self, fields):
        if (fields.get("client_id") != CLIENT_ID or fields.get("redirect_uri") != self.server.redirect_uri
                or fields.get("response_type") != "code" or "openid" not in fields.get("scope", "").split()
                or fields.get("code_challenge_method") != "S256"
                or not re.fullmatch(r"[A-Za-z0-9_-]{43}", fields.get("code_challenge", ""))
                or not fields.get("state") or not fields.get("nonce")):
            raise ValueError("Invalid authorization request")
        flow = remember(self.server.flows, fields, FLOW_TTL, FLOW_LIMIT)
        page = f"""<!doctype html><html lang="en"><meta charset="utf-8"><title>ADPath QA identity provider</title>
<h1>ADPath QA identity provider</h1>
<form method="post" action="/authorize">
<input type="hidden" name="flow" value="{escape(flow)}">
<p><label>Username <input name="username" autocomplete="username" required></label></p>
<p><label>Password <input type="password" name="password" autocomplete="current-password" required></label></p>
<button type="submit">Sign in</button>
</form></html>"""
        self.respond(200, page.encode("utf-8"), "text/html; charset=utf-8")

    def sign_in(self, fields):
        flow = consume(self.server.flows, fields.get("flow", ""))
        account = self.server.accounts.get(fields.get("username", ""))
        if flow is None or account is None or not secrets.compare_digest(
            fields.get("password", "").encode("utf-8"), account["password"].encode("ascii")
        ):
            self.json_response(401, {"error": "invalid_login"})
            return
        try:
            code = remember(self.server.codes, {**flow, "subject": account["subject"]}, CODE_TTL, CODE_LIMIT)
        except ValueError:
            self.json_response(503, {"error": "temporarily_unavailable"})
            return
        query = urlencode({"code": code, "state": flow["state"], "iss": self.server.issuer})
        self.respond(303, Location=f"{self.server.redirect_uri}?{query}")

    def exchange(self, fields):
        client_auth = f"{CLIENT_ID}:{self.server.client_secret}".encode("ascii")
        expected = "Basic " + base64.b64encode(client_auth).decode("ascii")
        if not secrets.compare_digest(self.headers.get("Authorization", "").encode("utf-8"), expected.encode("ascii")):
            self.json_response(401, {"error": "invalid_client"}, WWW_Authenticate='Basic realm="ADPath QA"')
            return
        if fields.get("grant_type") != "authorization_code":
            self.json_response(400, {"error": "unsupported_grant_type"})
            return
        code = consume(self.server.codes, fields.get("code", ""))
        verifier = fields.get("code_verifier", "")
        if (code is None or fields.get("redirect_uri") != self.server.redirect_uri
                or not re.fullmatch(r"[A-Za-z0-9._~-]{43,128}", verifier)
                or not secrets.compare_digest(pkce_challenge(verifier), code["code_challenge"])):
            self.json_response(400, {"error": "invalid_grant"})
            return
        now = int(time.time())
        token = jwt.encode({
            "iss": self.server.issuer, "sub": code["subject"], "aud": CLIENT_ID,
            "iat": now, "exp": now + 120, "nonce": code["nonce"],
        }, self.server.signing_key, algorithm="RS256", headers={"kid": KEY_ID})
        self.json_response(200, {"id_token": token, "access_token": secrets.token_urlsafe(24),
                          "token_type": "Bearer", "expires_in": 120})


def remember(records, value, expires_in, maximum):
    now = time.monotonic()
    for key in [key for key, (expires, _) in records.items() if expires <= now]:
        del records[key]
    if len(records) >= maximum:
        raise ValueError("Fixture store full")
    identifier = secrets.token_urlsafe(24)
    records[identifier] = (now + expires_in, value)
    return identifier


def consume(records, identifier):
    expires, value = records.pop(identifier, (0, None))
    return value if time.monotonic() < expires else None


@contextmanager
def running_provider(workspace, redirect_uri):
    with Provider(workspace, redirect_uri, port=0) as provider:
        thread = Thread(target=provider.serve_forever, kwargs={"poll_interval": 0.05})
        thread.start()
        try:
            yield provider
        finally:
            provider.shutdown()
            thread.join(timeout=5)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace", type=Path, required=True, help="new directory for the private fixture files")
    parser.add_argument("--redirect-uri", required=True, help="registered loopback HTTPS callback URL")
    parser.add_argument("--port", type=int, default=0)
    args = parser.parse_args()
    with Provider(args.workspace.resolve(), args.redirect_uri, args.port) as provider:
        print(f"Fixture is serving {provider.issuer}. Configuration is in {provider.manifest}.", flush=True)
        try:
            provider.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
