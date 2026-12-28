#!/usr/bin/env python3
"""Test the local provider fixture with a real HTTPS authorization code exchange."""

import argparse
import base64
import hashlib
from html.parser import HTMLParser
import http.client
import json
from pathlib import Path
import secrets
import ssl
import stat
import subprocess
import tempfile
from urllib.parse import parse_qs, urlencode, urlsplit

import jwt

from oidc_fixture import running_provider


CALLBACK = "https://127.0.0.1:8443/auth/oidc/callback"


class LoginForm(HTMLParser):
    flow = None

    def handle_starttag(self, tag, attributes):
        values = dict(attributes)
        if tag == "input" and values.get("name") == "flow":
            self.flow = values["value"]


def request(port, context, method, path, expected, *, fields=None, authorization=None):
    headers = {}
    if fields is not None:
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    if authorization is not None:
        headers["Authorization"] = authorization
    with_connection = http.client.HTTPSConnection("localhost", port, timeout=5, context=context)
    try:
        with_connection.request(method, path, urlencode(fields) if fields is not None else None, headers)
        response = with_connection.getresponse()
        assert response.status == expected, (path.split("?")[0], response.status, expected)
        return response.headers, response.read()
    finally:
        with_connection.close()


def verify(workspace, adpath):
    with running_provider(workspace, CALLBACK) as provider:
        fixture = json.loads(provider.manifest.read_text())
        secret_file = Path(fixture["client_secret_file"])
        for private_path in (provider.manifest, secret_file, Path(fixture["adpath_config"])):
            assert stat.S_IMODE(private_path.stat().st_mode) == 0o600
        client_secret = secret_file.read_text().strip()
        port = urlsplit(fixture["issuer"]).port
        trust = ssl.create_default_context(cafile=fixture["ca"])
        try:
            request(port, ssl.create_default_context(), "GET", "/.well-known/openid-configuration", 200)
        except ssl.SSLCertVerificationError:
            pass
        else:
            raise AssertionError("The disposable provider's CA unexpectedly belongs to the default trust store")

        _, body = request(port, trust, "GET", "/.well-known/openid-configuration", 200)
        metadata = json.loads(body)
        assert metadata["issuer"] == fixture["issuer"]
        _, body = request(port, trust, "GET", urlsplit(metadata["jwks_uri"]).path, 200)
        keys = json.loads(body)["keys"]
        key = jwt.PyJWK.from_dict(keys[0])
        assert key.algorithm_name == "RS256"
        authorization = "Basic " + base64.b64encode(
            f"{fixture['client_id']}:{client_secret}".encode("ascii")
        ).decode("ascii")

        def exchange_account(account):
            nonce, state, verifier = (secrets.token_urlsafe(32) for _ in range(3))
            digest = hashlib.sha256(verifier.encode("ascii")).digest()
            challenge = base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")
            query = urlencode({
                "client_id": fixture["client_id"], "redirect_uri": CALLBACK, "response_type": "code",
                "scope": "openid", "state": state, "nonce": nonce,
                "code_challenge": challenge, "code_challenge_method": "S256",
            })
            authorize_path = urlsplit(metadata["authorization_endpoint"]).path
            headers, html = request(port, trust, "GET", f"{authorize_path}?{query}", 200)
            assert headers["Cache-Control"] == "no-store"
            form = LoginForm()
            form.feed(html.decode("utf-8"))
            assert form.flow
            headers, _ = request(port, trust, "POST", authorize_path, 303, fields={
                "flow": form.flow, "username": account["username"], "password": account["password"],
            })
            callback = headers["Location"]
            assert callback.startswith(CALLBACK + "?")
            params = parse_qs(urlsplit(callback).query)
            assert params["state"] == [state] and params["iss"] == [fixture["issuer"]]
            token_fields = {"grant_type": "authorization_code", "redirect_uri": CALLBACK,
                            "code_verifier": verifier, "code": params["code"][0]}
            token_path = urlsplit(metadata["token_endpoint"]).path
            _, body = request(port, trust, "POST", token_path, 200, fields=token_fields, authorization=authorization)
            claims = jwt.decode(json.loads(body)["id_token"], key.key, algorithms=["RS256"],
                                audience=fixture["client_id"], issuer=fixture["issuer"])
            assert claims["nonce"] == nonce and claims["sub"] == account["subject"]
            _, repeat = request(port, trust, "POST", token_path, 400, fields=token_fields, authorization=authorization)
            assert json.loads(repeat)["error"] == "invalid_grant"
            return claims["sub"]

        subjects = {exchange_account(account) for account in fixture["accounts"].values()}
        assert len(subjects) == 3
        if adpath:
            config = Path(fixture["adpath_config"])
            cli = (adpath, "--json", "access", "oidc-check", "--public-origin", CALLBACK.split("/auth/")[0])
            configured = subprocess.run((*cli, "--config", config), check=True, capture_output=True, text=True, timeout=15)
            discovery = json.loads(configured.stdout)
            assert discovery["issuer"] == fixture["issuer"] and discovery["redirect_uri"] == CALLBACK
            assert discovery["public_keys"] == 1
            assert client_secret not in configured.stdout + configured.stderr

            untrusted = config.with_name("without-ca.json")
            parameters = json.loads(config.read_text())
            parameters.pop("ca_file")
            untrusted.write_text(json.dumps(parameters))
            rejected = subprocess.run((*cli, "--config", untrusted), capture_output=True, text=True, timeout=15)
            assert rejected.returncode != 0 and client_secret not in rejected.stdout + rejected.stderr
            print("ADPath discovered the provider with the configured CA and rejected the untrusted CA.")

    print("HTTPS trust, discovery, JWKS, PKCE, three distinct subjects and one-time code exchange passed.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--adpath", type=Path, help="optional candidate with access oidc-check")
    binary = parser.parse_args().adpath
    with tempfile.TemporaryDirectory(prefix="adpath-oidc-provider-") as directory:
        verify(Path(directory) / "provider", binary.resolve(strict=True) if binary else None)
