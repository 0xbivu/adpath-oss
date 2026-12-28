# Local OIDC verification

The QA provider runs on loopback over HTTPS. It generates a temporary CA, TLS certificate, signing key, client secret and three synthetic accounts. The private workspace and its files stay under the test operator's account. Keep the workspace outside the checkout and remove it after the provider stops.

## Provider self-check

Use Python with PyJWT and cryptography, plus OpenSSL.

```sh
PYTHONDONTWRITEBYTECODE=1 python3 scripts/verify-oidc-fixture.py
PYTHONDONTWRITEBYTECODE=1 python3 scripts/verify-oidc-fixture.py --adpath /path/to/adpath
```

The first command tests HTTPS trust, discovery, the public signing key, S256 PKCE and a one-time code exchange for three distinct subjects. The second also checks ADPath's provider command when the binary supports `access oidc-check`. It supplies the fixture CA explicitly and verifies rejection without that trust anchor.

## Application sign-in regression

Start the provider in a disposable directory. Use the same public port as the test deployment.

```sh
qa_dir=$(mktemp -d)
python3 scripts/oidc_fixture.py --workspace "$qa_dir/provider" \
  --redirect-uri https://127.0.0.1:8443/auth/oidc/callback
```

The provider issuer uses `localhost` and the application origin uses `127.0.0.1`. This exercises the cross-site top-level callback in Chromium. The workspace contains the ADPath configuration in `adpath-oidc.json`, the TLS files for the local HTTPS proxy and the fixture credentials in the owner-only `provider.json`. Use `ca.pem` as the fixture trust anchor.

On a candidate with the OIDC start, callback and session API, initialize local account mode and enable the generated provider config. Create local accounts named `qa-analyst` and `qa-viewer` and give each access to a different synthetic project. Link the exact provider issuer and the corresponding subjects `Subject-qa-analyst` and `Subject-qa-viewer` with `adpath access oidc-link`. Leave `qa-unlinked` without a local binding. Run the browser harness from the checkout containing the installed frontend test dependencies.

```sh
node scripts/verify-oidc-browser.mjs https://127.0.0.1:8443 \
  "$qa_dir/provider/provider.json" analyst-fixture viewer-fixture
```

The harness uses Chromium and NSS `certutil` with a temporary trust database. Set `ADPATH_CHROMIUM` or `ADPATH_TEST_CERTUTIL` to use different installed executable paths. It drives the real application HTTP endpoints and handles ticket exchange directly in Chromium. The cases cover the flow and ticket cookie attributes, a one-time exchange, project isolation, local revocation and the unlinked account. Use a build with the embedded frontend to test the sign-in controls. See the [OIDC contract](../contracts/OIDC.md) for additional negative cases.
