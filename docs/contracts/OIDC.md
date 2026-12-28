# Optional OpenID Connect account sign-in

OIDC is disabled by default and requires initialized account mode, an explicit HTTPS public origin and one administratively configured OIDC issuer. The existing password bootstrap, local account recovery, password sign-in and scoped API tokens remain available. Standalone operation requires no identity provider.

## Configuration and identity binding

- Configure one exact HTTPS issuer, client ID, provider client authentication and its secret if applicable. Read secrets from protected configuration and keep them out of command output and logs. Derive the registered redirect URI exclusively from the configured public origin plus `/auth/oidc/callback`.
- Use a maintained OIDC client. Load metadata from the configured issuer and require the discovered issuer to match it exactly. Use verified TLS and bounded timeouts, response sizes and outbound concurrency for discovery, token and key requests. Restrict those requests and redirects to approved provider endpoints from trusted configuration and discovery. [OpenID Connect Discovery](https://openid.net/specs/openid-connect-discovery-1_0.html)
- Bind the exact, case-sensitive pair `(iss, sub)` from a validated ID token to one existing local account. Use a unique database constraint on the pair and allow one subject binding per local account for the configured issuer. A subject is an opaque identifier. Preserve its original bytes and case. Email, username, UPN, display name and provider group claims grant no local privileges. [OpenID Connect Core, claim stability](https://openid.net/specs/openid-connect-core-1_0.html#ClaimStability)
- Create and remove bindings only through an explicitly authorized local administration operation. A missing binding or disabled account prevents sign-in. Record binding changes in the local audit trail with the affected local account. Revoking or changing a binding must revoke that account's existing OIDC sessions. The implementation can reuse the existing account revision invalidation if it also revokes that account's other credentials and documents the effect. Role, scope and project decisions continue to use the local authorization model.

## Browser endpoints

| Method and path | Contract |
| --- | --- |
| GET `/api/v1/auth/oidc/config` | Returns `{enabled: boolean}` in account mode before authentication. |
| POST `/api/v1/auth/oidc/start` | Same-origin JSON `{}` starts a login and returns `{authorization_url}`. The browser navigates to that URL. |
| GET `/auth/oidc/callback` | Top-level authorization-code response from the provider. Redirects with HTTP 303 to fixed same-origin `/?oidc=complete` or `/?oidc=failed`. |
| POST `/api/v1/auth/oidc/session` | Same-origin JSON `{}` consumes the one-time callback ticket cookie, returning HTTP 201 with the existing `{id, token, expires_at}` account session response. Absent, invalid or expired ticket returns a generic HTTP 401. |

The two POST routes require the configured Host, exact Origin and JSON media type. Keep CORS closed and apply existing cross-site request rejection and throttling. Expose only the configured HTTPS Host on the callback, and constrain its origin-guard exception to that exact GET route. Cross-site top-level navigation to the callback is required for the provider redirect. Other application APIs keep their existing origin checks. The disabled feature can expose `enabled: false` while the start, callback and exchange routes remain unavailable.

## Login transaction

1. Start Authorization Code flow with `scope=openid`, a fresh high-entropy state and nonce, and PKCE using `S256`. Bind the state and verifier to the expected issuer, registered redirect URI and an independent browser flow cookie. Set `__Host-adpath-oidc-flow` with `Secure; HttpOnly; SameSite=Lax; Path=/` and a lifetime of five minutes. Keep flow data server-side. Bound pending attempts and expire abandoned records. [OpenID Connect Core, Authorization Code Flow](https://openid.net/specs/openid-connect-core-1_0.html#CodeFlowAuth) · [OAuth 2.0 Security Best Current Practice](https://www.rfc-editor.org/rfc/rfc9700.html)
2. The callback requires the matching flow cookie and state, an unexpired unused flow, and a single code or provider error. If the provider includes an authorization-response issuer, require the configured value. Consume a matching flow atomically before redeeming the code. The back-channel exchange uses the stored verifier and exact redirect URI. An invalid or abandoned flow goes to the fixed failure URL. Successful exchanges must verify the ID token signature with the configured issuer's keys and permitted algorithms, including issuer, audience, authorized party where applicable, timestamps and nonce. [OpenID Connect ID token validation](https://openid.net/specs/openid-connect-core-1_0.html#IDTokenValidation) · [OAuth issuer identification](https://www.rfc-editor.org/rfc/rfc9207.html)
3. After validating the account binding, issue a fresh one-time opaque ticket with a lifetime of 60 seconds and place it in `__Host-adpath-oidc-ticket` with `Secure; HttpOnly; SameSite=Strict; Path=/`. Clear the completed flow cookie and redirect to `/?oidc=complete`. Session exchange consumes the ticket atomically, rechecks the current binding and active local account, clears the ticket cookie and issues the same revocable opaque bearer used by password sessions. The browser removes the nonsecret result marker from its URL and keeps the bearer in memory.

Use only the fixed result markers in ADPath return URLs. Keep the provider's ID, access and refresh tokens server-side and discard the provider response after verification. Issue only a local account credential with the existing session expiry and revocation policy. Sign-out revokes that local credential. The provider retains its own session.

Set `Cache-Control: no-store` and `Referrer-Policy: no-referrer` on these routes. The callback query contains authorization data. Configure the proxy and application to omit callback query strings, authorization headers, cookies, codes, state, nonce, verifier, client secrets and tokens from logs and telemetry. Emit a generic browser failure and bounded, redacted audit events.

## Acceptance

Use a disposable provider and distinct pre-created local accounts. Verify a complete browser sign-in, local role and project isolation, session persistence within the existing credential policy, and local sign-out. Verify expired and replayed flows and tickets, missing browser cookies, issuer, audience and nonce mismatches, absent and disabled bindings, concurrent exchanges, binding removal, origin enforcement and absence of credentials in logs. Retest password, scoped-token and standalone workflows with OIDC disabled. The server implementation and acceptance results are pending.
