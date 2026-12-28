# Enterprise access contract

Account mode authenticates users and authorizes operations against their project role. Standalone mode uses a local operator credential.

## Authentication

- `adpath access init <username>` creates the initial administrator using an interactive password prompt. A database constraint or transaction lock must ensure exactly one caller can initialize accounts. Prompt input, password hashes and session secrets stay outside logs and audit records. Store password hashes using maintained Argon2id support. [OWASP password storage](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
- `POST /api/v1/auth/login` returns an opaque bearer, credential ID and expiry. `GET /api/v1/auth/me` identifies the current principal and token scope. The authorized project list provides project visibility. `DELETE /api/v1/auth/session` revokes the calling session. Use secure OS randomness, persist only token digests, return credentials once, and enforce expiration and revocation in server checks.
- Bound credential-verification work before hashing. Invalid logins have a uniform response regardless of account existence. HTTP 429 indicates a login throttle. Use the trusted connection address for limiting unless a configured proxy is trusted to supply it. Process token and account changes before authorizing subsequent requests. [OWASP session management](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)
- Scoped API tokens inherit only the intersection of their declared operations and the owner's effective permissions. [Optional OpenID Connect](OIDC.md) defines issuer and subject binding, browser callback behavior and creation of the same local session credential.

## Project operations

| Operation | Administrator | Analyst | Reviewer | Viewer |
| --- | --- | --- | --- | --- |
| Create, archive and administer projects and memberships | Yes | | | |
| Read scoped entities, relationships, findings and reports | Yes | Assigned project | Assigned project | Assigned project |
| Read graph, comparison and what-if results using read-compute requests | Yes | Assigned project | Assigned project | Assigned project |
| Import a snapshot or create an analysis run | Yes | Assigned project | | |
| Append a scoped finding review event | Yes | Assigned project | Assigned project | |

The request boundary resolves the principal and project permission before buffering an upload, allocating work or querying a protected object. It checks project paths and nested objects together. The project list returns only accessible projects. For authenticated callers, use 404 for an inaccessible project and 403 for a forbidden operation on a visible project. Missing or invalid credentials use 401. Treat unidentified actions as denied. [OWASP authorization](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html)

A durable analysis job records its requester and project. Verify the requester's authority before claiming queued work. Authorize status and result requests independently with the caller's current permissions. A mutation of project membership or administrative state records its audit event transactionally. Audit records contain the actor, action, affected scope, result and timestamp. Keep credentials and assessment contents out of the audit event.

## Deployment and verification

External deployment requires an explicit HTTPS boundary and configured origin. Trust proxy-origin metadata only from a configured proxy on a private connection. Keep the standalone loopback entry point separate from enterprise account access. Browser session storage and any later cookie or OIDC flow require their own contract and same-origin checks.

Verify simultaneous setup, uniform failed login behavior, expiration, revocation, account disablement, role permissions and token scoping with distinct principals and two synthetic projects using colliding object IDs. Check unauthorized import rejection before reading a body. For durable jobs, independently verify permission changes, cancellation, restart and result isolation. Preserve the standalone CLI and local operator session behavior.
