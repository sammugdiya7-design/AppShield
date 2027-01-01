# AppShield Production Authorization Backend

`appshield.auth_server_app` provides the deployable HTTP/TLS authorization service backed by `SQLiteAuthStore` and `ServerAuthorizationService`.

## Modes

- `development`: Permits HTTP on localhost (`127.0.0.1`) and `:memory:` SQLite for local testing.
- `production`: Fails closed unless all of the following are configured:
  - Persistent `APPSHIELD_AUTH_DB_PATH` (not `:memory:`)
  - `APPSHIELD_AUTH_PRIVATE_KEY_PATH` and `APPSHIELD_AUTH_PUBLIC_KEY_PATH`
  - `APPSHIELD_AUTH_ADMIN_TOKEN` (>= 24 characters)
  - TLS (`APPSHIELD_AUTH_TLS_CERT_PATH` + `APPSHIELD_AUTH_TLS_KEY_PATH`) or `APPSHIELD_AUTH_BEHIND_TLS_PROXY=true`

## Endpoints

- `GET /v1/health` — Liveness probe
- `GET /v1/ready` — Readiness probe with SQLite schema version and server key ID
- `POST /v1/challenge` — Issue single-use nonce
- `POST /v1/authorize` — Verify nonce, entitlement, package, cert, and optional Play Integrity verdict
- `POST /v1/attest-key` — Verify Android Key Attestation X.509 certificate chain and challenge binding
- `GET /v1/entitlements` — List entitlement summaries (Bearer admin token required)
- `POST /v1/entitlements/register|revoke|renew` — Manage entitlements (Bearer admin token required)

## Containerized Local Execution

```bash
docker compose -f deploy/docker-compose.yml up --build
```

Local container or process execution validates deployment behavior and persistence; it does not constitute hosted production infrastructure.
