# Production Authorization, Key Lifecycle & Play Integrity Guide (v0.3.0)

This guide covers deploying AppShield's server-side authorization architecture, Google Play Integrity verification, key lifecycle management, and migrating from `v0.2.1`.

## 1. Client vs. Server Responsibilities

| Responsibility | Client (Protected APK/AAB) | Trusted Authorization Server |
|---|---|---|
| Challenge nonce | Requests fresh nonce from `POST /v1/challenge` | Generates single-use nonce with short TTL (`60s` default); rejects replay |
| Entitlement & revocation | Never authoritative; presents `license_id`, `package_name`, `signing_cert_sha256` | Enforces `EntitlementRecord` expiry, revocation, package, and signing certificate |
| Play Integrity | Obtains opaque integrity token from Play Integrity SDK | Decodes via Google `decodeIntegrityToken` (`appshield/play_integrity.py`) and enforces `PlayIntegrityPolicy` |
| Decision signing | Verifies ECDSA P-256 server response signature against pinned server public key | Signs decision with server-only private key (never shipped in APK) |

`appshield/server_auth.py` (`ReferenceAuthorizationServer`) is a locally testable HTTP reference implementation for loopback testing (`127.0.0.1`). For production:
1. Terminate **TLS 1.3** at a reverse proxy or ingress gateway.
2. Store the server ECDSA P-256 signing key in **KMS/HSM** (not plaintext files on app hosts).
3. Back `EntitlementRecord` and `ChallengeRecord` with persistent, atomic storage (e.g., PostgreSQL + Redis).
4. Monitor `GET /v1/health` (liveness) and `GET /v1/ready` (`200` when signing key and required Play Integrity verifier are configured; `503` otherwise).

## 2. Service Outage Policy

`AuthorizationPolicy` (`appshield/server_auth.py`) defines explicit outage behavior via `evaluate_outage_fallback`:
- `outage_behavior: "fail_closed"` (default): denies protected features when the server is unreachable (`SERVER_UNAVAILABLE_FAIL_CLOSED`).
- `outage_behavior: "grace_window"` with `allow_offline_grace_seconds > 0`: allows access only within the bounded window after the last server-signed decision (`OFFLINE_GRACE_WINDOW_ACTIVE`), then fails closed (`OFFLINE_GRACE_WINDOW_EXPIRED`).

## 3. Google Play Integrity Setup (`appshield/play_integrity.py`)

`GooglePlayIntegrityClient` implements the official `https://playintegrity.googleapis.com/v1/{packageName}:decodeIntegrityToken` interface:
1. Link your Android app to a Google Cloud project in Google Play Console and enable the **Play Integrity API**.
2. Create a service account with Play Integrity access and supply an OAuth2 bearer token via `access_token_provider` (never commit service-account JSON keys to Git).
3. Configure `PlayIntegrityPolicy`:
   - `allowed_app_recognition_verdicts`: default `("PLAY_RECOGNIZED",)`
   - `allowed_device_recognition_verdicts`: default `("MEETS_DEVICE_INTEGRITY", "MEETS_STRONG_INTEGRITY")`
   - `max_token_age_seconds`: default `300`
   - `fail_closed_on_unavailable`: `True`
4. **Validation boundary**: Unit and integration tests evaluate official `tokenPayloadExternal` structures with `is_live_google_verified=False`. Live Google Play Integrity validation (`is_live_google_verified=True`) requires an eligible Play Console app and authorized Google Cloud credentials.

## 4. Key Lifecycle Management (`appshield/key_lifecycle.py`)

Separate keys by role (`license_signing`, `evidence_signing`, `apk_upload_signing`, `server_auth_signing`):
```bash
appshield license keygen --private-out keys/lic_priv.pem --public-out keys/lic_pub.pem
appshield keys register --registry keys/registry.json --public-key keys/lic_pub.pem --role license_signing --owner release-eng
appshield keys rotate --registry keys/registry.json --old-key-id <id> --new-private-out keys/lic2_priv.pem --new-public-out keys/lic2_pub.pem
appshield keys revoke --registry keys/registry.json --key-id <id> --reason scheduled_retirement
appshield keys list --registry keys/registry.json
appshield keys assess-hardware
```
- Registry files store **public metadata only** (never private keys).
- `appshield license inspect --license <file> --public-key <pub> --registry keys/registry.json` reports remaining validity, `near_expiry`, and rejects licenses signed by revoked keys.
- **Hardware-backed keys**: `appshield keys assess-hardware` reports honestly that host-side KMS/HSM and on-device Android TEE/StrongBox hardware keystores are not implemented in local-only AppShield.

## 5. Migrating from v0.2.1

All `v0.2.1` `appshield.yaml` configs, CLI flags (`protect`, `verify`, `doctor`, `license`, `evidence`), and `.evidence.json` bundles remain backward-compatible in `v0.3.0`.

## 6. Owner-Controlled Hosting Deployment Checklist

1. **Container image**: Build from [deploy/Dockerfile](../deploy/Dockerfile) (`docker build -f deploy/Dockerfile -t appshield-auth:latest .`) with non-root runtime user and read-only root filesystem where supported.
2. **Mandatory production environment variables** (`AuthServerConfig.validate()` fails closed if missing):
   - `APPSHIELD_AUTH_MODE=production`
   - `APPSHIELD_AUTH_DB_PATH=/var/lib/appshield/auth.db` (persistent volume; `:memory:` is rejected)
   - `APPSHIELD_AUTH_ADMIN_TOKEN=<random >=24-char secret>` (never committed)
   - `APPSHIELD_AUTH_PRIVATE_KEY_PATH` & `APPSHIELD_AUTH_PUBLIC_KEY_PATH` (ECDSA P-256 server signing keypair; back with KMS/HSM in production)
   - `APPSHIELD_AUTH_TLS_CERT_PATH` & `APPSHIELD_AUTH_TLS_KEY_PATH` (or `APPSHIELD_AUTH_BEHIND_TLS_PROXY=true` behind a TLS 1.3 ingress)
3. **Optional Play Integrity & Key Attestation**:
   - `APPSHIELD_PLAY_INTEGRITY_SA_PATH` & `APPSHIELD_REQUIRE_PLAY_INTEGRITY=true`
   - `APPSHIELD_ATTESTATION_ROOT_PEM_PATH` & `APPSHIELD_ATTESTATION_IS_GOOGLE_ROOT=true`
4. **Probes & Operations**:
   - Liveness: `GET /v1/health` (`200 {"status": "ok"}`)
   - Readiness: `GET /v1/ready` (`200 {"ready": true, "db_schema_version": ...}`)
   - Backup/restore: use SQLite online backup (`sqlite3.Connection.backup`) to a separate encrypted volume and verify restoration into a fresh container instance.
   - Logging: structured JSON logs redact `nonce_prefix` and `license_prefix`; verify no private keys or bearer tokens are logged.
