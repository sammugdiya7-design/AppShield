"""
AppShield Workstream A — Deployable Production Authorization Backend.

Provides an environment-configured, TLS-capable, persistent SQLite-backed
authorization service with:
- Explicit `development` and `production` modes (fail-closed in production
  without persistent DB, server ECDSA keys, admin bearer token, and TLS or
  explicit TLS-terminating reverse-proxy configuration).
- Privacy-conscious structured JSON audit logging (redacting secrets/nonces).
- Entitlement management endpoints (`/v1/entitlements`, `/register`, `/revoke`, `/renew`).
- Android Hardware Key Attestation endpoint (`/v1/attest-key`).
- Online SQLite backup support and graceful SIGINT/SIGTERM shutdown.

Note: Local execution of this service validates deployment mechanics and
protocol correctness; it is NOT hosted production infrastructure.
"""

from __future__ import annotations

import base64
import hmac
import json
import logging
import os
import signal
import ssl
import sys
import threading
import time
from collections import defaultdict, deque
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from appshield.auth_store import SQLiteAuthStore
from appshield.key_attestation import verify_android_key_attestation
from appshield.licensing import LicensingError, strict_json_loads
from appshield.play_integrity import (
    GooglePlayIntegrityClient,
    PlayIntegrityPolicy,
    ServiceAccountTokenProvider,
)
from appshield.server_auth import (
    AuthorizationPolicy,
    EntitlementRecord,
    ServerAuthorizationService,
    _redact_prefix,
)


class AuthServerConfigError(ValueError):
    """Raised when authorization server configuration violates safety invariants."""


@dataclass(frozen=True)
class AuthServerConfig:
    """Environment-driven configuration for the AppShield authorization backend."""

    mode: str
    host: str
    port: int
    db_path: Path
    private_key_path: Path
    public_key_path: Path
    admin_token: str | None = None
    tls_cert_path: Path | None = None
    tls_key_path: Path | None = None
    behind_tls_proxy: bool = False
    rate_limit_per_minute: int = 120
    max_request_bytes: int = 65536
    outage_behavior: str = "fail_closed"
    allow_offline_grace_seconds: int = 0
    play_integrity_sa_path: Path | None = None
    require_play_integrity: bool = False
    attestation_root_pem_path: Path | None = None
    attestation_is_google_root: bool = False

    def validate(self) -> None:
        if self.mode not in ("development", "production"):
            raise AuthServerConfigError(
                f"APPSHIELD_AUTH_MODE must be 'development' or 'production', got {self.mode!r}."
            )
        if not (0 <= self.port <= 65535):
            raise AuthServerConfigError(f"Invalid port: {self.port}")
        if not self.private_key_path.is_file():
            raise AuthServerConfigError(
                f"Server private key not found: '{self.private_key_path}'"
            )
        if not self.public_key_path.is_file():
            raise AuthServerConfigError(
                f"Server public key not found: '{self.public_key_path}'"
            )
        if self.mode == "production":
            if str(self.db_path) == ":memory:":
                raise AuthServerConfigError(
                    "Production mode requires a persistent APPSHIELD_AUTH_DB_PATH (cannot use ':memory:')."
                )
            if not self.admin_token or len(self.admin_token.strip()) < 24:
                raise AuthServerConfigError(
                    "Production mode requires APPSHIELD_AUTH_ADMIN_TOKEN (>= 24 characters)."
                )
            has_tls = self.tls_cert_path is not None and self.tls_key_path is not None
            if not has_tls and not self.behind_tls_proxy:
                raise AuthServerConfigError(
                    "Production mode requires TLS (APPSHIELD_AUTH_TLS_CERT_PATH + APPSHIELD_AUTH_TLS_KEY_PATH) "
                    "or explicit APPSHIELD_AUTH_BEHIND_TLS_PROXY=true."
                )
            if (
                self.tls_cert_path is not None
                and self.tls_key_path is not None
                and (
                    not self.tls_cert_path.is_file() or not self.tls_key_path.is_file()
                )
            ):
                raise AuthServerConfigError(
                    "Configured TLS cert/key file does not exist."
                )

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> AuthServerConfig:
        e = env if env is not None else os.environ
        mode = (e.get("APPSHIELD_AUTH_MODE") or "development").strip().lower()
        host = (e.get("APPSHIELD_AUTH_HOST") or "127.0.0.1").strip()
        port = int(e.get("APPSHIELD_AUTH_PORT") or "8443")
        db_raw = (
            e.get("APPSHIELD_AUTH_DB_PATH") or "/var/lib/appshield/auth.db"
        ).strip()
        priv_raw = (e.get("APPSHIELD_AUTH_PRIVATE_KEY_PATH") or "").strip()
        pub_raw = (e.get("APPSHIELD_AUTH_PUBLIC_KEY_PATH") or "").strip()
        if not priv_raw or not pub_raw:
            raise AuthServerConfigError(
                "APPSHIELD_AUTH_PRIVATE_KEY_PATH and APPSHIELD_AUTH_PUBLIC_KEY_PATH are required."
            )
        tls_cert = (e.get("APPSHIELD_AUTH_TLS_CERT_PATH") or "").strip() or None
        tls_key = (e.get("APPSHIELD_AUTH_TLS_KEY_PATH") or "").strip() or None
        behind_proxy = (
            e.get("APPSHIELD_AUTH_BEHIND_TLS_PROXY") or "false"
        ).strip().lower() == "true"
        pi_sa = (e.get("APPSHIELD_PLAY_INTEGRITY_SA_PATH") or "").strip() or None
        req_pi = (
            e.get("APPSHIELD_REQUIRE_PLAY_INTEGRITY") or "false"
        ).strip().lower() == "true"
        att_root = (e.get("APPSHIELD_ATTESTATION_ROOT_PEM") or "").strip() or None
        att_google = (
            e.get("APPSHIELD_ATTESTATION_IS_GOOGLE_ROOT") or "false"
        ).strip().lower() == "true"

        cfg = cls(
            mode=mode,
            host=host,
            port=port,
            db_path=Path(db_raw) if db_raw != ":memory:" else Path(":memory:"),
            private_key_path=Path(priv_raw),
            public_key_path=Path(pub_raw),
            admin_token=(e.get("APPSHIELD_AUTH_ADMIN_TOKEN") or "").strip() or None,
            tls_cert_path=Path(tls_cert) if tls_cert else None,
            tls_key_path=Path(tls_key) if tls_key else None,
            behind_tls_proxy=behind_proxy,
            rate_limit_per_minute=int(e.get("APPSHIELD_AUTH_RATE_LIMIT") or "120"),
            max_request_bytes=int(e.get("APPSHIELD_AUTH_MAX_BODY_BYTES") or "65536"),
            outage_behavior=(
                e.get("APPSHIELD_AUTH_OUTAGE_BEHAVIOR") or "fail_closed"
            ).strip(),
            allow_offline_grace_seconds=int(
                e.get("APPSHIELD_AUTH_OFFLINE_GRACE_SECONDS") or "0"
            ),
            play_integrity_sa_path=Path(pi_sa) if pi_sa else None,
            require_play_integrity=req_pi,
            attestation_root_pem_path=Path(att_root) if att_root else None,
            attestation_is_google_root=att_google,
        )
        cfg.validate()
        return cfg


def _structured_log(logger: logging.Logger, event: str, **fields: Any) -> None:
    payload = {
        "ts_utc": datetime.now(timezone.utc).isoformat(),
        "event": event,
        **fields,
    }
    logger.info(json.dumps(payload, sort_keys=True))


class ProductionAuthBackend:
    """
    Production-oriented HTTP/TLS wrapper around `ServerAuthorizationService`
    and `SQLiteAuthStore`.
    """

    def __init__(
        self,
        config: AuthServerConfig,
        *,
        logger: logging.Logger | None = None,
    ) -> None:
        config.validate()
        self.config = config
        self.logger = logger or logging.getLogger("appshield.auth_server")
        self.store = SQLiteAuthStore(
            ":memory:" if str(config.db_path) == ":memory:" else config.db_path
        )
        pi_verifier = None
        if config.play_integrity_sa_path is not None:
            provider = ServiceAccountTokenProvider.from_json_file(
                config.play_integrity_sa_path
            )
            pi_verifier = GooglePlayIntegrityClient(access_token_provider=provider)

        self.service = ServerAuthorizationService(
            server_private_key_b64=config.private_key_path.read_text(encoding="utf-8"),
            server_public_key_b64=config.public_key_path.read_text(encoding="utf-8"),
            policy=AuthorizationPolicy(
                outage_behavior=config.outage_behavior,
                allow_offline_grace_seconds=config.allow_offline_grace_seconds,
                max_request_bytes=config.max_request_bytes,
                rate_limit_per_minute=config.rate_limit_per_minute,
                require_tls_in_production=(config.mode == "production"),
            ),
            play_integrity_verifier=pi_verifier,
            play_integrity_policy=PlayIntegrityPolicy(),
            require_play_integrity=config.require_play_integrity,
            store=self.store,
        )
        self._attestation_root_pem: str | None = (
            config.attestation_root_pem_path.read_text(encoding="utf-8")
            if config.attestation_root_pem_path
            and config.attestation_root_pem_path.is_file()
            else None
        )
        self._httpd: ThreadingHTTPServer | None = None
        self._tls_enabled = False
        self._rate_lock = threading.Lock()
        self._rate_buckets: dict[str, deque[float]] = defaultdict(deque)

    def check_rate_limit(self, client_ip: str) -> bool:
        now = time.monotonic()
        limit = self.config.rate_limit_per_minute
        with self._rate_lock:
            q = self._rate_buckets[client_ip]
            while q and (now - q[0]) > 60.0:
                q.popleft()
            if len(q) >= limit:
                return False
            q.append(now)
            return True

    def _is_admin_authorized(self, auth_header: str | None) -> bool:
        if not self.config.admin_token or not auth_header:
            return False
        if not auth_header.startswith("Bearer "):
            return False
        supplied = auth_header[7:].strip()
        return hmac.compare_digest(supplied, self.config.admin_token)

    def start(self) -> tuple[str, int]:
        backend = self

        class _Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:
                return

            def _send(self, code: int, body: dict[str, Any]) -> None:
                raw = json.dumps(body, sort_keys=True).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(raw)

            def _read_json(self) -> tuple[int | None, dict[str, Any]]:
                cl_raw = self.headers.get("Content-Length") or "0"
                try:
                    cl = int(cl_raw)
                except ValueError:
                    return 400, {"error": "INVALID_CONTENT_LENGTH"}
                if cl < 0 or cl > backend.service.policy.max_request_bytes:
                    return 413, {"error": "PAYLOAD_TOO_LARGE"}
                raw_bytes = self.rfile.read(cl) if cl > 0 else b"{}"
                try:
                    return None, strict_json_loads(raw_bytes.decode("utf-8"))
                except (UnicodeDecodeError, LicensingError, ValueError):
                    return 400, {"error": "INVALID_JSON"}

            def do_GET(self) -> None:
                client_ip = self.client_address[0] if self.client_address else "unknown"
                if not backend.check_rate_limit(client_ip):
                    self._send(429, {"error": "RATE_LIMIT_EXCEEDED"})
                    return
                if self.path == "/v1/health":
                    self._send(
                        200,
                        {
                            "status": "ok",
                            "mode": backend.config.mode,
                            "tls_enabled": backend._tls_enabled,
                            "schema_version": "1.0",
                        },
                    )
                    return
                if self.path == "/v1/ready":
                    self._send(
                        200,
                        {
                            "ready": True,
                            "mode": backend.config.mode,
                            "db_schema_version": backend.store.schema_version(),
                            "key_id": backend.service._key_id,
                        },
                    )
                    return
                if self.path == "/v1/entitlements":
                    if not backend._is_admin_authorized(
                        self.headers.get("Authorization")
                    ):
                        self._send(401, {"error": "UNAUTHORIZED"})
                        return
                    # Return non-secret summary
                    cur = backend.store._conn.execute(
                        "SELECT entitlement_id, package_name, expires_at_utc, revoked FROM entitlements"
                    )
                    rows = [
                        {
                            "license_id_prefix": _redact_prefix(r["entitlement_id"]),
                            "package_name": r["package_name"],
                            "expires_at_utc": r["expires_at_utc"],
                            "revoked": bool(r["revoked"]),
                        }
                        for r in cur.fetchall()
                    ]
                    self._send(200, {"entitlements": rows})
                    return
                self._send(404, {"error": "NOT_FOUND"})

            def do_POST(self) -> None:
                client_ip = self.client_address[0] if self.client_address else "unknown"
                if not backend.check_rate_limit(client_ip):
                    self._send(429, {"error": "RATE_LIMIT_EXCEEDED"})
                    return
                err_code, body = self._read_json()
                if err_code is not None:
                    self._send(err_code, body)
                    return

                if self.path == "/v1/challenge":
                    ch = backend.service.issue_challenge()
                    _structured_log(
                        backend.logger,
                        "challenge_issued",
                        package_name=str(body.get("package_name") or ""),
                        nonce_prefix=_redact_prefix(str(ch.get("nonce") or "")),
                    )
                    self._send(200, ch)
                    return

                if self.path == "/v1/authorize":
                    status_code, res = backend.service.authorize(body)
                    _structured_log(
                        backend.logger,
                        "authorize_decision",
                        license_prefix=_redact_prefix(
                            str(body.get("license_id") or "")
                        ),
                        package_name=str(body.get("package_name") or ""),
                        decision=res.get("payload", {}).get("decision"),
                        reason_code=res.get("payload", {}).get("reason_code"),
                    )
                    self._send(status_code, res)
                    return

                if self.path == "/v1/attest-key":
                    if backend._attestation_root_pem is None:
                        self._send(
                            503,
                            {
                                "verified": False,
                                "reason_code": "ATTESTATION_ROOT_NOT_CONFIGURED",
                            },
                        )
                        return
                    chain = body.get("cert_chain_pem") or []
                    challenge_b64 = str(body.get("challenge_b64") or "")
                    try:
                        challenge_bytes = base64.b64decode(challenge_b64)
                    except (ValueError, TypeError):
                        self._send(400, {"error": "INVALID_CHALLENGE_B64"})
                        return
                    att_res = verify_android_key_attestation(
                        cert_chain_pem=[str(c) for c in chain],
                        trusted_root_pem=backend._attestation_root_pem,
                        expected_challenge=challenge_bytes,
                        require_hardware_backed=bool(
                            body.get("require_hardware_backed", True)
                        ),
                        is_google_hardware_root=backend.config.attestation_is_google_root,
                    )
                    self._send(
                        200 if att_res.verified else 403,
                        {
                            "verified": att_res.verified,
                            "trust_mode": att_res.trust_mode,
                            "is_google_root_verified": att_res.is_google_root_verified,
                            "reason_code": att_res.reason_code,
                            "attestation_security_level": att_res.attestation_security_level,
                            "keymaster_security_level": att_res.keymaster_security_level,
                            "challenge_matched": att_res.challenge_matched,
                            "leaf_cert_sha256": att_res.leaf_cert_sha256,
                        },
                    )
                    return

                if self.path.startswith("/v1/entitlements/"):
                    if not backend._is_admin_authorized(
                        self.headers.get("Authorization")
                    ):
                        self._send(401, {"error": "UNAUTHORIZED"})
                        return
                    if self.path == "/v1/entitlements/register":
                        try:
                            exp = datetime.fromisoformat(
                                str(body["expires_at_utc"]).replace("Z", "+00:00")
                            ).astimezone(timezone.utc)
                            rec = EntitlementRecord(
                                license_id=str(body["license_id"]),
                                package_name=str(body["package_name"]),
                                expected_cert_sha256=str(body["expected_cert_sha256"]),
                                expires_at_utc=exp,
                                features=tuple(
                                    str(x) for x in (body.get("features") or ())
                                ),
                            )
                            backend.service.register_entitlement(rec)
                        except (KeyError, TypeError, ValueError) as exc:
                            self._send(400, {"error": str(exc)})
                            return
                        self._send(200, {"status": "registered"})
                        return
                    if self.path == "/v1/entitlements/revoke":
                        ok = backend.service.revoke_license(
                            str(body.get("license_id") or "")
                        )
                        self._send(200 if ok else 404, {"revoked": ok})
                        return
                    if self.path == "/v1/entitlements/renew":
                        try:
                            new_exp = datetime.fromisoformat(
                                str(body["new_expires_at_utc"]).replace("Z", "+00:00")
                            ).astimezone(timezone.utc)
                        except (KeyError, TypeError, ValueError) as exc:
                            self._send(400, {"error": str(exc)})
                            return
                        ok = backend.service.renew_entitlement(
                            str(body.get("license_id") or ""),
                            new_expires_at_utc=new_exp,
                        )
                        self._send(200 if ok else 404, {"renewed": ok})
                        return

                self._send(404, {"error": "NOT_FOUND"})

        self._httpd = ThreadingHTTPServer(
            (self.config.host, self.config.port), _Handler
        )
        if (
            self.config.tls_cert_path is not None
            and self.config.tls_key_path is not None
        ):
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.load_cert_chain(
                certfile=str(self.config.tls_cert_path),
                keyfile=str(self.config.tls_key_path),
            )
            self._httpd.socket = ctx.wrap_socket(self._httpd.socket, server_side=True)
            self._tls_enabled = True

        import threading

        t = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        t.start()
        addr = self._httpd.server_address
        return str(addr[0]), int(addr[1])

    def stop(self) -> None:
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None
        self.store.close()


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    try:
        cfg = AuthServerConfig.from_env()
    except (AuthServerConfigError, ValueError) as exc:
        print(f"AuthServerConfigError: {exc}", file=sys.stderr)
        return 2

    backend = ProductionAuthBackend(cfg)
    host, port = backend.start()
    scheme = "https" if backend._tls_enabled else "http"
    print(
        f"AppShield Auth Server listening on {scheme}://{host}:{port} (mode={cfg.mode})"
    )

    stop_event = __import__("threading").Event()

    def _handle_sig(_signum: int, _frame: Any) -> None:
        stop_event.set()

    signal.signal(signal.SIGINT, _handle_sig)
    signal.signal(signal.SIGTERM, _handle_sig)
    try:
        while not stop_event.is_set():
            stop_event.wait(timeout=0.5)
    finally:
        backend.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
