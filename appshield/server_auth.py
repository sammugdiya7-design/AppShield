"""
AppShield System E — Trusted Server Authorization & Reference Service.

Implements a replay-resistant, ECDSA P-256 signed challenge-response
authorization protocol and a locally testable reference HTTP service:
- Single-use cryptographic nonces with TTL expiry (`POST /v1/challenge`).
- Server-side entitlement, package identity, signing-certificate, expiry,
  and revocation enforcement (`POST /v1/authorize`).
- Asymmetric server-signed decision envelopes (`SHA256withECDSA`, P-256);
  the server private key never leaves the server.
- Optional Google Play Integrity hook point (`require_play_integrity`), which
  explicitly fails closed (`PLAY_INTEGRITY_UNVERIFIED`) unless a verified
  external Play Integrity verdict is supplied — never fabricating credentials
  or live Google service responses.
"""

from __future__ import annotations

import json
import secrets
import subprocess
import tempfile
import threading
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from appshield.auth_store import SQLiteAuthStore
from appshield.licensing import (
    LICENSE_ALGORITHM,
    LicensingError,
    _b64u_decode,
    _b64u_encode,
    _canonical_json_bytes,
    _ensure_crypto_helper_dir,
    _parse_utc_iso,
    compute_public_key_id,
    normalize_private_key_b64,
    normalize_public_key_b64,
    strict_json_loads,
)
from appshield.play_integrity import (
    PlayIntegrityPolicy,
    PlayIntegrityVerifier,
)

SERVER_AUTH_SCHEMA_VERSION = "1.0"


@dataclass(frozen=True)
class AuthorizationPolicy:
    """Operational and outage policy for trusted authorization."""

    outage_behavior: str = "fail_closed"
    allow_offline_grace_seconds: int = 0
    max_request_bytes: int = 65536
    rate_limit_per_minute: int = 120
    require_tls_in_production: bool = True

    def __post_init__(self) -> None:
        if self.outage_behavior not in ("fail_closed", "grace_window"):
            raise ValueError(f"Unsupported outage_behavior: {self.outage_behavior!r}")
        if self.allow_offline_grace_seconds < 0:
            raise ValueError("allow_offline_grace_seconds must be >= 0")


def evaluate_outage_fallback(
    last_verified_at_utc: datetime | None,
    *,
    policy: AuthorizationPolicy | None = None,
    now_utc: datetime | None = None,
) -> tuple[bool, str]:
    """
    Evaluate defined client behavior when the authorization service is unreachable.
    Returns `(allow_access, reason_code)`.
    """
    pol = policy or AuthorizationPolicy()
    if pol.outage_behavior == "fail_closed" or pol.allow_offline_grace_seconds == 0:
        return False, "SERVER_UNAVAILABLE_FAIL_CLOSED"
    if last_verified_at_utc is None:
        return False, "SERVER_UNAVAILABLE_NO_PRIOR_DECISION"
    now = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc)
    elapsed = (now - last_verified_at_utc.astimezone(timezone.utc)).total_seconds()
    if 0 <= elapsed <= pol.allow_offline_grace_seconds:
        return True, "OFFLINE_GRACE_WINDOW_ACTIVE"
    return False, "OFFLINE_GRACE_WINDOW_EXPIRED"


def _redact_prefix(value: str, keep: int = 6) -> str:
    s = value.strip()
    if len(s) <= keep:
        return "***"
    return f"{s[:keep]}..."


def _sign_payload_b64(payload_b64: str, private_key_b64: str) -> str:
    """Sign a base64url payload using ECDSA P-256 (`SHA256withECDSA`)."""
    java_bin, helper_dir = _ensure_crypto_helper_dir()
    with tempfile.TemporaryDirectory(prefix="appshield_srv_sign_") as td:
        td_path = Path(td)
        priv_file = td_path / "priv.key"
        msg_file = td_path / "payload.txt"
        priv_file.write_text(private_key_b64, encoding="utf-8")
        msg_file.write_bytes(payload_b64.encode("utf-8"))
        proc = subprocess.run(
            [
                java_bin,
                "-cp",
                str(helper_dir),
                "AppShieldLicenseCrypto",
                "sign",
                str(priv_file),
                str(msg_file),
            ],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
    if proc.returncode != 0:
        raise LicensingError(
            f"Server authorization signing failed: {proc.stderr.strip()}"
        )
    return proc.stdout.strip()


def _verify_payload_b64(
    payload_b64: str, signature_b64: str, public_key_b64: str
) -> bool:
    """Verify a base64url payload signature using ECDSA P-256 (`SHA256withECDSA`)."""
    java_bin, helper_dir = _ensure_crypto_helper_dir()
    with tempfile.TemporaryDirectory(prefix="appshield_srv_ver_") as td:
        td_path = Path(td)
        pub_file = td_path / "pub.key"
        msg_file = td_path / "payload.txt"
        sig_file = td_path / "sig.txt"
        pub_file.write_text(public_key_b64, encoding="utf-8")
        msg_file.write_bytes(payload_b64.encode("utf-8"))
        sig_file.write_text(signature_b64, encoding="utf-8")
        proc = subprocess.run(
            [
                java_bin,
                "-cp",
                str(helper_dir),
                "AppShieldLicenseCrypto",
                "verify",
                str(pub_file),
                str(msg_file),
                str(sig_file),
            ],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
    return proc.returncode == 0 and proc.stdout.strip() == "VALID"


@dataclass
class EntitlementRecord:
    """Server-side license entitlement and revocation state."""

    license_id: str
    package_name: str
    expected_cert_sha256: str
    expires_at_utc: datetime
    features: tuple[str, ...] = ("runtime_defense", "native_protection")
    revoked: bool = False
    revocation_epoch: int = 1


@dataclass
class ChallengeRecord:
    """Single-use server challenge nonce with TTL."""

    nonce: str
    issued_at: datetime
    expires_at: datetime
    consumed: bool = False


@dataclass
class ServerAuthorizationService:
    """
    Reference server-side authorization engine.
    Enforces single-use nonces, package/certificate identity, expiry,
    revocation, and optional Play Integrity token requirements.
    """

    server_private_key_b64: str
    server_public_key_b64: str
    entitlements: dict[str, EntitlementRecord] = field(default_factory=dict)
    challenge_ttl_seconds: int = 60
    decision_ttl_seconds: int = 300
    max_pending_challenges: int = 10000
    require_play_integrity: bool = False
    play_integrity_verifier: PlayIntegrityVerifier | None = None
    play_integrity_policy: PlayIntegrityPolicy = field(
        default_factory=PlayIntegrityPolicy
    )
    policy: AuthorizationPolicy = field(default_factory=AuthorizationPolicy)
    store: SQLiteAuthStore | None = None
    _challenges: dict[str, ChallengeRecord] = field(default_factory=dict)
    _audit_events: list[dict[str, Any]] = field(default_factory=list)
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def __post_init__(self) -> None:
        self.server_private_key_b64 = normalize_private_key_b64(
            self.server_private_key_b64
        )
        self.server_public_key_b64 = normalize_public_key_b64(
            self.server_public_key_b64
        )
        self._key_id = compute_public_key_id(self.server_public_key_b64)
        if self.store is not None:
            self._hydrate_from_store()

    def _hydrate_from_store(self) -> None:
        """Load persisted entitlements from the configured SQLiteAuthStore."""
        if self.store is None:
            return
        for item in self.store.list_entitlements():
            expires_dt = datetime.fromisoformat(
                str(item["expires_at_utc"]).replace("Z", "+00:00")
            ).astimezone(timezone.utc)
            rec = EntitlementRecord(
                license_id=str(item["entitlement_id"]),
                package_name=str(item["package_name"]),
                expected_cert_sha256=str(item["cert_sha256"]),
                expires_at_utc=expires_dt,
                features=tuple(str(f) for f in item["features"]),
                revoked=bool(item["revoked"]),
            )
            self.entitlements[rec.license_id] = rec

    def _persist_entitlement(self, record: EntitlementRecord) -> None:
        if self.store is None:
            return
        self.store.upsert_entitlement(
            entitlement_id=record.license_id,
            package_name=record.package_name,
            cert_sha256=record.expected_cert_sha256,
            features=list(record.features),
            expires_at_utc=record.expires_at_utc.astimezone(timezone.utc).isoformat(),
            revoked=record.revoked,
            revocation_reason="revoked" if record.revoked else None,
        )

    def register_entitlement(self, record: EntitlementRecord) -> None:
        """Register or update a server-side entitlement record."""
        with self._lock:
            self.entitlements[record.license_id] = record
            self._persist_entitlement(record)

    def revoke_license(self, license_id: str) -> bool:
        """Mark a license revoked on the server and bump its revocation epoch."""
        with self._lock:
            rec = self.entitlements.get(license_id)
            if rec is None:
                return False
            rec.revoked = True
            rec.revocation_epoch += 1
            self._persist_entitlement(rec)
            if self.store is not None:
                self.store.record_revocation(
                    subject_id=license_id,
                    subject_type="license",
                    reason="revoked",
                )
            return True

    def unrevoke_license(self, license_id: str) -> bool:
        """Restore a revoked license on the server and bump its revocation epoch."""
        with self._lock:
            rec = self.entitlements.get(license_id)
            if rec is None:
                return False
            rec.revoked = False
            rec.revocation_epoch += 1
            self._persist_entitlement(rec)
            return True

    def renew_entitlement(
        self,
        license_id: str,
        *,
        new_expires_at_utc: datetime,
        features: tuple[str, ...] | None = None,
    ) -> bool:
        """Extend an entitlement's expiry and optionally update its features."""
        with self._lock:
            rec = self.entitlements.get(license_id)
            if rec is None:
                return False
            rec.expires_at_utc = new_expires_at_utc.astimezone(timezone.utc)
            if features is not None:
                rec.features = features
            self._persist_entitlement(rec)
            return True

    def get_entitlement(self, license_id: str) -> EntitlementRecord | None:
        """Return a copy of the entitlement record if present."""
        with self._lock:
            return self.entitlements.get(license_id)

    def readiness_status(self) -> tuple[bool, dict[str, Any]]:
        """Report server readiness including keypair and Play Integrity verifier state."""
        play_ok = (not self.require_play_integrity) or (
            self.play_integrity_verifier is not None
        )
        ready = bool(self._key_id and play_ok)
        return ready, {
            "ready": ready,
            "schema_version": SERVER_AUTH_SCHEMA_VERSION,
            "key_id": self._key_id,
            "require_play_integrity": self.require_play_integrity,
            "play_integrity_verifier_configured": self.play_integrity_verifier
            is not None,
            "entitlements_count": len(self.entitlements),
            "persistence_mode": "sqlite" if self.store is not None else "in_memory",
        }

    def audit_events(self) -> list[dict[str, Any]]:
        """Return privacy-redacted operational audit events."""
        with self._lock:
            return list(self._audit_events)

    def _record_audit(
        self,
        *,
        decision: str,
        reason_code: str,
        package_name: str,
        license_id: str,
        now: datetime,
    ) -> None:
        event = {
            "timestamp": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "decision": decision,
            "reason_code": reason_code,
            "package_name": package_name,
            "license_id_prefix": _redact_prefix(license_id),
        }
        with self._lock:
            self._audit_events.append(event)
            if len(self._audit_events) > 1000:
                del self._audit_events[: len(self._audit_events) - 1000]
            if self.store is not None:
                self.store.append_audit_event(
                    event_type="authorize",
                    subject_prefix=license_id,
                    outcome=decision,
                    reason_code=reason_code,
                )

    def issue_challenge(self, now_utc: datetime | None = None) -> dict[str, Any]:
        """Issue a fresh single-use cryptographic challenge nonce."""
        now = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc)
        expires = now + timedelta(seconds=self.challenge_ttl_seconds)
        nonce = secrets.token_urlsafe(24)
        with self._lock:
            # Prune expired challenges opportunistically and enforce bounded cache
            expired_keys = [
                k for k, v in self._challenges.items() if v.expires_at <= now
            ]
            for k in expired_keys:
                self._challenges.pop(k, None)
            while len(self._challenges) >= self.max_pending_challenges:
                oldest_key = next(iter(self._challenges))
                self._challenges.pop(oldest_key, None)
            self._challenges[nonce] = ChallengeRecord(
                nonce=nonce,
                issued_at=now,
                expires_at=expires,
                consumed=False,
            )
            if self.store is not None:
                self.store.store_challenge(
                    nonce=nonce,
                    package_name="*",
                    expires_at_utc=expires.isoformat(),
                )
        return {
            "schema_version": SERVER_AUTH_SCHEMA_VERSION,
            "nonce": nonce,
            "issued_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "expires_at": expires.strftime("%Y-%m-%dT%H:%M:%SZ"),
        }

    def _build_signed_decision(
        self,
        *,
        decision: str,
        reason_code: str,
        nonce: str,
        license_id: str,
        package_name: str,
        entitlements: tuple[str, ...],
        revocation_epoch: int,
        now: datetime,
    ) -> dict[str, Any]:
        expires = now + timedelta(seconds=self.decision_ttl_seconds)
        payload = {
            "schema_version": SERVER_AUTH_SCHEMA_VERSION,
            "decision": decision,
            "reason_code": reason_code,
            "nonce": nonce,
            "license_id": license_id,
            "package_name": package_name,
            "entitlements": list(entitlements),
            "revocation_epoch": revocation_epoch,
            "issued_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "expires_at": expires.strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
        payload_b64 = _b64u_encode(_canonical_json_bytes(payload))
        sig_b64 = _sign_payload_b64(payload_b64, self.server_private_key_b64)
        return {
            "schema_version": SERVER_AUTH_SCHEMA_VERSION,
            "algorithm": LICENSE_ALGORITHM,
            "key_id": self._key_id,
            "payload_b64": payload_b64,
            "signature_b64": sig_b64,
        }

    def authorize(
        self,
        request_payload: dict[str, Any],
        *,
        now_utc: datetime | None = None,
    ) -> tuple[int, dict[str, Any]]:
        """
        Evaluate a client authorization request and return `(http_status, signed_envelope)`.
        Never trusts client-asserted entitlements; enforces nonce single-use,
        package/cert identity, expiry, revocation, and optional Play Integrity.
        """
        now = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc)
        nonce = str(request_payload.get("nonce") or "").strip()
        license_id = str(request_payload.get("license_id") or "").strip()
        package_name = str(request_payload.get("package_name") or "").strip()
        cert_sha256 = (
            str(request_payload.get("signing_cert_sha256") or "")
            .strip()
            .lower()
            .replace(":", "")
        )
        play_token = request_payload.get("play_integrity_token")

        if not nonce or not license_id or not package_name or not cert_sha256:
            return 400, self._build_signed_decision(
                decision="DENIED",
                reason_code="MALFORMED_REQUEST",
                nonce=nonce,
                license_id=license_id,
                package_name=package_name,
                entitlements=(),
                revocation_epoch=0,
                now=now,
            )

        if self.store is not None:
            consumed_ok, _ = self.store.consume_challenge(
                nonce=nonce,
                package_name="*",
                now_utc=now,
            )
            if not consumed_ok:
                return 403, self._build_signed_decision(
                    decision="DENIED",
                    reason_code="REPLAY_OR_EXPIRED_NONCE",
                    nonce=nonce,
                    license_id=license_id,
                    package_name=package_name,
                    entitlements=(),
                    revocation_epoch=0,
                    now=now,
                )
            with self._lock:
                record = self.entitlements.get(license_id)
        else:
            with self._lock:
                challenge = self._challenges.get(nonce)
                if (
                    challenge is None
                    or challenge.consumed
                    or challenge.expires_at <= now
                ):
                    return 403, self._build_signed_decision(
                        decision="DENIED",
                        reason_code="REPLAY_OR_EXPIRED_NONCE",
                        nonce=nonce,
                        license_id=license_id,
                        package_name=package_name,
                        entitlements=(),
                        revocation_epoch=0,
                        now=now,
                    )
                # Single-use: consume immediately before evaluation
                challenge.consumed = True
                record = self.entitlements.get(license_id)

        if record is None:
            return 403, self._build_signed_decision(
                decision="DENIED",
                reason_code="UNKNOWN_LICENSE",
                nonce=nonce,
                license_id=license_id,
                package_name=package_name,
                entitlements=(),
                revocation_epoch=0,
                now=now,
            )

        if record.revoked:
            return 403, self._build_signed_decision(
                decision="DENIED",
                reason_code="LICENSE_REVOKED",
                nonce=nonce,
                license_id=license_id,
                package_name=package_name,
                entitlements=(),
                revocation_epoch=record.revocation_epoch,
                now=now,
            )

        if record.expires_at_utc.astimezone(timezone.utc) <= now:
            return 403, self._build_signed_decision(
                decision="DENIED",
                reason_code="LICENSE_EXPIRED",
                nonce=nonce,
                license_id=license_id,
                package_name=package_name,
                entitlements=(),
                revocation_epoch=record.revocation_epoch,
                now=now,
            )

        if record.package_name != package_name:
            return 403, self._build_signed_decision(
                decision="DENIED",
                reason_code="PACKAGE_MISMATCH",
                nonce=nonce,
                license_id=license_id,
                package_name=package_name,
                entitlements=(),
                revocation_epoch=record.revocation_epoch,
                now=now,
            )

        if record.expected_cert_sha256.lower() != cert_sha256:
            return 403, self._build_signed_decision(
                decision="DENIED",
                reason_code="CERT_MISMATCH",
                nonce=nonce,
                license_id=license_id,
                package_name=package_name,
                entitlements=(),
                revocation_epoch=record.revocation_epoch,
                now=now,
            )

        if self.require_play_integrity:
            if not isinstance(play_token, str) or not play_token.strip():
                self._record_audit(
                    decision="DENIED",
                    reason_code="PLAY_INTEGRITY_UNVERIFIED",
                    package_name=package_name,
                    license_id=license_id,
                    now=now,
                )
                return 403, self._build_signed_decision(
                    decision="DENIED",
                    reason_code="PLAY_INTEGRITY_UNVERIFIED",
                    nonce=nonce,
                    license_id=license_id,
                    package_name=package_name,
                    entitlements=(),
                    revocation_epoch=record.revocation_epoch,
                    now=now,
                )
            if self.play_integrity_verifier is None:
                self._record_audit(
                    decision="DENIED",
                    reason_code="PLAY_INTEGRITY_VERIFIER_NOT_CONFIGURED",
                    package_name=package_name,
                    license_id=license_id,
                    now=now,
                )
                return 403, self._build_signed_decision(
                    decision="DENIED",
                    reason_code="PLAY_INTEGRITY_VERIFIER_NOT_CONFIGURED",
                    nonce=nonce,
                    license_id=license_id,
                    package_name=package_name,
                    entitlements=(),
                    revocation_epoch=record.revocation_epoch,
                    now=now,
                )
            pi_eval = self.play_integrity_verifier.decode_and_evaluate(
                integrity_token=play_token.strip(),
                expected_package_name=package_name,
                expected_cert_sha256=cert_sha256,
                expected_nonce=nonce,
                policy=self.play_integrity_policy,
                now_utc=now,
            )
            if not pi_eval.passed:
                self._record_audit(
                    decision="DENIED",
                    reason_code=pi_eval.reason_code,
                    package_name=package_name,
                    license_id=license_id,
                    now=now,
                )
                return 403, self._build_signed_decision(
                    decision="DENIED",
                    reason_code=pi_eval.reason_code,
                    nonce=nonce,
                    license_id=license_id,
                    package_name=package_name,
                    entitlements=(),
                    revocation_epoch=record.revocation_epoch,
                    now=now,
                )

        self._record_audit(
            decision="AUTHORIZED",
            reason_code="OK",
            package_name=package_name,
            license_id=license_id,
            now=now,
        )
        return 200, self._build_signed_decision(
            decision="AUTHORIZED",
            reason_code="OK",
            nonce=nonce,
            license_id=license_id,
            package_name=package_name,
            entitlements=record.features,
            revocation_epoch=record.revocation_epoch,
            now=now,
        )


def verify_server_authorization_response(
    raw_json: str,
    *,
    server_public_key_b64: str,
    expected_nonce: str,
    expected_package_name: str,
    now_utc: datetime | None = None,
) -> tuple[str, dict[str, Any] | None, list[str]]:
    """
    Verify a signed server authorization response envelope.
    Returns `(status, payload_or_None, reasons)` where status is one of:
    `AUTHORIZED`, `DENIED`, `INVALID_SIGNATURE`, `REPLAY_MISMATCH`, `EXPIRED`, `MALFORMED`.
    """
    try:
        env = strict_json_loads(raw_json)
    except LicensingError as exc:
        return "MALFORMED", None, [str(exc)]

    required_env = {
        "schema_version",
        "algorithm",
        "key_id",
        "payload_b64",
        "signature_b64",
    }
    if set(env.keys()) != required_env:
        return "MALFORMED", None, ["Server authorization envelope fields invalid."]
    if env["schema_version"] != SERVER_AUTH_SCHEMA_VERSION:
        return "MALFORMED", None, ["Unsupported server authorization schema_version."]
    if env["algorithm"] != LICENSE_ALGORITHM:
        return "MALFORMED", None, ["Unsupported server authorization algorithm."]

    payload_b64 = env["payload_b64"]
    signature_b64 = env["signature_b64"]
    if not isinstance(payload_b64, str) or not isinstance(signature_b64, str):
        return "MALFORMED", None, ["payload_b64 and signature_b64 must be strings."]

    norm_pub = normalize_public_key_b64(server_public_key_b64)
    if not _verify_payload_b64(payload_b64, signature_b64, norm_pub):
        return (
            "INVALID_SIGNATURE",
            None,
            ["Server authorization ECDSA signature verification failed."],
        )

    try:
        payload_raw = _b64u_decode(payload_b64).decode("utf-8")
        payload = strict_json_loads(payload_raw)
    except (LicensingError, UnicodeDecodeError) as exc:
        return "MALFORMED", None, [f"Malformed server response payload: {exc}"]

    if payload.get("nonce") != expected_nonce:
        return (
            "REPLAY_MISMATCH",
            payload,
            ["Server response nonce does not match client challenge nonce."],
        )
    if payload.get("package_name") != expected_package_name:
        return (
            "DENIED",
            payload,
            ["Server response package_name mismatch."],
        )

    now = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc)
    try:
        expires_at = _parse_utc_iso(str(payload.get("expires_at") or ""), "expires_at")
    except LicensingError as exc:
        return "MALFORMED", payload, [str(exc)]

    if expires_at <= now:
        return "EXPIRED", payload, ["Server authorization decision expired."]

    decision = str(payload.get("decision") or "")
    reason_code = str(payload.get("reason_code") or "")
    if decision == "AUTHORIZED":
        return "AUTHORIZED", payload, []
    return "DENIED", payload, [f"Server denied authorization: {reason_code}"]


class ReferenceAuthorizationServer:
    """
    Locally testable HTTP reference server for System E trusted authorization.
    Intended strictly for local/emulator testing over loopback (`127.0.0.1`);
    production deployments must terminate TLS 1.3 and store keys in KMS/HSM.
    """

    is_reference_server_only: bool = True

    def __init__(
        self,
        service: ServerAuthorizationService,
        host: str = "127.0.0.1",
        port: int = 0,
    ) -> None:
        self.service = service
        self.host = host
        self.port = port
        self._httpd: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def base_url(self) -> str:
        if self._httpd is None:
            raise RuntimeError("ReferenceAuthorizationServer is not started.")
        actual_host, actual_port = self._httpd.server_address[:2]
        host_str = (
            actual_host.decode("ascii")
            if isinstance(actual_host, bytes)
            else actual_host
        )
        return f"http://{host_str}:{actual_port}"

    def start(self) -> ReferenceAuthorizationServer:
        service = self.service
        rate_buckets: dict[str, list[float]] = {}
        rate_lock = threading.Lock()

        class _Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def _check_rate_limit(self) -> bool:
                limit = service.policy.rate_limit_per_minute
                if limit <= 0:
                    return True
                client_ip = str(self.client_address[0])
                now_ts = datetime.now(timezone.utc).timestamp()
                with rate_lock:
                    bucket = [
                        t for t in rate_buckets.get(client_ip, []) if now_ts - t < 60.0
                    ]
                    if len(bucket) >= limit:
                        rate_buckets[client_ip] = bucket
                        return False
                    bucket.append(now_ts)
                    rate_buckets[client_ip] = bucket
                    return True

            def _send_json(self, status_code: int, body: dict[str, Any]) -> None:
                raw = json.dumps(body, sort_keys=True).encode("utf-8")
                self.send_response(status_code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self) -> None:
                if self.path == "/v1/health":
                    ready, details = service.readiness_status()
                    self._send_json(
                        200,
                        {
                            "status": "ok",
                            "is_reference_server_only": True,
                            "schema_version": SERVER_AUTH_SCHEMA_VERSION,
                            "key_id": details["key_id"],
                            "play_integrity_verifier_configured": details[
                                "play_integrity_verifier_configured"
                            ],
                        },
                    )
                    return
                if self.path == "/v1/ready":
                    ready, details = service.readiness_status()
                    self._send_json(200 if ready else 503, details)
                    return
                self._send_json(404, {"error": "not_found"})

            def do_POST(self) -> None:
                if not self._check_rate_limit():
                    self._send_json(429, {"error": "rate_limit_exceeded"})
                    return
                raw_len = self.headers.get("Content-Length", "0")
                try:
                    length = int(raw_len)
                except ValueError:
                    self._send_json(400, {"error": "invalid_content_length"})
                    return
                if length < 0:
                    self._send_json(400, {"error": "negative_content_length"})
                    return
                if length > service.policy.max_request_bytes:
                    self._send_json(413, {"error": "payload_too_large"})
                    return
                raw_body = self.rfile.read(length).decode("utf-8", errors="replace")
                if self.path == "/v1/challenge":
                    self._send_json(200, service.issue_challenge())
                    return
                if self.path == "/v1/authorize":
                    try:
                        req_obj = (
                            strict_json_loads(raw_body) if raw_body.strip() else {}
                        )
                    except LicensingError as exc:
                        self._send_json(400, {"error": str(exc)})
                        return
                    code, resp = service.authorize(req_obj)
                    self._send_json(code, resp)
                    return
                self._send_json(404, {"error": "not_found"})

        self._httpd = ThreadingHTTPServer((self.host, self.port), _Handler)
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None
        if self._thread is not None:
            self._thread.join(timeout=3)
            self._thread = None

    def __enter__(self) -> ReferenceAuthorizationServer:  # noqa: PYI034
        return self.start()

    def __exit__(self, *_: object) -> None:
        self.stop()
