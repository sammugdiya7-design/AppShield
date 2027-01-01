"""
AppShield System U — Google Play Integrity Server-Side Policy & Client Interface.

Implements server-side evaluation of official Google Play Integrity
`tokenPayloadExternal` structures and an explicit HTTP client interface for
Google's `playintegrity.googleapis.com/v1/{packageName}:decodeIntegrityToken`
endpoint.

Security invariants:
- Never fabricates Google-issued integrity responses or credentials.
- Requires explicit authorized OAuth2/service-account credentials for live calls.
- Fails closed on missing, malformed, expired, or unverified integrity verdicts.
- Distinguishes fixture/simulated payload evaluation (`is_live_google_verified=False`)
  from live Google Play Integrity API verification (`is_live_google_verified=True`).
"""

from __future__ import annotations

import base64
import json
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Protocol


class PlayIntegrityError(Exception):
    """Raised when Play Integrity configuration or API decoding fails."""


@dataclass(frozen=True)
class PlayIntegrityPolicy:
    """Configurable server-side policy for Google Play Integrity verdicts."""

    allowed_app_recognition_verdicts: tuple[str, ...] = ("PLAY_RECOGNIZED",)
    allowed_device_recognition_verdicts: tuple[str, ...] = (
        "MEETS_DEVICE_INTEGRITY",
        "MEETS_STRONG_INTEGRITY",
    )
    allowed_account_licensing_verdicts: tuple[str, ...] = ("LICENSED",)
    require_licensed_account: bool = False
    max_token_age_seconds: int = 300
    fail_closed_on_unavailable: bool = True


@dataclass(frozen=True)
class PlayIntegrityEvaluation:
    """Structured result of evaluating a Play Integrity payload against policy."""

    passed: bool
    reason_code: str
    is_live_google_verified: bool
    app_recognition_verdict: str = ""
    device_recognition_verdicts: tuple[str, ...] = ()
    app_licensing_verdict: str = ""
    reasons: tuple[str, ...] = ()


class PlayIntegrityVerifier(Protocol):
    """Protocol for server-side Play Integrity token verification."""

    def decode_and_evaluate(
        self,
        *,
        integrity_token: str,
        expected_package_name: str,
        expected_cert_sha256: str,
        expected_nonce: str,
        policy: PlayIntegrityPolicy,
        now_utc: datetime | None = None,
    ) -> PlayIntegrityEvaluation:
        """Decode an integrity token and evaluate it against `policy`."""
        ...


def evaluate_play_integrity_payload(
    token_payload_external: dict[str, Any],
    *,
    expected_package_name: str,
    expected_cert_sha256: str,
    expected_nonce: str,
    policy: PlayIntegrityPolicy | None = None,
    now_utc: datetime | None = None,
    is_live_google_verified: bool = False,
) -> PlayIntegrityEvaluation:
    """
    Validate an official Google Play Integrity `tokenPayloadExternal` dictionary
    against expected request/app/device/account constraints.
    """
    pol = policy or PlayIntegrityPolicy()
    now = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc)
    if not isinstance(token_payload_external, dict):
        return PlayIntegrityEvaluation(
            passed=False,
            reason_code="PLAY_INTEGRITY_MALFORMED",
            is_live_google_verified=is_live_google_verified,
            reasons=("tokenPayloadExternal must be a JSON object.",),
        )

    req_details = token_payload_external.get("requestDetails")
    app_integrity = token_payload_external.get("appIntegrity")
    dev_integrity = token_payload_external.get("deviceIntegrity")
    acct_details = token_payload_external.get("accountDetails") or {}

    if (
        not isinstance(req_details, dict)
        or not isinstance(app_integrity, dict)
        or not isinstance(dev_integrity, dict)
        or not isinstance(acct_details, dict)
    ):
        return PlayIntegrityEvaluation(
            passed=False,
            reason_code="PLAY_INTEGRITY_MALFORMED",
            is_live_google_verified=is_live_google_verified,
            reasons=("Missing required Play Integrity payload sections.",),
        )

    req_pkg = str(req_details.get("requestPackageName") or "").strip()
    req_nonce = str(req_details.get("nonce") or "").strip()
    ts_millis = req_details.get("timestampMillis")
    if req_pkg != expected_package_name:
        return PlayIntegrityEvaluation(
            passed=False,
            reason_code="PLAY_INTEGRITY_PACKAGE_MISMATCH",
            is_live_google_verified=is_live_google_verified,
            reasons=(
                f"requestPackageName {req_pkg!r} != expected {expected_package_name!r}.",
            ),
        )
    if req_nonce != expected_nonce:
        return PlayIntegrityEvaluation(
            passed=False,
            reason_code="PLAY_INTEGRITY_NONCE_MISMATCH",
            is_live_google_verified=is_live_google_verified,
            reasons=("Play Integrity requestDetails.nonce mismatch.",),
        )
    if isinstance(ts_millis, bool) or not isinstance(ts_millis, (int, str)):
        return PlayIntegrityEvaluation(
            passed=False,
            reason_code="PLAY_INTEGRITY_MALFORMED",
            is_live_google_verified=is_live_google_verified,
            reasons=("Play Integrity timestampMillis missing or invalid.",),
        )
    try:
        ts_val = int(ts_millis)
    except ValueError:
        return PlayIntegrityEvaluation(
            passed=False,
            reason_code="PLAY_INTEGRITY_MALFORMED",
            is_live_google_verified=is_live_google_verified,
            reasons=("Play Integrity timestampMillis is not an integer.",),
        )
    token_dt = datetime.fromtimestamp(ts_val / 1000.0, tz=timezone.utc)
    age_seconds = (now - token_dt).total_seconds()
    if age_seconds < -30 or age_seconds > pol.max_token_age_seconds:
        return PlayIntegrityEvaluation(
            passed=False,
            reason_code="PLAY_INTEGRITY_EXPIRED",
            is_live_google_verified=is_live_google_verified,
            reasons=(
                f"Play Integrity token age ({age_seconds:.1f}s) outside allowed window.",
            ),
        )

    app_verdict = str(app_integrity.get("appRecognitionVerdict") or "").strip()
    app_pkg = str(app_integrity.get("packageName") or "").strip()
    cert_digests = [
        str(c).strip().lower().replace(":", "")
        for c in (app_integrity.get("certificateSha256Digest") or [])
        if isinstance(c, str)
    ]
    dev_verdicts = tuple(
        str(v).strip()
        for v in (dev_integrity.get("deviceRecognitionVerdict") or [])
        if isinstance(v, str)
    )
    lic_verdict = str(acct_details.get("appLicensingVerdict") or "").strip()

    if app_pkg != expected_package_name:
        return PlayIntegrityEvaluation(
            passed=False,
            reason_code="PLAY_INTEGRITY_PACKAGE_MISMATCH",
            is_live_google_verified=is_live_google_verified,
            app_recognition_verdict=app_verdict,
            device_recognition_verdicts=dev_verdicts,
            app_licensing_verdict=lic_verdict,
            reasons=(f"appIntegrity.packageName {app_pkg!r} mismatch.",),
        )

    norm_expected_cert = expected_cert_sha256.strip().lower().replace(":", "")
    if norm_expected_cert not in cert_digests:
        return PlayIntegrityEvaluation(
            passed=False,
            reason_code="PLAY_INTEGRITY_CERT_MISMATCH",
            is_live_google_verified=is_live_google_verified,
            app_recognition_verdict=app_verdict,
            device_recognition_verdicts=dev_verdicts,
            app_licensing_verdict=lic_verdict,
            reasons=(
                "Signing certificate SHA-256 not present in Play Integrity digest.",
            ),
        )

    if app_verdict not in pol.allowed_app_recognition_verdicts:
        return PlayIntegrityEvaluation(
            passed=False,
            reason_code="PLAY_INTEGRITY_APP_UNRECOGNIZED",
            is_live_google_verified=is_live_google_verified,
            app_recognition_verdict=app_verdict,
            device_recognition_verdicts=dev_verdicts,
            app_licensing_verdict=lic_verdict,
            reasons=(f"Disallowed appRecognitionVerdict: {app_verdict!r}.",),
        )

    if not any(v in pol.allowed_device_recognition_verdicts for v in dev_verdicts):
        return PlayIntegrityEvaluation(
            passed=False,
            reason_code="PLAY_INTEGRITY_DEVICE_FAILED",
            is_live_google_verified=is_live_google_verified,
            app_recognition_verdict=app_verdict,
            device_recognition_verdicts=dev_verdicts,
            app_licensing_verdict=lic_verdict,
            reasons=(
                f"Device integrity verdicts {dev_verdicts!r} do not meet policy.",
            ),
        )

    if (
        pol.require_licensed_account
        and lic_verdict not in pol.allowed_account_licensing_verdicts
    ):
        return PlayIntegrityEvaluation(
            passed=False,
            reason_code="PLAY_INTEGRITY_ACCOUNT_UNLICENSED",
            is_live_google_verified=is_live_google_verified,
            app_recognition_verdict=app_verdict,
            device_recognition_verdicts=dev_verdicts,
            app_licensing_verdict=lic_verdict,
            reasons=(f"Account licensing verdict {lic_verdict!r} denied.",),
        )

    return PlayIntegrityEvaluation(
        passed=True,
        reason_code="OK",
        is_live_google_verified=is_live_google_verified,
        app_recognition_verdict=app_verdict,
        device_recognition_verdicts=dev_verdicts,
        app_licensing_verdict=lic_verdict,
    )


@dataclass
class GooglePlayIntegrityClient:
    """
    Official Google Play Integrity API server-side decoder client.
    Calls `https://playintegrity.googleapis.com/v1/{packageName}:decodeIntegrityToken`
    only when an explicit OAuth2 bearer token supplier is configured.
    """

    access_token_provider: Any = None
    timeout_seconds: float = 10.0
    endpoint_template: str = (
        "https://playintegrity.googleapis.com/v1/{package_name}:decodeIntegrityToken"
    )
    _extra_headers: dict[str, str] = field(default_factory=dict)

    def decode_and_evaluate(
        self,
        *,
        integrity_token: str,
        expected_package_name: str,
        expected_cert_sha256: str,
        expected_nonce: str,
        policy: PlayIntegrityPolicy,
        now_utc: datetime | None = None,
    ) -> PlayIntegrityEvaluation:
        if self.access_token_provider is None:
            return PlayIntegrityEvaluation(
                passed=False,
                reason_code="PLAY_INTEGRITY_VERIFIER_NOT_CONFIGURED",
                is_live_google_verified=False,
                reasons=(
                    "Google Play Integrity OAuth2 credentials are not configured.",
                ),
            )
        token = (
            self.access_token_provider()
            if callable(self.access_token_provider)
            else str(self.access_token_provider)
        )
        if not token or not str(token).strip():
            return PlayIntegrityEvaluation(
                passed=False,
                reason_code="PLAY_INTEGRITY_VERIFIER_NOT_CONFIGURED",
                is_live_google_verified=False,
                reasons=("Google Play Integrity OAuth2 bearer token is empty.",),
            )

        url = self.endpoint_template.format(package_name=expected_package_name)
        if not url.startswith("https://"):
            raise PlayIntegrityError(
                "Google Play Integrity endpoint must use https:// transport."
            )
        body = json.dumps({"integrityToken": integrity_token}).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=body,
            headers={
                "Authorization": f"Bearer {str(token).strip()}",
                "Content-Type": "application/json",
                "User-Agent": "AppShield-ServerAuth/0.3.0",
                **self._extra_headers,
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_seconds) as resp:  # nosec B310
                raw = json.loads(resp.read().decode("utf-8"))
        except (OSError, urllib.error.URLError, ValueError) as exc:
            return PlayIntegrityEvaluation(
                passed=False,
                reason_code="PLAY_INTEGRITY_UNAVAILABLE",
                is_live_google_verified=False,
                reasons=(f"Google Play Integrity API request failed: {exc}",),
            )

        payload_ext = raw.get("tokenPayloadExternal")
        return evaluate_play_integrity_payload(
            payload_ext,
            expected_package_name=expected_package_name,
            expected_cert_sha256=expected_cert_sha256,
            expected_nonce=expected_nonce,
            policy=policy,
            now_utc=now_utc,
            is_live_google_verified=True,
        )


@dataclass(frozen=True)
class PlayIntegrityReadiness:
    """Diagnostic report of external prerequisites for live Play Integrity."""

    ready_for_live_api: bool
    missing_prerequisites: tuple[str, ...]
    status: str
    is_live_google_verified: bool = False
    notes: str = (
        "Live Google Play Integrity verification requires external Google Cloud "
        "and Play Console configuration. Fixture evaluation never proves live "
        "Google attestation."
    )


def check_play_integrity_readiness(
    *,
    access_token_configured: bool = False,
    google_cloud_project_number: str | None = None,
    play_console_linked: bool = False,
    package_name: str | None = None,
    expected_cert_sha256: str | None = None,
) -> PlayIntegrityReadiness:
    """Report which external prerequisites are missing before live API calls."""
    missing: list[str] = []
    if not access_token_configured:
        missing.append("oauth2_or_service_account_token")
    if not (google_cloud_project_number or "").strip():
        missing.append("google_cloud_project_number")
    if not play_console_linked:
        missing.append("play_console_project_link")
    if not (package_name or "").strip():
        missing.append("package_name")
    norm_cert = (expected_cert_sha256 or "").strip().lower().replace(":", "")
    if len(norm_cert) != 64:
        missing.append("expected_cert_sha256")
    ready = len(missing) == 0
    return PlayIntegrityReadiness(
        ready_for_live_api=ready,
        missing_prerequisites=tuple(missing),
        status="READY_FOR_LIVE_CHECK" if ready else "MISSING_EXTERNAL_PREREQUISITES",
        is_live_google_verified=False,
    )


class ServiceAccountTokenProvider:
    """
    OAuth2 service-account JWT assertion token provider for Google Play Integrity.
    Signs RS256 JWT assertions using JDK `SHA256withRSA` with zero extra Python deps.
    """

    PLAY_INTEGRITY_SCOPE = "https://www.googleapis.com/auth/playintegrity"

    def __init__(
        self,
        *,
        client_email: str,
        private_key_pem: str,
        token_uri: str = "https://oauth2.googleapis.com/token",
        timeout_seconds: float = 10.0,
    ) -> None:
        if not client_email.strip() or not private_key_pem.strip():
            raise PlayIntegrityError(
                "Service account client_email and private_key are required."
            )
        if not token_uri.startswith("https://"):
            raise PlayIntegrityError("Service account token_uri must use https://.")
        self.client_email = client_email.strip()
        self.private_key_pem = private_key_pem
        self.token_uri = token_uri
        self.timeout_seconds = timeout_seconds
        self._cached_token: str | None = None
        self._expires_at_epoch: float = 0.0

    @classmethod
    def from_json_file(cls, path: Path | str) -> ServiceAccountTokenProvider:
        p = Path(path)
        if not p.is_file():
            raise PlayIntegrityError(f"Service account JSON not found: '{p}'")
        try:
            raw = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise PlayIntegrityError(
                f"Invalid service account JSON '{p}': {exc}"
            ) from exc
        if raw.get("type") != "service_account":
            raise PlayIntegrityError(
                "Credential JSON must have type='service_account'."
            )
        return cls(
            client_email=str(raw.get("client_email") or ""),
            private_key_pem=str(raw.get("private_key") or ""),
            token_uri=str(
                raw.get("token_uri") or "https://oauth2.googleapis.com/token"
            ),
        )

    @staticmethod
    def _b64u(data: bytes) -> str:
        return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")

    def build_signed_jwt(self, now_epoch: int | None = None) -> str:
        from appshield.licensing import _ensure_crypto_helper_dir

        now = int(now_epoch if now_epoch is not None else time.time())
        header = self._b64u(
            json.dumps({"alg": "RS256", "typ": "JWT"}, separators=(",", ":")).encode(
                "utf-8"
            )
        )
        claims = self._b64u(
            json.dumps(
                {
                    "iss": self.client_email,
                    "scope": self.PLAY_INTEGRITY_SCOPE,
                    "aud": self.token_uri,
                    "iat": now,
                    "exp": now + 3600,
                },
                separators=(",", ":"),
            ).encode("utf-8")
        )
        signing_input = f"{header}.{claims}"

        java_bin, helper_dir = _ensure_crypto_helper_dir()
        signer_java = helper_dir / "AppShieldRsaJwtSigner.java"
        signer_class = helper_dir / "AppShieldRsaJwtSigner.class"
        if not signer_class.is_file():
            signer_java.write_text(
                """
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Base64;

public final class AppShieldRsaJwtSigner {
    public static void main(String[] args) throws Exception {
        String pem = new String(Files.readAllBytes(Paths.get(args[0])), StandardCharsets.UTF_8);
        String clean = pem.replaceAll("-----BEGIN [^-]+-----", "")
                          .replaceAll("-----END [^-]+-----", "")
                          .replaceAll("\\\\s+", "");
        byte[] der = Base64.getDecoder().decode(clean);
        PrivateKey pk = KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(der));
        Signature sig = Signature.getInstance("SHA256withRSA");
        sig.initSign(pk);
        sig.update(Files.readAllBytes(Paths.get(args[1])));
        System.out.println(Base64.getUrlEncoder().withoutPadding().encodeToString(sig.sign()));
    }
}
""",
                encoding="utf-8",
            )
            javac_bin = str(
                Path(java_bin).with_name(
                    "javac.exe" if Path(java_bin).suffix == ".exe" else "javac"
                )
            )
            cproc = subprocess.run(
                [javac_bin, str(signer_java)],
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
            if cproc.returncode != 0:
                raise PlayIntegrityError(
                    f"Failed to compile RSA JWT signer: {cproc.stderr}"
                )

        with tempfile.TemporaryDirectory(prefix="appshield_jwt_") as td:
            td_p = Path(td)
            kf = td_p / "sa_key.pem"
            mf = td_p / "msg.txt"
            kf.write_text(self.private_key_pem, encoding="utf-8")
            mf.write_bytes(signing_input.encode("utf-8"))
            proc = subprocess.run(
                [
                    java_bin,
                    "-cp",
                    str(helper_dir),
                    "AppShieldRsaJwtSigner",
                    str(kf),
                    str(mf),
                ],
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
            if proc.returncode != 0:
                raise PlayIntegrityError(
                    f"RSA JWT signing failed: {proc.stderr.strip()}"
                )
            sig_b64u = proc.stdout.strip()
        return f"{signing_input}.{sig_b64u}"

    def __call__(self) -> str:
        now = time.time()
        if self._cached_token and now < self._expires_at_epoch - 60:
            return self._cached_token
        assertion = self.build_signed_jwt(int(now))
        form = urllib.parse.urlencode(
            {
                "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
                "assertion": assertion,
            }
        ).encode("utf-8")
        req = urllib.request.Request(
            self.token_uri,
            data=form,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_seconds) as resp:  # nosec B310
                data = json.loads(resp.read().decode("utf-8"))
        except (OSError, urllib.error.URLError, ValueError) as exc:
            raise PlayIntegrityError(f"OAuth2 token exchange failed: {exc}") from exc
        tok = str(data.get("access_token") or "").strip()
        if not tok:
            raise PlayIntegrityError("OAuth2 response missing access_token.")
        expires_in = int(data.get("expires_in") or 3600)
        self._cached_token = tok
        self._expires_at_epoch = now + expires_in
        return tok
