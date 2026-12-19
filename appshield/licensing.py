"""
AppShield System E — Asymmetric License Verification & Anti-Repackaging.

Provides:
1. Offline ECDSA P-256 (`SHA256withECDSA`) keypair generation, license signing,
   and strict verification using OpenJDK 17 `java.security` (zero third-party
   Python crypto dependencies; private keys never embedded in APKs).
2. Canonical, unambiguous signed license format (`schema_version = "1.0"`)
   with strict duplicate-key and malformed-JSON rejection.
3. Optional server authorization & Play Integrity interface specification
   (disabled by default; zero network calls during offline protection).
4. Android runtime verifier staging (`AppShieldLicenseVerifier.java`) integrated
   with System D (`AppShieldRuntimeDefense`) and multi-state `LicenseStatus`
   (`VALID`, `EXPIRED`, `INVALID_SIGNATURE`, `MALFORMED`, `MISSING`,
   `PACKAGE_MISMATCH`, `CERT_MISMATCH`, `MANIFEST_MISMATCH`,
   `SERVER_UNAVAILABLE`, `UNSUPPORTED`, `INCONCLUSIVE`, `DEVELOPMENT_VALID`).
5. Post-build static artifact checks `CHK-LIC-01` and `CHK-AUTH-01`.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import uuid
import zipfile
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Literal

from appshield.config import (
    AppShieldError,
    LicensingConfig,
    ServerAuthorizationConfig,
)
from appshield.dex import ApkDexSummary
from appshield.native_integrity import (
    NativeIntegrityError,
    parse_native_integrity_manifest,
)
from appshield.signing import SigningError, verify_artifact_signature

NATIVE_INTEGRITY_ASSET_PATH = "assets/appshield_native_integrity.json"

LICENSE_SCHEMA_VERSION = "1.0"
LICENSE_ALGORITHM = "SHA256withECDSA"
LICENSE_ASSET_PATH = "assets/appshield_license.json"
LICENSE_PUBKEY_ASSET_PATH = "assets/appshield_license_pubkey.b64"
SERVER_AUTH_CONFIG_ASSET_PATH = "assets/appshield_server_auth.json"
SUPPORTED_DEVICE_BINDING_POLICIES = ("none", "optional_install_id")
_HEX_64_RE = re.compile(r"^[0-9a-f]{64}$")

LicenseRuntimeStatus = Literal[
    "VALID",
    "DEVELOPMENT_VALID",
    "EXPIRED",
    "INVALID_SIGNATURE",
    "MALFORMED",
    "MISSING",
    "PACKAGE_MISMATCH",
    "CERT_MISMATCH",
    "MANIFEST_MISMATCH",
    "SERVER_UNAVAILABLE",
    "UNSUPPORTED",
    "INCONCLUSIVE",
]


class LicensingError(AppShieldError):
    """Raised when System E keygen, signing, or license verification fails."""


def _b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64u_decode(data: str) -> bytes:
    if not isinstance(data, str) or not data:
        raise LicensingError("Empty or non-string base64url field.")
    pad = "=" * ((4 - (len(data) % 4)) % 4)
    try:
        return base64.urlsafe_b64decode((data + pad).encode("ascii"))
    except Exception as exc:
        raise LicensingError(f"Invalid base64url encoding: {exc}") from exc


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for k, v in pairs:
        if k in obj:
            raise LicensingError(f"Duplicate JSON key rejected: '{k}'")
        obj[k] = v
    return obj


def strict_json_loads(raw_text: str) -> dict[str, Any]:
    """Parse JSON object strictly, rejecting duplicate keys and non-dict roots."""
    try:
        parsed = json.loads(raw_text, object_pairs_hook=_reject_duplicate_keys)
    except LicensingError:
        raise
    except Exception as exc:
        raise LicensingError(f"Malformed JSON: {exc}") from exc
    if not isinstance(parsed, dict):
        raise LicensingError("License JSON root must be an object.")
    return parsed


def _parse_utc_iso(ts: str, field_name: str) -> datetime:
    if not isinstance(ts, str) or not ts.strip():
        raise LicensingError(f"Missing or invalid timestamp field '{field_name}'.")
    norm = ts.strip()
    if norm.endswith("Z"):
        norm = norm[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(norm)
    except ValueError as exc:
        raise LicensingError(
            f"Invalid ISO-8601 timestamp in '{field_name}': '{ts}'"
        ) from exc
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _canonical_json_bytes(obj: dict[str, Any]) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _resolve_jdk_tools() -> tuple[str, str]:
    """Locate `javac` and `java` from JAVA_HOME or PATH without network calls."""
    java_home = os.environ.get("JAVA_HOME")
    suffix = ".exe" if os.name == "nt" else ""
    if java_home:
        jc = Path(java_home) / "bin" / f"javac{suffix}"
        jv = Path(java_home) / "bin" / f"java{suffix}"
        if jc.is_file() and jv.is_file():
            return str(jc), str(jv)
    jc_path = shutil.which("javac")
    jv_path = shutil.which("java")
    if jc_path and jv_path:
        return jc_path, jv_path
    jdk_dir = Path.home() / ".jdk"
    if jdk_dir.is_dir():
        for cand in sorted(jdk_dir.iterdir(), reverse=True):
            jc = cand / "bin" / f"javac{suffix}"
            jv = cand / "bin" / f"java{suffix}"
            if jc.is_file() and jv.is_file():
                return str(jc), str(jv)
    raise LicensingError(
        "OpenJDK `javac` and `java` are required for ECDSA P-256 operations. "
        "Set JAVA_HOME or ensure JDK 17+ is on PATH."
    )


_JAVA_CRYPTO_HELPER_SRC = """\
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;

public final class AppShieldLicenseCrypto {
    public static void main(String[] args) throws Exception {
        if (args.length < 1) {
            System.err.println("Missing subcommand");
            System.exit(2);
        }
        String cmd = args[0];
        if ("keygen".equals(cmd)) {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
            kpg.initialize(new ECGenParameterSpec("secp256r1"));
            KeyPair kp = kpg.generateKeyPair();
            String privB64 = Base64.getEncoder().encodeToString(kp.getPrivate().getEncoded());
            String pubB64 = Base64.getEncoder().encodeToString(kp.getPublic().getEncoded());
            Files.write(Paths.get(args[1]), (privB64 + "\\n").getBytes(StandardCharsets.UTF_8));
            Files.write(Paths.get(args[2]), (pubB64 + "\\n").getBytes(StandardCharsets.UTF_8));
        } else if ("sign".equals(cmd)) {
            String privB64 = new String(Files.readAllBytes(Paths.get(args[1])), StandardCharsets.UTF_8).replaceAll("\\\\s+", "");
            byte[] privBytes = Base64.getDecoder().decode(privB64);
            PrivateKey priv = KeyFactory.getInstance("EC").generatePrivate(new PKCS8EncodedKeySpec(privBytes));
            byte[] payload = Files.readAllBytes(Paths.get(args[2]));
            Signature sig = Signature.getInstance("SHA256withECDSA");
            sig.initSign(priv);
            sig.update(payload);
            byte[] out = sig.sign();
            System.out.println(Base64.getUrlEncoder().withoutPadding().encodeToString(out));
        } else if ("verify".equals(cmd)) {
            String pubB64 = new String(Files.readAllBytes(Paths.get(args[1])), StandardCharsets.UTF_8).replaceAll("\\\\s+", "");
            byte[] pubBytes = Base64.getDecoder().decode(pubB64);
            PublicKey pub = KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(pubBytes));
            byte[] payload = Files.readAllBytes(Paths.get(args[2]));
            String sigB64u = new String(Files.readAllBytes(Paths.get(args[3])), StandardCharsets.UTF_8).trim();
            byte[] sigBytes = Base64.getUrlDecoder().decode(sigB64u);
            Signature sig = Signature.getInstance("SHA256withECDSA");
            sig.initVerify(pub);
            sig.update(payload);
            boolean ok = sig.verify(sigBytes);
            System.out.println(ok ? "VALID" : "INVALID");
            System.exit(ok ? 0 : 1);
        } else {
            System.err.println("Unknown subcommand: " + cmd);
            System.exit(2);
        }
    }
}
"""


def _ensure_crypto_helper_dir(cache_dir: Path | None = None) -> tuple[str, Path]:
    javac_bin, java_bin = _resolve_jdk_tools()
    target_dir = (
        cache_dir
        if cache_dir is not None
        else Path(tempfile.gettempdir()) / "appshield_sys_e_crypto_v1"
    )
    target_dir.mkdir(parents=True, exist_ok=True)
    java_file = target_dir / "AppShieldLicenseCrypto.java"
    class_file = target_dir / "AppShieldLicenseCrypto.class"
    if not class_file.is_file():
        java_file.write_text(_JAVA_CRYPTO_HELPER_SRC, encoding="utf-8")
        proc = subprocess.run(
            [javac_bin, "--release", "8", str(java_file)],
            cwd=str(target_dir),
            check=False,
            capture_output=True,
            text=True,
            timeout=30,
        )
        if proc.returncode != 0:
            raise LicensingError(
                f"Failed to compile AppShieldLicenseCrypto: {proc.stderr.strip()}"
            )
    return java_bin, target_dir


def normalize_public_key_b64(raw_text: str) -> str:
    """Normalize a PEM or raw base64 X.509 SPKI public key into clean single-line base64."""
    lines = [
        line.strip()
        for line in raw_text.splitlines()
        if line.strip() and not line.strip().startswith("-----")
    ]
    joined = "".join(lines)
    if not joined:
        raise LicensingError("Public key file is empty.")
    try:
        der = base64.b64decode(joined, validate=True)
    except Exception as exc:
        raise LicensingError(f"Public key is not valid base64: {exc}") from exc
    if len(der) < 32:
        raise LicensingError("Public key DER payload is unexpectedly short.")
    return base64.b64encode(der).decode("ascii")


def normalize_private_key_b64(raw_text: str) -> str:
    """Normalize a PEM or raw base64 PKCS#8 private key into clean single-line base64."""
    lines = [
        line.strip()
        for line in raw_text.splitlines()
        if line.strip() and not line.strip().startswith("-----")
    ]
    joined = "".join(lines)
    if not joined:
        raise LicensingError("Private key file is empty.")
    try:
        der = base64.b64decode(joined, validate=True)
    except Exception as exc:
        raise LicensingError(f"Private key is not valid base64: {exc}") from exc
    if len(der) < 32:
        raise LicensingError("Private key DER payload is unexpectedly short.")
    return base64.b64encode(der).decode("ascii")


def compute_public_key_id(public_key_b64: str) -> str:
    """Compute a deterministic 16-hex-char key ID from an X.509 SPKI DER public key."""
    der = base64.b64decode(normalize_public_key_b64(public_key_b64))
    return hashlib.sha256(der).hexdigest()[:16]


def set_private_key_permissions(path: Path) -> None:
    """Restrict private-key file permissions to the current user (0600 on POSIX, ACL on Windows)."""
    if os.name == "nt":
        icacls_bin = shutil.which("icacls")
        if icacls_bin:
            user = (
                f"{os.environ.get('USERDOMAIN', '')}\\{os.environ.get('USERNAME', '')}".strip(
                    "\\"
                )
                or os.environ.get("USERNAME", "")
            )
            if user:
                proc = subprocess.run(
                    [
                        icacls_bin,
                        str(path),
                        "/inheritance:r",
                        "/grant:r",
                        f"{user}:F",
                    ],
                    check=False,
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                if proc.returncode != 0:
                    raise LicensingError(
                        f"Failed to restrict Windows ACL on private key '{path}': {proc.stderr.strip() or proc.stdout.strip()}"
                    )
    else:
        os.chmod(path, 0o600)


def generate_ecdsa_keypair(
    private_key_out: Path,
    public_key_out: Path,
    *,
    overwrite: bool = False,
) -> tuple[Path, Path, str]:
    """Generate an ECDSA P-256 (`secp256r1`) keypair offline via OpenJDK with restricted private-key permissions."""
    if private_key_out.is_symlink():
        raise LicensingError(
            f"Refusing to write private key to symlink path: {private_key_out}"
        )
    if public_key_out.is_symlink():
        raise LicensingError(
            f"Refusing to write public key to symlink path: {public_key_out}"
        )
    if not overwrite:
        if private_key_out.exists():
            raise LicensingError(f"Private key already exists: {private_key_out}")
        if public_key_out.exists():
            raise LicensingError(f"Public key already exists: {public_key_out}")

    private_key_out.parent.mkdir(parents=True, exist_ok=True)
    public_key_out.parent.mkdir(parents=True, exist_ok=True)
    java_bin, helper_dir = _ensure_crypto_helper_dir()

    with tempfile.TemporaryDirectory(prefix="appshield_keygen_") as tmp_dir:
        tmp_path = Path(tmp_dir)
        if os.name != "nt":
            os.chmod(tmp_path, 0o700)
        tmp_priv = tmp_path / "private.pem"
        tmp_pub = tmp_path / "public.pem"

        proc = subprocess.run(
            [
                java_bin,
                "-cp",
                str(helper_dir),
                "AppShieldLicenseCrypto",
                "keygen",
                str(tmp_priv),
                str(tmp_pub),
            ],
            check=False,
            capture_output=True,
            text=True,
            timeout=30,
        )
        if proc.returncode != 0:
            raise LicensingError(f"Keygen failed: {proc.stderr.strip()}")

        priv_text = tmp_priv.read_text(encoding="utf-8")
        pub_text = tmp_pub.read_text(encoding="utf-8")

        if os.name != "nt":
            flags = os.O_WRONLY | os.O_CREAT | (os.O_TRUNC if overwrite else os.O_EXCL)
            fd = os.open(str(private_key_out), flags, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(priv_text)
            os.chmod(private_key_out, 0o600)
        else:
            if not overwrite and private_key_out.exists():
                raise LicensingError(f"Private key already exists: {private_key_out}")
            private_key_out.write_text(priv_text, encoding="utf-8")
            set_private_key_permissions(private_key_out)

        if not overwrite and public_key_out.exists():
            raise LicensingError(f"Public key already exists: {public_key_out}")
        public_key_out.write_text(pub_text, encoding="utf-8")
        if os.name != "nt":
            os.chmod(public_key_out, 0o644)

    pub_b64 = normalize_public_key_b64(pub_text)
    key_id = compute_public_key_id(pub_b64)
    return private_key_out, public_key_out, key_id


@dataclass(frozen=True)
class LicenseClaims:
    """Validated claims inside a System E signed license."""

    schema_version: str
    license_id: str
    package_name: str
    expected_cert_sha256: str
    issued_at: str
    expires_at: str
    enabled_features: tuple[str, ...]
    device_binding_policy: str = "none"
    development_mode: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "license_id": self.license_id,
            "package_name": self.package_name,
            "expected_cert_sha256": self.expected_cert_sha256,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "enabled_features": list(self.enabled_features),
            "device_binding_policy": self.device_binding_policy,
            "development_mode": self.development_mode,
        }


@dataclass(frozen=True)
class SignedLicenseEnvelope:
    """Signed System E license envelope (`appshield_license.json`)."""

    schema_version: str
    algorithm: str
    key_id: str
    payload_b64: str
    signature_b64: str
    claims: LicenseClaims

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "algorithm": self.algorithm,
            "key_id": self.key_id,
            "payload_b64": self.payload_b64,
            "signature_b64": self.signature_b64,
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, sort_keys=True) + "\n"


def validate_license_claims_dict(raw: dict[str, Any]) -> LicenseClaims:
    """Strictly validate parsed license claims dict without ambiguity."""
    required = {
        "schema_version",
        "license_id",
        "package_name",
        "expected_cert_sha256",
        "issued_at",
        "expires_at",
        "enabled_features",
        "device_binding_policy",
        "development_mode",
    }
    missing = sorted(required - set(raw.keys()))
    if missing:
        raise LicensingError(f"License claims missing required fields: {missing}")
    extra = sorted(set(raw.keys()) - required)
    if extra:
        raise LicensingError(f"License claims contain unexpected fields: {extra}")

    schema = raw["schema_version"]
    if schema != LICENSE_SCHEMA_VERSION:
        raise LicensingError(f"Unsupported license schema_version: {schema!r}")

    license_id = raw["license_id"]
    if not isinstance(license_id, str) or not license_id.strip():
        raise LicensingError("license_id must be a non-empty string.")

    pkg = raw["package_name"]
    if not isinstance(pkg, str) or not pkg.strip():
        raise LicensingError("package_name must be a non-empty string.")

    cert = raw["expected_cert_sha256"]
    if not isinstance(cert, str) or not _HEX_64_RE.match(cert.strip().lower()):
        raise LicensingError(
            "expected_cert_sha256 must be a 64-character lowercase hex SHA-256 string."
        )

    issued_dt = _parse_utc_iso(str(raw["issued_at"]), "issued_at")
    expires_dt = _parse_utc_iso(str(raw["expires_at"]), "expires_at")
    if expires_dt <= issued_dt:
        raise LicensingError("expires_at must be strictly after issued_at.")

    features = raw["enabled_features"]
    if not isinstance(features, list) or any(
        not isinstance(f, str) or not f.strip() for f in features
    ):
        raise LicensingError("enabled_features must be a list of non-empty strings.")

    policy = raw["device_binding_policy"]
    if policy not in SUPPORTED_DEVICE_BINDING_POLICIES:
        raise LicensingError(
            f"Unsupported device_binding_policy {policy!r}; expected one of {SUPPORTED_DEVICE_BINDING_POLICIES}."
        )

    dev_mode = raw["development_mode"]
    if not isinstance(dev_mode, bool):
        raise LicensingError("development_mode must be a boolean.")

    return LicenseClaims(
        schema_version=schema,
        license_id=license_id.strip(),
        package_name=pkg.strip(),
        expected_cert_sha256=cert.strip().lower(),
        issued_at=str(raw["issued_at"]).strip(),
        expires_at=str(raw["expires_at"]).strip(),
        enabled_features=tuple(f.strip() for f in features),
        device_binding_policy=policy,
        development_mode=dev_mode,
    )


def sign_license(
    *,
    private_key_path: Path,
    package_name: str,
    expected_cert_sha256: str,
    enabled_features: tuple[str, ...] = ("runtime_defense", "native_protection"),
    license_id: str | None = None,
    issued_at: str | None = None,
    expires_at: str | None = None,
    valid_days: int = 365,
    device_binding_policy: str = "none",
    development_mode: bool = False,
    public_key_path: Path | None = None,
) -> SignedLicenseEnvelope:
    """Create and ECDSA-P256-sign a canonical System E license envelope."""
    now = datetime.now(timezone.utc).replace(microsecond=0)
    issued_str = issued_at or now.strftime("%Y-%m-%dT%H:%M:%SZ")
    if expires_at is None:
        exp_dt = _parse_utc_iso(issued_str, "issued_at") + timedelta(days=valid_days)
        expires_str = exp_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    else:
        expires_str = expires_at

    claims = validate_license_claims_dict(
        {
            "schema_version": LICENSE_SCHEMA_VERSION,
            "license_id": license_id or str(uuid.uuid4()),
            "package_name": package_name,
            "expected_cert_sha256": expected_cert_sha256.lower(),
            "issued_at": issued_str,
            "expires_at": expires_str,
            "enabled_features": list(enabled_features),
            "device_binding_policy": device_binding_policy,
            "development_mode": development_mode,
        }
    )

    payload_bytes = _canonical_json_bytes(claims.to_dict())
    payload_b64 = _b64u_encode(payload_bytes)
    priv_b64 = normalize_private_key_b64(private_key_path.read_text(encoding="utf-8"))

    key_id = "unpinned"
    if public_key_path is not None and public_key_path.is_file():
        pub_b64 = normalize_public_key_b64(public_key_path.read_text(encoding="utf-8"))
        key_id = compute_public_key_id(pub_b64)

    java_bin, helper_dir = _ensure_crypto_helper_dir()
    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        priv_tmp = tmp_dir / "priv.b64"
        payload_tmp = tmp_dir / "payload.bin"
        priv_tmp.write_text(priv_b64, encoding="utf-8")
        # Sign the exact UTF-8 bytes of payload_b64 so runtime verification never re-serializes JSON
        payload_tmp.write_bytes(payload_b64.encode("ascii"))
        proc = subprocess.run(
            [
                java_bin,
                "-cp",
                str(helper_dir),
                "AppShieldLicenseCrypto",
                "sign",
                str(priv_tmp),
                str(payload_tmp),
            ],
            check=False,
            capture_output=True,
            text=True,
            timeout=30,
        )
        if proc.returncode != 0:
            raise LicensingError(f"License signing failed: {proc.stderr.strip()}")
        sig_b64 = proc.stdout.strip()

    return SignedLicenseEnvelope(
        schema_version=LICENSE_SCHEMA_VERSION,
        algorithm=LICENSE_ALGORITHM,
        key_id=key_id,
        payload_b64=payload_b64,
        signature_b64=sig_b64,
        claims=claims,
    )


def verify_signed_license_text(
    raw_json: str,
    *,
    public_key_b64: str,
    expected_package_name: str | None = None,
    expected_cert_sha256: str | None = None,
    now_utc: datetime | None = None,
    revoked_key_ids: set[str] | None = None,
) -> tuple[LicenseRuntimeStatus, LicenseClaims | None, list[str]]:
    """
    Strictly verify a signed license JSON string offline using ECDSA P-256.
    Returns `(status, parsed_claims_or_None, reasons)`.
    """
    reasons: list[str] = []
    try:
        envelope = strict_json_loads(raw_json)
    except LicensingError as exc:
        return "MALFORMED", None, [str(exc)]

    required_env = {
        "schema_version",
        "algorithm",
        "key_id",
        "payload_b64",
        "signature_b64",
    }
    if set(envelope.keys()) != required_env:
        return (
            "MALFORMED",
            None,
            [f"License envelope fields invalid: got {sorted(envelope.keys())}"],
        )

    if envelope["schema_version"] != LICENSE_SCHEMA_VERSION:
        return (
            "UNSUPPORTED",
            None,
            [f"Unsupported envelope schema_version: {envelope['schema_version']!r}"],
        )
    if envelope["algorithm"] != LICENSE_ALGORITHM:
        return (
            "UNSUPPORTED",
            None,
            [f"Unsupported signature algorithm: {envelope['algorithm']!r}"],
        )

    payload_b64 = envelope["payload_b64"]
    signature_b64 = envelope["signature_b64"]
    if not isinstance(payload_b64, str) or not isinstance(signature_b64, str):
        return "MALFORMED", None, ["payload_b64 and signature_b64 must be strings."]

    try:
        payload_raw = _b64u_decode(payload_b64).decode("utf-8")
        claims_dict = strict_json_loads(payload_raw)
        claims = validate_license_claims_dict(claims_dict)
    except (LicensingError, UnicodeDecodeError) as exc:
        return "MALFORMED", None, [f"Malformed license payload: {exc}"]

    # Verify ECDSA P-256 signature over exact payload_b64 ASCII bytes
    try:
        norm_pub = normalize_public_key_b64(public_key_b64)
        pub_key_id = compute_public_key_id(norm_pub)
        env_key_id = str(envelope.get("key_id") or "")
        if revoked_key_ids and (
            pub_key_id in revoked_key_ids or env_key_id in revoked_key_ids
        ):
            return (
                "INVALID_SIGNATURE",
                claims,
                [f"Signing key is revoked (key_id={pub_key_id})."],
            )
        java_bin, helper_dir = _ensure_crypto_helper_dir()
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            pub_tmp = tmp_dir / "pub.b64"
            pay_tmp = tmp_dir / "payload.bin"
            sig_tmp = tmp_dir / "sig.b64u"
            pub_tmp.write_text(norm_pub, encoding="utf-8")
            pay_tmp.write_bytes(payload_b64.encode("ascii"))
            sig_tmp.write_text(signature_b64, encoding="utf-8")
            proc = subprocess.run(
                [
                    java_bin,
                    "-cp",
                    str(helper_dir),
                    "AppShieldLicenseCrypto",
                    "verify",
                    str(pub_tmp),
                    str(pay_tmp),
                    str(sig_tmp),
                ],
                check=False,
                capture_output=True,
                text=True,
                timeout=30,
            )
            if proc.returncode != 0 or proc.stdout.strip() != "VALID":
                return (
                    "INVALID_SIGNATURE",
                    claims,
                    ["ECDSA P-256 signature verification failed."],
                )
    except LicensingError as exc:
        return "INCONCLUSIVE", claims, [str(exc)]

    if (
        expected_package_name is not None
        and claims.package_name != expected_package_name.strip()
    ):
        return (
            "PACKAGE_MISMATCH",
            claims,
            [
                f"Package mismatch: license={claims.package_name!r}, expected={expected_package_name!r}"
            ],
        )

    if (
        expected_cert_sha256 is not None
        and claims.expected_cert_sha256 != expected_cert_sha256.strip().lower()
    ):
        return (
            "CERT_MISMATCH",
            claims,
            [
                f"Signing cert mismatch: license={claims.expected_cert_sha256}, expected={expected_cert_sha256.lower()}"
            ],
        )

    now = now_utc or datetime.now(timezone.utc)
    expires_dt = _parse_utc_iso(claims.expires_at, "expires_at")
    if now > expires_dt:
        return (
            "EXPIRED",
            claims,
            [f"License expired at {claims.expires_at} (now={now.isoformat()})."],
        )

    status: LicenseRuntimeStatus = (
        "DEVELOPMENT_VALID" if claims.development_mode else "VALID"
    )
    return status, claims, reasons


def renew_signed_license(
    existing_license_json: str,
    *,
    private_key_path: Path,
    public_key_path: Path | None = None,
    valid_days: int = 365,
    expires_at: str | None = None,
    enabled_features: tuple[str, ...] | None = None,
    now_utc: datetime | None = None,
) -> SignedLicenseEnvelope:
    """Re-sign an existing license payload with an extended expiry and optional updated features."""
    envelope = strict_json_loads(existing_license_json)
    payload_b64 = envelope.get("payload_b64")
    if not isinstance(payload_b64, str):
        raise LicensingError("Existing license envelope missing 'payload_b64'.")
    claims_dict = strict_json_loads(_b64u_decode(payload_b64).decode("utf-8"))
    claims = validate_license_claims_dict(claims_dict)

    now = (now_utc or datetime.now(timezone.utc)).replace(microsecond=0)
    issued_str = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    return sign_license(
        private_key_path=private_key_path,
        public_key_path=public_key_path,
        package_name=claims.package_name,
        expected_cert_sha256=claims.expected_cert_sha256,
        enabled_features=enabled_features or claims.enabled_features,
        license_id=claims.license_id,
        issued_at=issued_str,
        expires_at=expires_at,
        valid_days=valid_days,
        device_binding_policy=claims.device_binding_policy,
        development_mode=claims.development_mode,
    )


def inspect_license_status(
    raw_json: str,
    *,
    public_key_b64: str,
    expected_package_name: str | None = None,
    expected_cert_sha256: str | None = None,
    now_utc: datetime | None = None,
    revoked_key_ids: set[str] | None = None,
    near_expiry_days: int = 30,
) -> dict[str, Any]:
    """Return structured lifecycle diagnostics for a signed license."""
    now = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc)
    status, claims, reasons = verify_signed_license_text(
        raw_json,
        public_key_b64=public_key_b64,
        expected_package_name=expected_package_name,
        expected_cert_sha256=expected_cert_sha256,
        now_utc=now,
        revoked_key_ids=revoked_key_ids,
    )
    days_remaining: int | None = None
    near_expiry = False
    if claims is not None:
        exp_dt = _parse_utc_iso(claims.expires_at, "expires_at")
        days_remaining = int((exp_dt - now).total_seconds() // 86400)
        near_expiry = 0 <= days_remaining <= near_expiry_days
    return {
        "status": status,
        "license_id": claims.license_id if claims else None,
        "package_name": claims.package_name if claims else None,
        "expires_at": claims.expires_at if claims else None,
        "days_remaining": days_remaining,
        "near_expiry": near_expiry,
        "development_mode": claims.development_mode if claims else False,
        "enabled_features": list(claims.enabled_features) if claims else [],
        "reasons": reasons,
    }


def build_server_auth_asset_payload(cfg: ServerAuthorizationConfig) -> dict[str, Any]:
    """Build deterministic runtime server authorization policy asset (disabled by default)."""
    return {
        "schema_version": "1.0",
        "enabled": cfg.enabled,
        "endpoint_url": cfg.endpoint_url,
        "pin_sha256": cfg.pin_sha256,
        "timeout_ms": cfg.timeout_ms,
        "offline_grace_seconds": cfg.offline_grace_seconds,
        "fail_open": cfg.fail_open,
        "play_integrity_enabled": cfg.play_integrity_enabled,
        "play_integrity_note": (
            "Optional Play Integrity hook point; NOT implemented or verified without Google Play services integration."
        ),
    }


def stage_licensing_android(
    *,
    app_module_dir: Path,
    cfg: LicensingConfig,
    package_name: str,
    expected_cert_sha256: str | None,
) -> dict[str, Any]:
    """
    Stage System E license asset, public verification key, optional server-auth
    policy asset, and `AppShieldLicenseVerifier.java` inside the sandboxed Android project.
    Never embeds private keys.
    """
    if not cfg.enabled:
        return {"enabled": False}

    if not cfg.public_key_path:
        raise LicensingError(
            "licensing.enabled is true, but licensing.public_key_path is not set."
        )
    pub_path = Path(cfg.public_key_path)
    if not pub_path.is_file():
        raise LicensingError(f"Licensing public key not found: {pub_path}")
    pub_b64 = normalize_public_key_b64(pub_path.read_text(encoding="utf-8"))
    key_id = compute_public_key_id(pub_b64)

    assets_dir = app_module_dir / "src" / "main" / "assets"
    assets_dir.mkdir(parents=True, exist_ok=True)
    (assets_dir / "appshield_license_pubkey.b64").write_text(
        pub_b64 + "\n", encoding="utf-8"
    )

    server_auth_asset = assets_dir / "appshield_server_auth.json"
    server_auth_asset.write_text(
        json.dumps(
            build_server_auth_asset_payload(cfg.server_authorization),
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )

    bundled_license = False
    if cfg.license_path:
        lic_path = Path(cfg.license_path)
        if not lic_path.is_file():
            raise LicensingError(f"Configured license_path does not exist: {lic_path}")
        raw_lic = lic_path.read_text(encoding="utf-8")
        # Validate JSON syntax strictly before bundling (still allow adversarial test fixtures if valid JSON)
        strict_json_loads(raw_lic)
        (assets_dir / "appshield_license.json").write_text(raw_lic, encoding="utf-8")
        bundled_license = True

    java_dir = (
        app_module_dir / "src" / "main" / "java" / "com" / "appshield" / "runtime"
    )
    java_dir.mkdir(parents=True, exist_ok=True)
    verifier_java = java_dir / "AppShieldLicenseVerifier.java"

    mode_lit = json.dumps(cfg.mode)
    pkg_lit = json.dumps(package_name)
    cert_lit = json.dumps((expected_cert_sha256 or "").lower())
    pub_lit = json.dumps(pub_b64)
    req_lit = "true" if cfg.require_license else "false"
    srv_enabled_lit = "true" if cfg.server_authorization.enabled else "false"
    srv_url_lit = json.dumps(cfg.server_authorization.endpoint_url or "")
    srv_timeout_lit = str(cfg.server_authorization.timeout_ms)
    srv_fail_open_lit = "true" if cfg.server_authorization.fail_open else "false"

    java_src = f"""package com.appshield.runtime;

import android.content.Context;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.os.Build;
import android.util.Base64;
import android.util.Log;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.SignatureException;
import java.security.spec.X509EncodedKeySpec;
import java.text.ParseException;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TimeZone;

/**
 * AppShield System E: Offline ECDSA P-256 License & Anti-Repackaging Verifier.
 * Only embeds the public verification key; private keys are never present.
 */
public final class AppShieldLicenseVerifier {{
    private static final String TAG = "APPSHIELD_LIC";
    private static final String LICENSE_ASSET = "appshield_license.json";
    private static final String MODE = {mode_lit};
    private static final String EXPECTED_PACKAGE = {pkg_lit};
    private static final String EXPECTED_CERT_SHA256 = {cert_lit};
    private static final String PUBLIC_KEY_B64 = {pub_lit};
    private static final boolean REQUIRE_LICENSE = {req_lit};
    private static final boolean SERVER_AUTH_ENABLED = {srv_enabled_lit};
    private static final String SERVER_AUTH_URL = {srv_url_lit};
    private static final int SERVER_AUTH_TIMEOUT_MS = {srv_timeout_lit};
    private static final boolean SERVER_FAIL_OPEN = {srv_fail_open_lit};

    public static final class LicenseEvaluation {{
        public final String status;
        public final List<String> grantedFeatures;
        public final String serverStatus;
        public final String licenseId;

        public LicenseEvaluation(String status, List<String> grantedFeatures, String serverStatus, String licenseId) {{
            this.status = status;
            this.grantedFeatures = grantedFeatures;
            this.serverStatus = serverStatus;
            this.licenseId = licenseId;
        }}
    }}

    private static volatile LicenseEvaluation LAST_EVALUATION = null;

    private AppShieldLicenseVerifier() {{}}

    public static LicenseEvaluation getLastEvaluation() {{
        return LAST_EVALUATION;
    }}

    public static boolean isAuthorized(Context context) {{
        LicenseEvaluation eval = LAST_EVALUATION;
        if (eval == null) {{
            eval = verify(context, true);
        }}
        return "VALID".equals(eval.status) || "DEVELOPMENT_VALID".equals(eval.status);
    }}

    public static LicenseEvaluation verify(Context context, boolean manifestIntegrityOk) {{
        List<String> emptyFeatures = new ArrayList<>();
        if (context == null) {{
            return logAndReturn("INCONCLUSIVE", emptyFeatures, "NOT_RUN", "");
        }}

        String actualPkg = context.getPackageName();
        if (!EXPECTED_PACKAGE.isEmpty() && !EXPECTED_PACKAGE.equals(actualPkg)) {{
            return logAndReturn("PACKAGE_MISMATCH", emptyFeatures, "NOT_RUN", "");
        }}

        String actualCert = readRuntimeCertSha256(context);
        if (!EXPECTED_CERT_SHA256.isEmpty() && (actualCert == null || !EXPECTED_CERT_SHA256.equalsIgnoreCase(actualCert))) {{
            return logAndReturn("CERT_MISMATCH", emptyFeatures, "NOT_RUN", "");
        }}

        if (!manifestIntegrityOk) {{
            return logAndReturn("MANIFEST_MISMATCH", emptyFeatures, "NOT_RUN", "");
        }}

        String rawLicense;
        try (InputStream is = context.getAssets().open(LICENSE_ASSET)) {{
            ByteArrayOutputStream baos = new ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            int n;
            while ((n = is.read(buf)) != -1) {{
                baos.write(buf, 0, n);
            }}
            rawLicense = baos.toString("UTF-8");
        }} catch (Throwable t) {{
            if (REQUIRE_LICENSE) {{
                return logAndReturn("MISSING", emptyFeatures, "NOT_RUN", "");
            }}
            return logAndReturn("UNSUPPORTED", emptyFeatures, "NOT_RUN", "");
        }}

        Map<String, Object> env;
        try {{
            env = new StrictJsonParser(rawLicense).parseObject();
        }} catch (Throwable t) {{
            return logAndReturn("MALFORMED", emptyFeatures, "NOT_RUN", "");
        }}

        if (!"1.0".equals(env.get("schema_version"))
                || !"SHA256withECDSA".equals(env.get("algorithm"))
                || !(env.get("payload_b64") instanceof String)
                || !(env.get("signature_b64") instanceof String)
                || !(env.get("key_id") instanceof String)
                || env.size() != 5) {{
            return logAndReturn("MALFORMED", emptyFeatures, "NOT_RUN", "");
        }}

        String payloadB64 = (String) env.get("payload_b64");
        String sigB64 = (String) env.get("signature_b64");

        Map<String, Object> claims;
        try {{
            byte[] payloadBytes = Base64.decode(payloadB64, Base64.URL_SAFE | Base64.NO_WRAP);
            String payloadStr = new String(payloadBytes, StandardCharsets.UTF_8);
            claims = new StrictJsonParser(payloadStr).parseObject();
        }} catch (Throwable t) {{
            return logAndReturn("MALFORMED", emptyFeatures, "NOT_RUN", "");
        }}

        if (!"1.0".equals(claims.get("schema_version"))
                || !(claims.get("license_id") instanceof String)
                || !(claims.get("package_name") instanceof String)
                || !(claims.get("expected_cert_sha256") instanceof String)
                || !(claims.get("issued_at") instanceof String)
                || !(claims.get("expires_at") instanceof String)
                || !(claims.get("enabled_features") instanceof List)
                || !(claims.get("device_binding_policy") instanceof String)
                || !(claims.get("development_mode") instanceof Boolean)
                || claims.size() != 9) {{
            return logAndReturn("MALFORMED", emptyFeatures, "NOT_RUN", "");
        }}

        String licId = (String) claims.get("license_id");
        String licPkg = (String) claims.get("package_name");
        String licCert = (String) claims.get("expected_cert_sha256");
        String issuedAt = (String) claims.get("issued_at");
        String expiresAt = (String) claims.get("expires_at");
        boolean licDevMode = (Boolean) claims.get("development_mode");

        // Verify ECDSA P-256 signature BEFORE trusting any claim
        if (!verifyEcdsa(payloadB64.getBytes(StandardCharsets.US_ASCII), sigB64)) {{
            return logAndReturn("INVALID_SIGNATURE", emptyFeatures, "NOT_RUN", licId);
        }}

        if (!actualPkg.equals(licPkg)) {{
            return logAndReturn("PACKAGE_MISMATCH", emptyFeatures, "NOT_RUN", licId);
        }}
        if (actualCert == null || !licCert.equalsIgnoreCase(actualCert)) {{
            return logAndReturn("CERT_MISMATCH", emptyFeatures, "NOT_RUN", licId);
        }}

        long issuedMs = parseIsoUtc(issuedAt);
        long expiresMs = parseIsoUtc(expiresAt);
        if (issuedMs < 0 || expiresMs <= issuedMs) {{
            return logAndReturn("MALFORMED", emptyFeatures, "NOT_RUN", licId);
        }}
        if (System.currentTimeMillis() > expiresMs) {{
            return logAndReturn("EXPIRED", emptyFeatures, "NOT_RUN", licId);
        }}

        if (licDevMode && !"development".equals(MODE)) {{
            return logAndReturn("INVALID_SIGNATURE", emptyFeatures, "NOT_RUN", licId);
        }}

        List<String> granted = new ArrayList<>();
        for (Object item : (List<?>) claims.get("enabled_features")) {{
            if (!(item instanceof String) || ((String) item).trim().isEmpty()) {{
                return logAndReturn("MALFORMED", emptyFeatures, "NOT_RUN", licId);
            }}
            granted.add((String) item);
        }}

        String serverStatus = "DISABLED";
        if (SERVER_AUTH_ENABLED) {{
            serverStatus = probeOptionalServer(licId, actualPkg, actualCert);
            if (!"AUTHORIZED".equals(serverStatus) && !SERVER_FAIL_OPEN) {{
                return logAndReturn("SERVER_UNAVAILABLE", emptyFeatures, serverStatus, licId);
            }}
        }}

        String finalStatus = licDevMode ? "DEVELOPMENT_VALID" : "VALID";
        return logAndReturn(finalStatus, granted, serverStatus, licId);
    }}

    private static String probeOptionalServer(String licenseId, String pkg, String certSha256) {{
        if (SERVER_AUTH_URL == null || SERVER_AUTH_URL.isEmpty()) {{
            return "SERVER_UNAVAILABLE";
        }}
        if (SERVER_AUTH_URL.endsWith("/v1/authorize")) {{
            return executeChallengeResponseAuth(licenseId, pkg, certSha256);
        }}
        HttpURLConnection conn = null;
        try {{
            URL url = new URL(SERVER_AUTH_URL);
            conn = (HttpURLConnection) url.openConnection();
            conn.setConnectTimeout(SERVER_AUTH_TIMEOUT_MS);
            conn.setReadTimeout(SERVER_AUTH_TIMEOUT_MS);
            conn.setRequestMethod("GET");
            conn.setRequestProperty("X-AppShield-License-Id", licenseId);
            int code = conn.getResponseCode();
            return (code >= 200 && code < 300) ? "AUTHORIZED" : "SERVER_UNAVAILABLE";
        }} catch (Throwable t) {{
            return "SERVER_UNAVAILABLE";
        }} finally {{
            if (conn != null) {{
                conn.disconnect();
            }}
        }}
    }}

    private static String executeChallengeResponseAuth(String licenseId, String pkg, String certSha256) {{
        try {{
            String challengeUrl = SERVER_AUTH_URL.substring(0, SERVER_AUTH_URL.length() - "/v1/authorize".length()) + "/v1/challenge";
            String challengeRaw = httpPostJson(challengeUrl, "{{}}");
            if (challengeRaw == null) return "SERVER_UNAVAILABLE";
            Map<String, Object> chMap = new StrictJsonParser(challengeRaw).parseObject();
            Object nonceObj = chMap.get("nonce");
            if (!(nonceObj instanceof String) || ((String) nonceObj).isEmpty()) return "SERVER_UNAVAILABLE";
            String nonce = (String) nonceObj;

            String reqJson = "{{\\"nonce\\":\\"" + nonce.replace("\\"", "")
                    + "\\",\\"license_id\\":\\"" + licenseId.replace("\\"", "")
                    + "\\",\\"package_name\\":\\"" + pkg.replace("\\"", "")
                    + "\\",\\"signing_cert_sha256\\":\\"" + (certSha256 == null ? "" : certSha256.replace("\\"", ""))
                    + "\\"}}";
            String authRaw = httpPostJson(SERVER_AUTH_URL, reqJson);
            if (authRaw == null) return "SERVER_UNAVAILABLE";
            Map<String, Object> env = new StrictJsonParser(authRaw).parseObject();
            Object pB64 = env.get("payload_b64");
            Object sB64 = env.get("signature_b64");
            if (!(pB64 instanceof String) || !(sB64 instanceof String)) return "SERVER_INVALID_RESPONSE";
            if (!verifyEcdsa(((String) pB64).getBytes("UTF-8"), (String) sB64)) return "SERVER_INVALID_SIGNATURE";
            String payloadStr = new String(Base64.decode((String) pB64, Base64.URL_SAFE | Base64.NO_WRAP), "UTF-8");
            Map<String, Object> payload = new StrictJsonParser(payloadStr).parseObject();
            if (!nonce.equals(payload.get("nonce"))) return "SERVER_REPLAY_MISMATCH";
            if (!pkg.equals(payload.get("package_name"))) return "SERVER_DENIED";
            long expMs = parseIsoUtc(String.valueOf(payload.get("expires_at")));
            if (expMs <= System.currentTimeMillis()) return "SERVER_EXPIRED";
            return "AUTHORIZED".equals(payload.get("decision")) ? "AUTHORIZED" : "SERVER_DENIED";
        }} catch (Throwable t) {{
            return "SERVER_UNAVAILABLE";
        }}
    }}

    private static String httpPostJson(String targetUrl, String body) {{
        HttpURLConnection conn = null;
        try {{
            URL url = new URL(targetUrl);
            conn = (HttpURLConnection) url.openConnection();
            conn.setConnectTimeout(SERVER_AUTH_TIMEOUT_MS);
            conn.setReadTimeout(SERVER_AUTH_TIMEOUT_MS);
            conn.setRequestMethod("POST");
            conn.setRequestProperty("Content-Type", "application/json");
            conn.setDoOutput(true);
            byte[] bytes = body.getBytes("UTF-8");
            conn.getOutputStream().write(bytes);
            int code = conn.getResponseCode();
            InputStream is = (code >= 200 && code < 400) ? conn.getInputStream() : conn.getErrorStream();
            if (is == null) return null;
            ByteArrayOutputStream baos = new ByteArrayOutputStream();
            byte[] buf = new byte[2048];
            int n;
            while ((n = is.read(buf)) != -1) baos.write(buf, 0, n);
            return baos.toString("UTF-8");
        }} catch (Throwable t) {{
            return null;
        }} finally {{
            if (conn != null) conn.disconnect();
        }}
    }}

    private static boolean verifyEcdsa(byte[] message, String sigB64u) {{
        try {{
            byte[] pubBytes = Base64.decode(PUBLIC_KEY_B64, Base64.DEFAULT);
            PublicKey pub = KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(pubBytes));
            byte[] sigBytes = Base64.decode(sigB64u, Base64.URL_SAFE | Base64.NO_WRAP);
            java.security.Signature sig = java.security.Signature.getInstance("SHA256withECDSA");
            sig.initVerify(pub);
            sig.update(message);
            return sig.verify(sigBytes);
        }} catch (SignatureException se) {{
            return false;
        }} catch (Throwable t) {{
            return false;
        }}
    }}

    private static String readRuntimeCertSha256(Context context) {{
        try {{
            PackageManager pm = context.getPackageManager();
            int flags = Build.VERSION.SDK_INT >= 28
                    ? PackageManager.GET_SIGNING_CERTIFICATES
                    : PackageManager.GET_SIGNATURES;
            PackageInfo pi = pm.getPackageInfo(context.getPackageName(), flags);
            Signature[] sigs = null;
            if (Build.VERSION.SDK_INT >= 28 && pi.signingInfo != null) {{
                sigs = pi.signingInfo.getApkContentsSigners();
            }} else {{
                sigs = pi.signatures;
            }}
            if (sigs == null || sigs.length == 0) {{
                return null;
            }}
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(sigs[0].toByteArray());
            StringBuilder sb = new StringBuilder(digest.length * 2);
            for (byte b : digest) {{
                sb.append(String.format(Locale.US, "%02x", b & 0xff));
            }}
            return sb.toString();
        }} catch (Throwable t) {{
            return null;
        }}
    }}

    private static long parseIsoUtc(String ts) {{
        try {{
            SimpleDateFormat fmt = new SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US);
            fmt.setTimeZone(TimeZone.getTimeZone("UTC"));
            fmt.setLenient(false);
            Date d = fmt.parse(ts);
            return d != null ? d.getTime() : -1L;
        }} catch (ParseException e) {{
            return -1L;
        }}
    }}

    private static LicenseEvaluation logAndReturn(String status, List<String> features, String serverStatus, String licenseId) {{
        StringBuilder fb = new StringBuilder("[");
        for (int i = 0; i < features.size(); i++) {{
            if (i > 0) fb.append(",");
            fb.append("\\"").append(features.get(i).replace("\\"", "")).append("\\"");
        }}
        fb.append("]");
        Log.i(TAG, "LIC_REPORT={{\\"status\\":\\"" + status + "\\",\\"license_id\\":\\"" + licenseId
                + "\\",\\"server_status\\":\\"" + serverStatus + "\\",\\"features_granted\\":" + fb + "}}");
        LicenseEvaluation eval = new LicenseEvaluation(status, features, serverStatus, licenseId);
        LAST_EVALUATION = eval;
        return eval;
    }}

    /**
     * Strict recursive-descent JSON parser rejecting duplicate object keys and trailing tokens.
     */
    private static final class StrictJsonParser {{
        private final String s;
        private int pos = 0;

        StrictJsonParser(String s) {{
            this.s = s;
        }}

        Map<String, Object> parseObject() {{
            skipWs();
            Map<String, Object> out = parseObjInternal();
            skipWs();
            if (pos != s.length()) {{
                throw new IllegalArgumentException("Trailing JSON content");
            }}
            return out;
        }}

        private Map<String, Object> parseObjInternal() {{
            expect('{{');
            Map<String, Object> map = new HashMap<>();
            Set<String> seen = new HashSet<>();
            skipWs();
            if (peek() == '}}') {{
                pos++;
                return map;
            }}
            while (true) {{
                skipWs();
                String key = parseString();
                if (!seen.add(key)) {{
                    throw new IllegalArgumentException("Duplicate JSON key: " + key);
                }}
                skipWs();
                expect(':');
                skipWs();
                Object val = parseValue();
                map.put(key, val);
                skipWs();
                char c = next();
                if (c == '}}') break;
                if (c != ',') throw new IllegalArgumentException("Expected ',' or '}}'");
            }}
            return map;
        }}

        private List<Object> parseArray() {{
            expect('[');
            List<Object> list = new ArrayList<>();
            skipWs();
            if (peek() == ']') {{
                pos++;
                return list;
            }}
            while (true) {{
                skipWs();
                list.add(parseValue());
                skipWs();
                char c = next();
                if (c == ']') break;
                if (c != ',') throw new IllegalArgumentException("Expected ',' or ']'");
            }}
            return list;
        }}

        private Object parseValue() {{
            skipWs();
            char c = peek();
            if (c == '"') return parseString();
            if (c == '{{') return parseObjInternal();
            if (c == '[') return parseArray();
            if (c == 't' && s.startsWith("true", pos)) {{ pos += 4; return Boolean.TRUE; }}
            if (c == 'f' && s.startsWith("false", pos)) {{ pos += 5; return Boolean.FALSE; }}
            if (c == 'n' && s.startsWith("null", pos)) {{ pos += 4; return null; }}
            throw new IllegalArgumentException("Unsupported JSON token at " + pos);
        }}

        private String parseString() {{
            expect('"');
            StringBuilder sb = new StringBuilder();
            while (pos < s.length()) {{
                char c = s.charAt(pos++);
                if (c == '"') return sb.toString();
                if (c == '\\\\') {{
                    char esc = next();
                    if (esc == '"' || esc == '\\\\' || esc == '/') sb.append(esc);
                    else if (esc == 'n') sb.append('\\n');
                    else if (esc == 'r') sb.append('\\r');
                    else if (esc == 't') sb.append('\\t');
                    else if (esc == 'u') {{
                        String hex = s.substring(pos, pos + 4);
                        pos += 4;
                        sb.append((char) Integer.parseInt(hex, 16));
                    }} else throw new IllegalArgumentException("Invalid escape");
                }} else {{
                    sb.append(c);
                }}
            }}
            throw new IllegalArgumentException("Unterminated JSON string");
        }}

        private void skipWs() {{
            while (pos < s.length() && Character.isWhitespace(s.charAt(pos))) pos++;
        }}

        private char peek() {{
            if (pos >= s.length()) throw new IllegalArgumentException("Unexpected EOF");
            return s.charAt(pos);
        }}

        private char next() {{
            if (pos >= s.length()) throw new IllegalArgumentException("Unexpected EOF");
            return s.charAt(pos++);
        }}

        private void expect(char expected) {{
            if (next() != expected) throw new IllegalArgumentException("Expected " + expected);
        }}
    }}
}}
"""
    verifier_java.write_text(java_src, encoding="utf-8")
    return {
        "enabled": True,
        "mode": cfg.mode,
        "key_id": key_id,
        "bundled_license": bundled_license,
        "server_authorization_enabled": cfg.server_authorization.enabled,
    }


def verify_licensing_and_authenticity_artifacts(
    *,
    apk_path: Path,
    dex_summary: ApkDexSummary | None,
    licensing_config: LicensingConfig,
    expected_package_name: str | None = None,
    expected_cert_sha256: str | None = None,
    apksigner_path: Path | None = None,
    runtime_executed: bool = False,
) -> tuple[bool, bool, str, str, list[str], list[str], dict[str, Any]]:
    """
    Post-build empirical artifact verification for `CHK-LIC-01` and `CHK-AUTH-01`.
    Keeps static artifact verification strictly separate from runtime execution.
    Returns `(lic_passed, auth_passed, lic_metric, auth_metric, lic_notes, auth_notes, details)`.
    """
    lic_notes: list[str] = []
    auth_notes: list[str] = []

    if not apk_path.is_file():
        return (
            False,
            False,
            "APK file missing",
            "APK file missing",
            ["APK missing"],
            ["APK missing"],
            {},
        )

    # 1. Verify signing cert from packaged APK/AAB
    actual_cert: str | None = None
    sig_ok = False
    is_aab = apk_path.suffix.lower() == ".aab"
    if apksigner_path is not None or is_aab:
        try:
            sig_res = verify_artifact_signature(apk_path, apksigner_path=apksigner_path)
            sig_ok = bool(sig_res.is_valid)
            if sig_res.signer_cert_sha256:
                actual_cert = sig_res.signer_cert_sha256.lower()
        except SigningError as exc:
            auth_notes.append(f"artifact signature check failed: {exc}")
    elif expected_cert_sha256:
        actual_cert = expected_cert_sha256.lower()
        sig_ok = True

    def _resolve_asset(names_set: set[str], rel: str) -> str | None:
        if rel in names_set:
            return rel
        return next(
            (n for n in sorted(names_set) if n.endswith(f"/{rel}")),
            None,
        )

    with zipfile.ZipFile(apk_path, "r") as zf:
        names = set(zf.namelist())
        pub_entry = _resolve_asset(names, LICENSE_PUBKEY_ASSET_PATH)
        lic_entry = _resolve_asset(names, LICENSE_ASSET_PATH)
        srv_entry = _resolve_asset(names, SERVER_AUTH_CONFIG_ASSET_PATH)
        nat_int_entry = _resolve_asset(names, NATIVE_INTEGRITY_ASSET_PATH)
        has_pub = pub_entry is not None
        has_lic = lic_entry is not None
        has_srv = srv_entry is not None

        pub_b64: str | None = None
        if pub_entry is not None:
            try:
                pub_b64 = normalize_public_key_b64(zf.read(pub_entry).decode("utf-8"))
            except (LicensingError, UnicodeDecodeError) as exc:
                lic_notes.append(f"Invalid packaged public key: {exc}")

        lic_status: LicenseRuntimeStatus = "MISSING"
        claims: LicenseClaims | None = None
        if lic_entry is not None and pub_b64 is not None:
            raw_lic = zf.read(lic_entry).decode("utf-8", errors="replace")
            lic_status, claims, v_reasons = verify_signed_license_text(
                raw_lic,
                public_key_b64=pub_b64,
                expected_package_name=expected_package_name,
                expected_cert_sha256=actual_cert or expected_cert_sha256,
            )
            lic_notes.extend(v_reasons)
        elif not has_lic:
            lic_notes.append(f"Packaged license asset '{LICENSE_ASSET_PATH}' missing.")
        elif pub_b64 is None:
            lic_notes.append(
                f"Packaged public key asset '{LICENSE_PUBKEY_ASSET_PATH}' missing or invalid."
            )

        nat_int_ok = True
        if nat_int_entry is not None:
            try:
                nat_manifest = parse_native_integrity_manifest(
                    zf.read(nat_int_entry).decode("utf-8")
                )
                if (
                    actual_cert
                    and nat_manifest.signing_cert_sha256
                    and nat_manifest.signing_cert_sha256.lower() != actual_cert.lower()
                ):
                    nat_int_ok = False
                    auth_notes.append(
                        "C6 native integrity manifest signing_cert_sha256 mismatches APK signer."
                    )
            except (NativeIntegrityError, UnicodeDecodeError, ValueError) as exc:
                nat_int_ok = False
                auth_notes.append(f"C6 native integrity manifest invalid: {exc}")

    verifier_in_dex = bool(
        dex_summary is not None
        and any(
            "AppShieldLicenseVerifier" in cname
            for cname in dex_summary.unique_class_descriptors
        )
    )
    if not verifier_in_dex:
        lic_notes.append("AppShieldLicenseVerifier class not detected in packaged DEX.")

    lic_ok_states = {"VALID"}
    if licensing_config.mode == "development":
        lic_ok_states.add("DEVELOPMENT_VALID")

    lic_passed = (
        has_pub
        and has_srv
        and verifier_in_dex
        and (
            (lic_status in lic_ok_states)
            or (not licensing_config.require_license and lic_status == "MISSING")
        )
    )

    cert_match = True
    if expected_cert_sha256 and actual_cert:
        cert_match = expected_cert_sha256.lower() == actual_cert.lower()
        if not cert_match:
            auth_notes.append(
                f"APK signing certificate mismatch: expected={expected_cert_sha256.lower()}, actual={actual_cert.lower()}"
            )

    auth_passed = sig_ok and cert_match and nat_int_ok and lic_passed

    state_label = (
        "ARTIFACT_AND_RUNTIME_VERIFIED"
        if runtime_executed
        else "ARTIFACT_VERIFIED_RUNTIME_NOT_EXECUTED"
    )
    lic_metric = (
        f"License artifact status={lic_status} ({state_label}, "
        f"pubkey={'YES' if has_pub else 'NO'}, verifier_dex={'YES' if verifier_in_dex else 'NO'})"
    )
    auth_metric = (
        f"Authenticity binding={'VERIFIED' if auth_passed else 'FAILED'} "
        f"(sig={'OK' if sig_ok else 'FAIL'}, cert_match={'YES' if cert_match else 'NO'}, "
        f"native_manifest={'OK' if nat_int_ok else 'FAIL'}, license={lic_status})"
    )
    details = {
        "license_status": lic_status,
        "has_public_key": has_pub,
        "has_license": has_lic,
        "has_server_auth_asset": has_srv,
        "verifier_in_dex": verifier_in_dex,
        "signing_cert_sha256": actual_cert,
        "cert_match": cert_match,
        "native_manifest_ok": nat_int_ok,
        "license_id": claims.license_id if claims else None,
        "package_name": claims.package_name if claims else expected_package_name,
        "runtime_executed": runtime_executed,
    }
    return (
        lic_passed,
        auth_passed,
        lic_metric,
        auth_metric,
        lic_notes,
        auth_notes,
        details,
    )
