"""
AppShield APK Alignment and Signing Workflow.
Implements the verified order of operations:
  1. Build APK (unsigned)
  2. ZipAlign unsigned APK (4-byte page-aligned)
  3. Sign aligned APK using apksigner with masked environment variables
  4. Verify resulting APK signature
  5. Confirm alignment on final signed APK without modifying it

Enforces non-production safety guards, credential redaction, and distinct
classification of unsigned, test-signed, and production-signed artifacts.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from appshield.config import SigningConfig
from appshield.gradle import (
    build_safe_env,
    redact_secrets,
    validate_aab_file,
    validate_apk_file,
)

SignatureType = Literal["unsigned", "test_signed", "production_signed"]


class SigningError(Exception):
    """Base exception for all APK signing and alignment errors."""


class SigningToolchainMissingError(SigningError):
    """Raised when required signing or alignment tools (zipalign, apksigner, keytool) are missing."""


class SigningCredentialError(SigningError):
    """Raised when required credential environment variables are missing or invalid."""


class ProductionSigningError(SigningError):
    """Raised when production signing is attempted without explicit developer authorization."""


class ZipAlignError(SigningError):
    """Raised when APK zip alignment or alignment verification fails."""


class ApkSignatureVerificationError(SigningError):
    """Raised when APK signature verification fails."""


@dataclass(frozen=True)
class ApkSignatureVerificationResult:
    """Detailed result of apksigner verify inspection."""

    is_valid: bool
    v1_scheme_signed: bool = False
    v2_scheme_signed: bool = False
    v3_scheme_signed: bool = False
    v4_scheme_signed: bool = False
    signer_certificate_dn: str | None = None
    signer_cert_sha256: str | None = None
    warnings: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    raw_output: str = ""


@dataclass(frozen=True)
class SigningResult:
    """Result of the complete alignment and signing workflow."""

    success: bool
    signature_type: SignatureType
    aligned_apk_path: Path
    final_apk_path: Path
    is_aligned: bool
    signature_verification: ApkSignatureVerificationResult | None = None
    keystore_used: Path | None = None
    metadata: dict[str, str] = field(default_factory=dict)


def find_tool_in_build_tools(tool_name: str) -> Path | None:
    """
    Search for a tool in the Android SDK build-tools directories.
    Checks $ANDROID_HOME and $ANDROID_SDK_ROOT.
    """
    android_home = os.environ.get("ANDROID_HOME") or os.environ.get("ANDROID_SDK_ROOT")
    if not android_home:
        return None

    sdk_path = Path(android_home)
    build_tools_dir = sdk_path / "build-tools"
    if not build_tools_dir.is_dir():
        return None

    # Search in reverse order (newest version first)
    versions = sorted(
        [d for d in build_tools_dir.iterdir() if d.is_dir()],
        key=lambda d: d.name,
        reverse=True,
    )

    executable_names = [tool_name]
    if sys.platform == "win32":
        executable_names.extend([f"{tool_name}.bat", f"{tool_name}.exe"])

    for ver_dir in versions:
        for name in executable_names:
            candidate = ver_dir / name
            if candidate.is_file():
                return candidate

    return None


def find_zipalign(custom_path: Path | None = None) -> Path | None:
    """Locate the zipalign executable via custom path, build-tools, or PATH."""
    if custom_path is not None and custom_path.is_file():
        return custom_path.resolve()

    in_build_tools = find_tool_in_build_tools("zipalign")
    if in_build_tools is not None:
        return in_build_tools

    which_result = shutil.which("zipalign")
    if which_result:
        return Path(which_result).resolve()

    return None


def find_apksigner(custom_path: Path | None = None) -> Path | None:
    """Locate the apksigner executable via custom path, build-tools, or PATH."""
    if custom_path is not None and custom_path.is_file():
        return custom_path.resolve()

    in_build_tools = find_tool_in_build_tools("apksigner")
    if in_build_tools is not None:
        return in_build_tools

    which_result = shutil.which("apksigner")
    if which_result:
        return Path(which_result).resolve()

    return None


def find_keytool(custom_path: Path | None = None) -> Path | None:
    """Locate the keytool executable via custom path, JAVA_HOME, or PATH."""
    if custom_path is not None and custom_path.is_file():
        return custom_path.resolve()

    java_home = os.environ.get("JAVA_HOME")
    if java_home:
        tool_name = "keytool.exe" if sys.platform == "win32" else "keytool"
        candidate = Path(java_home) / "bin" / tool_name
        if candidate.is_file():
            return candidate.resolve()

    which_result = shutil.which("keytool")
    if which_result:
        return Path(which_result).resolve()

    return None


def generate_disposable_test_keystore(
    keystore_path: Path,
    alias: str = "appshield_test",
    password: str = "appshield_test_pass",  # nosec: B107
    validity_days: int = 365,
    keytool_path: Path | None = None,
    overwrite: bool = False,
) -> Path:
    """
    Generate a disposable RSA 2048-bit test keystore using keytool.
    Intended strictly for automated test suites and fixture validation.
    Must never be used for production applications.
    """
    resolved_path = keystore_path.resolve()
    if resolved_path.exists() and not overwrite:
        raise FileExistsError(
            f"Keystore file already exists: '{resolved_path}'. Use overwrite=True to replace."
        )

    resolved_keytool = find_keytool(keytool_path)
    if resolved_keytool is None:
        raise SigningToolchainMissingError(
            "Java 'keytool' executable was not found. "
            "Please ensure OpenJDK/JDK is installed and JAVA_HOME is configured."
        )

    resolved_path.parent.mkdir(parents=True, exist_ok=True)

    pass_env_var = f"APPSHIELD_KEYTOOL_PASS_{uuid.uuid4().hex[:12]}"
    safe_env = build_safe_env(extra_env={pass_env_var: password})

    cmd = [
        str(resolved_keytool),
        "-genkeypair",
        "-v",
        "-keystore",
        str(resolved_path),
        "-alias",
        alias,
        "-keyalg",
        "RSA",
        "-keysize",
        "2048",
        "-validity",
        str(validity_days),
        "-storepass:env",
        pass_env_var,
        "-keypass:env",
        pass_env_var,
        "-dname",
        "CN=AppShield Disposable Test, OU=Testing, O=AppShield, C=US",
    ]

    try:
        proc = subprocess.run(
            cmd,
            env=safe_env,
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )
    except subprocess.TimeoutExpired as e:
        raise SigningError(
            "keytool timed out while generating disposable test keystore."
        ) from e
    except OSError as e:
        raise SigningError(f"Failed to execute keytool: {e}") from e

    if proc.returncode != 0:
        err_msg = redact_secrets(proc.stderr, [password])
        raise SigningError(
            f"keytool failed with exit code {proc.returncode}: {err_msg}"
        )

    if not resolved_path.is_file() or resolved_path.stat().st_size == 0:
        raise SigningError(
            f"Keystore generation failed: file was not created at '{resolved_path}'"
        )

    return resolved_path


def extract_keystore_cert_sha256(
    signing_config: SigningConfig,
    keytool_path: Path | None = None,
) -> str | None:
    """
    Extract the SHA-256 certificate fingerprint (64-hex lowercase) from a
    configured keystore before APK signing so System D can pin the expected
    signing identity inside the staged runtime verifier.
    """
    if (
        not signing_config.enabled
        or not signing_config.keystore_path
        or not signing_config.key_alias
        or not signing_config.keystore_password_env
    ):
        return None

    resolved_ks = signing_config.keystore_path.resolve()
    if not resolved_ks.is_file():
        return None
    ks_pass = os.environ.get(signing_config.keystore_password_env)
    if not ks_pass:
        return None
    tool = find_keytool(keytool_path)
    if tool is None:
        return None

    pass_env = f"APPSHIELD_KT_PASS_{uuid.uuid4().hex[:12]}"
    safe_env = build_safe_env(extra_env={pass_env: ks_pass})
    cmd = [
        str(tool),
        "-list",
        "-v",
        "-keystore",
        str(resolved_ks),
        "-alias",
        signing_config.key_alias,
        "-storepass:env",
        pass_env,
    ]
    try:
        proc = subprocess.run(
            cmd,
            env=safe_env,
            capture_output=True,
            text=True,
            check=False,
            timeout=20,
        )
    except (subprocess.SubprocessError, OSError):
        return None

    if proc.returncode != 0:
        return None
    m = re.search(
        r"SHA256:\s*([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){31})",
        proc.stdout,
    )
    if not m:
        return None
    return m.group(1).replace(":", "").lower()


def zipalign_apk(
    input_apk: Path,
    output_apk: Path,
    zipalign_path: Path | None = None,
    alignment: int = 4,
    overwrite: bool = False,
    page_size_kb: int = 4,
) -> Path:
    """
    Align uncompressed APK archive data boundaries to 4-byte page boundaries using zipalign.

    Args:
        input_apk: Path to input (unsigned or unaligned) APK.
        output_apk: Destination path for aligned APK.
        zipalign_path: Optional explicit path to zipalign binary.
        alignment: Alignment boundary in bytes (default: 4).
        overwrite: Allow overwriting destination if it already exists.

    Returns:
        Path to aligned APK.
    """
    input_resolved = input_apk.resolve()
    validate_apk_file(input_resolved)

    output_resolved = output_apk.resolve()
    if output_resolved.exists() and not overwrite:
        raise FileExistsError(
            f"Output aligned APK already exists: '{output_resolved}'. Overwrite not authorized."
        )

    tool = find_zipalign(zipalign_path)
    if tool is None:
        raise SigningToolchainMissingError(
            "Android SDK 'zipalign' tool was not found on PATH or in ANDROID_HOME/build-tools."
        )

    output_resolved.parent.mkdir(parents=True, exist_ok=True)

    if page_size_kb not in (4, 16):
        raise ZipAlignError(
            f"Unsupported zipalign page_size_kb={page_size_kb} (expected 4 or 16)."
        )
    page_flag = ["-P", "16"] if page_size_kb == 16 else ["-p"]
    cmd = [
        str(tool),
        *page_flag,  # page-align uncompressed .so files (4 KB or 16 KB)
        "-f",  # overwrite existing outputFile
        str(alignment),
        str(input_resolved),
        str(output_resolved),
    ]

    try:
        proc = subprocess.run(
            cmd,
            env=build_safe_env(),
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )
    except subprocess.TimeoutExpired as e:
        raise ZipAlignError("zipalign timed out during alignment.") from e
    except OSError as e:
        raise ZipAlignError(f"Failed to execute zipalign: {e}") from e

    if proc.returncode != 0:
        raise ZipAlignError(
            f"zipalign failed with exit code {proc.returncode}: {proc.stderr.strip()}"
        )

    validate_apk_file(output_resolved)
    return output_resolved


def verify_zipalign(
    apk_path: Path,
    zipalign_path: Path | None = None,
    alignment: int = 4,
    page_size_kb: int = 4,
) -> bool:
    """
    Verify that an APK's data boundaries are aligned on 4-byte boundaries.
    Runs `zipalign -c -v <alignment> <apk_path>`.
    Does NOT modify the APK.
    """
    resolved = apk_path.resolve()
    if not resolved.is_file():
        return False

    tool = find_zipalign(zipalign_path)
    if tool is None:
        raise SigningToolchainMissingError(
            "Android SDK 'zipalign' tool was not found to verify alignment."
        )

    page_flag = ["-P", "16"] if page_size_kb == 16 else []
    cmd = [
        str(tool),
        "-c",  # check alignment
        *page_flag,
        "-v",  # verbose
        str(alignment),
        str(resolved),
    ]

    try:
        proc = subprocess.run(
            cmd,
            env=build_safe_env(),
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )
        return proc.returncode == 0
    except (subprocess.SubprocessError, OSError):
        return False


def sign_apk(
    aligned_apk: Path,
    output_apk: Path,
    keystore_path: Path,
    key_alias: str,
    keystore_password_env: str,
    key_password_env: str | None = None,
    apksigner_path: Path | None = None,
    is_production: bool = False,
    allow_production_signing: bool = False,
    overwrite: bool = False,
) -> Path:
    """
    Sign an aligned APK using apksigner with credentials passed strictly via environment variables.

    Security Invariants:
      - Passwords are NEVER passed in command-line arguments.
      - Passwords are read by apksigner directly using `--ks-pass env:<VAR>` and `--key-pass env:<VAR>`.
      - Production release signing is blocked unless explicit confirmation is provided.
    """
    if is_production and not allow_production_signing:
        raise ProductionSigningError(
            "Automatic production signing is blocked by safety policy. "
            "Production signing requires explicit developer confirmation."
        )

    aligned_resolved = aligned_apk.resolve()
    validate_apk_file(aligned_resolved)

    output_resolved = output_apk.resolve()
    if output_resolved.exists() and not overwrite:
        raise FileExistsError(
            f"Target signed APK already exists: '{output_resolved}'. Overwrite not authorized."
        )

    ks_resolved = keystore_path.resolve()
    if not ks_resolved.is_file():
        raise SigningCredentialError(
            f"Signing keystore file does not exist: '{ks_resolved}'"
        )

    # Verify that the required password environment variables are set
    if keystore_password_env not in os.environ:
        raise SigningCredentialError(
            f"Keystore password environment variable '{keystore_password_env}' is not set."
        )

    effective_key_pass_env = key_password_env or keystore_password_env
    if effective_key_pass_env not in os.environ:
        raise SigningCredentialError(
            f"Key password environment variable '{effective_key_pass_env}' is not set."
        )

    tool = find_apksigner(apksigner_path)
    if tool is None:
        raise SigningToolchainMissingError(
            "Android SDK 'apksigner' tool was not found on PATH or in ANDROID_HOME/build-tools."
        )

    output_resolved.parent.mkdir(parents=True, exist_ok=True)

    # Note: apksigner sign natively supports `--ks-pass env:<VAR>`!
    # This guarantees the password NEVER appears in process command arguments or logs.
    cmd = [
        str(tool),
        "sign",
        "--ks",
        str(ks_resolved),
        "--ks-key-alias",
        key_alias,
        "--ks-pass",
        f"env:{keystore_password_env}",
        "--key-pass",
        f"env:{effective_key_pass_env}",
        "--out",
        str(output_resolved),
        str(aligned_resolved),
    ]

    # Redact actual secret strings in any potential error formatting
    secrets_to_redact = [
        os.environ.get(keystore_password_env, ""),
        os.environ.get(effective_key_pass_env, ""),
    ]

    safe_env = build_safe_env(
        allowed_sensitive_vars=[keystore_password_env, effective_key_pass_env]
    )

    try:
        proc = subprocess.run(
            cmd,
            env=safe_env,
            capture_output=True,
            text=True,
            check=False,
            timeout=90,
        )
    except subprocess.TimeoutExpired as e:
        raise SigningError("apksigner timed out during signing.") from e
    except OSError as e:
        raise SigningError(f"Failed to execute apksigner: {e}") from e

    if proc.returncode != 0:
        err_msg = redact_secrets(proc.stderr, secrets_to_redact)
        raise SigningError(
            f"apksigner failed with exit code {proc.returncode}: {err_msg.strip()}"
        )

    validate_apk_file(output_resolved)
    return output_resolved


def verify_apk_signature(
    apk_path: Path,
    apksigner_path: Path | None = None,
) -> ApkSignatureVerificationResult:
    """
    Verify the signature of an APK using `apksigner verify --verbose`.
    Parses v1, v2, v3, and v4 signing scheme statuses and signer certificates.
    """
    resolved = apk_path.resolve()
    validate_apk_file(resolved)

    tool = find_apksigner(apksigner_path)
    if tool is None:
        raise SigningToolchainMissingError(
            "Android SDK 'apksigner' tool was not found to verify signature."
        )

    cmd = [
        str(tool),
        "verify",
        "--verbose",
        "--print-certs",
        str(resolved),
    ]

    try:
        proc = subprocess.run(
            cmd,
            env=build_safe_env(),
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )
    except (subprocess.SubprocessError, OSError) as e:
        return ApkSignatureVerificationResult(
            is_valid=False,
            errors=[f"Failed to execute apksigner verify: {e}"],
        )

    output = proc.stdout + "\n" + proc.stderr
    is_valid = proc.returncode == 0

    v1 = bool(
        re.search(
            r"Verified using v1 scheme \(JAR signing\):\s*true",
            output,
            re.IGNORECASE,
        )
    )
    v2 = bool(
        re.search(
            r"Verified using v2 scheme \(APK Signature Scheme v2\):\s*true",
            output,
            re.IGNORECASE,
        )
    )
    v3 = bool(
        re.search(
            r"Verified using v3 scheme \(APK Signature Scheme v3\):\s*true",
            output,
            re.IGNORECASE,
        )
    )
    v4 = bool(
        re.search(
            r"Verified using v4 scheme \(APK Signature Scheme v4\):\s*true",
            output,
            re.IGNORECASE,
        )
    )

    dn_match = re.search(
        r"Signer #[0-9]+ certificate DN:\s*(.+)", output, re.IGNORECASE
    )
    cert_dn = dn_match.group(1).strip() if dn_match else None
    sha_match = re.search(
        r"Signer #[0-9]+ certificate SHA-256 digest:\s*([0-9a-fA-F]{64})",
        output,
        re.IGNORECASE,
    )
    cert_sha256 = sha_match.group(1).lower() if sha_match else None

    errors: list[str] = []
    warnings: list[str] = []

    for line in output.splitlines():
        line_trimmed = line.strip()
        if line_trimmed.startswith("ERROR:"):
            errors.append(line_trimmed[6:].strip())
        elif line_trimmed.startswith("WARNING:"):
            warnings.append(line_trimmed[8:].strip())

    return ApkSignatureVerificationResult(
        is_valid=is_valid,
        v1_scheme_signed=v1,
        v2_scheme_signed=v2,
        v3_scheme_signed=v3,
        v4_scheme_signed=v4,
        signer_certificate_dn=cert_dn,
        signer_cert_sha256=cert_sha256,
        warnings=warnings,
        errors=errors,
        raw_output=output,
    )


@dataclass(frozen=True)
class AabSignatureVerificationResult:
    """Result of jarsigner signature verification on an Android App Bundle."""

    is_valid: bool
    jar_verified: bool = False
    signer_certificate_dn: str | None = None
    signer_cert_sha256: str | None = None
    errors: list[str] = field(default_factory=list)
    raw_output: str = ""


def find_jarsigner(custom_path: Path | None = None) -> Path | None:
    """Locate the jarsigner executable via custom path, JAVA_HOME, or PATH."""
    if custom_path is not None and custom_path.is_file():
        return custom_path.resolve()

    java_home = os.environ.get("JAVA_HOME")
    if java_home:
        tool_name = "jarsigner.exe" if sys.platform == "win32" else "jarsigner"
        candidate = Path(java_home) / "bin" / tool_name
        if candidate.is_file():
            return candidate.resolve()

    which_result = shutil.which("jarsigner")
    if which_result:
        return Path(which_result).resolve()

    return None


def verify_aab_signature(
    aab_path: Path,
    jarsigner_path: Path | None = None,
) -> AabSignatureVerificationResult:
    """Verify an AAB JAR signature using `jarsigner -verify -verbose -certs`."""
    resolved = aab_path.resolve()
    validate_aab_file(resolved)

    tool = find_jarsigner(jarsigner_path)
    if tool is None:
        return AabSignatureVerificationResult(
            is_valid=False,
            errors=["JDK 'jarsigner' tool was not found to verify AAB signature."],
        )

    cmd = [str(tool), "-verify", "-verbose", "-certs", str(resolved)]
    try:
        proc = subprocess.run(
            cmd,
            env=build_safe_env(),
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )
    except (subprocess.SubprocessError, OSError) as e:
        return AabSignatureVerificationResult(
            is_valid=False,
            errors=[f"Failed to execute jarsigner -verify: {e}"],
        )

    output = (proc.stdout or "") + "\n" + (proc.stderr or "")
    jar_verified = "jar verified." in output.lower()
    is_valid = proc.returncode == 0 and jar_verified
    dn_match = re.search(r"X\.509,\s*(.+)", output)
    signer_dn = dn_match.group(1).strip() if dn_match else None

    errors: list[str] = []
    if not is_valid:
        errors.append(
            f"jarsigner verification failed (exit {proc.returncode}): {output.strip()[:400]}"
        )

    signer_sha256: str | None = None
    if is_valid:
        kt_tool = find_keytool()
        if kt_tool is not None:
            try:
                kt_proc = subprocess.run(
                    [str(kt_tool), "-printcert", "-jarfile", str(resolved)],
                    env=build_safe_env(),
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=30,
                )
                m_sha = re.search(
                    r"SHA256:\s*([0-9A-Fa-f:]{64,95})", kt_proc.stdout or ""
                )
                if m_sha:
                    signer_sha256 = m_sha.group(1).replace(":", "").lower()
            except (subprocess.SubprocessError, OSError):
                signer_sha256 = None

    return AabSignatureVerificationResult(
        is_valid=is_valid,
        jar_verified=jar_verified,
        signer_certificate_dn=signer_dn,
        signer_cert_sha256=signer_sha256,
        errors=errors,
        raw_output=output,
    )


def verify_artifact_signature(
    artifact_path: Path,
    apksigner_path: Path | None = None,
    jarsigner_path: Path | None = None,
) -> ApkSignatureVerificationResult:
    """Verify signature of either an APK (`apksigner`) or an AAB (`jarsigner`)."""
    from appshield.artifacts import ArtifactTypeError, detect_artifact_kind

    resolved = artifact_path.resolve()
    is_aab = False
    if resolved.is_file():
        try:
            is_aab = detect_artifact_kind(resolved) == "aab"
        except ArtifactTypeError:
            is_aab = resolved.suffix.lower() == ".aab"
    if is_aab:
        aab_ver = verify_aab_signature(resolved, jarsigner_path=jarsigner_path)
        return ApkSignatureVerificationResult(
            is_valid=aab_ver.is_valid,
            v1_scheme_signed=aab_ver.jar_verified,
            signer_certificate_dn=aab_ver.signer_certificate_dn,
            signer_cert_sha256=aab_ver.signer_cert_sha256,
            errors=aab_ver.errors,
            raw_output=aab_ver.raw_output,
        )
    return verify_apk_signature(resolved, apksigner_path=apksigner_path)


def sign_aab(
    unsigned_aab: Path,
    output_aab: Path,
    keystore_path: Path,
    key_alias: str,
    keystore_password_env: str,
    key_password_env: str | None = None,
    jarsigner_path: Path | None = None,
    is_production: bool = False,
    allow_production_signing: bool = False,
    overwrite: bool = False,
) -> Path:
    """Sign an Android App Bundle (.aab) using JDK jarsigner."""
    if is_production and not allow_production_signing:
        raise ProductionSigningError(
            "Production AAB signing is disabled by policy unless --allow-production-signing is set."
        )

    in_resolved = unsigned_aab.resolve()
    validate_aab_file(in_resolved)

    ks_resolved = keystore_path.resolve()
    if not ks_resolved.is_file():
        raise SigningCredentialError(f"Keystore file does not exist: '{ks_resolved}'.")

    ks_pass = os.environ.get(keystore_password_env)
    if not ks_pass:
        raise SigningCredentialError(
            f"Missing keystore password environment variable '{keystore_password_env}'."
        )

    effective_key_env = key_password_env or keystore_password_env
    key_pass = os.environ.get(effective_key_env)
    if not key_pass:
        raise SigningCredentialError(
            f"Missing key password environment variable '{effective_key_env}'."
        )

    tool = find_jarsigner(jarsigner_path)
    if tool is None:
        raise SigningToolchainMissingError(
            "JDK 'jarsigner' tool was not found to sign the Android App Bundle."
        )

    out_resolved = output_aab.resolve()
    out_resolved.parent.mkdir(parents=True, exist_ok=True)
    if out_resolved.exists() and not overwrite:
        raise FileExistsError(
            f"Target signed AAB already exists: '{out_resolved}'. Use overwrite=True to replace."
        )

    cmd = [
        str(tool),
        "-sigalg",
        "SHA256withRSA",
        "-digestalg",
        "SHA-256",
        "-keystore",
        str(ks_resolved),
        "-storepass:env",
        keystore_password_env,
        "-keypass:env",
        effective_key_env,
        "-signedjar",
        str(out_resolved),
        str(in_resolved),
        key_alias,
    ]
    extra_env = {
        keystore_password_env: ks_pass,
        effective_key_env: key_pass,
    }
    try:
        proc = subprocess.run(
            cmd,
            env=build_safe_env(extra_env=extra_env),
            capture_output=True,
            text=True,
            check=False,
            timeout=120,
        )
    except (subprocess.SubprocessError, OSError) as e:
        raise SigningError(f"Failed to execute jarsigner: {e}") from e

    if proc.returncode != 0:
        raise SigningError(
            f"jarsigner failed with exit code {proc.returncode}: "
            f"{(proc.stderr or proc.stdout or '').strip()[:600]}"
        )

    validate_aab_file(out_resolved)
    return out_resolved


def sign_and_verify_aab(
    unsigned_aab: Path,
    output_dir: Path,
    signing_config: SigningConfig | None = None,
    jarsigner_path: Path | None = None,
    allow_production_signing: bool = False,
    overwrite: bool = False,
) -> SigningResult:
    """Copy unsigned AAB or sign and verify it with jarsigner."""
    unsigned_resolved = unsigned_aab.resolve()
    validate_aab_file(unsigned_resolved)

    output_dir_resolved = output_dir.resolve()
    output_dir_resolved.mkdir(parents=True, exist_ok=True)

    clean_stem = unsigned_resolved.stem.removesuffix("-unsigned")

    if signing_config is None or not signing_config.enabled:
        target_unsigned = output_dir_resolved / f"{clean_stem}-unsigned.aab"
        if target_unsigned.exists() and not overwrite:
            raise FileExistsError(
                f"Target AAB already exists: '{target_unsigned}'. Use overwrite=True to replace."
            )
        shutil.copy2(unsigned_resolved, target_unsigned)
        return SigningResult(
            success=True,
            signature_type="unsigned",
            aligned_apk_path=target_unsigned,
            final_apk_path=target_unsigned,
            is_aligned=True,
            signature_verification=None,
            keystore_used=None,
            metadata={"status": "unsigned_aab", "artifact_format": "aab"},
        )

    if not signing_config.keystore_path:
        raise SigningCredentialError(
            "Signing is enabled in configuration, but 'keystore_path' is missing."
        )
    if not signing_config.key_alias:
        raise SigningCredentialError(
            "Signing is enabled in configuration, but 'key_alias' is missing."
        )
    if not signing_config.keystore_password_env:
        raise SigningCredentialError(
            "Signing is enabled in configuration, but 'keystore_password_env' is missing."
        )

    sig_label = "production" if signing_config.is_production else "test"
    final_signed_aab = output_dir_resolved / f"{clean_stem}-{sig_label}-signed.aab"

    sign_aab(
        unsigned_aab=unsigned_resolved,
        output_aab=final_signed_aab,
        keystore_path=signing_config.keystore_path,
        key_alias=signing_config.key_alias,
        keystore_password_env=signing_config.keystore_password_env,
        key_password_env=signing_config.key_password_env,
        jarsigner_path=jarsigner_path,
        is_production=signing_config.is_production,
        allow_production_signing=allow_production_signing,
        overwrite=overwrite,
    )

    aab_ver = verify_aab_signature(final_signed_aab, jarsigner_path=jarsigner_path)
    if not aab_ver.is_valid:
        raise ApkSignatureVerificationError(
            f"AAB signature verification failed on '{final_signed_aab.name}': "
            f"{'; '.join(aab_ver.errors)}"
        )

    signature_type: SignatureType = (
        "production_signed" if signing_config.is_production else "test_signed"
    )
    return SigningResult(
        success=True,
        signature_type=signature_type,
        aligned_apk_path=final_signed_aab,
        final_apk_path=final_signed_aab,
        is_aligned=True,
        signature_verification=ApkSignatureVerificationResult(
            is_valid=aab_ver.is_valid,
            v1_scheme_signed=aab_ver.jar_verified,
            signer_certificate_dn=aab_ver.signer_certificate_dn,
            signer_cert_sha256=aab_ver.signer_cert_sha256,
            errors=aab_ver.errors,
            raw_output=aab_ver.raw_output,
        ),
        keystore_used=signing_config.keystore_path,
        metadata={
            "status": signature_type,
            "artifact_format": "aab",
            "signing_tool": "jarsigner",
            "certificate_dn": aab_ver.signer_certificate_dn or "Unknown",
        },
    )


def align_and_sign_apk(
    unsigned_apk: Path,
    output_dir: Path,
    signing_config: SigningConfig | None = None,
    zipalign_path: Path | None = None,
    apksigner_path: Path | None = None,
    allow_production_signing: bool = False,
    overwrite: bool = False,
    page_size_kb: int = 4,
) -> SigningResult:
    """
    Orchestrate the complete, verified APK alignment and signing pipeline.

    Workflow:
      1. Verify unsigned APK exists and is readable.
      2. If signing is disabled:
         - Align unsigned APK using zipalign -> produces aligned unsigned APK.
         - Verify 4-byte alignment.
         - Return SigningResult with signature_type='unsigned'.
      3. If signing is enabled:
         - Check non-production safety guard.
         - Align unsigned APK into intermediate file.
         - Sign aligned APK using apksigner with environment variables.
         - Verify signature validity using apksigner verify.
         - Check alignment on final signed APK (never modifies signed APK).
         - Label artifact as 'test_signed' or 'production_signed'.
    """
    unsigned_resolved = unsigned_apk.resolve()
    validate_apk_file(unsigned_resolved)

    output_dir_resolved = output_dir.resolve()
    output_dir_resolved.mkdir(parents=True, exist_ok=True)

    base_name = unsigned_resolved.stem
    # Strip '-unsigned' suffix if present for clean target naming
    clean_stem = base_name.removesuffix("-unsigned")

    # 1. Signing Disabled: produce aligned unsigned APK
    if signing_config is None or not signing_config.enabled:
        aligned_unsigned_target = (
            output_dir_resolved / f"{clean_stem}-unsigned-aligned.apk"
        )
        zipalign_apk(
            input_apk=unsigned_resolved,
            output_apk=aligned_unsigned_target,
            zipalign_path=zipalign_path,
            alignment=4,
            overwrite=overwrite,
            page_size_kb=page_size_kb,
        )

        is_aligned = verify_zipalign(
            aligned_unsigned_target,
            zipalign_path=zipalign_path,
            alignment=4,
            page_size_kb=page_size_kb,
        )
        if not is_aligned:
            raise ZipAlignError(
                f"Alignment verification failed on unsigned artifact: '{aligned_unsigned_target.name}'"
            )

        return SigningResult(
            success=True,
            signature_type="unsigned",
            aligned_apk_path=aligned_unsigned_target,
            final_apk_path=aligned_unsigned_target,
            is_aligned=is_aligned,
            signature_verification=None,
            keystore_used=None,
            metadata={"status": "unsigned_aligned"},
        )

    # 2. Signing Enabled
    if not signing_config.keystore_path:
        raise SigningCredentialError(
            "Signing is enabled in configuration, but 'keystore_path' is missing."
        )
    if not signing_config.key_alias:
        raise SigningCredentialError(
            "Signing is enabled in configuration, but 'key_alias' is missing."
        )
    if not signing_config.keystore_password_env:
        raise SigningCredentialError(
            "Signing is enabled in configuration, but 'keystore_password_env' is missing."
        )

    # Intermediate aligned file before signing
    temp_aligned = output_dir_resolved / f"{clean_stem}-temp-aligned.apk"
    zipalign_apk(
        input_apk=unsigned_resolved,
        output_apk=temp_aligned,
        zipalign_path=zipalign_path,
        alignment=4,
        overwrite=True,
        page_size_kb=page_size_kb,
    )

    # Final signed APK
    sig_label = "production" if signing_config.is_production else "test"
    final_signed_apk = output_dir_resolved / f"{clean_stem}-{sig_label}-signed.apk"

    try:
        sign_apk(
            aligned_apk=temp_aligned,
            output_apk=final_signed_apk,
            keystore_path=signing_config.keystore_path,
            key_alias=signing_config.key_alias,
            keystore_password_env=signing_config.keystore_password_env,
            key_password_env=signing_config.key_password_env,
            apksigner_path=apksigner_path,
            is_production=signing_config.is_production,
            allow_production_signing=allow_production_signing,
            overwrite=overwrite,
        )
    finally:
        # Clean up temporary aligned artifact
        if temp_aligned.exists():
            try:
                temp_aligned.unlink()
            except OSError:
                pass

    # Step 4: Verify signature
    sig_verification = verify_apk_signature(
        final_signed_apk, apksigner_path=apksigner_path
    )
    if not sig_verification.is_valid:
        raise ApkSignatureVerificationError(
            f"Signature verification failed on '{final_signed_apk.name}': "
            f"{'; '.join(sig_verification.errors)}"
        )

    # Step 5: Check alignment without modifying the signed APK
    is_aligned = verify_zipalign(
        final_signed_apk,
        zipalign_path=zipalign_path,
        alignment=4,
        page_size_kb=page_size_kb,
    )
    if not is_aligned:
        raise ZipAlignError(
            f"Alignment verification failed on signed APK '{final_signed_apk.name}'. "
            f"APK will not be modified after signing."
        )

    signature_type: SignatureType = (
        "production_signed" if signing_config.is_production else "test_signed"
    )

    return SigningResult(
        success=True,
        signature_type=signature_type,
        aligned_apk_path=final_signed_apk,
        final_apk_path=final_signed_apk,
        is_aligned=is_aligned,
        signature_verification=sig_verification,
        keystore_used=signing_config.keystore_path,
        metadata={
            "status": signature_type,
            "certificate_dn": sig_verification.signer_certificate_dn or "Unknown",
        },
    )
