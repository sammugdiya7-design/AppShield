"""
AppShield System J — Official Android `bundletool` Integration.

Provides:
- Pinned bundletool discovery (`APPSHIELD_BUNDLETOOL_PATH`, explicit config,
  PATH, `ANDROID_HOME/bundletool`, `~/.appshield_cache/bundletool`).
- Version probing and offline missing-tool diagnostics with official download URL.
- `bundletool validate` for AAB validation.
- `bundletool build-apks` (`universal`, `default` split, `device_spec`) with
  `env:` masked keystore/key passwords.
- `bundletool get-device-spec` and `bundletool install-apks` for emulator/device testing.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import tempfile
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from appshield.config import SigningConfig

BUNDLETOOL_PINNED_VERSION = "1.17.2"
BUNDLETOOL_OFFICIAL_URL = (
    "https://github.com/google/bundletool/releases/download/"
    f"{BUNDLETOOL_PINNED_VERSION}/bundletool-all-{BUNDLETOOL_PINNED_VERSION}.jar"
)


class BundletoolError(Exception):
    """Raised when bundletool discovery or execution fails."""


@dataclass(frozen=True)
class BundletoolInfo:
    """Discovered bundletool executable or standalone JAR."""

    executable_type: Literal["jar", "binary"]
    path: Path
    version: str | None = None

    def base_command(self, java_bin: str = "java") -> list[str]:
        if self.executable_type == "jar":
            return [java_bin, "-jar", str(self.path)]
        return [str(self.path)]


@dataclass(frozen=True)
class BundletoolValidationResult:
    """Result of `bundletool validate --bundle=<aab>`."""

    valid: bool
    exit_code: int
    stdout: str
    stderr: str


@dataclass(frozen=True)
class ApksBuildResult:
    """Result of `bundletool build-apks` with generated APK inventory."""

    apks_path: Path
    apks_sha256: str
    mode: str
    generated_apk_hashes: dict[str, str] = field(default_factory=dict)
    stdout: str = ""
    stderr: str = ""


def _resolve_java_bin() -> str:
    java_home = os.environ.get("JAVA_HOME", "").strip()
    if java_home:
        name = "java.exe" if os.name == "nt" else "java"
        cand = Path(java_home) / "bin" / name
        if cand.is_file():
            return str(cand.resolve())
    which_java = shutil.which("java")
    return which_java or "java"


def _probe_bundletool_version(info: BundletoolInfo) -> str | None:
    cmd = info.base_command(_resolve_java_bin()) + ["version"]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=15,
            shell=False,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    out = (proc.stdout or "").strip()
    return out.splitlines()[0].strip() if out else None


def find_bundletool(custom_path: Path | None = None) -> BundletoolInfo | None:
    """
    Locate standalone `bundletool-all-*.jar` or `bundletool` executable.
    Does NOT silently download anything.
    """
    candidates: list[Path] = []
    if custom_path is not None:
        candidates.append(custom_path)

    env_bt = os.environ.get("APPSHIELD_BUNDLETOOL_PATH", "").strip()
    if env_bt:
        candidates.append(Path(env_bt))

    for exe_name in ("bundletool", "bundletool.bat", "bundletool.exe"):
        found = shutil.which(exe_name)
        if found:
            candidates.append(Path(found))

    search_dirs: list[Path] = []
    try:
        search_dirs.append(Path.home() / ".appshield_cache" / "bundletool")
    except RuntimeError:
        pass
    for sdk_env in ("ANDROID_HOME", "ANDROID_SDK_ROOT"):
        sdk = os.environ.get(sdk_env, "").strip()
        if sdk:
            search_dirs.append(Path(sdk) / "bundletool")

    for d in search_dirs:
        if d.is_dir():
            jars = sorted(d.glob("bundletool-all-*.jar"), reverse=True)
            candidates.extend(jars)
            jars2 = sorted(d.glob("bundletool*.jar"), reverse=True)
            candidates.extend(jars2)

    seen: set[Path] = set()
    for cand in candidates:
        if not cand.is_file():
            continue
        resolved = cand.resolve()
        if resolved in seen:
            continue
        seen.add(resolved)
        kind: Literal["jar", "binary"] = (
            "jar" if resolved.suffix.lower() == ".jar" else "binary"
        )
        info = BundletoolInfo(executable_type=kind, path=resolved)
        ver = _probe_bundletool_version(info)
        if ver is not None:
            return BundletoolInfo(executable_type=kind, path=resolved, version=ver)
    return None


def bundletool_missing_remediation() -> str:
    """Return actionable offline remediation pointing to the official bundletool release."""
    return (
        f"Official standalone bundletool ({BUNDLETOOL_PINNED_VERSION}) not found. "
        f"Download from {BUNDLETOOL_OFFICIAL_URL}, verify its SHA-256, and place it in "
        f"'~/.appshield_cache/bundletool/bundletool-all-{BUNDLETOOL_PINNED_VERSION}.jar' "
        "or set 'android.bundletool_path' / APPSHIELD_BUNDLETOOL_PATH."
    )


def validate_bundle_with_bundletool(
    aab_path: Path,
    bundletool: BundletoolInfo,
) -> BundletoolValidationResult:
    """Run `bundletool validate --bundle=<aab>`."""
    cmd = bundletool.base_command(_resolve_java_bin()) + [
        "validate",
        f"--bundle={aab_path.resolve()}",
    ]
    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=60,
        shell=False,
        check=False,
    )
    return BundletoolValidationResult(
        valid=proc.returncode == 0,
        exit_code=proc.returncode,
        stdout=proc.stdout,
        stderr=proc.stderr,
    )


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest().lower()


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest().lower()


def build_apks_from_aab(
    aab_path: Path,
    output_apks: Path,
    *,
    bundletool: BundletoolInfo,
    mode: Literal["universal", "default", "device_spec"] = "universal",
    device_spec_path: Path | None = None,
    signing_config: SigningConfig | None = None,
    overwrite: bool = False,
) -> ApksBuildResult:
    """
    Generate an `.apks` APK Set from a protected `.aab` using `bundletool build-apks`.
    Signing passwords are passed strictly via `env:<VAR>` (never plaintext in argv/logs).
    """
    resolved_aab = aab_path.resolve()
    resolved_out = output_apks.resolve()
    if resolved_out.exists():
        if not overwrite:
            raise BundletoolError(
                f"Destination APKS file already exists: '{resolved_out}'."
            )
        resolved_out.unlink()
    resolved_out.parent.mkdir(parents=True, exist_ok=True)

    cmd = bundletool.base_command(_resolve_java_bin()) + [
        "build-apks",
        f"--bundle={resolved_aab}",
        f"--output={resolved_out}",
    ]
    if mode == "universal":
        cmd.append("--mode=universal")
    elif mode == "device_spec":
        if device_spec_path is None or not device_spec_path.is_file():
            raise BundletoolError(
                "mode='device_spec' requires an existing device_spec_path JSON file."
            )
        cmd.append(f"--device-spec={device_spec_path.resolve()}")

    with tempfile.TemporaryDirectory(prefix="appshield_bt_pw_") as pw_dir:
        if signing_config is not None and signing_config.enabled:
            if (
                signing_config.keystore_path is None
                or not signing_config.key_alias
                or not signing_config.keystore_password_env
                or not signing_config.key_password_env
            ):
                raise BundletoolError(
                    "Signing is enabled, but keystore_path, key_alias, or password env vars are incomplete."
                )
            ks_pw = os.environ.get(signing_config.keystore_password_env, "")
            key_pw = os.environ.get(signing_config.key_password_env, "")
            if not ks_pw or not key_pw:
                raise BundletoolError(
                    "Signing is enabled, but keystore/key password environment variables are unset or empty."
                )
            ks_pw_file = Path(pw_dir) / "ks.pass"
            key_pw_file = Path(pw_dir) / "key.pass"
            ks_pw_file.write_text(ks_pw, encoding="utf-8")
            key_pw_file.write_text(key_pw, encoding="utf-8")
            cmd.extend(
                [
                    f"--ks={signing_config.keystore_path.resolve()}",
                    f"--ks-key-alias={signing_config.key_alias}",
                    f"--ks-pass=file:{ks_pw_file}",
                    f"--key-pass=file:{key_pw_file}",
                ]
            )

        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=120,
            shell=False,
            check=False,
        )
    if proc.returncode != 0 or not resolved_out.is_file():
        raise BundletoolError(
            f"bundletool build-apks failed (exit {proc.returncode}): {proc.stderr.strip()}"
        )

    apk_hashes: dict[str, str] = {}
    with zipfile.ZipFile(resolved_out, "r") as zf:
        for entry in sorted(zf.namelist()):
            if entry.endswith(".apk"):
                apk_hashes[entry] = _sha256_bytes(zf.read(entry))

    return ApksBuildResult(
        apks_path=resolved_out,
        apks_sha256=_sha256_file(resolved_out),
        mode=mode,
        generated_apk_hashes=apk_hashes,
        stdout=proc.stdout,
        stderr=proc.stderr,
    )


def get_device_spec(
    output_json: Path,
    *,
    bundletool: BundletoolInfo,
    device_id: str | None = None,
    adb_path: Path | None = None,
) -> Path:
    """Capture a connected Android device/emulator spec JSON via `bundletool get-device-spec`."""
    resolved_out = output_json.resolve()
    resolved_out.parent.mkdir(parents=True, exist_ok=True)
    cmd = bundletool.base_command(_resolve_java_bin()) + [
        "get-device-spec",
        f"--output={resolved_out}",
        "--overwrite",
    ]
    if device_id:
        cmd.append(f"--device-id={device_id}")
    if adb_path is not None:
        cmd.append(f"--adb={adb_path.resolve()}")
    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=30,
        shell=False,
        check=False,
    )
    if proc.returncode != 0 or not resolved_out.is_file():
        raise BundletoolError(
            f"bundletool get-device-spec failed (exit {proc.returncode}): {proc.stderr.strip()}"
        )
    return resolved_out


def install_apks(
    apks_path: Path,
    *,
    bundletool: BundletoolInfo,
    device_id: str | None = None,
    adb_path: Path | None = None,
) -> tuple[bool, str]:
    """Install an `.apks` APK Set on a connected device/emulator via `bundletool install-apks`."""
    cmd = bundletool.base_command(_resolve_java_bin()) + [
        "install-apks",
        f"--apks={apks_path.resolve()}",
    ]
    if device_id:
        cmd.append(f"--device-id={device_id}")
    if adb_path is not None:
        cmd.append(f"--adb={adb_path.resolve()}")
    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=90,
        shell=False,
        check=False,
    )
    combined = f"{proc.stdout}\n{proc.stderr}".strip()
    return proc.returncode == 0, combined
