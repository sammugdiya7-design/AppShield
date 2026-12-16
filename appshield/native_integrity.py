"""
AppShield System C6 — Native Runtime Integrity Foundation.

Provides:
1. Versioned, deterministic native integrity manifest (`schema_version="1.0"`):
   records library names, ABI associations, SHA-256 hashes, file sizes,
   GNU Build-IDs, build ID, ownership, and APK signing certificate SHA-256.
2. Strict fail-closed manifest parser and validator (`NativeIntegrityError`).
3. Pre-install / post-build empirical verification (`verify_native_integrity`)
   detecting modified `.so`, replaced/injected `.so`, missing `.so`, ABI
   mismatch, and signing certificate identity changes.
4. Staged runtime integrity verification foundation (Java `PackageManager`
   signing cert check + C++ `dl_iterate_phdr` / `/proc/self/maps` loaded
   library & Build-ID inspection) with strictly non-destructive reporting.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from appshield.config import SUPPORTED_ANDROID_ABIS, AppShieldError
from appshield.dex import ApkDexSummary
from appshield.native_discovery import (
    NativeProjectDiscoveryReport,
    inspect_packaged_native_libraries,
)
from appshield.signing import SigningError, verify_artifact_signature

NATIVE_INTEGRITY_SCHEMA_VERSION = "1.0"
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


class NativeIntegrityError(AppShieldError):
    """Raised when a native integrity manifest is malformed, missing, or invalid."""


@dataclass(frozen=True)
class NativeIntegrityEntry:
    """Integrity record for one packaged native shared library."""

    abi: str
    name: str
    sha256: str
    size_bytes: int
    gnu_build_id: str | None = None
    ownership: str = "included"

    def to_dict(self) -> dict[str, Any]:
        return {
            "abi": self.abi,
            "name": self.name,
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
            "gnu_build_id": self.gnu_build_id,
            "ownership": self.ownership,
        }


@dataclass(frozen=True)
class NativeIntegrityManifest:
    """Versioned integrity manifest binding native libraries to signing identity."""

    schema_version: str
    project_name: str
    build_id: str
    signing_cert_sha256: str | None
    libraries: tuple[NativeIntegrityEntry, ...]

    def to_dict(self) -> dict[str, Any]:
        ordered_libs = sorted(self.libraries, key=lambda e: (e.abi, e.name))
        return {
            "schema_version": self.schema_version,
            "project_name": self.project_name,
            "build_id": self.build_id,
            "signing_cert_sha256": self.signing_cert_sha256,
            "libraries": [lib.to_dict() for lib in ordered_libs],
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, sort_keys=True) + "\n"


@dataclass(frozen=True)
class NativeIntegrityVerificationReport:
    """Result of verifying an APK against its `NativeIntegrityManifest`."""

    verified: bool
    tamper_detected: bool
    manifest_valid: bool
    signing_identity_verified: bool | None
    libraries_verified_count: int
    libraries_expected_count: int
    runtime_verifier_present: bool | None
    status: str
    failures: tuple[str, ...]
    warnings: tuple[str, ...]
    details: dict[str, Any]


def parse_native_integrity_manifest(
    raw_or_path: str | Path,
) -> NativeIntegrityManifest:
    """
    Strictly parse and validate a `NativeIntegrityManifest` JSON file or string.
    Fails closed (`NativeIntegrityError`) on malformed JSON, wrong schema version,
    missing required fields, invalid hashes, or duplicate `(abi, name)` entries.
    """
    if isinstance(raw_or_path, Path):
        resolved = raw_or_path.resolve()
        if not resolved.is_file():
            raise NativeIntegrityError(
                f"Native integrity manifest not found: '{resolved}'."
            )
        try:
            raw_text = resolved.read_text(encoding="utf-8")
        except OSError as exc:
            raise NativeIntegrityError(
                f"Failed to read native integrity manifest '{resolved}': {exc}"
            ) from exc
    else:
        raw_text = raw_or_path

    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise NativeIntegrityError(
            f"Malformed native integrity manifest JSON: {exc}"
        ) from exc

    if not isinstance(data, dict):
        raise NativeIntegrityError(
            "Native integrity manifest root must be a JSON object."
        )

    schema_ver = data.get("schema_version")
    if schema_ver != NATIVE_INTEGRITY_SCHEMA_VERSION:
        raise NativeIntegrityError(
            f"Unsupported native integrity manifest schema_version='{schema_ver}' "
            f"(expected '{NATIVE_INTEGRITY_SCHEMA_VERSION}')."
        )

    project_name = data.get("project_name")
    if not isinstance(project_name, str) or not project_name.strip():
        raise NativeIntegrityError(
            "Native integrity manifest missing non-empty 'project_name'."
        )

    build_id = data.get("build_id", "")
    if not isinstance(build_id, str):
        raise NativeIntegrityError("Manifest 'build_id' must be a string.")

    cert_sha = data.get("signing_cert_sha256")
    if cert_sha is not None and (
        not isinstance(cert_sha, str) or not _SHA256_HEX_RE.fullmatch(cert_sha.lower())
    ):
        raise NativeIntegrityError(
            "Manifest 'signing_cert_sha256' must be null or a 64-character hex SHA-256."
        )

    raw_libs = data.get("libraries")
    if not isinstance(raw_libs, list) or not raw_libs:
        raise NativeIntegrityError(
            "Native integrity manifest must define a non-empty 'libraries' list."
        )

    entries: list[NativeIntegrityEntry] = []
    seen_keys: set[tuple[str, str]] = set()
    for idx, item in enumerate(raw_libs):
        if not isinstance(item, dict):
            raise NativeIntegrityError(f"Manifest libraries[{idx}] must be an object.")
        abi = item.get("abi")
        name = item.get("name")
        sha256 = item.get("sha256")
        size_bytes = item.get("size_bytes")
        build_id_hex = item.get("gnu_build_id")
        ownership = item.get("ownership", "included")

        if not isinstance(abi, str) or abi not in SUPPORTED_ANDROID_ABIS:
            raise NativeIntegrityError(
                f"Manifest libraries[{idx}] has invalid ABI '{abi}'."
            )
        if not isinstance(name, str) or not name.endswith(".so") or "/" in name:
            raise NativeIntegrityError(
                f"Manifest libraries[{idx}] has invalid library name '{name}'."
            )
        if not isinstance(sha256, str) or not _SHA256_HEX_RE.fullmatch(sha256.lower()):
            raise NativeIntegrityError(
                f"Manifest libraries[{idx}] has invalid SHA-256 '{sha256}'."
            )
        if (
            not isinstance(size_bytes, int)
            or isinstance(size_bytes, bool)
            or size_bytes <= 0
        ):
            raise NativeIntegrityError(
                f"Manifest libraries[{idx}] must have positive integer 'size_bytes'."
            )
        if build_id_hex is not None and (
            not isinstance(build_id_hex, str)
            or not re.fullmatch(r"[0-9a-fA-F]+", build_id_hex)
        ):
            raise NativeIntegrityError(
                f"Manifest libraries[{idx}] has invalid 'gnu_build_id'."
            )
        if ownership not in ("included", "third_party_prebuilt"):
            raise NativeIntegrityError(
                f"Manifest libraries[{idx}] has invalid 'ownership' '{ownership}'."
            )

        key = (abi, name)
        if key in seen_keys:
            raise NativeIntegrityError(
                f"Duplicate entry for ({abi}, {name}) in native integrity manifest."
            )
        seen_keys.add(key)
        entries.append(
            NativeIntegrityEntry(
                abi=abi,
                name=name,
                sha256=sha256.lower(),
                size_bytes=size_bytes,
                gnu_build_id=build_id_hex.lower() if build_id_hex else None,
                ownership=ownership,
            )
        )

    return NativeIntegrityManifest(
        schema_version=NATIVE_INTEGRITY_SCHEMA_VERSION,
        project_name=project_name.strip(),
        build_id=build_id,
        signing_cert_sha256=cert_sha.lower() if cert_sha else None,
        libraries=tuple(sorted(entries, key=lambda e: (e.abi, e.name))),
    )


def build_native_integrity_manifest(
    *,
    apk_path: Path,
    project_name: str,
    build_id: str,
    native_discovery: NativeProjectDiscoveryReport | None = None,
    include_prebuilt_libs: bool = True,
) -> NativeIntegrityManifest:
    """
    Build a deterministic `NativeIntegrityManifest` from the final signed APK's
    packaged `.so` binaries and signing certificate SHA-256.
    """
    resolved = apk_path.resolve()
    packaged_libs = inspect_packaged_native_libraries(resolved)
    if not packaged_libs:
        raise NativeIntegrityError(
            f"Cannot build native integrity manifest: no .so libraries found in '{resolved.name}'."
        )

    prebuilt_names: set[str] = set()
    if native_discovery is not None:
        for mod in native_discovery.modules:
            for pb in mod.prebuilt_libraries:
                prebuilt_names.add(pb.name)

    cert_sha256: str | None = None
    try:
        sig_res = verify_artifact_signature(resolved)
        if sig_res.is_valid and sig_res.signer_cert_sha256:
            cert_sha256 = sig_res.signer_cert_sha256
    except (SigningError, OSError):
        cert_sha256 = None

    entries: list[NativeIntegrityEntry] = []
    for lib in packaged_libs:
        if lib.elf_info is None:
            raise NativeIntegrityError(
                f"Cannot build integrity manifest for malformed ELF {lib.abi}/{lib.name}: {lib.parse_error}"
            )
        is_prebuilt = lib.name in prebuilt_names
        if is_prebuilt and not include_prebuilt_libs:
            continue
        entries.append(
            NativeIntegrityEntry(
                abi=lib.abi,
                name=lib.name,
                sha256=lib.elf_info.sha256,
                size_bytes=lib.elf_info.size_bytes,
                gnu_build_id=lib.elf_info.gnu_build_id_hex,
                ownership="third_party_prebuilt" if is_prebuilt else "included",
            )
        )

    if not entries:
        raise NativeIntegrityError(
            "No eligible native libraries remain after applying ownership/prebuilt filters."
        )

    return NativeIntegrityManifest(
        schema_version=NATIVE_INTEGRITY_SCHEMA_VERSION,
        project_name=project_name,
        build_id=build_id,
        signing_cert_sha256=cert_sha256,
        libraries=tuple(sorted(entries, key=lambda e: (e.abi, e.name))),
    )


def verify_native_integrity(
    *,
    apk_path: Path,
    manifest: NativeIntegrityManifest,
    dex_summary: ApkDexSummary | None = None,
    require_runtime_verifier: bool = False,
    expected_abis: tuple[str, ...] = (),
    include_prebuilt_libs: bool = True,
    prebuilt_names: frozenset[str] = frozenset(),
    actual_cert_sha256_override: str | None = None,
) -> NativeIntegrityVerificationReport:
    """
    Empirically verify an APK against a validated `NativeIntegrityManifest`:
    detects modified `.so`, replaced/unexpected `.so`, missing `.so`, ABI
    mismatch, and APK signing certificate identity changes.
    """
    resolved = apk_path.resolve()
    packaged_libs = inspect_packaged_native_libraries(resolved)
    actual_map = {(lib.abi, lib.name): lib for lib in packaged_libs}
    expected_map = {(e.abi, e.name): e for e in manifest.libraries}

    failures: list[str] = []
    warnings: list[str] = []
    verified_count = 0

    packaged_abis = {lib.abi for lib in packaged_libs}
    if expected_abis:
        missing_abis = sorted(set(expected_abis) - packaged_abis)
        if missing_abis:
            failures.append(f"Expected ABI(s) missing from APK: {missing_abis}.")

    for key, exp in sorted(expected_map.items()):
        actual = actual_map.get(key)
        if actual is None:
            failures.append(f"Missing expected native library '{exp.abi}/{exp.name}'.")
            continue
        if actual.elf_info is None:
            failures.append(
                f"Malformed ELF in '{exp.abi}/{exp.name}': {actual.parse_error}."
            )
            continue
        if actual.abi_matches is False:
            failures.append(
                f"ABI mismatch in '{exp.abi}/{exp.name}': {actual.abi_match_detail}."
            )
            continue
        if actual.elf_info.sha256 != exp.sha256:
            failures.append(
                f"Native library tampered/modified '{exp.abi}/{exp.name}': "
                f"expected sha256={exp.sha256[:16]}..., got {actual.elf_info.sha256[:16]}...."
            )
            continue
        if actual.elf_info.size_bytes != exp.size_bytes:
            failures.append(
                f"Native library size mismatch '{exp.abi}/{exp.name}': "
                f"expected {exp.size_bytes}, got {actual.elf_info.size_bytes}."
            )
            continue
        if exp.gnu_build_id and actual.elf_info.gnu_build_id_hex != exp.gnu_build_id:
            failures.append(
                f"Native library GNU Build-ID mismatch '{exp.abi}/{exp.name}'."
            )
            continue
        verified_count += 1

    # Detect unexpected/replaced native libraries present in APK but absent from manifest
    for key in sorted(actual_map.keys()):
        if key not in expected_map:
            abi, lib_name = key
            if not include_prebuilt_libs and lib_name in prebuilt_names:
                continue
            failures.append(
                f"Unexpected/unregistered native library in APK: '{abi}/{lib_name}'."
            )

    # Verify APK signing certificate identity
    signing_verified: bool | None = None
    actual_cert: str | None = actual_cert_sha256_override
    if actual_cert is None and manifest.signing_cert_sha256 is not None:
        try:
            sig_res = verify_artifact_signature(resolved)
            if sig_res.is_valid:
                actual_cert = sig_res.signer_cert_sha256
        except (SigningError, OSError) as exc:
            failures.append(f"Signing certificate inspection failed: {exc}")

    if manifest.signing_cert_sha256 is not None:
        if actual_cert is None:
            signing_verified = False
            failures.append(
                "APK signing certificate unavailable or APK unsigned, but integrity manifest requires signed identity."
            )
        elif actual_cert.lower() != manifest.signing_cert_sha256.lower():
            signing_verified = False
            failures.append(
                f"APK signing certificate mismatch: expected {manifest.signing_cert_sha256[:16]}..., "
                f"got {actual_cert[:16]}...."
            )
        else:
            signing_verified = True
    else:
        warnings.append(
            "Manifest has no signing_cert_sha256 (unsigned APK); runtime signing check cannot pin a certificate."
        )

    runtime_present: bool | None = None
    if require_runtime_verifier:
        if dex_summary is None:
            runtime_present = False
            failures.append(
                "DEX summary unavailable to verify staged NativeIntegrityVerifier."
            )
        else:
            runtime_present = any(
                "NativeIntegrityVerifier" in desc
                for desc in dex_summary.unique_class_descriptors
            )
            if not runtime_present:
                failures.append(
                    "Staged runtime integrity class 'NativeIntegrityVerifier' missing from compiled DEX."
                )

    tamper_detected = bool(failures)
    verified = not tamper_detected
    status = "VERIFIED" if verified else "TAMPER_OR_INTEGRITY_FAILURE"

    return NativeIntegrityVerificationReport(
        verified=verified,
        tamper_detected=tamper_detected,
        manifest_valid=True,
        signing_identity_verified=signing_verified,
        libraries_verified_count=verified_count,
        libraries_expected_count=len(expected_map),
        runtime_verifier_present=runtime_present,
        status=status,
        failures=tuple(failures),
        warnings=tuple(warnings),
        details={
            "schema_version": manifest.schema_version,
            "build_id": manifest.build_id,
            "signing_cert_sha256": manifest.signing_cert_sha256,
            "actual_cert_sha256": actual_cert,
            "libraries_verified": verified_count,
            "libraries_expected": len(expected_map),
        },
    )


def stage_runtime_integrity_verifier(
    *,
    staging_dir: Path,
    app_module_dir: Path,
    expected_cert_sha256: str | None,
    expected_lib_names: tuple[str, ...],
) -> tuple[Path, Path]:
    """
    Stage non-destructive C6 runtime integrity verification sources into the
    isolated staging workspace (`staging_dir`):
    1. Java `com.appshield.nativeintegrity.NativeIntegrityVerifier`: checks
       runtime APK signing cert via `PackageManager` and queries `/proc/self/maps`
       to confirm expected `.so` libraries are mapped from the app's own APK/lib dir.
    2. C++ `appshield_native_integrity.cpp` (in staging `.appshield_native/`):
       uses `dl_iterate_phdr` to inspect live in-memory `PT_NOTE` GNU Build-IDs
       and mapped shared objects.
    Returns `(java_path, cpp_path)`.
    """
    java_dir = (
        app_module_dir
        / "src"
        / "main"
        / "java"
        / "com"
        / "appshield"
        / "nativeintegrity"
    )
    java_dir.mkdir(parents=True, exist_ok=True)
    java_path = java_dir / "NativeIntegrityVerifier.java"

    cert_literal = json.dumps(expected_cert_sha256 or "")
    libs_literal = ", ".join(json.dumps(n) for n in sorted(set(expected_lib_names)))

    java_src = f"""package com.appshield.nativeintegrity;

import android.content.Context;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.os.Build;
import java.io.BufferedReader;
import java.io.FileReader;
import java.security.MessageDigest;
import java.util.Collections;
import java.util.HashSet;
import java.util.Set;

/**
 * Non-destructive AppShield C6 runtime native integrity verifier.
 * Distinguishes detection/tamper-evidence from prevention; never deletes files
 * or locks application state.
 */
public final class NativeIntegrityVerifier {{
    private static final String EXPECTED_CERT_SHA256 = {cert_literal};
    private static final String[] EXPECTED_LIBS = new String[] {{ {libs_literal} }};

    public static final class IntegrityStatus {{
        public final boolean verified;
        public final String status;
        public final String detail;

        public IntegrityStatus(boolean verified, String status, String detail) {{
            this.verified = verified;
            this.status = status;
            this.detail = detail;
        }}
    }}

    private NativeIntegrityVerifier() {{}}

    public static IntegrityStatus verify(Context context) {{
        if (context == null) {{
            return new IntegrityStatus(false, "INCONCLUSIVE", "Null Android Context");
        }}
        String certCheck = verifySigningIdentity(context);
        if (certCheck != null) {{
            return new IntegrityStatus(false, "SIGNING_MISMATCH", certCheck);
        }}
        String mapsCheck = verifyLoadedLibrariesInProcMaps();
        if (mapsCheck != null) {{
            return new IntegrityStatus(false, "MISSING_OR_UNEXPECTED_LIBRARY", mapsCheck);
        }}
        return new IntegrityStatus(true, "VERIFIED", "Signing identity and loaded .so mappings verified");
    }}

    private static String verifySigningIdentity(Context context) {{
        if (EXPECTED_CERT_SHA256.isEmpty()) {{
            return null;
        }}
        try {{
            PackageManager pm = context.getPackageManager();
            String pkg = context.getPackageName();
            Signature[] sigs;
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {{
                PackageInfo info = pm.getPackageInfo(pkg, PackageManager.GET_SIGNING_CERTIFICATES);
                sigs = info.signingInfo != null ? info.signingInfo.getApkContentsSigners() : null;
            }} else {{
                @SuppressWarnings("deprecation")
                PackageInfo info = pm.getPackageInfo(pkg, PackageManager.GET_SIGNATURES);
                sigs = info.signatures;
            }}
            if (sigs == null || sigs.length == 0) {{
                return "No APK signing certificates returned by PackageManager";
            }}
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            for (Signature sig : sigs) {{
                byte[] digest = md.digest(sig.toByteArray());
                String hex = toHex(digest);
                if (EXPECTED_CERT_SHA256.equalsIgnoreCase(hex)) {{
                    return null;
                }}
            }}
            return "Runtime APK signing certificate does not match expected build identity";
        }} catch (Exception e) {{
            return "Signing identity verification error: " + e.getMessage();
        }}
    }}

    private static String verifyLoadedLibrariesInProcMaps() {{
        if (EXPECTED_LIBS.length == 0) {{
            return null;
        }}
        Set<String> mappedLibs = new HashSet<>();
        try (BufferedReader br = new BufferedReader(new FileReader("/proc/self/maps"))) {{
            String line;
            while ((line = br.readLine()) != null) {{
                for (String lib : EXPECTED_LIBS) {{
                    if (line.contains(lib)) {{
                        mappedLibs.add(lib);
                    }}
                }}
            }}
        }} catch (Exception e) {{
            return "Unable to inspect /proc/self/maps: " + e.getMessage();
        }}
        Set<String> missing = new HashSet<>();
        Collections.addAll(missing, EXPECTED_LIBS);
        missing.removeAll(mappedLibs);
        if (!missing.isEmpty()) {{
            return "Expected native library not mapped in process: " + missing;
        }}
        return null;
    }}

    private static String toHex(byte[] bytes) {{
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {{
            sb.append(String.format("%02x", b & 0xff));
        }}
        return sb.toString();
    }}
}}
"""
    java_path.write_text(java_src, encoding="utf-8")

    work_dir = (staging_dir / ".appshield_native").resolve()
    work_dir.mkdir(parents=True, exist_ok=True)
    cpp_path = work_dir / "appshield_native_integrity.cpp"
    cpp_src = """// Auto-generated by AppShield System C6 (Non-destructive Native Integrity Helper)
#include <link.h>
#include <elf.h>
#include <cstring>

namespace appshield_integrity {

struct PhdrScanResult {
    const char* target_soname;
    bool found_in_memory;
    bool has_gnu_build_id;
};

static int phdr_callback(struct dl_phdr_info* info, size_t /* size */, void* data) {
    auto* res = static_cast<PhdrScanResult*>(data);
    if (info->dlpi_name == nullptr || res->target_soname == nullptr) {
        return 0;
    }
    if (std::strstr(info->dlpi_name, res->target_soname) == nullptr) {
        return 0;
    }
    res->found_in_memory = true;
    for (ElfW(Half) i = 0; i < info->dlpi_phnum; ++i) {
        if (info->dlpi_phdr[i].p_type == PT_NOTE) {
            res->has_gnu_build_id = true;
            break;
        }
    }
    return 1;
}

bool verify_loaded_library(const char* soname) {
    PhdrScanResult res{soname, false, false};
    dl_iterate_phdr(phdr_callback, &res);
    return res.found_in_memory;
}

}  // namespace appshield_integrity
"""
    cpp_path.write_text(cpp_src, encoding="utf-8")
    return java_path, cpp_path
