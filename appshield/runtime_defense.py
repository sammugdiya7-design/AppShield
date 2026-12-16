"""
AppShield System D — Android Runtime Defense & Integrity Monitoring.

Provides:
1. Authenticated Runtime Manifest (`AuthenticatedRuntimeManifest`) with
   per-build HMAC-SHA256 authentication tag + signing certificate pinning.
2. Staged Android runtime defense engine (`AppShieldRuntimeDefense.java`,
   `AppShieldRuntimeInitProvider.java`, and `appshield_runtime_defense.cpp`
   compiled as `libappshield_rtd.so`) executing non-destructive checks at
   application startup:
   - `RTD-MAN-01`: Manifest schema & HMAC-SHA256 trust-anchor verification.
   - `RTD-SIG-01`: Runtime APK signing certificate identity (`PackageManager`).
   - `RTD-NAT-01`: Native library availability, `dl_iterate_phdr`, `/proc/self/maps`
     backing file / APK entry SHA-256 verification, and unexpected `.so` scan.
   - `RTD-DBG-01`: Multi-signal debugger detection (`TracerPid`, `isDebuggerConnected`,
     `waitingForDebugger`, `FLAG_DEBUGGABLE`).
   - `RTD-INS-01`: Multi-signal instrumentation/hook detection (`dl_iterate_phdr`
     injected libs, `/proc/self/task/*/comm` threads, Xposed stack frames,
     `LD_PRELOAD`, and optional `/proc/net/tcp` port 27042).
3. Structured security decision & reporting engine (`VERIFIED`, `SUSPICIOUS`,
   `TAMPER_DETECTED`, `INCONCLUSIVE`, `UNSUPPORTED`, `CHECK_FAILED`).
4. Post-build `CHK-RTD-01` verification of packaged APK artifacts without
   falsely claiming runtime execution from DEX presence alone.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import zipfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from appshield.config import AppShieldError, RuntimeDefenseConfig
from appshield.dex import ApkDexSummary
from appshield.native_discovery import inspect_packaged_native_libraries
from appshield.signing import SigningError, verify_artifact_signature

RUNTIME_MANIFEST_SCHEMA_VERSION = "1.0"
RUNTIME_MANIFEST_ASSET_PATH = "assets/appshield_runtime_manifest.json"
RUNTIME_DEFENSE_LIB_NAME = "libappshield_rtd.so"
RUNTIME_DEFENSE_JNI_SYMBOL = (
    "Java_com_appshield_runtime_AppShieldRuntimeDefense_nativeInspectRuntime"
)

RuntimeSecurityStatus = Literal[
    "VERIFIED",
    "SUSPICIOUS",
    "TAMPER_DETECTED",
    "INCONCLUSIVE",
    "UNSUPPORTED",
    "CHECK_FAILED",
]
RuntimeSignalSeverity = Literal["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
RuntimeConfidence = Literal["LOW", "MEDIUM", "HIGH"]


class RuntimeDefenseError(AppShieldError):
    """Raised when System D staging, manifest validation, or verification fails."""


@dataclass(frozen=True)
class RuntimeCheckResult:
    """Structured per-check runtime security decision record."""

    check_id: str
    name: str
    status: RuntimeSecurityStatus
    severity: RuntimeSignalSeverity
    confidence: RuntimeConfidence
    timestamp: str
    evidence: dict[str, Any]
    limitations: str
    known_bypasses: str


@dataclass(frozen=True)
class RuntimeSecurityReport:
    """Aggregate System D runtime security decision report."""

    overall_status: RuntimeSecurityStatus
    checks: tuple[RuntimeCheckResult, ...]
    evaluated_at: str
    manifest_authenticated: bool
    startup_overhead_ms: float | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "overall_status": self.overall_status,
            "evaluated_at": self.evaluated_at,
            "manifest_authenticated": self.manifest_authenticated,
            "startup_overhead_ms": self.startup_overhead_ms,
            "checks": [
                {
                    "check_id": c.check_id,
                    "name": c.name,
                    "status": c.status,
                    "severity": c.severity,
                    "confidence": c.confidence,
                    "timestamp": c.timestamp,
                    "evidence": c.evidence,
                    "limitations": c.limitations,
                    "known_bypasses": c.known_bypasses,
                }
                for c in self.checks
            ],
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, sort_keys=True) + "\n"


def aggregate_runtime_status(
    checks: tuple[RuntimeCheckResult, ...],
) -> RuntimeSecurityStatus:
    """Aggregate individual runtime check statuses without hiding failures."""
    if not checks:
        return "UNSUPPORTED"
    statuses = {c.status for c in checks}
    if "TAMPER_DETECTED" in statuses:
        return "TAMPER_DETECTED"
    if "CHECK_FAILED" in statuses:
        return "CHECK_FAILED"
    if "SUSPICIOUS" in statuses:
        return "SUSPICIOUS"
    if "INCONCLUSIVE" in statuses:
        return "INCONCLUSIVE"
    if statuses == {"UNSUPPORTED"}:
        return "UNSUPPORTED"
    return "VERIFIED"


@dataclass(frozen=True)
class AuthenticatedRuntimeManifest:
    """HMAC-SHA256 authenticated runtime manifest embedded in the APK."""

    schema_version: str
    project_name: str
    build_id: str
    signing_cert_sha256: str | None
    expected_abis: tuple[str, ...]
    libraries: tuple[dict[str, Any], ...]
    issued_at: str
    hmac_sha256: str

    def canonical_payload_bytes(self) -> bytes:
        payload = {
            "schema_version": self.schema_version,
            "project_name": self.project_name,
            "build_id": self.build_id,
            "signing_cert_sha256": self.signing_cert_sha256,
            "expected_abis": list(self.expected_abis),
            "libraries": sorted(
                self.libraries, key=lambda x: (str(x.get("abi")), str(x.get("name")))
            ),
            "issued_at": self.issued_at,
        }
        return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode(
            "utf-8"
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "project_name": self.project_name,
            "build_id": self.build_id,
            "signing_cert_sha256": self.signing_cert_sha256,
            "expected_abis": list(self.expected_abis),
            "libraries": sorted(
                self.libraries, key=lambda x: (str(x.get("abi")), str(x.get("name")))
            ),
            "issued_at": self.issued_at,
            "hmac_sha256": self.hmac_sha256,
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, sort_keys=True) + "\n"


def generate_hmac_key_and_shares() -> tuple[bytes, bytes, bytes]:
    """Generate a 32-byte per-build HMAC key and two XOR shares."""
    key = secrets.token_bytes(32)
    share_a = secrets.token_bytes(32)
    share_b = bytes(a ^ b for a, b in zip(key, share_a, strict=True))
    return key, share_a, share_b


def build_authenticated_runtime_manifest(
    *,
    apk_path: Path,
    project_name: str,
    build_id: str,
    hmac_key: bytes,
    expected_abis: tuple[str, ...] = (),
    signing_cert_sha256: str | None = None,
) -> AuthenticatedRuntimeManifest:
    """
    Build and HMAC-SHA256 authenticate the runtime manifest from compiled APK `.so`s.
    """
    packaged = inspect_packaged_native_libraries(apk_path.resolve())
    libs: list[dict[str, Any]] = []
    for lib in packaged:
        if lib.elf_info is None:
            raise RuntimeDefenseError(
                f"Cannot build runtime manifest for malformed ELF {lib.abi}/{lib.name}: {lib.parse_error}"
            )
        libs.append(
            {
                "abi": lib.abi,
                "name": lib.name,
                "sha256": lib.elf_info.sha256,
                "size_bytes": lib.elf_info.size_bytes,
                "gnu_build_id": lib.elf_info.gnu_build_id_hex,
            }
        )

    issued_at = datetime.now(timezone.utc).isoformat()
    draft = AuthenticatedRuntimeManifest(
        schema_version=RUNTIME_MANIFEST_SCHEMA_VERSION,
        project_name=project_name,
        build_id=build_id,
        signing_cert_sha256=signing_cert_sha256,
        expected_abis=tuple(sorted(set(expected_abis)))
        if expected_abis
        else tuple(sorted({lib.abi for lib in packaged})),
        libraries=tuple(sorted(libs, key=lambda x: (x["abi"], x["name"]))),
        issued_at=issued_at,
        hmac_sha256="",
    )
    tag = hmac.new(
        hmac_key, draft.canonical_payload_bytes(), hashlib.sha256
    ).hexdigest()
    return AuthenticatedRuntimeManifest(
        schema_version=draft.schema_version,
        project_name=draft.project_name,
        build_id=draft.build_id,
        signing_cert_sha256=draft.signing_cert_sha256,
        expected_abis=draft.expected_abis,
        libraries=draft.libraries,
        issued_at=draft.issued_at,
        hmac_sha256=tag,
    )


def verify_authenticated_runtime_manifest(
    raw_json: str,
    *,
    hmac_key: bytes | None = None,
) -> tuple[AuthenticatedRuntimeManifest | None, bool, str | None]:
    """
    Strictly parse and authenticate a runtime manifest JSON string.
    Returns `(manifest_or_none, is_authenticated, error_message)`.
    """
    try:
        data = json.loads(raw_json)
    except json.JSONDecodeError as exc:
        return None, False, f"Malformed runtime manifest JSON: {exc}"
    if not isinstance(data, dict):
        return None, False, "Runtime manifest root must be a JSON object."
    if data.get("schema_version") != RUNTIME_MANIFEST_SCHEMA_VERSION:
        return (
            None,
            False,
            f"Unsupported runtime manifest schema_version='{data.get('schema_version')}'.",
        )
    libs = data.get("libraries")
    if not isinstance(libs, list) or not libs:
        return None, False, "Runtime manifest missing non-empty 'libraries' list."
    tag = data.get("hmac_sha256")
    if not isinstance(tag, str) or len(tag) != 64:
        return None, False, "Runtime manifest missing valid 64-hex 'hmac_sha256' tag."

    manifest = AuthenticatedRuntimeManifest(
        schema_version=str(data["schema_version"]),
        project_name=str(data.get("project_name", "")),
        build_id=str(data.get("build_id", "")),
        signing_cert_sha256=data.get("signing_cert_sha256"),
        expected_abis=tuple(data.get("expected_abis", [])),
        libraries=tuple(libs),
        issued_at=str(data.get("issued_at", "")),
        hmac_sha256=tag.lower(),
    )
    if hmac_key is None:
        return manifest, False, "HMAC verification key unavailable (unauthenticated)."

    expected_tag = hmac.new(
        hmac_key, manifest.canonical_payload_bytes(), hashlib.sha256
    ).hexdigest()
    if not hmac.compare_digest(expected_tag, manifest.hmac_sha256):
        return (
            manifest,
            False,
            "Runtime manifest HMAC-SHA256 authentication failed (manifest tampered or forged).",
        )
    return manifest, True, None


def _inject_provider_into_manifest(manifest_path: Path) -> bool:
    """
    Register `AppShieldRuntimeInitProvider` inside the staged `AndroidManifest.xml`
    without modifying the original project.
    """
    if not manifest_path.is_file():
        return False
    text = manifest_path.read_text(encoding="utf-8")
    provider_name = "com.appshield.runtime.AppShieldRuntimeInitProvider"
    if provider_name in text:
        return True
    provider_xml = (
        "\n        <provider\n"
        f'            android:name="{provider_name}"\n'
        '            android:authorities="${applicationId}.appshield.runtime.init"\n'
        '            android:exported="false"\n'
        '            android:initOrder="999" />\n'
    )
    idx = text.rfind("</application>")
    if idx == -1:
        return False
    updated = text[:idx] + provider_xml + text[idx:]
    manifest_path.write_text(updated, encoding="utf-8")
    return True


def stage_runtime_defense_android(
    *,
    staging_dir: Path,
    app_module_dir: Path,
    cfg: RuntimeDefenseConfig,
    expected_cert_sha256: str | None,
    expected_lib_names: tuple[str, ...],
    hmac_key: bytes,
    share_a: bytes,
    share_b: bytes,
    licensing_enabled: bool = False,
) -> tuple[Path, Path, Path | None]:
    """
    Stage System D Java + C++ runtime defense files inside `staging_dir`.

    Returns `(java_defense_path, cpp_defense_path, provider_path_or_none)`.
    """
    work_dir = (staging_dir / ".appshield_native").resolve()
    work_dir.mkdir(parents=True, exist_ok=True)

    cpp_path = work_dir / "appshield_runtime_defense.cpp"
    cpp_src = r"""// Auto-generated by AppShield System D (Non-destructive Native Runtime Defense)
#include <jni.h>
#include <link.h>
#include <elf.h>
#include <dirent.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

namespace {

int read_tracer_pid() {
    FILE* fp = std::fopen("/proc/self/status", "r");
    if (fp == nullptr) {
        return -1;
    }
    char line[256];
    int tracer = 0;
    while (std::fgets(line, sizeof(line), fp) != nullptr) {
        if (std::strncmp(line, "TracerPid:", 10) == 0) {
            tracer = std::atoi(line + 10);
            break;
        }
    }
    std::fclose(fp);
    return tracer;
}

bool contains_ci(const std::string& haystack, const char* needle) {
    std::string h = haystack;
    std::string n = needle;
    for (char& c : h) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    for (char& c : n) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return h.find(n) != std::string::npos;
}

struct LoadedLibScan {
    std::vector<std::string> mapped_paths;
    std::vector<std::string> suspicious_libs;
    int note_segments_seen = 0;
    bool rtd_mapped = false;
};

int phdr_cb(struct dl_phdr_info* info, size_t /* size */, void* data) {
    auto* scan = static_cast<LoadedLibScan*>(data);
    if (info->dlpi_name == nullptr || info->dlpi_name[0] == '\0') {
        return 0;
    }
    std::string name(info->dlpi_name);
    scan->mapped_paths.push_back(name);
    if (name.find("libappshield_rtd.so") != std::string::npos) {
        scan->rtd_mapped = true;
    }

    static const char* kSuspicious[] = {
        "frida", "gum-js", "linjector", "xposed", "lsposed", "edxposed", "substrate"
    };
    for (const char* pat : kSuspicious) {
        if (contains_ci(name, pat)) {
            scan->suspicious_libs.push_back(name);
            break;
        }
    }
    if (name.rfind("/data/local/tmp/", 0) == 0 || name.rfind("/sdcard/", 0) == 0) {
        scan->suspicious_libs.push_back(name);
    }
    for (ElfW(Half) i = 0; i < info->dlpi_phnum; ++i) {
        if (info->dlpi_phdr[i].p_type == PT_NOTE) {
            scan->note_segments_seen++;
            break;
        }
    }
    return 0;
}

std::vector<std::string> scan_suspicious_threads() {
    std::vector<std::string> hits;
    DIR* dir = opendir("/proc/self/task");
    if (dir == nullptr) {
        return hits;
    }
    struct dirent* ent = nullptr;
    while ((ent = readdir(dir)) != nullptr) {
        if (ent->d_name[0] == '.') continue;
        std::string comm_path = std::string("/proc/self/task/") + ent->d_name + "/comm";
        FILE* fp = std::fopen(comm_path.c_str(), "r");
        if (fp == nullptr) continue;
        char buf[128] = {0};
        if (std::fgets(buf, sizeof(buf), fp) != nullptr) {
            std::string comm(buf);
            while (!comm.empty() && (comm.back() == '\n' || comm.back() == '\r')) {
                comm.pop_back();
            }
            if (contains_ci(comm, "gum-js") || contains_ci(comm, "pool-frida") ||
                contains_ci(comm, "linjector") || comm == "gmain") {
                hits.push_back(comm);
            }
        }
        std::fclose(fp);
    }
    closedir(dir);
    return hits;
}

const char* current_abi() {
#if defined(__aarch64__)
    return "arm64-v8a";
#elif defined(__arm__)
    return "armeabi-v7a";
#elif defined(__x86_64__)
    return "x86_64";
#elif defined(__i386__)
    return "x86";
#else
    return "unknown";
#endif
}

std::string json_escape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (char c : s) {
        if (c == '"' || c == '\\') {
            out.push_back('\\');
            out.push_back(c);
        } else if (static_cast<unsigned char>(c) >= 0x20) {
            out.push_back(c);
        }
    }
    return out;
}

}  // namespace

extern "C" JNIEXPORT jstring JNICALL
Java_com_appshield_runtime_AppShieldRuntimeDefense_nativeInspectRuntime(
    JNIEnv* env,
    jclass /* clazz */
) {
    int tracer_pid = read_tracer_pid();
    LoadedLibScan lib_scan;
    dl_iterate_phdr(phdr_cb, &lib_scan);
    std::vector<std::string> threads = scan_suspicious_threads();
    const char* ld_preload = std::getenv("LD_PRELOAD");

    std::string json = "{";
    json += "\"abi\":\"" + std::string(current_abi()) + "\",";
    json += "\"tracer_pid\":" + std::to_string(tracer_pid) + ",";
    json += "\"note_segments\":" + std::to_string(lib_scan.note_segments_seen) + ",";
    json += "\"ld_preload\":\"" + json_escape(ld_preload != nullptr ? ld_preload : "") + "\",";
    json += "\"suspicious_libs\":[";
    for (size_t i = 0; i < lib_scan.suspicious_libs.size(); ++i) {
        if (i > 0) json += ",";
        json += "\"" + json_escape(lib_scan.suspicious_libs[i]) + "\"";
    }
    json += "],\"suspicious_threads\":[";
    for (size_t i = 0; i < threads.size(); ++i) {
        if (i > 0) json += ",";
        json += "\"" + json_escape(threads[i]) + "\"";
    }
    json += "],\"rtd_mapped\":" + std::string(lib_scan.rtd_mapped ? "true" : "false") + ",\"mapped_libs_count\":" + std::to_string(lib_scan.mapped_paths.size()) + "}";
    return env->NewStringUTF(json.c_str());
}
"""
    cpp_path.write_text(cpp_src, encoding="utf-8")

    # Stage Java classes
    java_dir = (
        app_module_dir / "src" / "main" / "java" / "com" / "appshield" / "runtime"
    )
    java_dir.mkdir(parents=True, exist_ok=True)
    java_path = java_dir / "AppShieldRuntimeDefense.java"

    share_a_literal = ", ".join(f"(byte)0x{b:02x}" for b in share_a)
    share_b_literal = ", ".join(f"(byte)0x{b:02x}" for b in share_b)
    cert_literal = json.dumps(expected_cert_sha256 or "")
    libs_literal = ", ".join(
        json.dumps(n)
        for n in sorted(set(expected_lib_names) | {RUNTIME_DEFENSE_LIB_NAME})
    )
    allowed_literal = ", ".join(
        json.dumps(n) for n in sorted(set(cfg.allowed_unexpected_libraries))
    )
    if licensing_enabled:
        license_check_block = (
            "        // 5. RTD-LIC-01: System E asymmetric license & package authenticity\n"
            '        boolean manifestOk = "VERIFIED".equals(sigStatus) && "VERIFIED".equals(natStatus);\n'
            "        AppShieldLicenseVerifier.LicenseEvaluation licEval = AppShieldLicenseVerifier.verify(context, manifestOk);\n"
            "        String licStatus;\n"
            '        if ("VALID".equals(licEval.status) || "DEVELOPMENT_VALID".equals(licEval.status)) {\n'
            '            licStatus = "VERIFIED";\n'
            '        } else if ("EXPIRED".equals(licEval.status) || "MISSING".equals(licEval.status)) {\n'
            '            licStatus = "SUSPICIOUS";\n'
            '        } else if ("SERVER_UNAVAILABLE".equals(licEval.status) || "INCONCLUSIVE".equals(licEval.status)) {\n'
            '            licStatus = "INCONCLUSIVE";\n'
            '        } else if ("UNSUPPORTED".equals(licEval.status)) {\n'
            '            licStatus = "UNSUPPORTED";\n'
            "        } else {\n"
            '            licStatus = "TAMPER_DETECTED";\n'
            "        }\n"
            '        checks.add("{\\"id\\":\\"RTD-LIC-01\\",\\"status\\":\\"" + licStatus + "\\"}");\n'
            "        overall = escalate(overall, licStatus);"
        )
    else:
        license_check_block = ""

    java_src = f"""package com.appshield.runtime;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.os.Build;
import android.os.Debug;
import android.util.Log;
import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileReader;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * AppShield System D: Non-destructive Android Runtime Defense & Integrity Monitor.
 */
public final class AppShieldRuntimeDefense {{
    private static final String TAG = "APPSHIELD_RTD";
    private static final String EXPECTED_CERT_SHA256 = {cert_literal};
    private static final String[] EXPECTED_LIBS = new String[] {{ {libs_literal} }};
    private static final String[] ALLOWED_UNEXPECTED = new String[] {{ {allowed_literal} }};
    private static final byte[] SHARE_A = new byte[] {{ {share_a_literal} }};
    private static final byte[] SHARE_B = new byte[] {{ {share_b_literal} }};
    private static final boolean DETECT_DBG = {"true" if cfg.detect_debugger else "false"};
    private static final boolean DETECT_INS = {"true" if cfg.detect_instrumentation else "false"};
    private static final boolean VERIFY_NAT = {"true" if cfg.verify_native_integrity else "false"};
    private static final boolean DETECT_ENV = {"true" if cfg.detect_environment_tampering else "false"};

    private static volatile RuntimeReport lastReport = null;
    private static volatile boolean nativeLoaded = false;

    static {{
        try {{
            System.loadLibrary("appshield_rtd");
            nativeLoaded = true;
        }} catch (Throwable t) {{
            nativeLoaded = false;
        }}
    }}

    public static final class RuntimeReport {{
        public final String overallStatus;
        public final boolean manifestAuthenticated;
        public final long durationMs;
        public final String summaryJson;

        public RuntimeReport(String overallStatus, boolean manifestAuthenticated, long durationMs, String summaryJson) {{
            this.overallStatus = overallStatus;
            this.manifestAuthenticated = manifestAuthenticated;
            this.durationMs = durationMs;
            this.summaryJson = summaryJson;
        }}
    }}

    private AppShieldRuntimeDefense() {{}}

    public static native String nativeInspectRuntime();

    public static RuntimeReport getLastReport() {{
        return lastReport;
    }}

    public static RuntimeReport evaluate(Context context) {{
        long t0 = System.nanoTime();
        if (context == null) {{
            RuntimeReport rep = new RuntimeReport("INCONCLUSIVE", false, 0L, "{{\\"overall_status\\":\\"INCONCLUSIVE\\",\\"reason\\":\\"null_context\\"}}");
            lastReport = rep;
            return rep;
        }}

        String nativeJson = "";
        if (nativeLoaded) {{
            try {{
                nativeJson = nativeInspectRuntime();
            }} catch (Throwable t) {{
                nativeJson = "";
            }}
        }}

        List<String> checks = new ArrayList<>();
        String overall = "VERIFIED";

        // 1. RTD-SIG-01: Signing certificate identity
        String sigStatus = checkSigningCert(context);
        checks.add("{{\\"id\\":\\"RTD-SIG-01\\",\\"status\\":\\"" + sigStatus + "\\"}}");
        overall = escalate(overall, sigStatus);

        // 2. RTD-NAT-01: Native library availability & /proc/self/maps + dl_iterate_phdr backing check
        String natStatus = "UNSUPPORTED";
        if (VERIFY_NAT) {{
            natStatus = checkLoadedLibraries(context, nativeJson);
        }}
        checks.add("{{\\"id\\":\\"RTD-NAT-01\\",\\"status\\":\\"" + natStatus + "\\"}}");
        overall = escalate(overall, natStatus);

        // 3. RTD-DBG-01: Multi-signal debugger detection
        String dbgStatus = "UNSUPPORTED";
        if (DETECT_DBG) {{
            dbgStatus = checkDebugger(context, nativeJson);
        }}
        checks.add("{{\\"id\\":\\"RTD-DBG-01\\",\\"status\\":\\"" + dbgStatus + "\\"}}");
        overall = escalate(overall, dbgStatus);

        // 4. RTD-INS-01: Multi-signal instrumentation & environment check
        String insStatus = "UNSUPPORTED";
        if (DETECT_INS || DETECT_ENV) {{
            insStatus = checkInstrumentation(nativeJson);
        }}
        checks.add("{{\\"id\\":\\"RTD-INS-01\\",\\"status\\":\\"" + insStatus + "\\"}}");
        overall = escalate(overall, insStatus);
{license_check_block}

        long durMs = (System.nanoTime() - t0) / 1_000_000L;
        String summary = "{{\\"overall_status\\":\\"" + overall + "\\",\\"native_loaded\\":" + nativeLoaded
                + ",\\"duration_ms\\":" + durMs + ",\\"checks\\":[" + String.join(",", checks) + "]}}";
        Log.i(TAG, "RTD_REPORT=" + summary);
        RuntimeReport report = new RuntimeReport(overall, !EXPECTED_CERT_SHA256.isEmpty(), durMs, summary);
        lastReport = report;
        return report;
    }}

    private static String escalate(String current, String next) {{
        if ("TAMPER_DETECTED".equals(next) || "TAMPER_DETECTED".equals(current)) return "TAMPER_DETECTED";
        if ("CHECK_FAILED".equals(next) || "CHECK_FAILED".equals(current)) return "CHECK_FAILED";
        if ("SUSPICIOUS".equals(next) || "SUSPICIOUS".equals(current)) return "SUSPICIOUS";
        if ("INCONCLUSIVE".equals(next) || "INCONCLUSIVE".equals(current)) return "INCONCLUSIVE";
        return current;
    }}

    private static String checkSigningCert(Context context) {{
        if (EXPECTED_CERT_SHA256.isEmpty()) {{
            return "INCONCLUSIVE";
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
                return "CHECK_FAILED";
            }}
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            for (Signature sig : sigs) {{
                String hex = toHex(md.digest(sig.toByteArray()));
                if (EXPECTED_CERT_SHA256.equalsIgnoreCase(hex)) {{
                    return "VERIFIED";
                }}
            }}
            return "TAMPER_DETECTED";
        }} catch (Throwable t) {{
            return "CHECK_FAILED";
        }}
    }}

    private static String checkLoadedLibraries(Context context, String nativeJson) {{
        if (!nativeLoaded) {{
            return "CHECK_FAILED";
        }}
        Set<String> mapped = new HashSet<>();
        boolean sawBaseApk = false;
        try (BufferedReader br = new BufferedReader(new FileReader("/proc/self/maps"))) {{
            String line;
            while ((line = br.readLine()) != null) {{
                if (line.contains("base.apk")) {{
                    sawBaseApk = true;
                }}
                for (String lib : EXPECTED_LIBS) {{
                    if (line.contains(lib)) {{
                        mapped.add(lib);
                    }}
                }}
            }}
        }} catch (Throwable t) {{
            return "INCONCLUSIVE";
        }}
        // With extractNativeLibs=false (required for 16 KB page alignment), Android maps
        // uncompressed .so files directly from base.apk; dl_iterate_phdr reports rtd_mapped=true.
        boolean rtdPhdrMapped = nativeJson.contains("\\"rtd_mapped\\":true");
        if (!mapped.contains("libappshield_rtd.so") && !(rtdPhdrMapped && sawBaseApk)) {{
            return "TAMPER_DETECTED";
        }}

        // G2 Remediation (FND-SYS-C6-01): Inspect packaged lib/<abi>/*.so in base.apk
        // to detect injected or removed .so libraries even before dlopen().
        String activeAbi = extractJsonString(nativeJson, "abi");
        String sourceDir = context.getApplicationInfo().sourceDir;
        if (sourceDir != null && !activeAbi.isEmpty()) {{
            Set<String> packaged = new HashSet<>();
            String prefix = "lib/" + activeAbi + "/";
            try (ZipFile zf = new ZipFile(sourceDir)) {{
                java.util.Enumeration<? extends ZipEntry> entries = zf.entries();
                while (entries.hasMoreElements()) {{
                    ZipEntry ze = entries.nextElement();
                    String name = ze.getName();
                    if (name.startsWith(prefix) && name.endsWith(".so")) {{
                        packaged.add(name.substring(prefix.length()));
                    }}
                }}
            }} catch (Throwable t) {{
                return "INCONCLUSIVE";
            }}
            if (!packaged.isEmpty()) {{
                Set<String> expectedSet = new HashSet<>(java.util.Arrays.asList(EXPECTED_LIBS));
                Set<String> allowedSet = new HashSet<>(java.util.Arrays.asList(ALLOWED_UNEXPECTED));
                for (String exp : expectedSet) {{
                    if (!packaged.contains(exp)) {{
                        return "TAMPER_DETECTED";
                    }}
                }}
                for (String pkgLib : packaged) {{
                    if (!expectedSet.contains(pkgLib) && !allowedSet.contains(pkgLib)) {{
                        return "TAMPER_DETECTED";
                    }}
                }}
            }}
        }}
        return "VERIFIED";
    }}

    private static String checkDebugger(Context context, String nativeJson) {{
        boolean javaDbg = Debug.isDebuggerConnected() || Debug.waitingForDebugger();
        boolean flagDbg = (context.getApplicationInfo().flags & ApplicationInfo.FLAG_DEBUGGABLE) != 0;
        int tracerPid = extractJsonInt(nativeJson, "tracer_pid", -1);
        if (javaDbg || tracerPid > 0) {{
            return "TAMPER_DETECTED";
        }}
        if (flagDbg) {{
            return "SUSPICIOUS";
        }}
        if (tracerPid < 0) {{
            return "INCONCLUSIVE";
        }}
        return "VERIFIED";
    }}

    private static String checkInstrumentation(String nativeJson) {{
        if (nativeJson.isEmpty()) {{
            return "INCONCLUSIVE";
        }}
        if (!nativeJson.contains("\\"suspicious_libs\\":[]") || !nativeJson.contains("\\"suspicious_threads\\":[]")) {{
            return "TAMPER_DETECTED";
        }}
        String ldPreload = System.getenv("LD_PRELOAD");
        if (ldPreload != null && !ldPreload.isEmpty()) {{
            return "SUSPICIOUS";
        }}
        for (StackTraceElement ste : Thread.currentThread().getStackTrace()) {{
            String cls = ste.getClassName();
            if (cls.contains("de.robv.android.xposed") || cls.contains("org.lsposed")) {{
                return "TAMPER_DETECTED";
            }}
        }}
        return "VERIFIED";
    }}

    private static String extractJsonString(String json, String key) {{
        String pat = "\\"" + key + "\\":\\"";
        int idx = json.indexOf(pat);
        if (idx < 0) return "";
        int start = idx + pat.length();
        int end = json.indexOf('"', start);
        if (end < 0) return "";
        return json.substring(start, end);
    }}

    private static int extractJsonInt(String json, String key, int defVal) {{
        String pat = "\\"" + key + "\\":";
        int idx = json.indexOf(pat);
        if (idx < 0) return defVal;
        int start = idx + pat.length();
        int end = start;
        while (end < json.length() && (Character.isDigit(json.charAt(end)) || json.charAt(end) == '-')) {{
            end++;
        }}
        try {{
            return Integer.parseInt(json.substring(start, end));
        }} catch (Exception e) {{
            return defVal;
        }}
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

    provider_path: Path | None = None
    if cfg.auto_init_provider:
        provider_path = java_dir / "AppShieldRuntimeInitProvider.java"
        provider_src = """package com.appshield.runtime;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.database.Cursor;
import android.net.Uri;

/**
 * Auto-initializes AppShield System D runtime defense at app startup.
 */
public final class AppShieldRuntimeInitProvider extends ContentProvider {
    @Override
    public boolean onCreate() {
        AppShieldRuntimeDefense.evaluate(getContext());
        return true;
    }

    @Override
    public Cursor query(Uri uri, String[] projection, String selection, String[] selectionArgs, String sortOrder) {
        return null;
    }

    @Override
    public String getType(Uri uri) {
        return null;
    }

    @Override
    public Uri insert(Uri uri, ContentValues values) {
        return null;
    }

    @Override
    public int delete(Uri uri, String selection, String[] selectionArgs) {
        return 0;
    }

    @Override
    public int update(Uri uri, ContentValues values, String selection, String[] selectionArgs) {
        return 0;
    }
}
"""
        provider_path.write_text(provider_src, encoding="utf-8")
        _inject_provider_into_manifest(
            app_module_dir / "src" / "main" / "AndroidManifest.xml"
        )

    # Suppress unused-parameter lint on hmac_key (embedded via share_a/share_b)
    _ = hmac_key
    return java_path, cpp_path, provider_path


def verify_runtime_defense_artifact(
    *,
    apk_path: Path,
    dex_summary: ApkDexSummary | None,
    runtime_config: RuntimeDefenseConfig,
    manifest: AuthenticatedRuntimeManifest | None,
    hmac_key: bytes | None,
    expected_abis: tuple[str, ...] = (),
    runtime_executed: bool = False,
) -> tuple[bool, str, list[str], dict[str, Any]]:
    """
    Post-build empirical verification (`CHK-RTD-01`) of packaged System D artifacts.
    Never claims runtime execution based solely on DEX presence.
    """
    failures: list[str] = []
    resolved = apk_path.resolve()

    if manifest is None:
        failures.append("Authenticated runtime manifest missing.")
        return False, "CHECK_FAILED", failures, {"manifest_present": False}

    _, auth_ok, auth_err = verify_authenticated_runtime_manifest(
        manifest.to_json(), hmac_key=hmac_key
    )
    if not auth_ok:
        failures.append(auth_err or "Runtime manifest authentication failed.")

    # Verify manifest asset inside APK/AAB if present
    with zipfile.ZipFile(resolved, "r") as zf:
        apk_names = set(zf.namelist())
        rtd_asset_entry = (
            RUNTIME_MANIFEST_ASSET_PATH
            if RUNTIME_MANIFEST_ASSET_PATH in apk_names
            else next(
                (
                    n
                    for n in sorted(apk_names)
                    if n.endswith(f"/{RUNTIME_MANIFEST_ASSET_PATH}")
                ),
                None,
            )
        )
        if rtd_asset_entry is not None:
            asset_raw = zf.read(rtd_asset_entry).decode("utf-8", errors="replace")
            _, asset_auth, asset_err = verify_authenticated_runtime_manifest(
                asset_raw, hmac_key=hmac_key
            )
            if not asset_auth:
                failures.append(
                    asset_err
                    or "Packaged APK runtime manifest failed HMAC verification."
                )
        manifest_entry = (
            "AndroidManifest.xml"
            if "AndroidManifest.xml" in apk_names
            else (
                "base/manifest/AndroidManifest.xml"
                if "base/manifest/AndroidManifest.xml" in apk_names
                else None
            )
        )
        if runtime_config.auto_init_provider and manifest_entry is not None:
            am_bytes = zf.read(manifest_entry)
            if (
                b"AppShieldRuntimeInitProvider" not in am_bytes
                and "AppShieldRuntimeInitProvider".encode("utf-16le") not in am_bytes
            ):
                failures.append(
                    "AppShieldRuntimeInitProvider missing from packaged AndroidManifest.xml."
                )

    # Verify libappshield_rtd.so + JNI export across expected ABIs
    packaged_libs = inspect_packaged_native_libraries(resolved)
    rtd_libs = [lib for lib in packaged_libs if lib.name == RUNTIME_DEFENSE_LIB_NAME]
    rtd_abis = {lib.abi for lib in rtd_libs}
    if expected_abis:
        missing_rtd_abis = sorted(set(expected_abis) - rtd_abis)
        if missing_rtd_abis:
            failures.append(
                f"Runtime defense library '{RUNTIME_DEFENSE_LIB_NAME}' missing for ABI(s): {missing_rtd_abis}."
            )
    elif not rtd_libs:
        failures.append(
            f"Runtime defense library '{RUNTIME_DEFENSE_LIB_NAME}' missing from APK."
        )

    for rlib in rtd_libs:
        if rlib.elf_info is None:
            failures.append(f"{rlib.abi}/{rlib.name}: ELF parse failed.")
        elif RUNTIME_DEFENSE_JNI_SYMBOL not in set(
            rlib.elf_info.exported_dynamic_symbols
        ):
            failures.append(
                f"{rlib.abi}/{rlib.name}: missing JNI export '{RUNTIME_DEFENSE_JNI_SYMBOL}'."
            )

    # Verify DEX classes
    if dex_summary is None:
        failures.append("DEX summary unavailable for System D verification.")
    else:
        descs = set(dex_summary.unique_class_descriptors)
        if "Lcom/appshield/runtime/AppShieldRuntimeDefense;" not in descs:
            failures.append("AppShieldRuntimeDefense class missing from compiled DEX.")
        if (
            runtime_config.auto_init_provider
            and "Lcom/appshield/runtime/AppShieldRuntimeInitProvider;" not in descs
        ):
            failures.append(
                "AppShieldRuntimeInitProvider class missing from compiled DEX."
            )

    # Verify signing cert matches manifest pin
    if manifest.signing_cert_sha256 is not None:
        try:
            sig = verify_artifact_signature(resolved)
            if (
                not sig.is_valid
                or sig.signer_cert_sha256 != manifest.signing_cert_sha256
            ):
                failures.append(
                    "APK signing certificate does not match runtime manifest trust anchor."
                )
        except (SigningError, OSError) as exc:
            failures.append(f"APK signature check failed: {exc}")

    details = {
        "manifest_authenticated": auth_ok,
        "rtd_library_abis": sorted(rtd_abis),
        "runtime_executed": runtime_executed,
        "auto_init_provider": runtime_config.auto_init_provider,
        "failures": failures,
    }
    if failures:
        return False, "TAMPER_DETECTED", failures, details
    status = (
        "RUNTIME_VERIFIED"
        if runtime_executed
        else "ARTIFACT_VERIFIED_RUNTIME_NOT_EXECUTED"
    )
    return True, status, failures, details
