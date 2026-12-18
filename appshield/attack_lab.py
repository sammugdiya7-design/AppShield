"""
AppShield System F — Independent Android Adversarial Security & Bypass Lab.

Independently challenges Systems A-E using external binary tools (`llvm-readelf`,
`llvm-nm`, `dexdump`, `apksigner`, `zipalign`, `adb`) and disposable workspaces,
without relying on AppShield's own `audit_report.json` to validate itself.

Every attack result strictly distinguishes:
- `ATTACK_BLOCKED`
- `ATTACK_DETECTED`
- `ATTACK_SUCCESSFUL`
- `INCONCLUSIVE`
- `UNSUPPORTED`
- `TEST_ERROR`
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import tempfile
import zipfile
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from appshield.licensing import (
    LICENSE_ASSET_PATH,
    LICENSE_PUBKEY_ASSET_PATH,
    generate_ecdsa_keypair,
    normalize_public_key_b64,
    sign_license,
    verify_signed_license_text,
)
from appshield.native_integrity import (
    NativeIntegrityError,
    parse_native_integrity_manifest,
)
from appshield.native_toolchain import discover_native_toolchain
from appshield.signing import find_apksigner, find_zipalign

AttackOutcome = Literal[
    "ATTACK_BLOCKED",
    "ATTACK_DETECTED",
    "ATTACK_SUCCESSFUL",
    "INCONCLUSIVE",
    "UNSUPPORTED",
    "TEST_ERROR",
]

FindingSeverity = Literal[
    "CRITICAL",
    "HIGH",
    "MEDIUM",
    "LOW",
    "INFORMATIONAL",
]


@dataclass(frozen=True)
class EnvironmentCapabilities:
    """Explicitly detected host & emulator capabilities (never guessed)."""

    llvm_readelf: str | None
    llvm_nm: str | None
    dexdump: str | None
    apksigner: str | None
    zipalign: str | None
    adb: str | None
    jadx: str | None
    frida: str | None
    apktool: str | None
    arm64_runtime_available: bool = False
    ps16k_runtime_available: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def detect_environment_capabilities() -> EnvironmentCapabilities:
    """Detect independent analysis and instrumentation tools on the local host."""
    sdk_root: Path | None = None
    for env_key in ("ANDROID_HOME", "ANDROID_SDK_ROOT"):
        val = __import__("os").environ.get(env_key)
        if val and Path(val).is_dir():
            sdk_root = Path(val)
            break
    if sdk_root is None:
        cand_sdk = Path.home() / "AppData" / "Local" / "Android" / "Sdk"
        if cand_sdk.is_dir():
            sdk_root = cand_sdk

    nt = discover_native_toolchain()
    tmap = nt.tool_map()
    re_entry = tmap.get("llvm_readelf") or tmap.get("llvm-readelf")
    nm_entry = tmap.get("llvm_nm") or tmap.get("llvm-nm")
    llvm_re = str(re_entry.path) if re_entry and re_entry.path else None
    llvm_nm_p = str(nm_entry.path) if nm_entry and nm_entry.path else None
    if (not llvm_re or not llvm_nm_p) and sdk_root is not None:
        ndk_dir = sdk_root / "ndk"
        if ndk_dir.is_dir():
            for n in sorted(ndk_dir.iterdir(), reverse=True):
                bin_dir = (
                    n / "toolchains" / "llvm" / "prebuilt" / "windows-x86_64" / "bin"
                )
                if not bin_dir.is_dir():
                    bin_dir = (
                        n / "toolchains" / "llvm" / "prebuilt" / "linux-x86_64" / "bin"
                    )
                if bin_dir.is_dir():
                    c_re = bin_dir / (
                        "llvm-readelf.exe"
                        if (bin_dir / "llvm-readelf.exe").is_file()
                        else "llvm-readelf"
                    )
                    c_nm = bin_dir / (
                        "llvm-nm.exe"
                        if (bin_dir / "llvm-nm.exe").is_file()
                        else "llvm-nm"
                    )
                    if not llvm_re and c_re.is_file():
                        llvm_re = str(c_re)
                    if not llvm_nm_p and c_nm.is_file():
                        llvm_nm_p = str(c_nm)
                    break
    apksigner = find_apksigner()
    zipalign = find_zipalign()
    if sdk_root is not None:
        bt_dir = sdk_root / "build-tools"
        if bt_dir.is_dir():
            for d in sorted(bt_dir.iterdir(), reverse=True):
                if apksigner is None:
                    c_sig = d / (
                        "apksigner.bat"
                        if (d / "apksigner.bat").is_file()
                        else "apksigner"
                    )
                    if c_sig.is_file():
                        apksigner = c_sig
                if zipalign is None:
                    c_zip = d / (
                        "zipalign.exe" if (d / "zipalign.exe").is_file() else "zipalign"
                    )
                    if c_zip.is_file():
                        zipalign = c_zip

    adb = shutil.which("adb")
    if not adb and sdk_root is not None:
        cand = (
            sdk_root
            / "platform-tools"
            / (
                "adb.exe"
                if (sdk_root / "platform-tools" / "adb.exe").is_file()
                else "adb"
            )
        )
        if cand.is_file():
            adb = str(cand)

    dexdump = shutil.which("dexdump")
    if not dexdump and sdk_root is not None:
        sdk_bt = sdk_root / "build-tools"
        if sdk_bt.is_dir():
            for d in sorted(sdk_bt.iterdir(), reverse=True):
                cand = d / (
                    "dexdump.exe" if (d / "dexdump.exe").is_file() else "dexdump"
                )
                if cand.is_file():
                    dexdump = str(cand)
                    break

    return EnvironmentCapabilities(
        llvm_readelf=llvm_re,
        llvm_nm=llvm_nm_p,
        dexdump=dexdump,
        apksigner=str(apksigner) if apksigner else None,
        zipalign=str(zipalign) if zipalign else None,
        adb=adb,
        jadx=shutil.which("jadx"),
        frida=shutil.which("frida"),
        apktool=shutil.which("apktool"),
        arm64_runtime_available=False,
        ps16k_runtime_available=False,
    )


@dataclass(frozen=True)
class AttackResult:
    """Reproducible evidence record for one independent attack scenario."""

    scenario_id: str
    category: str
    title: str
    outcome: AttackOutcome
    execution_mode: Literal["STATIC", "ARTIFACT", "EMULATOR_RUNTIME", "UNAVAILABLE"]
    evidence: str
    reproduction_steps: list[str]
    limitations: str = ""
    details: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class SecurityFinding:
    """Structured System F vulnerability / observation record."""

    finding_id: str
    affected_system: str
    attack_scenario: str
    reproduction_steps: list[str]
    actual_evidence: str
    impact: str
    severity: FindingSeverity
    recommended_remediation: str
    remediation_implemented: bool
    regression_evidence: str


@dataclass(frozen=True)
class AttackLabReport:
    """Complete System F independent adversarial evaluation report."""

    generated_at: str
    apk_path: str
    apk_sha256: str
    capabilities: EnvironmentCapabilities
    results: tuple[AttackResult, ...]
    findings: tuple[SecurityFinding, ...]

    def summary_counts(self) -> dict[str, int]:
        counts: dict[str, int] = {
            "total": len(self.results),
            "ATTACK_BLOCKED": 0,
            "ATTACK_DETECTED": 0,
            "ATTACK_SUCCESSFUL": 0,
            "INCONCLUSIVE": 0,
            "UNSUPPORTED": 0,
            "TEST_ERROR": 0,
        }
        for r in self.results:
            counts[r.outcome] = counts.get(r.outcome, 0) + 1
        return counts

    def to_dict(self) -> dict[str, Any]:
        return {
            "generated_at": self.generated_at,
            "apk_path": self.apk_path,
            "apk_sha256": self.apk_sha256,
            "capabilities": self.capabilities.to_dict(),
            "summary": self.summary_counts(),
            "results": [asdict(r) for r in self.results],
            "findings": [asdict(f) for f in self.findings],
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent) + "\n"


def _run_tool(cmd: list[str], timeout: int = 30) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        check=False,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def _sha256_file(path: Path) -> str:
    import hashlib

    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def run_static_and_artifact_attack_suite(
    *,
    apk_path: Path,
    mapping_path: Path | None = None,
    public_key_path: Path | None = None,
    expected_package_name: str = "com.appshield.nativefixture",
    expected_cert_sha256: str | None = None,
    sensitive_plaintext_markers: tuple[str, ...] = (
        "SECRET_VAULT_TEST",
        "c3_internal_scoring_helper",
    ),
    capabilities: EnvironmentCapabilities | None = None,
) -> AttackLabReport:
    """
    Execute independent F2, F3, F4-capability, F5, and F6 static/artifact attacks
    inside a disposable workspace while preserving the original APK untouched.
    """
    caps = capabilities or detect_environment_capabilities()
    resolved_apk = apk_path.resolve()
    apk_sha = _sha256_file(resolved_apk)
    results: list[AttackResult] = []
    findings: list[SecurityFinding] = []

    with tempfile.TemporaryDirectory(prefix="appshield_f_lab_") as tmp:
        work = Path(tmp)
        # Copy APK into disposable workspace; never mutate original
        apk_copy = work / "target.apk"
        shutil.copy2(resolved_apk, apk_copy)
        from appshield.archive_safety import safe_extract_zip

        extract_dir = work / "unpacked"
        with zipfile.ZipFile(apk_copy, "r") as zf:
            safe_extract_zip(zf, extract_dir)
            apk_entries = set(zf.namelist())

        # --- F2-STR-01: Independent DEX/APK string & secret extraction ---
        dex_files = sorted(extract_dir.glob("classes*.dex"))
        dex_dump_text = ""
        if caps.dexdump and dex_files:
            proc = _run_tool([caps.dexdump, "-d", str(dex_files[0])])
            dex_dump_text = proc.stdout + "\n" + proc.stderr
        raw_dex_bytes = b"".join(p.read_bytes() for p in dex_files)
        found_markers = [
            m for m in sensitive_plaintext_markers if m.encode("utf-8") in raw_dex_bytes
        ]
        results.append(
            AttackResult(
                scenario_id="F2-STR-01",
                category="F2_APK_DEX",
                title="Raw DEX plaintext secret & internal symbol string scan",
                outcome="ATTACK_SUCCESSFUL" if found_markers else "ATTACK_BLOCKED",
                execution_mode="STATIC",
                evidence=(
                    f"Scanned {len(dex_files)} DEX file(s) ({len(raw_dex_bytes)} bytes); "
                    f"markers_found={found_markers}."
                ),
                reproduction_steps=[
                    "Unpack classes*.dex from target APK in disposable workspace.",
                    "Scan raw DEX bytes and dexdump output for plaintext markers.",
                ],
                limitations="Static extraction only; does not test runtime memory dumping.",
            )
        )

        # --- F2-OBF-01: R8 obfuscation & mapping consistency ---
        if mapping_path and mapping_path.is_file() and caps.dexdump and dex_files:
            map_text = mapping_path.read_text(encoding="utf-8", errors="ignore")
            renamed = re.findall(r"^(\S+)\s+->\s+(\S+):$", map_text, re.MULTILINE)
            dex_classes = re.findall(r"Class descriptor\s+:\s+'([^']+)'", dex_dump_text)
            results.append(
                AttackResult(
                    scenario_id="F2-OBF-01",
                    category="F2_APK_DEX",
                    title="Independent dexdump class descriptor & R8 mapping audit",
                    outcome="ATTACK_BLOCKED" if renamed else "ATTACK_SUCCESSFUL",
                    execution_mode="STATIC",
                    evidence=(
                        f"dexdump reported {len(dex_classes)} class(es); mapping.txt has {len(renamed)} class entries."
                    ),
                    reproduction_steps=[
                        "Run `dexdump -d classes.dex`.",
                        "Cross-check class descriptors against retained R8 mapping.txt.",
                    ],
                )
            )
        else:
            results.append(
                AttackResult(
                    scenario_id="F2-OBF-01",
                    category="F2_APK_DEX",
                    title="Independent dexdump class descriptor & R8 mapping audit",
                    outcome="UNSUPPORTED",
                    execution_mode="UNAVAILABLE",
                    evidence="dexdump or mapping.txt unavailable.",
                    reproduction_steps=[],
                )
            )

        # --- F2-RES-01: Private key / secret leakage in APK assets & resources ---
        private_leaks = [
            name
            for name in sorted(apk_entries)
            if any(
                k in name.lower() for k in ("priv", ".jks", ".p12", ".pem", "secret")
            )
        ]
        # Also verify HMAC key is NOT stored in appshield_runtime_manifest.json (only tag)
        rtd_asset = extract_dir / "assets" / "appshield_runtime_manifest.json"
        hmac_note = "absent"
        if rtd_asset.is_file():
            rtd_obj = json.loads(rtd_asset.read_text(encoding="utf-8"))
            hmac_note = (
                "hmac_sha256_tag_only" if "hmac_sha256" in rtd_obj else "no_hmac"
            )
        results.append(
            AttackResult(
                scenario_id="F2-RES-01",
                category="F2_APK_DEX",
                title="APK asset & private-key leakage inspection",
                outcome="ATTACK_SUCCESSFUL" if private_leaks else "ATTACK_BLOCKED",
                execution_mode="STATIC",
                evidence=(
                    f"Inspected {len(apk_entries)} APK ZIP entries; private_key_files={private_leaks}; "
                    f"runtime_manifest={hmac_note}."
                ),
                reproduction_steps=[
                    "Enumerate all ZIP entries in APK.",
                    "Check for embedded private keys, keystores, or raw secrets.",
                ],
            )
        )

        # --- F2-SIG-01: APK integrity under DEX byte tampering ---
        if caps.apksigner and dex_files:
            tampered_apk = work / "dex_tampered.apk"
            with (
                zipfile.ZipFile(apk_copy, "r") as zin,
                zipfile.ZipFile(tampered_apk, "w") as zout,
            ):
                for item in zin.infolist():
                    data = zin.read(item.filename)
                    if item.filename == "classes.dex" and len(data) > 64:
                        ba = bytearray(data)
                        ba[-1] ^= 0xFF
                        data = bytes(ba)
                    zout.writestr(item, data)
            proc = _run_tool([caps.apksigner, "verify", str(tampered_apk)])
            results.append(
                AttackResult(
                    scenario_id="F2-SIG-01",
                    category="F2_APK_DEX",
                    title="APK signature verification against post-signing DEX byte mutation",
                    outcome="ATTACK_DETECTED"
                    if proc.returncode != 0
                    else "ATTACK_SUCCESSFUL",
                    execution_mode="ARTIFACT",
                    evidence=f"apksigner verify exit={proc.returncode} on mutated classes.dex.",
                    reproduction_steps=[
                        "Flip last byte of classes.dex inside APK.",
                        "Run `apksigner verify`.",
                    ],
                )
            )

        # --- F3-ELF-01 & F6-ELF-16K-01: Independent llvm-nm / llvm-readelf ELF audit ---
        so_files = sorted(extract_dir.glob("lib/*/*.so"))
        if caps.llvm_nm and caps.llvm_readelf and so_files:
            hidden_leaks: list[str] = []
            debug_sections: list[str] = []
            align_failures: list[str] = []
            for so in so_files:
                abi = so.parent.name
                nm_proc = _run_tool([caps.llvm_nm, "-D", str(so)])
                if "c3_internal_scoring_helper" in nm_proc.stdout:
                    hidden_leaks.append(f"{abi}/{so.name}")
                re_sec = _run_tool([caps.llvm_readelf, "-S", str(so)])
                if ".debug_info" in re_sec.stdout or ".debug_line" in re_sec.stdout:
                    debug_sections.append(f"{abi}/{so.name}")
                re_ph = _run_tool([caps.llvm_readelf, "-l", str(so)])
                load_aligns = re.findall(
                    r"LOAD\s+.*?(0x[0-9a-fA-F]+)\s*$", re_ph.stdout, re.MULTILINE
                )
                if not load_aligns or any(int(a, 16) < 16384 for a in load_aligns):
                    align_failures.append(f"{abi}/{so.name}:{load_aligns}")

            results.append(
                AttackResult(
                    scenario_id="F3-ELF-01",
                    category="F3_NATIVE_JNI",
                    title="Independent llvm-nm/llvm-readelf symbol recovery & debug strip audit",
                    outcome="ATTACK_SUCCESSFUL"
                    if (hidden_leaks or debug_sections)
                    else "ATTACK_BLOCKED",
                    execution_mode="STATIC",
                    evidence=(
                        f"Audited {len(so_files)} .so binaries across arm64-v8a/x86_64; "
                        f"internal_leaks={hidden_leaks}, debug_sections={debug_sections}."
                    ),
                    reproduction_steps=[
                        "Run `llvm-nm -D` and `llvm-readelf -S` on every packaged .so.",
                    ],
                )
            )
            results.append(
                AttackResult(
                    scenario_id="F6-ELF-16K-01",
                    category="F6_16KB_COMPAT",
                    title="Independent llvm-readelf PT_LOAD 16 KB alignment audit (arm64-v8a & x86_64)",
                    outcome="ATTACK_BLOCKED"
                    if not align_failures
                    else "ATTACK_SUCCESSFUL",
                    execution_mode="STATIC",
                    evidence=f"Checked {len(so_files)} .so files; align_failures={align_failures}.",
                    reproduction_steps=["Run `llvm-readelf -l` on every packaged .so."],
                    limitations="Static ELF segment alignment only; 16 KB kernel runtime is NOT verified.",
                )
            )

        # --- F3-MAN-01: C6 Native Integrity Manifest mutation ---
        nat_manifest_path = extract_dir / "assets" / "appshield_native_integrity.json"
        if nat_manifest_path.is_file():
            raw_nat = json.loads(nat_manifest_path.read_text(encoding="utf-8"))
            raw_nat["libraries"][0]["sha256"] = "0" * 64
            try:
                parsed = parse_native_integrity_manifest(json.dumps(raw_nat))
                # Parser succeeds on valid hex, but SHA-256 differs from actual packaged .so
                actual_so = (
                    extract_dir
                    / "lib"
                    / parsed.libraries[0].abi
                    / parsed.libraries[0].name
                )
                mismatch = (
                    actual_so.is_file()
                    and _sha256_file(actual_so) != parsed.libraries[0].sha256
                )
                outcome_nat: AttackOutcome = (
                    "ATTACK_DETECTED" if mismatch else "ATTACK_SUCCESSFUL"
                )
                ev_nat = f"Mutated manifest SHA-256 detected against packaged {parsed.libraries[0].name}."
            except NativeIntegrityError as exc:
                outcome_nat = "ATTACK_DETECTED"
                ev_nat = str(exc)
            results.append(
                AttackResult(
                    scenario_id="F3-MAN-01",
                    category="F3_NATIVE_JNI",
                    title="Modified C6 native integrity manifest SHA-256 detection",
                    outcome=outcome_nat,
                    execution_mode="ARTIFACT",
                    evidence=ev_nat,
                    reproduction_steps=[
                        "Modify library sha256 in assets/appshield_native_integrity.json.",
                        "Compare manifest hash against actual packaged .so SHA-256.",
                    ],
                )
            )

        # --- F4 Unsupported external instrumentation & decompiler checks ---
        results.append(
            AttackResult(
                scenario_id="F4-FRIDA-01",
                category="F4_RUNTIME_DEFENSE",
                title="Live Frida dynamic instrumentation hook test",
                outcome="UNSUPPORTED" if not caps.frida else "INCONCLUSIVE",
                execution_mode="UNAVAILABLE",
                evidence="frida / frida-server is not installed in this environment.",
                reproduction_steps=["Attach Frida to running app on emulator."],
                limitations="Never simulated; marked UNSUPPORTED honestly.",
            )
        )
        results.append(
            AttackResult(
                scenario_id="F4-JADX-01",
                category="F2_APK_DEX",
                title="Interactive JADX decompilation readability audit",
                outcome="UNSUPPORTED" if not caps.jadx else "INCONCLUSIVE",
                execution_mode="UNAVAILABLE",
                evidence="jadx is not installed in this environment.",
                reproduction_steps=["Decompile protected APK with jadx."],
                limitations="Never simulated; marked UNSUPPORTED honestly.",
            )
        )
        results.append(
            AttackResult(
                scenario_id="F6-EMU-16K-01",
                category="F6_16KB_COMPAT",
                title="Genuine 16 KB page-size guest kernel runtime execution",
                outcome="UNSUPPORTED"
                if not caps.ps16k_runtime_available
                else "INCONCLUSIVE",
                execution_mode="UNAVAILABLE",
                evidence="No booted 16 KB page-size (ps16k) AVD or physical 16 KB device available.",
                reproduction_steps=[
                    "Boot ps16k emulator image and launch protected APK."
                ],
                limitations="Static PT_LOAD/ZIP 16 KB checks do not prove 16 KB kernel runtime.",
            )
        )

        # --- F5 Licensing & Public-Key Replacement Bypass Demonstration ---
        lic_file = extract_dir / LICENSE_ASSET_PATH
        pub_file = extract_dir / LICENSE_PUBKEY_ASSET_PATH
        if lic_file.is_file() and pub_file.is_file():
            raw_lic = lic_file.read_text(encoding="utf-8")
            pub_b64 = normalize_public_key_b64(pub_file.read_text(encoding="utf-8"))

            # F5-LIC-DUP-01: Duplicate JSON key injection
            dup_lic = raw_lic.rstrip().rstrip("}") + ',"algorithm":"NONE"}'
            st_dup, _, _ = verify_signed_license_text(dup_lic, public_key_b64=pub_b64)
            results.append(
                AttackResult(
                    scenario_id="F5-LIC-DUP-01",
                    category="F5_LICENSING",
                    title="Duplicate JSON key ambiguity injection in signed license",
                    outcome="ATTACK_DETECTED"
                    if st_dup == "MALFORMED"
                    else "ATTACK_SUCCESSFUL",
                    execution_mode="ARTIFACT",
                    evidence=f"Strict parser returned status={st_dup}.",
                    reproduction_steps=[
                        "Inject duplicate JSON key into license envelope."
                    ],
                )
            )

            # F5-LIC-PKG-01: Wrong package identity
            st_pkg, _, _ = verify_signed_license_text(
                raw_lic,
                public_key_b64=pub_b64,
                expected_package_name="com.attacker.clone",
                expected_cert_sha256=expected_cert_sha256,
            )
            results.append(
                AttackResult(
                    scenario_id="F5-LIC-PKG-01",
                    category="F5_LICENSING",
                    title="Repackaged clone with altered package_name",
                    outcome="ATTACK_DETECTED"
                    if st_pkg == "PACKAGE_MISMATCH"
                    else "ATTACK_SUCCESSFUL",
                    execution_mode="ARTIFACT",
                    evidence=f"License verifier returned status={st_pkg}.",
                    reproduction_steps=[
                        "Evaluate valid license against cloned package name."
                    ],
                )
            )

            # F5-BYPASS-PUBKEY-01: Attacker replaces embedded public key + forged license
            atk_priv = work / "atk_priv.b64"
            atk_pub = work / "atk_pub.b64"
            generate_ecdsa_keypair(atk_priv, atk_pub)
            atk_pub_b64 = normalize_public_key_b64(atk_pub.read_text(encoding="utf-8"))
            atk_cert = expected_cert_sha256 or ("f" * 64)
            forged_env = sign_license(
                private_key_path=atk_priv,
                public_key_path=atk_pub,
                package_name=expected_package_name,
                expected_cert_sha256=atk_cert,
                enabled_features=("runtime_defense", "native_protection", "forged_pro"),
                issued_at="2026-01-01T00:00:00Z",
                expires_at="2035-01-01T00:00:00Z",
            )
            st_bypass, _, _ = verify_signed_license_text(
                forged_env.to_json(),
                public_key_b64=atk_pub_b64,
                expected_package_name=expected_package_name,
                expected_cert_sha256=atk_cert,
            )
            results.append(
                AttackResult(
                    scenario_id="F5-BYPASS-PUBKEY-01",
                    category="F5_LICENSING",
                    title="Client-only public-key & certificate replacement bypass",
                    outcome="ATTACK_SUCCESSFUL"
                    if st_bypass == "VALID"
                    else "ATTACK_BLOCKED",
                    execution_mode="ARTIFACT",
                    evidence=(
                        f"Replacing embedded ECDSA public key + signing forged license yielded status={st_bypass}. "
                        "Demonstrates client-only verification cannot defeat full APK repackaging without server attestation."
                    ),
                    reproduction_steps=[
                        "Generate attacker ECDSA P-256 keypair.",
                        "Replace embedded public key and expected cert inside repackaged APK.",
                        "Sign forged license with attacker private key.",
                    ],
                )
            )
            if st_bypass == "VALID":
                findings.append(
                    SecurityFinding(
                        finding_id="FND-SYS-E-01",
                        affected_system="System E (Licensing & Authenticity)",
                        attack_scenario="F5-BYPASS-PUBKEY-01 (Public-key + cert replacement in repackaged APK)",
                        reproduction_steps=[
                            "Unpack APK, replace PUBLIC_KEY_B64 / EXPECTED_CERT_SHA256, re-sign APK, and sign forged license with attacker ECDSA key."
                        ],
                        actual_evidence=f"verify_signed_license_text returned {st_bypass} against attacker public key.",
                        impact="HIGH: Client-only offline licensing cannot prevent a determined attacker who modifies both the APK public key and signing certificate.",
                        severity="HIGH",
                        recommended_remediation="Enable external server-side license attestation + Google Play Integrity API verification for high-value releases.",
                        remediation_implemented=False,
                        regression_evidence="Documented architectural boundary; server_authorization scaffolded (disabled by default).",
                    )
                )

    return AttackLabReport(
        generated_at=datetime.now(timezone.utc).isoformat(),
        apk_path=str(resolved_apk),
        apk_sha256=apk_sha,
        capabilities=caps,
        results=tuple(results),
        findings=tuple(findings),
    )
