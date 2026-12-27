"""Native ELF, JNI, 16 KB page-size, and native integrity checks (CHK-NAT-01, CHK-JNI-01, CHK-NAT-16K, CHK-NAT-INT)."""

from __future__ import annotations

import zipfile
from pathlib import Path
from typing import Any

from appshield.dex import ApkDexSummary
from appshield.verification.artifact_checks import _is_aab_artifact
from appshield.verification.models import ObjectiveCheckResult


def check_nat_01(
    apk_path: Path | None,
    *,
    native_protection_config: Any = None,
    native_discovery: Any = None,
    native_ledger: Any = None,
    native_symbols_out: Path | None = None,
) -> ObjectiveCheckResult:
    """
    CHK-NAT-01: System C3 Native Symbol Visibility, Stripping & JNI Export Verification.
    Separately verifies compiler/linker visibility restriction, debug stripping,
    ABI parity, JNI export preservation, and private symbol retention.
    """
    proves = (
        "Empirically inspects compiled .so ELF .dynsym/.symtab/.debug_* tables, "
        "ABI coverage, internal symbol suppression, and JNI export preservation."
    )
    does_not_prove = (
        "Does not prove control-flow obfuscation, string encryption, anti-Frida, "
        "or ARM64 hardware execution unless separately tested."
    )

    if native_protection_config is None or not native_protection_config.enabled:
        return ObjectiveCheckResult(
            check_id="CHK-NAT-01",
            name="System C3 Native Symbol & JNI Verification",
            category="native_protection",
            outcome="UNSUPPORTED",
            status="SKIPPED",
            what_it_proves=proves,
            what_it_does_not_prove=does_not_prove,
            observed_metric="Native protection disabled (native_protection.enabled=false).",
            details={"native_enabled": False},
            recommendation="Enable 'native_protection.enabled: true' with mode 'compile' or 'protect'.",
        )

    if native_protection_config.mode in ("discover", "inspect"):
        return ObjectiveCheckResult(
            check_id="CHK-NAT-01",
            name="System C3 Native Symbol & JNI Verification",
            category="native_protection",
            outcome="UNSUPPORTED",
            status="SKIPPED",
            what_it_proves=proves,
            what_it_does_not_prove=does_not_prove,
            observed_metric=(
                f"Discovery/inspection mode ('mode={native_protection_config.mode}') "
                "does not apply native symbol protection."
            ),
            details={"native_enabled": True, "mode": native_protection_config.mode},
            recommendation="Set 'native_protection.mode: protect' to apply C3 compiler/linker protection.",
        )

    if apk_path is None or not apk_path.is_file():
        return ObjectiveCheckResult(
            check_id="CHK-NAT-01",
            name="System C3 Native Symbol & JNI Verification",
            category="native_protection",
            outcome="FAILED",
            status="INCONCLUSIVE",
            what_it_proves=proves,
            what_it_does_not_prove=does_not_prove,
            observed_metric="APK artifact unavailable for native ELF verification.",
            details={"apk_present": False},
            recommendation="Run 'appshield protect' with a valid Android native build.",
        )

    if native_ledger is None or not getattr(native_ledger, "protection_applied", False):
        return ObjectiveCheckResult(
            check_id="CHK-NAT-01",
            name="System C3 Native Symbol & JNI Verification",
            category="native_protection",
            outcome="FAILED",
            status="FAIL",
            what_it_proves=proves,
            what_it_does_not_prove=does_not_prove,
            observed_metric="Missing System C3 native build ledger; cannot verify flags were applied.",
            details={"ledger_present": False},
            recommendation="Ensure staged native protection ran during Gradle build.",
        )

    if (
        native_discovery is not None
        and native_discovery.coverage_status == "partial"
        and (
            native_protection_config.fail_on_partial_coverage
            or native_discovery.uncovered_modules
        )
    ):
        return ObjectiveCheckResult(
            check_id="CHK-NAT-01",
            name="System C3 Native Symbol & JNI Verification",
            category="native_protection",
            outcome="FAILED",
            status="FAIL",
            what_it_proves=proves,
            what_it_does_not_prove=does_not_prove,
            observed_metric=(
                f"Partial native coverage detected (uncovered={list(native_discovery.uncovered_modules)})."
            ),
            details={
                "coverage_status": native_discovery.coverage_status,
                "uncovered_modules": list(native_discovery.uncovered_modules),
            },
            recommendation="Include uncovered native modules or review excluded/third-party libraries.",
        )

    from fnmatch import fnmatchcase

    from appshield.dex import extract_apk_native_methods
    from appshield.native_discovery import inspect_packaged_native_libraries
    from appshield.native_protection import compute_jni_symbol_name

    # Check APK/AAB never leaks private symbol artifacts (BUNDLE-METADATA/ in AAB is AGP Play symbolication metadata)
    is_aab = _is_aab_artifact(apk_path)
    with zipfile.ZipFile(apk_path, "r") as zf:
        leaked_sym_entries = [
            n
            for n in zf.namelist()
            if not (is_aab and n.startswith("BUNDLE-METADATA/"))
            and n.endswith(
                (
                    ".sym",
                    ".map",
                    "native_symbols_manifest.json",
                    "appshield_native_ledger.json",
                )
            )
        ]
    if leaked_sym_entries:
        return ObjectiveCheckResult(
            check_id="CHK-NAT-01",
            name="System C3 Native Symbol & JNI Verification",
            category="native_protection",
            outcome="FAILED",
            status="FAIL",
            what_it_proves=proves,
            what_it_does_not_prove=does_not_prove,
            observed_metric=f"Private native symbol artifacts leaked into APK: {leaked_sym_entries}",
            details={"leaked_apk_entries": leaked_sym_entries},
            recommendation="Ensure private symbol artifacts are written strictly outside APK packaging.",
        )

    packaged_libs = inspect_packaged_native_libraries(apk_path)
    if not packaged_libs:
        return ObjectiveCheckResult(
            check_id="CHK-NAT-01",
            name="System C3 Native Symbol & JNI Verification",
            category="native_protection",
            outcome="FAILED",
            status="FAIL",
            what_it_proves=proves,
            what_it_does_not_prove=does_not_prove,
            observed_metric="No packaged .so libraries found in APK despite native protection enabled.",
            details={"packaged_libs_count": 0},
            recommendation="Verify native module CMake/ndk-build produced .so libraries.",
        )

    expected_abis = set(getattr(native_ledger, "abis_expected", ()) or ())
    packaged_abis = {lib.abi for lib in packaged_libs}
    missing_abis = sorted(expected_abis - packaged_abis)
    if missing_abis:
        return ObjectiveCheckResult(
            check_id="CHK-NAT-01",
            name="System C3 Native Symbol & JNI Verification",
            category="native_protection",
            outcome="FAILED",
            status="FAIL",
            what_it_proves=proves,
            what_it_does_not_prove=does_not_prove,
            observed_metric=f"Expected ABI(s) skipped in packaged APK: {missing_abis}",
            details={
                "expected_abis": sorted(expected_abis),
                "packaged_abis": sorted(packaged_abis),
                "missing_abis": missing_abis,
            },
            recommendation="Ensure Gradle abiFilters and native toolchain compiled all expected ABIs.",
        )

    dex_native_pairs = extract_apk_native_methods(apk_path)
    dex_jni_candidates = {
        compute_jni_symbol_name(cls_name, meth_name)
        for cls_name, meth_name in dex_native_pairs
    }
    expected_source_jni = set(getattr(native_ledger, "expected_jni_symbols", ()) or ())
    allowed_patterns = list(getattr(native_ledger, "allowed_exports", ()) or ())
    unstripped_internal_map: dict[str, tuple[str, ...]] = dict(
        getattr(native_ledger, "unstripped_internal_symbols", {}) or {}
    )

    # Also identify which JNI exports were actually expected based on unstripped/source/DEX
    failures: list[str] = []
    lib_reports: list[dict[str, Any]] = []
    for lib in packaged_libs:
        if lib.elf_info is None:
            failures.append(
                f"{lib.abi}/{lib.name}: ELF parse failed ({lib.parse_error})"
            )
            continue
        if lib.abi_matches is False:
            failures.append(f"{lib.abi}/{lib.name}: {lib.abi_match_detail}")
        if not lib.elf_info.has_section_headers:
            failures.append(
                f"{lib.abi}/{lib.name}: missing section headers; cannot verify .dynsym"
            )
            continue

        exports = set(lib.elf_info.exported_dynamic_symbols)
        if native_protection_config.strip_debug_symbols and (
            lib.elf_info.has_symtab or lib.elf_info.has_debug_sections
        ):
            failures.append(
                f"{lib.abi}/{lib.name}: unstripped debug/symtab sections present in release APK"
            )

        # Check internal symbols from unstripped .symtab did NOT leak into .dynsym
        key_str = f"{lib.abi}/{lib.name}"
        internal_cands = set(unstripped_internal_map.get(key_str, ()))
        leaked_internal = sorted(
            sym
            for sym in (exports & internal_cands)
            if not any(fnmatchcase(sym, pat) for pat in allowed_patterns)
        )
        if leaked_internal:
            failures.append(
                f"{lib.abi}/{lib.name}: internal symbol(s) unexpectedly exported in .dynsym: {leaked_internal}"
            )

        if native_protection_config.disallow_unexpected_exports:
            unexpected = sorted(
                sym
                for sym in exports
                if not sym.startswith(("Java_", "JNI_OnLoad", "JNI_OnUnload"))
                and not any(fnmatchcase(sym, pat) for pat in allowed_patterns)
            )
            if unexpected:
                failures.append(
                    f"{lib.abi}/{lib.name}: unexpected non-JNI export(s) in .dynsym: {unexpected}"
                )

        if native_protection_config.preserve_jni_exports:
            has_jni_onload = "JNI_OnLoad" in exports
            has_any_java_export = any(s.startswith("Java_") for s in exports)
            if (
                not has_jni_onload
                and not has_any_java_export
                and (dex_jni_candidates or expected_source_jni)
            ):
                failures.append(
                    f"{lib.abi}/{lib.name}: no JNI_OnLoad or Java_* exports preserved in .dynsym"
                )

        lib_reports.append(
            {
                "abi": lib.abi,
                "library": lib.name,
                "sha256": lib.elf_info.sha256,
                "exported_dynsym": sorted(exports),
                "has_symtab": lib.elf_info.has_symtab,
                "has_debug_sections": lib.elf_info.has_debug_sections,
            }
        )

    if native_protection_config.preserve_jni_exports and dex_jni_candidates:
        abi_exports_map: dict[str, set[str]] = {}
        for lib in packaged_libs:
            if lib.elf_info is not None:
                abi_exports_map.setdefault(lib.abi, set()).update(
                    lib.elf_info.exported_dynamic_symbols
                )
        for abi_name, abi_exps in sorted(abi_exports_map.items()):
            if "JNI_OnLoad" not in abi_exps:
                missing_static = sorted(
                    c
                    for c in dex_jni_candidates
                    if c not in abi_exps
                    and not any(e.startswith(f"{c}__") for e in abi_exps)
                )
                if missing_static:
                    failures.append(
                        f"{abi_name}: missing static JNI export(s) {missing_static} without JNI_OnLoad"
                    )

    if native_symbols_out is not None and not getattr(
        native_ledger, "retained_symbol_files", ()
    ):
        failures.append(
            "Requested '--native-symbols-out' produced zero retained unstripped symbol files."
        )

    if failures:
        return ObjectiveCheckResult(
            check_id="CHK-NAT-01",
            name="System C3 Native Symbol & JNI Verification",
            category="native_protection",
            outcome="FAILED",
            status="FAIL",
            what_it_proves=proves,
            what_it_does_not_prove=does_not_prove,
            observed_metric="; ".join(failures),
            details={
                "failures": failures,
                "libraries": lib_reports,
                "flags_applied": True,
            },
            recommendation="Review native visibility flags, --version-script, JNI exports, and strip configuration.",
        )

    return ObjectiveCheckResult(
        check_id="CHK-NAT-01",
        name="System C3 Native Symbol & JNI Verification",
        category="native_protection",
        outcome="VERIFIED",
        status="PASS",
        what_it_proves=proves,
        what_it_does_not_prove=does_not_prove,
        observed_metric=(
            f"Verified {len(lib_reports)} .so binary/binaries across ABI(s) {sorted(packaged_abis)}: "
            "internal symbols hidden from .dynsym, required JNI exports preserved, and debug sections stripped."
        ),
        details={
            "flags_applied": True,
            "visibility_restricted": True,
            "debug_stripped": bool(native_protection_config.strip_debug_symbols),
            "jni_exports_preserved": bool(
                native_protection_config.preserve_jni_exports
            ),
            "retained_symbol_files": list(
                getattr(native_ledger, "retained_symbol_files", ()) or ()
            ),
            "libraries": lib_reports,
        },
    )


def check_jni_01(
    apk_path: Path | None,
    *,
    native_protection_config: Any = None,
    jni_discovery: Any = None,
    mapping_file: Path | None = None,
    expected_abis: tuple[str, ...] = (),
) -> ObjectiveCheckResult:
    """
    CHK-JNI-01: System C4 JNI Protection & Compatibility Verification.

    Correlates Java/Kotlin source `native`/`external fun` declarations,
    C/C++ static `Java_*` and dynamic `RegisterNatives` registrations,
    compiled APK DEX `ACC_NATIVE` methods, R8 `mapping.txt`, and packaged
    ELF `.dynsym` exports across all expected ABIs.
    Never returns PASS from source scanning alone.
    """
    proves = (
        "Empirically verifies compiled DEX ACC_NATIVE declarations, R8 mapping "
        "preservation of JNI classes/methods, static Java_* ELF exports, dynamic "
        "RegisterNatives signatures + JNI_OnLoad exports, and System.loadLibrary targets."
    )
    does_not_prove = (
        "Does not prove runtime execution on physical ARM64 devices, or completeness "
        "for arbitrary obfuscated/macro-generated C++ JNI registration beyond static analysis."
    )

    if native_protection_config is None or not getattr(
        native_protection_config, "enabled", False
    ):
        return ObjectiveCheckResult(
            check_id="CHK-JNI-01",
            name="System C4 JNI Binding & R8 Compatibility",
            category="jni_protection",
            outcome="UNSUPPORTED",
            status="SKIPPED",
            what_it_proves=proves,
            what_it_does_not_prove=does_not_prove,
            observed_metric="Native protection disabled (native_protection.enabled=false).",
            details={"native_enabled": False},
        )

    if not getattr(native_protection_config, "verify_jni_bindings", True):
        return ObjectiveCheckResult(
            check_id="CHK-JNI-01",
            name="System C4 JNI Binding & R8 Compatibility",
            category="jni_protection",
            outcome="UNSUPPORTED",
            status="SKIPPED",
            what_it_proves=proves,
            what_it_does_not_prove=does_not_prove,
            observed_metric="JNI binding verification disabled (verify_jni_bindings=false).",
            details={"native_enabled": True, "verify_jni_bindings": False},
        )

    if native_protection_config.mode in ("discover", "inspect"):
        return ObjectiveCheckResult(
            check_id="CHK-JNI-01",
            name="System C4 JNI Binding & R8 Compatibility",
            category="jni_protection",
            outcome="UNSUPPORTED",
            status="SKIPPED",
            what_it_proves=proves,
            what_it_does_not_prove=does_not_prove,
            observed_metric=(
                f"Discovery/inspection mode ('mode={native_protection_config.mode}') "
                "does not compile or verify APK JNI bindings."
            ),
            details={"native_enabled": True, "mode": native_protection_config.mode},
            recommendation="Set 'native_protection.mode: protect' to verify compiled APK JNI bindings.",
        )

    if apk_path is None or not apk_path.is_file():
        return ObjectiveCheckResult(
            check_id="CHK-JNI-01",
            name="System C4 JNI Binding & R8 Compatibility",
            category="jni_protection",
            outcome="FAILED",
            status="INCONCLUSIVE",
            what_it_proves=proves,
            what_it_does_not_prove=does_not_prove,
            observed_metric="APK artifact unavailable for JNI DEX/ELF verification.",
            details={"apk_present": False},
            recommendation="Run 'appshield protect' with a valid Android native build.",
        )

    if jni_discovery is None:
        return ObjectiveCheckResult(
            check_id="CHK-JNI-01",
            name="System C4 JNI Binding & R8 Compatibility",
            category="jni_protection",
            outcome="FAILED",
            status="INCONCLUSIVE",
            what_it_proves=proves,
            what_it_does_not_prove=does_not_prove,
            observed_metric="JNI discovery report unavailable; cannot correlate source/C++ bindings against APK.",
            details={"jni_discovery_present": False},
            recommendation="Run JNI discovery via AndroidPipelineAdapter before verification.",
        )

    from appshield.jni_protection import verify_jni_compatibility

    summary = verify_jni_compatibility(
        apk_path=apk_path,
        mapping_file=mapping_file,
        jni_discovery=jni_discovery,
        native_config=native_protection_config,
        expected_abis=expected_abis,
    )

    details_dict = {
        "jni_methods_discovered": summary.jni_methods_discovered,
        "static_methods_count": summary.static_methods_count,
        "dynamic_methods_count": summary.dynamic_methods_count,
        "jni_bindings_matched": summary.jni_bindings_matched,
        "static_exports_preserved": summary.static_exports_preserved,
        "dynamic_registrations_verified": summary.dynamic_registrations_verified,
        "r8_compatibility_verified": summary.r8_compatibility_verified,
        "abi_coverage_complete": summary.abi_coverage_complete,
        "incomplete_coverage": summary.incomplete_coverage,
        "incomplete_reasons": list(summary.incomplete_reasons),
        "unsupported_patterns": list(summary.unsupported_patterns),
        "failures": list(summary.failures),
        **summary.details,
    }

    if summary.failures:
        return ObjectiveCheckResult(
            check_id="CHK-JNI-01",
            name="System C4 JNI Binding & R8 Compatibility",
            category="jni_protection",
            outcome="FAILED",
            status="FAIL",
            what_it_proves=proves,
            what_it_does_not_prove=does_not_prove,
            observed_metric="; ".join(summary.failures[:5]),
            details=details_dict,
            recommendation=(
                "Ensure R8 keep rules preserve JNI classes/methods, static Java_* exports "
                "and JNI_OnLoad are exported in .dynsym, and RegisterNatives signatures match DEX."
            ),
        )

    if summary.incomplete_coverage:
        return ObjectiveCheckResult(
            check_id="CHK-JNI-01",
            name="System C4 JNI Binding & R8 Compatibility",
            category="jni_protection",
            outcome="FAILED",
            status="INCONCLUSIVE",
            what_it_proves=proves,
            what_it_does_not_prove=does_not_prove,
            observed_metric=(
                "Incomplete JNI coverage: " + "; ".join(summary.incomplete_reasons[:4])
            ),
            details=details_dict,
            recommendation="Resolve unsupported or ambiguous JNI registration patterns.",
        )

    return ObjectiveCheckResult(
        check_id="CHK-JNI-01",
        name="System C4 JNI Binding & R8 Compatibility",
        category="jni_protection",
        outcome="VERIFIED",
        status="PASS",
        what_it_proves=proves,
        what_it_does_not_prove=does_not_prove,
        observed_metric=(
            f"Verified {summary.jni_bindings_matched}/{summary.jni_methods_discovered} JNI binding(s) "
            f"(static={summary.static_methods_count}, dynamic={summary.dynamic_methods_count}), "
            f"R8 compatibility preserved, ABI coverage complete ({len(summary.details.get('packaged_abis', []))} ABI(s))."
        ),
        details=details_dict,
    )


def check_nat_16k(
    apk_path: Path | None,
    *,
    native_protection_config: Any = None,
    expected_abis: tuple[str, ...] = (),
    runtime_16k_verified: bool = False,
    force_evaluate: bool = False,
) -> ObjectiveCheckResult:
    """
    CHK-NAT-16K: System C5 16 KB Page-Size Compliance Verification.

    Distinguishes ELF PT_LOAD alignment, PT_GNU_RELRO 16 KB boundary,
    APK ZIP uncompressed 16 KB entry offset alignment, and 16 KB runtime
    status. A successful 4 KB check never implies 16 KB compliance.
    """
    proves = (
        "Verifies ELF PT_LOAD p_align >= 16384 and segment congruence, "
        "PT_GNU_RELRO 16 KB boundary, uncompressed ZIP_STORED .so entries, "
        "and 16 KB APK ZIP payload offset alignment."
    )
    does_not_prove = (
        "Does not prove 16 KB runtime execution unless an actual 16 KB "
        "page-size Android emulator/device executed the APK."
    )

    if native_protection_config is None or not getattr(
        native_protection_config, "enabled", False
    ):
        return ObjectiveCheckResult(
            check_id="CHK-NAT-16K",
            name="System C5 16 KB Page-Size Compliance",
            category="native_protection",
            outcome="UNSUPPORTED",
            status="SKIPPED",
            what_it_proves=proves,
            what_it_does_not_prove=does_not_prove,
            observed_metric="Native protection disabled (native_protection.enabled=false).",
            details={"native_enabled": False, "compliance_status": "DISABLED"},
        )

    if not getattr(native_protection_config, "verify_16k_compliance", True):
        return ObjectiveCheckResult(
            check_id="CHK-NAT-16K",
            name="System C5 16 KB Page-Size Compliance",
            category="native_protection",
            outcome="UNSUPPORTED",
            status="SKIPPED",
            what_it_proves=proves,
            what_it_does_not_prove=does_not_prove,
            observed_metric="16 KB compliance verification disabled (verify_16k_compliance=false).",
            details={"compliance_status": "SKIPPED"},
        )

    enforce_16k = getattr(native_protection_config, "enforce_16k_alignment", False)
    if not enforce_16k and not force_evaluate:
        return ObjectiveCheckResult(
            check_id="CHK-NAT-16K",
            name="System C5 16 KB Page-Size Compliance",
            category="native_protection",
            outcome="UNSUPPORTED",
            status="SKIPPED",
            what_it_proves=proves,
            what_it_does_not_prove=does_not_prove,
            observed_metric=(
                "16 KB alignment not enabled (enforce_16k_alignment=false); "
                "4 KB zipalign does not imply 16 KB compliance."
            ),
            details={
                "enforce_16k_alignment": False,
                "compliance_status": "NOT_ENABLED_4K_ONLY",
            },
            recommendation="Set 'native_protection.enforce_16k_alignment: true' with Build-Tools 35+ to enforce and verify 16 KB alignment.",
        )

    if apk_path is None or not apk_path.is_file():
        return ObjectiveCheckResult(
            check_id="CHK-NAT-16K",
            name="System C5 16 KB Page-Size Compliance",
            category="native_protection",
            outcome="FAILED",
            status="INCONCLUSIVE",
            what_it_proves=proves,
            what_it_does_not_prove=does_not_prove,
            observed_metric="APK artifact unavailable for 16 KB inspection.",
            details={"apk_present": False, "compliance_status": "INCONCLUSIVE"},
        )

    from appshield.native_page_size import evaluate_16k_compliance

    report_16k = evaluate_16k_compliance(
        apk_path,
        expected_abis=expected_abis,
        runtime_16k_verified=runtime_16k_verified,
    )
    details_dict = report_16k.to_dict()

    if report_16k.compliance_status == "INCONCLUSIVE":
        return ObjectiveCheckResult(
            check_id="CHK-NAT-16K",
            name="System C5 16 KB Page-Size Compliance",
            category="native_protection",
            outcome="FAILED",
            status="INCONCLUSIVE",
            what_it_proves=proves,
            what_it_does_not_prove=does_not_prove,
            observed_metric="; ".join(report_16k.failures)
            or "16 KB check inconclusive.",
            details=details_dict,
        )

    if report_16k.compliance_status in ("INCOMPATIBLE", "PARTIAL_COMPLIANCE"):
        return ObjectiveCheckResult(
            check_id="CHK-NAT-16K",
            name="System C5 16 KB Page-Size Compliance",
            category="native_protection",
            outcome="FAILED",
            status="FAIL",
            what_it_proves=proves,
            what_it_does_not_prove=does_not_prove,
            observed_metric=(
                f"[{report_16k.compliance_status}] "
                + "; ".join(report_16k.failures[:4])
            ),
            details=details_dict,
            recommendation="Link with -Wl,-z,max-page-size=16384 -Wl,-z,common-page-size=16384 and align APK with zipalign -P 16.",
        )

    require_rt = getattr(native_protection_config, "require_16k_runtime", False)
    if require_rt and not report_16k.runtime_compatibility_verified:
        return ObjectiveCheckResult(
            check_id="CHK-NAT-16K",
            name="System C5 16 KB Page-Size Compliance",
            category="native_protection",
            outcome="FAILED",
            status="INCONCLUSIVE",
            what_it_proves=proves,
            what_it_does_not_prove=does_not_prove,
            observed_metric=(
                "Static ELF, RELRO, and APK ZIP 16 KB alignment passed, "
                "but 16 KB runtime execution is NOT VERIFIED (require_16k_runtime=true)."
            ),
            details=details_dict,
            recommendation="Execute APK on a genuine 16 KB page-size Android device or emulator.",
        )

    rt_label = (
        "16 KB runtime VERIFIED"
        if report_16k.runtime_compatibility_verified
        else "16 KB runtime NOT VERIFIED (no 16 KB device/image)"
    )
    return ObjectiveCheckResult(
        check_id="CHK-NAT-16K",
        name="System C5 16 KB Page-Size Compliance",
        category="native_protection",
        outcome=(
            "VERIFIED" if report_16k.runtime_compatibility_verified else "HEURISTIC"
        ),
        status="PASS",
        what_it_proves=proves,
        what_it_does_not_prove=does_not_prove,
        observed_metric=(
            f"ELF PT_LOAD=PASS, PT_GNU_RELRO=PASS, APK ZIP 16 KB=PASS across "
            f"{list(report_16k.abis_inspected)}; {rt_label}."
        ),
        details=details_dict,
    )


def check_nat_int(
    apk_path: Path | None,
    *,
    native_protection_config: Any = None,
    manifest: Any = None,
    dex_summary: ApkDexSummary | None = None,
    native_discovery: Any = None,
    expected_abis: tuple[str, ...] = (),
    actual_cert_sha256_override: str | None = None,
) -> ObjectiveCheckResult:
    """
    CHK-NAT-INT: System C6 Native Runtime Integrity Foundation Verification.

    Verifies packaged native libraries, GNU Build-IDs, APK signing identity,
    and staged runtime verifier presence against a strictly validated
    `NativeIntegrityManifest`. Fails closed on missing/malformed manifests
    or tampered/replaced/missing `.so` binaries.
    """
    proves = (
        "Verifies native integrity manifest schema, packaged .so SHA-256 hashes, "
        "sizes, GNU Build-IDs, unexpected library absence, and APK signing certificate identity."
    )
    does_not_prove = (
        "Does not prevent determined client-side binary patching on rooted/compromised "
        "hardware; provides tamper evidence and pre-install/runtime verification signals."
    )

    if native_protection_config is None or not getattr(
        native_protection_config, "enabled", False
    ):
        return ObjectiveCheckResult(
            check_id="CHK-NAT-INT",
            name="System C6 Native Runtime Integrity Foundation",
            category="native_protection",
            outcome="UNSUPPORTED",
            status="SKIPPED",
            what_it_proves=proves,
            what_it_does_not_prove=does_not_prove,
            observed_metric="Native protection disabled (native_protection.enabled=false).",
            details={"native_enabled": False},
        )

    if not getattr(native_protection_config, "enable_native_integrity", True):
        return ObjectiveCheckResult(
            check_id="CHK-NAT-INT",
            name="System C6 Native Runtime Integrity Foundation",
            category="native_protection",
            outcome="UNSUPPORTED",
            status="SKIPPED",
            what_it_proves=proves,
            what_it_does_not_prove=does_not_prove,
            observed_metric="Native integrity disabled (enable_native_integrity=false).",
            details={"enable_native_integrity": False},
        )

    if native_protection_config.mode in ("discover", "inspect"):
        return ObjectiveCheckResult(
            check_id="CHK-NAT-INT",
            name="System C6 Native Runtime Integrity Foundation",
            category="native_protection",
            outcome="UNSUPPORTED",
            status="SKIPPED",
            what_it_proves=proves,
            what_it_does_not_prove=does_not_prove,
            observed_metric=f"Discovery/inspection mode ('mode={native_protection_config.mode}') skips integrity manifest verification.",
            details={"mode": native_protection_config.mode},
        )

    if apk_path is None or not apk_path.is_file():
        return ObjectiveCheckResult(
            check_id="CHK-NAT-INT",
            name="System C6 Native Runtime Integrity Foundation",
            category="native_protection",
            outcome="FAILED",
            status="INCONCLUSIVE",
            what_it_proves=proves,
            what_it_does_not_prove=does_not_prove,
            observed_metric="APK artifact unavailable for native integrity verification.",
            details={"apk_present": False},
        )

    if manifest is None:
        return ObjectiveCheckResult(
            check_id="CHK-NAT-INT",
            name="System C6 Native Runtime Integrity Foundation",
            category="native_protection",
            outcome="FAILED",
            status="FAIL",
            what_it_proves=proves,
            what_it_does_not_prove=does_not_prove,
            observed_metric="Missing native integrity manifest; fail-closed.",
            details={"manifest_present": False},
            recommendation="Ensure appshield_native_integrity.json is generated and provided.",
        )

    from appshield.native_integrity import verify_native_integrity

    prebuilt_names: frozenset[str] = frozenset(
        pb.name
        for mod in getattr(native_discovery, "modules", ()) or ()
        for pb in getattr(mod, "prebuilt_libraries", ()) or ()
    )
    res = verify_native_integrity(
        apk_path=apk_path,
        manifest=manifest,
        dex_summary=dex_summary,
        require_runtime_verifier=bool(
            getattr(
                native_protection_config,
                "stage_runtime_integrity_verifier",
                False,
            )
        ),
        expected_abis=expected_abis,
        include_prebuilt_libs=bool(
            getattr(native_protection_config, "include_prebuilt_libs", True)
        ),
        prebuilt_names=prebuilt_names,
        actual_cert_sha256_override=actual_cert_sha256_override,
    )

    details_dict = {
        "verified": res.verified,
        "tamper_detected": res.tamper_detected,
        "manifest_valid": res.manifest_valid,
        "signing_identity_verified": res.signing_identity_verified,
        "libraries_verified_count": res.libraries_verified_count,
        "libraries_expected_count": res.libraries_expected_count,
        "runtime_verifier_present": res.runtime_verifier_present,
        "status": res.status,
        "failures": list(res.failures),
        "warnings": list(res.warnings),
        **res.details,
    }

    if not res.verified:
        return ObjectiveCheckResult(
            check_id="CHK-NAT-INT",
            name="System C6 Native Runtime Integrity Foundation",
            category="native_protection",
            outcome="FAILED",
            status="FAIL",
            what_it_proves=proves,
            what_it_does_not_prove=does_not_prove,
            observed_metric="; ".join(res.failures[:4]),
            details=details_dict,
            recommendation="Rebuild with AppShield to regenerate a valid integrity manifest and signed APK.",
        )

    return ObjectiveCheckResult(
        check_id="CHK-NAT-INT",
        name="System C6 Native Runtime Integrity Foundation",
        category="native_protection",
        outcome="VERIFIED",
        status="PASS",
        what_it_proves=proves,
        what_it_does_not_prove=does_not_prove,
        observed_metric=(
            f"Verified {res.libraries_verified_count}/{res.libraries_expected_count} native library "
            f"SHA-256/Build-ID entries against integrity manifest (signing_verified={res.signing_identity_verified})."
        ),
        details=details_dict,
    )
