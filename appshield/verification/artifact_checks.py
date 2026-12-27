"""Artifact-level verification checks (CHK-BLD-01, CHK-AAB-01, CHK-APK-01, CHK-SIG-01, CHK-ALN-01)."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

from appshield.aab import AabError, inspect_aab
from appshield.artifacts import ArtifactTypeError, detect_artifact_kind
from appshield.config import SigningConfig
from appshield.dex import ApkDexSummary
from appshield.gradle import GradleBuildResult
from appshield.signing import (
    find_apksigner,
    find_jarsigner,
    find_zipalign,
    verify_aab_signature,
    verify_apk_signature,
    verify_zipalign,
)
from appshield.verification.models import ObjectiveCheckResult


def _v(name: str, default: Any) -> Any:
    mod = sys.modules.get("appshield.verify")
    return getattr(mod, name, default) if mod is not None else default


def _is_aab_artifact(path: Path) -> bool:
    """Safely detect whether `path` is an `.aab` bundle without failing on stub test bytes."""
    if not path.is_file():
        return path.suffix.lower() == ".aab"
    try:
        return detect_artifact_kind(path) == "aab"
    except ArtifactTypeError:
        return path.suffix.lower() == ".aab"


def check_bld_01(
    build_result: GradleBuildResult | None,
    is_real_build: bool,
    evidence_errors: list[str] | None = None,
) -> ObjectiveCheckResult:
    """
    CHK-BLD-01: Actual build completion.
    Verifies that an actual build toolchain executed and completed successfully,
    and that build evidence (APK and mapping artifacts) is consistent.
    """
    proves = "Proves that the build toolchain executed and exited successfully with return code 0."
    does_not_prove = (
        "Does not prove the resulting artifact is secure, obfuscated, or bug-free."
    )

    if evidence_errors:
        return ObjectiveCheckResult(
            check_id="CHK-BLD-01",
            name="Actual Build Completion",
            category="build",
            outcome="FAILED",
            status="FAIL",
            what_it_proves=proves,
            what_it_does_not_prove=does_not_prove,
            observed_metric=f"Inconsistent build evidence: {'; '.join(evidence_errors)}",
            details={"evidence_errors": evidence_errors},
            recommendation="Ensure the mapping file and APK belong to the exact same build session.",
        )

    if build_result is None:
        return ObjectiveCheckResult(
            check_id="CHK-BLD-01",
            name="Actual Build Completion",
            category="build",
            outcome="INFORMATIONAL",
            status="INFO",
            what_it_proves=proves,
            what_it_does_not_prove=does_not_prove,
            observed_metric="External or pre-existing build artifact inspected (no direct build session attached)",
            details={"has_build_result": False, "is_real_build": is_real_build},
        )

    if not is_real_build or build_result.is_simulated:
        return ObjectiveCheckResult(
            check_id="CHK-BLD-01",
            name="Actual Build Completion",
            category="build",
            outcome="INFORMATIONAL",
            status="INFO",
            what_it_proves=proves,
            what_it_does_not_prove=does_not_prove,
            observed_metric="Build was simulated or executed under test harness (not a real production toolchain run)",
            details={
                "is_simulated": True,
                "exit_code": build_result.exit_code,
                "duration_seconds": build_result.duration_seconds,
            },
            recommendation="A real Android toolchain execution (JDK 17 + AGP + SDK) is required for protected release verification.",
        )

    if build_result.success and build_result.exit_code == 0:
        return ObjectiveCheckResult(
            check_id="CHK-BLD-01",
            name="Actual Build Completion",
            category="build",
            outcome="VERIFIED",
            status="PASS",
            what_it_proves=proves,
            what_it_does_not_prove=does_not_prove,
            observed_metric=f"Real build succeeded in {build_result.duration_seconds:.2f}s (exit code 0)",
            details={
                "exit_code": 0,
                "duration_seconds": build_result.duration_seconds,
                "command": build_result.command[:3],
            },
        )

    return ObjectiveCheckResult(
        check_id="CHK-BLD-01",
        name="Actual Build Completion",
        category="build",
        outcome="FAILED",
        status="FAIL",
        what_it_proves=proves,
        what_it_does_not_prove=does_not_prove,
        observed_metric=f"Build failed with exit code {build_result.exit_code}",
        details={"exit_code": build_result.exit_code},
        recommendation="Inspect Gradle build logs and fix compilation or packaging errors.",
    )


def check_aab_01(
    aab_path: Path, dex_summary: ApkDexSummary | None
) -> ObjectiveCheckResult:
    """
    CHK-AAB-01: Android App Bundle structure, BundleConfig.pb, and DEX validity.
    """
    proves = (
        "Proves that the AAB is a structurally valid Android App Bundle containing "
        "BundleConfig.pb, module manifests, and parseable DEX bytecode."
    )
    does_not_prove = "Does not prove the application bytecode is obfuscated, resilient, or Google Play approved."

    if not aab_path.is_file():
        return ObjectiveCheckResult(
            check_id="CHK-AAB-01",
            name="App Bundle Structure and DEX Validity",
            category="structure",
            outcome="FAILED",
            status="FAIL",
            what_it_proves=proves,
            what_it_does_not_prove=does_not_prove,
            observed_metric="Target AAB file does not exist on disk",
            details={"path": str(aab_path)},
        )

    try:
        summary = _v("inspect_aab", inspect_aab)(aab_path)
    except (AabError, OSError) as exc:
        return ObjectiveCheckResult(
            check_id="CHK-AAB-01",
            name="App Bundle Structure and DEX Validity",
            category="structure",
            outcome="FAILED",
            status="FAIL",
            what_it_proves=proves,
            what_it_does_not_prove=does_not_prove,
            observed_metric=f"AAB structure validation failed: {exc}",
            details={"error": str(exc)},
            recommendation="Ensure the AAB was produced by a valid Android Gradle bundleRelease build.",
        )

    if not summary.has_bundle_config or not summary.modules:
        return ObjectiveCheckResult(
            check_id="CHK-AAB-01",
            name="App Bundle Structure and DEX Validity",
            category="structure",
            outcome="FAILED",
            status="FAIL",
            what_it_proves=proves,
            what_it_does_not_prove=does_not_prove,
            observed_metric="AAB structure validation failed: Missing BundleConfig.pb or modules",
            details={"has_bundle_config": summary.has_bundle_config},
            recommendation="Ensure the AAB was produced by a valid Android Gradle bundleRelease build.",
        )

    if dex_summary is None or dex_summary.errors or dex_summary.dex_files_count == 0:
        err_msg = (
            "; ".join(dex_summary.errors)
            if dex_summary and dex_summary.errors
            else "No parseable DEX files found in AAB modules"
        )
        return ObjectiveCheckResult(
            check_id="CHK-AAB-01",
            name="App Bundle Structure and DEX Validity",
            category="structure",
            outcome="FAILED",
            status="FAIL",
            what_it_proves=proves,
            what_it_does_not_prove=does_not_prove,
            observed_metric=f"AAB DEX verification failed: {err_msg}",
            details={"errors": dex_summary.errors if dex_summary else []},
        )

    native_libs_total = sum(len(v) for v in summary.native_libs_by_abi.values())
    return ObjectiveCheckResult(
        check_id="CHK-AAB-01",
        name="App Bundle Structure and DEX Validity",
        category="structure",
        outcome="VERIFIED",
        status="PASS",
        what_it_proves=proves,
        what_it_does_not_prove=does_not_prove,
        observed_metric=(
            f"Valid AAB ({len(summary.modules)} module(s), {dex_summary.dex_files_count} DEX, "
            f"{dex_summary.total_classes_count} classes, ABIs={list(summary.native_abis) or ['none']})"
        ),
        details={
            "has_bundle_config": summary.has_bundle_config,
            "modules": sorted(summary.modules.keys()),
            "dex_files_count": dex_summary.dex_files_count,
            "total_classes_count": dex_summary.total_classes_count,
            "native_abis": list(summary.native_abis),
            "native_libs_count": native_libs_total,
            "assets_count": len(summary.assets),
        },
    )


def check_apk_01(
    apk_path: Path, dex_summary: ApkDexSummary | None
) -> ObjectiveCheckResult:
    """
    CHK-APK-01: APK structure and DEX validity.
    Verifies archive packaging and valid Dalvik Executable byte streams.
    """
    proves = "Proves that the APK is a structurally valid Android package archive containing parseable DEX bytecode."
    does_not_prove = (
        "Does not prove the application bytecode is obfuscated, resilient, or bug-free."
    )

    if not apk_path.is_file():
        return ObjectiveCheckResult(
            check_id="CHK-APK-01",
            name="APK Structure and DEX Validity",
            category="structure",
            outcome="FAILED",
            status="FAIL",
            what_it_proves=proves,
            what_it_does_not_prove=does_not_prove,
            observed_metric="Target APK file does not exist on disk",
            details={"path": str(apk_path)},
        )

    if dex_summary is None or dex_summary.errors:
        err_msg = (
            "; ".join(dex_summary.errors)
            if dex_summary
            else "Failed to read DEX tables"
        )
        return ObjectiveCheckResult(
            check_id="CHK-APK-01",
            name="APK Structure and DEX Validity",
            category="structure",
            outcome="FAILED",
            status="FAIL",
            what_it_proves=proves,
            what_it_does_not_prove=does_not_prove,
            observed_metric=f"APK structure or DEX verification failed: {err_msg}",
            details={"errors": dex_summary.errors if dex_summary else []},
            recommendation="Ensure the APK is an uncorrupted Android package produced by a valid build toolchain.",
        )

    if dex_summary.dex_files_count == 0:
        return ObjectiveCheckResult(
            check_id="CHK-APK-01",
            name="APK Structure and DEX Validity",
            category="structure",
            outcome="FAILED",
            status="FAIL",
            what_it_proves=proves,
            what_it_does_not_prove=does_not_prove,
            observed_metric="No classes.dex files found in APK archive",
            details={},
            recommendation="The APK does not contain DEX executable bytecode.",
        )

    metric = (
        f"Valid APK archive with {dex_summary.dex_files_count} DEX file(s) "
        f"({dex_summary.total_classes_count} classes, {dex_summary.total_strings_count} strings)"
    )
    return ObjectiveCheckResult(
        check_id="CHK-APK-01",
        name="APK Structure and DEX Validity",
        category="structure",
        outcome="VERIFIED",
        status="PASS",
        what_it_proves=proves,
        what_it_does_not_prove=does_not_prove,
        observed_metric=metric,
        details={
            "dex_files_count": dex_summary.dex_files_count,
            "dex_names": dex_summary.dex_names,
            "total_classes": dex_summary.total_classes_count,
            "total_strings": dex_summary.total_strings_count,
        },
    )


def check_sig_01(
    apk_path: Path, signing_config: SigningConfig | None
) -> ObjectiveCheckResult:
    """
    CHK-SIG-01: Cryptographic signature verification.
    Verifies signature schemes v1, v2, v3, and v4 using apksigner.
    """
    proves = (
        "Proves that the APK contains a cryptographically valid, untampered signature under "
        "Android APK Signature Schemes (v1, v2, v3, and/or v4)."
    )
    does_not_prove = (
        "Does not prove the application code is secure, trustworthy, or bug-free."
    )

    if signing_config is None or not signing_config.enabled:
        return ObjectiveCheckResult(
            check_id="CHK-SIG-01",
            name="Cryptographic Signature Verification",
            category="signature",
            outcome="UNSUPPORTED",
            status="SKIPPED",
            what_it_proves=proves,
            what_it_does_not_prove=does_not_prove,
            observed_metric="Signing disabled in configuration (artifact is unsigned)",
            details={"signing_enabled": False},
            recommendation="Enable signing in appshield.yaml to verify cryptographic signature integrity.",
        )

    if _is_aab_artifact(apk_path):
        jarsigner_bin = _v("find_jarsigner", find_jarsigner)()
        if jarsigner_bin is None:
            return ObjectiveCheckResult(
                check_id="CHK-SIG-01",
                name="Cryptographic Signature Verification",
                category="signature",
                outcome="UNSUPPORTED",
                status="SKIPPED",
                what_it_proves=proves,
                what_it_does_not_prove=does_not_prove,
                observed_metric="jarsigner tool not found in JAVA_HOME/bin or PATH",
                details={"jarsigner_found": False, "artifact_kind": "aab"},
                recommendation="Install JDK 17+ to verify AAB signatures with jarsigner.",
            )
        aab_sig = _v("verify_aab_signature", verify_aab_signature)(
            apk_path, jarsigner_path=jarsigner_bin
        )
        if not aab_sig.is_valid:
            err_summary = "; ".join(aab_sig.errors) or "Invalid AAB signature"
            return ObjectiveCheckResult(
                check_id="CHK-SIG-01",
                name="Cryptographic Signature Verification",
                category="signature",
                outcome="FAILED",
                status="FAIL",
                what_it_proves=proves,
                what_it_does_not_prove=does_not_prove,
                observed_metric=f"AAB signature verification failed: {err_summary}",
                details={"errors": aab_sig.errors, "artifact_kind": "aab"},
            )
        sig_label = "production" if signing_config.is_production else "test"
        return ObjectiveCheckResult(
            check_id="CHK-SIG-01",
            name="Cryptographic Signature Verification",
            category="signature",
            outcome="VERIFIED",
            status="PASS",
            what_it_proves=proves,
            what_it_does_not_prove=does_not_prove,
            observed_metric=f"Cryptographically verified AAB JAR signature ({sig_label}-signed via jarsigner)",
            details={
                "schemes": ["jar"],
                "signer_dn": aab_sig.signer_certificate_dn or "Unknown",
                "is_production": signing_config.is_production,
                "artifact_kind": "aab",
            },
        )

    apksigner_bin = _v("find_apksigner", find_apksigner)()
    if apksigner_bin is None:
        return ObjectiveCheckResult(
            check_id="CHK-SIG-01",
            name="Cryptographic Signature Verification",
            category="signature",
            outcome="UNSUPPORTED",
            status="SKIPPED",
            what_it_proves=proves,
            what_it_does_not_prove=does_not_prove,
            observed_metric="apksigner tool not found on PATH or in ANDROID_HOME/build-tools",
            details={"apksigner_found": False},
            recommendation="Install Android SDK Build-Tools to verify APK signatures.",
        )

    sig_res = _v("verify_apk_signature", verify_apk_signature)(
        apk_path, apksigner_path=apksigner_bin
    )

    if not sig_res.is_valid:
        err_summary = "; ".join(sig_res.errors) or "Invalid signature"
        return ObjectiveCheckResult(
            check_id="CHK-SIG-01",
            name="Cryptographic Signature Verification",
            category="signature",
            outcome="FAILED",
            status="FAIL",
            what_it_proves=proves,
            what_it_does_not_prove=does_not_prove,
            observed_metric=f"Signature verification failed: {err_summary}",
            details={"errors": sig_res.errors},
            recommendation="Ensure the APK was properly signed with apksigner without subsequent modifications.",
        )

    schemes: list[str] = []
    if sig_res.v1_scheme_signed:
        schemes.append("v1")
    if sig_res.v2_scheme_signed:
        schemes.append("v2")
    if sig_res.v3_scheme_signed:
        schemes.append("v3")
    if sig_res.v4_scheme_signed:
        schemes.append("v4")

    signer_dn = sig_res.signer_certificate_dn or "Unknown"
    sig_label = "production" if signing_config.is_production else "test"
    observed = f"Cryptographically verified valid ({sig_label}-signed, schemes: {', '.join(schemes)})"

    return ObjectiveCheckResult(
        check_id="CHK-SIG-01",
        name="Cryptographic Signature Verification",
        category="signature",
        outcome="VERIFIED",
        status="PASS",
        what_it_proves=proves,
        what_it_does_not_prove=does_not_prove,
        observed_metric=observed,
        details={
            "schemes": schemes,
            "signer_dn": signer_dn,
            "is_production": signing_config.is_production,
        },
    )


def check_aln_01(apk_path: Path) -> ObjectiveCheckResult:
    """
    CHK-ALN-01: Zip alignment verification.
    Verifies 4-byte page alignment using zipalign without modifying the artifact.
    """
    proves = "Proves that uncompressed archive entries start at 4-byte boundaries suitable for Android OS mmap."
    does_not_prove = "Pure packaging format compliance check. Provides zero anti-tamper or security guarantee."

    if _is_aab_artifact(apk_path):
        return ObjectiveCheckResult(
            check_id="CHK-ALN-01",
            name="Zip Alignment Verification",
            category="integrity",
            outcome="INFORMATIONAL",
            status="INFO",
            what_it_proves=proves,
            what_it_does_not_prove=does_not_prove,
            observed_metric="AAB archive inspected (zipalign applies to extracted APKs, not .aab bundles)",
            details={"artifact_kind": "aab", "applies_to_aab": False},
        )

    tool = _v("find_zipalign", find_zipalign)()
    if tool is None:
        return ObjectiveCheckResult(
            check_id="CHK-ALN-01",
            name="Zip Alignment Verification",
            category="integrity",
            outcome="UNSUPPORTED",
            status="SKIPPED",
            what_it_proves=proves,
            what_it_does_not_prove=does_not_prove,
            observed_metric="zipalign tool not found on PATH or in ANDROID_HOME/build-tools",
            details={"zipalign_found": False},
            recommendation="Install Android SDK Build-Tools to verify APK zip alignment.",
        )

    is_aligned = _v("verify_zipalign", verify_zipalign)(
        apk_path, zipalign_path=tool, alignment=4
    )

    if is_aligned:
        return ObjectiveCheckResult(
            check_id="CHK-ALN-01",
            name="Zip Alignment Verification",
            category="integrity",
            outcome="VERIFIED",
            status="PASS",
            what_it_proves=proves,
            what_it_does_not_prove=does_not_prove,
            observed_metric="4-byte zip alignment verified successfully",
            details={"alignment_bytes": 4, "aligned": True},
        )

    return ObjectiveCheckResult(
        check_id="CHK-ALN-01",
        name="Zip Alignment Verification",
        category="integrity",
        outcome="FAILED",
        status="FAIL",
        what_it_proves=proves,
        what_it_does_not_prove=does_not_prove,
        observed_metric="APK zip alignment verification failed (not aligned on 4-byte boundaries)",
        details={"aligned": False},
        recommendation="Run 'zipalign -p -f 4 <in.apk> <out.apk>' before signing.",
    )
