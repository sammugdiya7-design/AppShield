"""Report export and formatting helpers extracted from `appshield.verify`."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

from appshield.config import OverwriteError

if TYPE_CHECKING:
    from appshield.verify import VerificationReport


def export_report_json(
    report: VerificationReport, output_path: Path, allow_overwrite: bool = False
) -> Path:
    """Write verification report to disk in JSON format."""
    resolved = output_path.resolve()
    if resolved.exists() and not allow_overwrite:
        raise OverwriteError(
            f"Destination audit report already exists: '{resolved}'. "
            "AppShield will not overwrite existing reports without authorization. "
            "Specify '--overwrite' to allow replacing it."
        )
    resolved.parent.mkdir(parents=True, exist_ok=True)
    resolved.write_text(report.to_json(indent=2), encoding="utf-8")
    return resolved


def format_report_terminal(report: VerificationReport) -> str:
    """Format verification report for human-readable terminal output."""
    lines: list[str] = [
        "=" * 68,
        f"AppShield Empirical Verification Report — {report.project_name}",
        "=" * 68,
        f"Artifact   : {report.artifact.get('name', 'Unknown')}",
        f"SHA-256    : {report.artifact.get('sha256', 'N/A')}",
        f"Size       : {report.artifact.get('size_bytes', 0):,} bytes",
        f"Sign Type  : {report.artifact.get('signature_type', 'unsigned')}",
        f"Real Build : {'Yes' if report.artifact.get('is_real_build') else 'No (Simulated / Test Fixture)'}",
        f"Evidence   : {report.artifact.get('evidence_provenance', 'IN_MEMORY')}",
        "-" * 68,
        "Objective Verification Checks (No composite scores):",
    ]

    for c in report.objective_checks:
        badge = f"[{c.status}]"
        lines.append(f"  {badge:<6} {c.check_id} - {c.name} ({c.outcome})")
        lines.append(f"         Metric: {c.observed_metric}")
        if c.recommendation:
            lines.append(f"         Hint  : {c.recommendation}")

    lines.extend(
        [
            "-" * 68,
            (
                f"Summary: {report.summary.get('passed', 0)} Passed, "
                f"{report.summary.get('failed', 0)} Failed, "
                f"{report.summary.get('skipped', 0)} Skipped, "
                f"{report.summary.get('info', 0)} Informational"
            ),
            f"Verification Status        : {report.verification_status}",
            f"Build Succeeded            : {'YES' if report.build_succeeded else 'NO'}",
            f"Symbol Renaming (R8)       : {'YES' if report.is_symbol_verified else 'NO'}",
            f"Vault Protection (System B): {report.vault_verification_status}",
            f"Native Protection (Sys C)  : {report.native_verification_status}",
            f"JNI Protection (Sys C4)    : {report.jni_verification_status}",
            f"16 KB Page-Size (Sys C5)   : {report.page_size_16k_status}",
            f"Native Integrity (Sys C6)  : {report.native_integrity_status}",
            f"Runtime Defense (Sys D)    : {report.runtime_defense_status}",
            f"Licensing (Sys E)          : {report.licensing_status}",
            f"Android Keystore (FR-022)  : {report.android_keystore_status}",
            f"Protection Tier            : {report.protection_tier}",
            f"Protected Release Verified : {'YES' if report.is_verified_protected else 'NO'}",
            f"Android Installation Ready : {report.installation_readiness_status}",
        ]
    )

    fw_ctx = report.artifact.get("framework_context")
    if isinstance(fw_ctx, dict) and fw_ctx.get("framework") in (
        "flutter",
        "react_native",
    ):
        matrix = fw_ctx.get("capability_matrix") or {}
        lines.extend(
            [
                "-" * 68,
                f"Detected Framework         : {fw_ctx.get('framework')}",
                f"Android Host Protected     : {'YES' if report.is_verified_protected else 'NO'}",
                "Framework Logic Protected  : NO (Dart/JS/Hermes is outside Java/Kotlin R8/Vault scope)",
                f"Scope Boundary             : {matrix.get('boundary_statement', 'Only Android host components are processed.')}",
            ]
        )

    lines.extend(
        [
            "=" * 68,
            f"Disclaimer: {report.disclaimer}",
            "=" * 68,
        ]
    )

    return "\n".join(lines)


def format_report_markdown(report: VerificationReport) -> str:
    """Format verification report as GitHub-flavored Markdown."""
    lines: list[str] = [
        f"# AppShield Verification Report: {report.project_name}",
        "",
        f"- **Generated At**: `{report.generated_at}`",
        f"- **Artifact**: `{report.artifact.get('name')}`",
        f"- **SHA-256**: `{report.artifact.get('sha256')}`",
        f"- **File Size**: `{report.artifact.get('size_bytes', 0):,} bytes`",
        f"- **Signature**: `{report.artifact.get('signature_type')}`",
        f"- **Real Build**: `{'Yes' if report.artifact.get('is_real_build') else 'No (Simulated / Fixture)'}`",
        f"- **Evidence Provenance**: `{report.artifact.get('evidence_provenance', 'IN_MEMORY')}`",
        f"- **Verification Status**: `{report.verification_status}`",
        f"- **Build Succeeded**: `{'Yes' if report.build_succeeded else 'No'}`",
        f"- **Symbol Verified (R8)**: `{'Yes' if report.is_symbol_verified else 'No'}`",
        f"- **Vault Protection**: `{report.vault_verification_status}` (`is_vault_protected={report.is_vault_protected}`)",
        f"- **Native Protection**: `{report.native_verification_status}` (`is_native_verified={report.is_native_verified}`)",
        f"- **JNI Protection**: `{report.jni_verification_status}` (`is_jni_verified={report.is_jni_verified}`)",
        f"- **16 KB Page-Size (Sys C5)**: `{report.page_size_16k_status}`",
        f"- **Native Integrity (Sys C6)**: `{report.native_integrity_status}` (`is_native_integrity_verified={report.is_native_integrity_verified}`)",
        f"- **Runtime Defense (Sys D)**: `{report.runtime_defense_status}` (`is_runtime_defense_verified={report.is_runtime_defense_verified}`)",
        f"- **Licensing & Authenticity (Sys E)**: `{report.licensing_status}` (`is_licensing_verified={report.is_licensing_verified}`, `is_authenticity_verified={report.is_authenticity_verified}`)",
        f"- **Android Keystore (FR-022)**: `{report.android_keystore_status}`",
        f"- **Protection Tier**: `{report.protection_tier}`",
        f"- **Verified Protected**: `{'Yes' if report.is_verified_protected else 'No'}`",
        f"- **Installation Ready**: `{report.installation_readiness_status}`",
        "",
        "## Summary",
        "",
        "| Total Checks | Passed | Failed | Skipped | Info | Inconclusive |",
        "|:---:|:---:|:---:|:---:|:---:|:---:|",
        f"| {report.summary.get('total_checks')} | {report.summary.get('passed')} | {report.summary.get('failed')} | {report.summary.get('skipped')} | {report.summary.get('info')} | {report.summary.get('inconclusive')} |",
        "",
        "## Objective Checks",
        "",
        "| Check ID | Name | Category | Classification | Status | Observed Metric |",
        "|:---|:---|:---|:---|:---:|:---|",
    ]

    for c in report.objective_checks:
        lines.append(
            f"| `{c.check_id}` | {c.name} | {c.category} | `{c.outcome}` | **{c.status}** | {c.observed_metric} |"
        )

    fw_ctx = report.artifact.get("framework_context")
    if isinstance(fw_ctx, dict) and fw_ctx.get("framework") in (
        "flutter",
        "react_native",
    ):
        matrix = fw_ctx.get("capability_matrix") or {}
        lines.extend(
            [
                "",
                "## Framework Compatibility & Scope",
                "",
                f"- **Detected Framework**: `{fw_ctx.get('framework')}`",
                f"- **Android Host Protected**: `{'Yes' if report.is_verified_protected else 'No'}`",
                "- **Framework Logic Protected**: `No` (Dart/JS/Hermes application logic is outside Java/Kotlin R8/Vault scope)",
                f"- **Boundary**: {matrix.get('boundary_statement', 'Only Android host components are processed.')}",
            ]
        )

    lines.extend(
        [
            "",
            "## Disclaimer",
            "",
            "> [!NOTE]",
            f"> {report.disclaimer}",
        ]
    )

    return "\n".join(lines)
