"""Android protection report, mapping, artifact, and evidence export helpers."""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

from appshield.adapters.base import ProtectionResult
from appshield.config import AppShieldConfig, OverwriteError
from appshield.verify import (
    VerificationPolicyResult,
    VerificationReport,
    export_report_json,
    format_report_markdown,
)


def export_verification_reports(
    *,
    config: AppShieldConfig,
    verification_report: VerificationReport,
    native_integrity_manifest: Any,
    rtd_manifest: Any,
    logs: list[str],
) -> Path:
    """Export JSON/Markdown audit reports and optional native/runtime manifests."""
    audit_report_dest = config.output.dir / "audit_report.json"
    audit_report_dest.parent.mkdir(parents=True, exist_ok=True)
    export_report_json(
        verification_report,
        audit_report_dest,
        allow_overwrite=config.output.overwrite_existing,
    )
    logs.append(f"Generated verification audit report: '{audit_report_dest}'")

    audit_md_dest = config.output.dir / "audit_report.md"
    audit_md_dest.write_text(
        format_report_markdown(verification_report), encoding="utf-8"
    )
    if native_integrity_manifest is not None:
        integrity_dest = config.output.dir / "appshield_native_integrity.json"
        integrity_dest.write_text(
            native_integrity_manifest.to_json(indent=2), encoding="utf-8"
        )
        logs.append(f"Exported System C6 native integrity manifest: '{integrity_dest}'")
    if rtd_manifest is not None:
        rtd_dest = config.output.dir / "appshield_runtime_manifest.json"
        rtd_dest.write_text(rtd_manifest.to_json(indent=2), encoding="utf-8")
        logs.append(f"Exported System D authenticated runtime manifest: '{rtd_dest}'")
    return audit_report_dest


def build_outcome_metadata(
    *,
    signing_res: Any,
    mapping_file: Path,
    verification_report: VerificationReport,
    policy: VerificationPolicyResult,
    dp_analysis: Any,
    vault_ledger: Any,
    asset_vault_ledger: Any,
) -> dict[str, Any]:
    """Assemble structured ProtectionResult metadata and verify Asset Vault if applied."""
    base_outcome_meta: dict[str, Any] = {
        "signature_type": signing_res.signature_type,
        "is_aligned": str(signing_res.is_aligned),
        "r8_mapping_found": "True",
        "r8_mapping_path": str(mapping_file),
        "build_succeeded": str(verification_report.build_succeeded),
        "is_symbol_verified": str(verification_report.is_symbol_verified),
        "is_vault_protected": str(verification_report.is_vault_protected),
        "vault_verification_status": verification_report.vault_verification_status,
        "is_native_verified": str(verification_report.is_native_verified),
        "native_verification_status": verification_report.native_verification_status,
        "is_jni_verified": str(verification_report.is_jni_verified),
        "jni_verification_status": verification_report.jni_verification_status,
        "page_size_16k_status": verification_report.page_size_16k_status,
        "is_native_integrity_verified": str(
            verification_report.is_native_integrity_verified
        ),
        "native_integrity_status": verification_report.native_integrity_status,
        "is_runtime_defense_verified": str(
            verification_report.is_runtime_defense_verified
        ),
        "runtime_defense_status": verification_report.runtime_defense_status,
        "is_licensing_verified": str(verification_report.is_licensing_verified),
        "is_authenticity_verified": str(verification_report.is_authenticity_verified),
        "licensing_status": verification_report.licensing_status,
        "protection_tier": verification_report.protection_tier,
        "verification_status": verification_report.verification_status,
        "policy_status": policy.status_label,
        "is_simulated": "False",
    }
    if dp_analysis is not None:
        base_outcome_meta["data_protection_analysis"] = dp_analysis.to_redacted_dict()
    if vault_ledger is not None:
        base_outcome_meta["system_b_vault"] = vault_ledger.to_redacted_summary()
    if asset_vault_ledger is not None and asset_vault_ledger.applied:
        from appshield.asset_vault import AssetVaultError, verify_asset_vault_apk

        ast_ok, ast_issues = verify_asset_vault_apk(
            signing_res.final_apk_path, asset_vault_ledger
        )
        base_outcome_meta["asset_vault"] = asset_vault_ledger.to_summary_dict()
        if not ast_ok:
            raise AssetVaultError(
                "FR-023 asset vault verification failed: " + "; ".join(ast_issues)
            )
    return base_outcome_meta


def make_protection_result(
    *,
    success: bool,
    protected_artifact_path: Path | None,
    logs: list[str],
    error_message: str | None,
    metadata: dict[str, Any],
    verification_report: VerificationReport,
    audit_report_dest: Path,
    verified_protected: bool,
) -> ProtectionResult:
    """Construct a ProtectionResult consistently from a VerificationReport."""
    return ProtectionResult(
        success=success,
        protected_artifact_path=protected_artifact_path,
        logs=logs,
        error_message=error_message,
        metadata=metadata,
        verification_report=verification_report,
        audit_report_path=audit_report_dest,
        is_verified_protected=verified_protected,
        is_vault_protected=(
            verification_report.is_vault_protected if verified_protected else False
        ),
        vault_verification_status=verification_report.vault_verification_status,
        is_native_verified=verification_report.is_native_verified,
        native_verification_status=verification_report.native_verification_status,
        is_jni_verified=verification_report.is_jni_verified,
        jni_verification_status=verification_report.jni_verification_status,
        page_size_16k_status=verification_report.page_size_16k_status,
        is_native_integrity_verified=verification_report.is_native_integrity_verified,
        native_integrity_status=verification_report.native_integrity_status,
        is_runtime_defense_verified=verification_report.is_runtime_defense_verified,
        runtime_defense_status=verification_report.runtime_defense_status,
        is_licensing_verified=verification_report.is_licensing_verified,
        is_authenticity_verified=verification_report.is_authenticity_verified,
        licensing_status=verification_report.licensing_status,
        protection_tier=verification_report.protection_tier,
    )


def export_verified_release(
    *,
    config: AppShieldConfig,
    sandbox: Any,
    signing_res: Any,
    mapping_file: Path,
    mapping_out: Path | None,
    target_filename: str,
    provenance_meta: dict[str, Any],
    build_res: Any,
    expected_fixture_classes: list[str] | None,
    entries: list[str],
    vault_ledger: Any,
    native_integrity_manifest: Any,
    native_ledger: Any,
    jni_discovery: Any,
    rtd_manifest: Any,
    logs: list[str],
) -> Path:
    """Retain private mapping, export verified artifact, and write portable evidence."""
    if mapping_out is not None:
        mapping_out_path = mapping_out.resolve()
        if mapping_out_path.exists() and not config.output.overwrite_existing:
            raise OverwriteError(
                f"Destination mapping file already exists: '{mapping_out_path}'. "
                "AppShield will not overwrite existing mapping files without authorization. "
                "Use '--overwrite' or set 'output.overwrite_existing: true' to permit overwriting."
            )
        mapping_out_path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(mapping_file, mapping_out_path)
        logs.append(f"Securely retained R8 mapping file to '{mapping_out_path}'")

    rel_signed_apk = signing_res.final_apk_path.relative_to(sandbox.staging_dir)
    exported_path: Path = sandbox.export_artifact(
        staged_relative_path=rel_signed_apk,
        output_dir=config.output.dir,
        target_filename=target_filename,
        allow_overwrite=config.output.overwrite_existing,
    )
    logs.append(f"Exported verified protected artifact to '{exported_path}'")
    try:
        from appshield.evidence_bundle import (
            build_portable_evidence_bundle,
            export_portable_evidence_bundle,
            serialize_jni_discovery,
            serialize_native_ledger,
        )

        ev_bundle = build_portable_evidence_bundle(
            apk_path=exported_path,
            build_id=provenance_meta.get("build_id"),
            is_real_build=not build_res.is_simulated,
            expected_fixture_classes=expected_fixture_classes,
            expected_entry_points=entries,
            vault_applied=(
                vault_ledger.vault_applied if vault_ledger is not None else False
            ),
            vault_class=(vault_ledger.vault_class if vault_ledger is not None else ""),
            vault_entries_count=(
                vault_ledger.entries_count if vault_ledger is not None else 0
            ),
            vault_transformed_calls_count=(
                vault_ledger.transformed_calls_count if vault_ledger is not None else 0
            ),
            protected_target_literals=(
                list(vault_ledger.targets_plaintext) if vault_ledger is not None else []
            ),
            native_integrity_manifest_dict=(
                json.loads(native_integrity_manifest.to_json())
                if native_integrity_manifest is not None
                else None
            ),
            native_protection_evidence=(
                serialize_native_ledger(native_ledger)
                if native_ledger is not None
                else None
            ),
            jni_discovery_evidence=(
                serialize_jni_discovery(jni_discovery)
                if jni_discovery is not None
                else None
            ),
            runtime_defense_enabled=bool(config.runtime_defense.enabled),
            runtime_defense_manifest_authenticated=bool(rtd_manifest is not None),
            licensing_enabled=bool(config.licensing.enabled),
            expected_package_name=config.licensing.expected_package_name,
            artifact_kind=config.android.artifact_format,
        )
        ev_dest = config.output.dir / f"{exported_path.stem}.evidence.json"
        export_portable_evidence_bundle(
            ev_bundle,
            ev_dest,
            allow_overwrite=config.output.overwrite_existing,
        )
        logs.append(f"Exported portable verification evidence bundle: '{ev_dest}'")
    except Exception as ev_exc:  # noqa: BLE001
        logs.append(f"Warning: failed to export portable evidence bundle: {ev_exc}")
    return exported_path
