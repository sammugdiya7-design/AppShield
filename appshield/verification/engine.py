"""AppShield VerificationEngine orchestrator."""

from __future__ import annotations

import hashlib
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from appshield.aab import inspect_aab_dex
from appshield.config import (
    CANONICAL_VERIFICATION_CHECKS,
    CHECK_KEY_TO_ID,
    MANDATORY_ACCEPTANCE_CHECK_IDS,
    DataProtectionConfig,
    SigningConfig,
    VerificationConfig,
    validate_verification_checks,
)
from appshield.data_protection import DataProtectionAnalysisReport
from appshield.dex import ApkDexSummary, DexError, inspect_apk_dex
from appshield.gradle import GradleBuildResult
from appshield.mapping import MappingParseError, R8MappingSummary, parse_r8_mapping
from appshield.vault_engine import VaultTransformLedger
from appshield.verification.artifact_checks import (
    _is_aab_artifact,
)
from appshield.verification.artifact_checks import (
    check_aab_01 as _check_aab_01,
)
from appshield.verification.artifact_checks import (
    check_aln_01 as _check_aln_01,
)
from appshield.verification.artifact_checks import (
    check_apk_01 as _check_apk_01,
)
from appshield.verification.artifact_checks import (
    check_bld_01 as _check_bld_01,
)
from appshield.verification.artifact_checks import (
    check_sig_01 as _check_sig_01,
)
from appshield.verification.dex_checks import (
    check_cmp_01 as _check_cmp_01,
)
from appshield.verification.dex_checks import (
    check_str_01 as _check_str_01,
)
from appshield.verification.dex_checks import (
    check_sym_01 as _check_sym_01,
)
from appshield.verification.dex_checks import (
    check_vlt_01 as _check_vlt_01,
)
from appshield.verification.models import (
    DEFAULT_SENSITIVE_PATTERNS,
    FIXTURE_TEST_STRINGS,
    STANDARD_DISCLAIMER,
    ObjectiveCheckResult,
    VerificationReport,
)
from appshield.verification.native_checks import (
    check_jni_01 as _check_jni_01,
)
from appshield.verification.native_checks import (
    check_nat_01 as _check_nat_01,
)
from appshield.verification.native_checks import (
    check_nat_16k as _check_nat_16k,
)
from appshield.verification.native_checks import (
    check_nat_int as _check_nat_int,
)
from appshield.verification.runtime_checks import (
    check_ks_01 as _check_ks_01,
)
from appshield.verification.runtime_checks import (
    check_lic_auth_01 as _check_lic_auth_01,
)
from appshield.verification.runtime_checks import (
    check_rtd_01 as _check_rtd_01,
)


def _v(name: str, default: Any) -> Any:
    mod = sys.modules.get("appshield.verify")
    return getattr(mod, name, default) if mod is not None else default


class VerificationEngine:
    """
    Executes the suite of objective empirical verification checks
    against an Android APK/AAB artifact, mapping file, and build context.
    """

    def __init__(
        self,
        project_name: str = "appshield_project",
        sensitive_patterns: list[tuple[re.Pattern[str], str]] | None = None,
        fixture_tokens: list[str] | None = None,
    ) -> None:
        self.project_name = project_name
        self.sensitive_patterns = (
            sensitive_patterns
            if sensitive_patterns is not None
            else list(DEFAULT_SENSITIVE_PATTERNS)
        )
        self.fixture_tokens = (
            fixture_tokens if fixture_tokens is not None else list(FIXTURE_TEST_STRINGS)
        )

    def check_bld_01(self, *args: Any, **kwargs: Any) -> ObjectiveCheckResult:
        return _check_bld_01(*args, **kwargs)

    def check_aab_01(self, *args: Any, **kwargs: Any) -> ObjectiveCheckResult:
        return _check_aab_01(*args, **kwargs)

    def check_apk_01(self, *args: Any, **kwargs: Any) -> ObjectiveCheckResult:
        return _check_apk_01(*args, **kwargs)

    def check_sym_01(self, *args: Any, **kwargs: Any) -> ObjectiveCheckResult:
        return _check_sym_01(*args, **kwargs)

    def check_sig_01(self, *args: Any, **kwargs: Any) -> ObjectiveCheckResult:
        return _check_sig_01(*args, **kwargs)

    def check_aln_01(self, *args: Any, **kwargs: Any) -> ObjectiveCheckResult:
        return _check_aln_01(*args, **kwargs)

    def check_str_01(self, dex_summary: ApkDexSummary | None) -> ObjectiveCheckResult:
        return _check_str_01(
            dex_summary,
            sensitive_patterns=self.sensitive_patterns,
            fixture_tokens=self.fixture_tokens,
        )

    def check_cmp_01(self, *args: Any, **kwargs: Any) -> ObjectiveCheckResult:
        return _check_cmp_01(*args, **kwargs)

    def check_vlt_01(self, *args: Any, **kwargs: Any) -> ObjectiveCheckResult:
        return _check_vlt_01(*args, **kwargs)

    def check_nat_01(self, *args: Any, **kwargs: Any) -> ObjectiveCheckResult:
        return _check_nat_01(*args, **kwargs)

    def check_jni_01(self, *args: Any, **kwargs: Any) -> ObjectiveCheckResult:
        return _check_jni_01(*args, **kwargs)

    def check_nat_16k(self, *args: Any, **kwargs: Any) -> ObjectiveCheckResult:
        return _check_nat_16k(*args, **kwargs)

    def check_nat_int(self, *args: Any, **kwargs: Any) -> ObjectiveCheckResult:
        return _check_nat_int(*args, **kwargs)

    def check_rtd_01(self, *args: Any, **kwargs: Any) -> ObjectiveCheckResult:
        return _check_rtd_01(*args, **kwargs)

    def check_lic_auth_01(
        self, *args: Any, **kwargs: Any
    ) -> tuple[ObjectiveCheckResult, ObjectiveCheckResult]:
        return _check_lic_auth_01(*args, **kwargs)

    def check_ks_01(self, *args: Any, **kwargs: Any) -> ObjectiveCheckResult:
        return _check_ks_01(*args, **kwargs)

    def _build_disabled_check_result(
        self,
        check_id: str,
        name: str,
        category: str,
        config_key: str,
        verification_enabled: bool,
        is_mandatory: bool,
    ) -> ObjectiveCheckResult:
        """Create a deterministic SKIPPED result for a check disabled by configuration."""
        if not verification_enabled:
            reason = "Verification is disabled in configuration ('verification.enabled: false')."
        else:
            reason = f"Check '{config_key}' was excluded in 'verification.checks' configuration."

        rec = (
            f"Enable '{config_key}' (this check is mandatory for Verified Protected release status)."
            if is_mandatory
            else f"Include '{config_key}' in 'verification.checks' to execute this inspection."
        )
        return ObjectiveCheckResult(
            check_id=check_id,
            name=name,
            category=category,
            outcome="UNSUPPORTED",
            status="SKIPPED",
            what_it_proves="Check was skipped by user configuration and provides no empirical evidence.",
            what_it_does_not_prove="Does not prove protection criteria associated with this skipped check.",
            observed_metric=reason,
            details={
                "disabled_by_config": True,
                "verification_enabled": verification_enabled,
                "config_key": config_key,
                "mandatory_for_release": is_mandatory,
            },
            recommendation=rec,
        )

    def run_all_checks(
        self,
        apk_path: Path,
        mapping_file: Path | None = None,
        signing_config: SigningConfig | None = None,
        build_result: GradleBuildResult | None = None,
        is_real_build: bool = False,
        expected_fixture_classes: list[str] | None = None,
        expected_entry_points: list[str] | None = None,
        build_id: str | None = None,
        verification_config: VerificationConfig | None = None,
        data_protection_config: DataProtectionConfig | None = None,
        protection_analysis: DataProtectionAnalysisReport | None = None,
        vault_applied: bool = False,
        protected_target_literals: list[str] | None = None,
        vault_ledger: VaultTransformLedger | None = None,
        transform_expected: bool = False,
        concat_fragments: list[str] | None = None,
        native_protection_config: Any = None,
        native_discovery: Any = None,
        native_ledger: Any = None,
        native_symbols_out: Path | None = None,
        jni_discovery: Any = None,
        native_integrity_manifest: Any = None,
        runtime_16k_verified: bool = False,
        runtime_defense_config: Any = None,
        runtime_defense_manifest: Any = None,
        runtime_defense_hmac_key: bytes | None = None,
        runtime_defense_executed: bool = False,
        licensing_config: Any = None,
        expected_package_name: str | None = None,
        licensing_runtime_executed: bool = False,
        protected_target_hashes: list[str] | None = None,
        android_keystore_config: Any = None,
        keystore_observed_level: Any = None,
        keystore_runtime_executed: bool = False,
        evidence_provenance: str = "IN_MEMORY",
    ) -> VerificationReport:
        """
        Execute configured empirical verification checks and generate a structured audit report.
        Ensures the mapping file and build artifacts belong to the exact build session.
        """
        resolved_apk = apk_path.resolve()
        artifact_kind = "aab" if _is_aab_artifact(resolved_apk) else "apk"

        verification_enabled = (
            verification_config.enabled if verification_config is not None else True
        )
        if verification_config is not None:
            validated_keys = validate_verification_checks(verification_config.checks)
            enabled_check_ids = (
                {CHECK_KEY_TO_ID[k] for k in validated_keys}
                if verification_enabled
                else set()
            )
        else:
            enabled_check_ids = {
                CHECK_KEY_TO_ID[k] for k in CANONICAL_VERIFICATION_CHECKS
            }

        # Compute file SHA-256 and size
        if resolved_apk.is_file():
            hasher = hashlib.sha256()
            with open(resolved_apk, "rb") as f:
                while chunk := f.read(65536):
                    hasher.update(chunk)
            apk_sha256 = hasher.hexdigest()
            apk_size = resolved_apk.stat().st_size
        else:
            apk_sha256 = ""
            apk_size = 0

        # Compute mapping SHA-256 and validate readability (keeps raw mapping content private)
        mapping_sha256: str | None = None
        mapping_error: str | None = None
        mapping_resolved: Path | None = (
            mapping_file.resolve() if mapping_file is not None else None
        )
        if mapping_resolved is not None:
            if not mapping_resolved.exists() or not mapping_resolved.is_file():
                mapping_error = f"R8 mapping file does not exist or is not a file: '{mapping_resolved}'"
            else:
                try:
                    hasher_m = hashlib.sha256()
                    with open(mapping_resolved, "rb") as mf:
                        while chunk := mf.read(65536):
                            hasher_m.update(chunk)
                    mapping_sha256 = hasher_m.hexdigest()
                except OSError as e:
                    mapping_error = (
                        f"R8 mapping file '{mapping_resolved.name}' is unreadable: {e}"
                    )

        # Validate build evidence consistency and provenance between build_result and artifacts
        evidence_errors: list[str] = []
        mapping_provenance_errors: list[str] = []
        if build_result is not None:
            expected_artifact = (
                build_result.aab_path
                if artifact_kind == "aab" and build_result.aab_path is not None
                else build_result.apk_path
            )
            if (
                expected_artifact is not None
                and resolved_apk != expected_artifact.resolve()
            ):
                evidence_errors.append(
                    f"Artifact path '{resolved_apk}' does not match build result artifact '{expected_artifact.resolve()}'"
                )
            if build_result.mapping_file is not None:
                if mapping_resolved is None:
                    msg = f"Build result produced mapping '{build_result.mapping_file.resolve()}', but none was provided for verification"
                    evidence_errors.append(msg)
                    mapping_provenance_errors.append(msg)
                elif mapping_resolved != build_result.mapping_file.resolve():
                    msg = f"Provided mapping file '{mapping_resolved}' does not match build result mapping '{build_result.mapping_file.resolve()}'"
                    evidence_errors.append(msg)
                    mapping_provenance_errors.append(msg)

            build_started_raw = build_result.metadata.get("build_started_at")
            if build_started_raw is not None:
                try:
                    build_started_epoch = float(build_started_raw)
                except ValueError:
                    build_started_epoch = None
                if build_started_epoch is not None:
                    if resolved_apk.is_file():
                        try:
                            if resolved_apk.stat().st_mtime < build_started_epoch - 2.0:
                                evidence_errors.append(
                                    f"APK '{resolved_apk.name}' has a stale timestamp older than the current build session."
                                )
                        except OSError as e:
                            evidence_errors.append(
                                f"Failed to inspect APK provenance metadata: {e}"
                            )
                    if (
                        mapping_resolved is not None
                        and mapping_resolved.is_file()
                        and mapping_error is None
                    ):
                        try:
                            if (
                                mapping_resolved.stat().st_mtime
                                < build_started_epoch - 2.0
                            ):
                                msg = f"R8 mapping file '{mapping_resolved.name}' is stale (timestamp predates the current build session)."
                                evidence_errors.append(msg)
                                mapping_provenance_errors.append(msg)
                        except OSError as e:
                            msg = f"Failed to inspect mapping provenance metadata: {e}"
                            evidence_errors.append(msg)
                            mapping_provenance_errors.append(msg)

            expected_mapping_sha = build_result.metadata.get("mapping_sha256")
            if (
                expected_mapping_sha is not None
                and mapping_sha256 is not None
                and mapping_sha256 != expected_mapping_sha
            ):
                msg = (
                    "R8 mapping SHA-256 mismatch: mapping file contents changed after the build "
                    "or originated from a different build."
                )
                evidence_errors.append(msg)
                mapping_provenance_errors.append(msg)

        # Inspect DEX structures only if any DEX-dependent check is enabled
        dex_dependent_ids = {"CHK-APK-01", "CHK-SYM-01", "CHK-STR-01", "CHK-CMP-01"}
        dex_summary: ApkDexSummary | None = None
        if enabled_check_ids & dex_dependent_ids:
            try:
                dex_summary = (
                    _v("inspect_aab_dex", inspect_aab_dex)(resolved_apk)
                    if artifact_kind == "aab"
                    else _v("inspect_apk_dex", inspect_apk_dex)(resolved_apk)
                )
            except (DexError, OSError) as e:
                dex_summary = ApkDexSummary(
                    dex_files_count=0,
                    dex_names=[],
                    total_classes_count=0,
                    total_strings_count=0,
                    unique_class_descriptors=[],
                    unique_strings=[],
                    dex_files=[],
                    errors=[str(e)],
                )

        # Parse R8 mapping if provided and symbol or Vault check is enabled
        need_mapping_for_vlt = bool(
            "CHK-VLT-01" in enabled_check_ids
            or (data_protection_config is not None and data_protection_config.enabled)
            or vault_applied
            or transform_expected
            or vault_ledger is not None
        )
        mapping_summary: R8MappingSummary | None = None
        if (
            ("CHK-SYM-01" in enabled_check_ids or need_mapping_for_vlt)
            and mapping_resolved is not None
            and mapping_error is None
        ):
            try:
                mapping_summary = _v("parse_r8_mapping", parse_r8_mapping)(
                    mapping_resolved
                )
            except (MappingParseError, OSError) as e:
                mapping_summary = None
                mapping_error = (
                    f"Failed to parse R8 mapping file '{mapping_resolved.name}': {e}"
                )

        if mapping_error is None and mapping_provenance_errors:
            mapping_error = "; ".join(mapping_provenance_errors)

        sig_required = signing_config is not None and signing_config.enabled

        # Execute checks in canonical order; classify disabled checks cleanly as SKIPPED
        checks: list[ObjectiveCheckResult] = [
            self.check_bld_01(
                build_result, is_real_build, evidence_errors=evidence_errors
            )
            if "CHK-BLD-01" in enabled_check_ids
            else self._build_disabled_check_result(
                "CHK-BLD-01",
                "Actual Build Completion",
                "build",
                "build_execution",
                verification_enabled,
                True,
            ),
            (
                self.check_aab_01(resolved_apk, dex_summary)
                if artifact_kind == "aab"
                else self.check_apk_01(resolved_apk, dex_summary)
            )
            if "CHK-APK-01" in enabled_check_ids
            else self._build_disabled_check_result(
                "CHK-AAB-01" if artifact_kind == "aab" else "CHK-APK-01",
                "App Bundle Structure and DEX Validity"
                if artifact_kind == "aab"
                else "APK Structure and DEX Validity",
                "structure",
                "apk_structure",
                verification_enabled,
                True,
            ),
            self.check_sym_01(
                dex_summary,
                mapping_summary,
                expected_fixture_classes,
                expected_entry_points,
                mapping_error=mapping_error,
            )
            if "CHK-SYM-01" in enabled_check_ids
            else self._build_disabled_check_result(
                "CHK-SYM-01",
                "Dual-Evidence Symbol Verification",
                "symbols",
                "symbol_renaming_ratio",
                verification_enabled,
                True,
            ),
            self.check_sig_01(resolved_apk, signing_config)
            if "CHK-SIG-01" in enabled_check_ids
            else self._build_disabled_check_result(
                "CHK-SIG-01",
                "Cryptographic Signature Verification",
                "signature",
                "signature_integrity",
                verification_enabled,
                sig_required,
            ),
            self.check_aln_01(resolved_apk)
            if "CHK-ALN-01" in enabled_check_ids
            else self._build_disabled_check_result(
                "CHK-ALN-01",
                "APK Alignment Verification",
                "alignment",
                "package_alignment",
                verification_enabled,
                True,
            ),
            self.check_str_01(dex_summary)
            if "CHK-STR-01" in enabled_check_ids
            else self._build_disabled_check_result(
                "CHK-STR-01",
                "String Constant Pool Scan",
                "strings",
                "string_pool_inspection",
                verification_enabled,
                False,
            ),
            self.check_cmp_01(dex_summary)
            if "CHK-CMP-01" in enabled_check_ids
            else self._build_disabled_check_result(
                "CHK-CMP-01",
                "Structural Decompilation Complexity Summary",
                "complexity",
                "structural_decompilation_info",
                verification_enabled,
                False,
            ),
        ]

        if (
            "CHK-VLT-01" in enabled_check_ids
            or (data_protection_config is not None and data_protection_config.enabled)
            or vault_applied
            or transform_expected
            or vault_ledger is not None
        ):
            vlt_excluded_structural: set[str] = set()
            if jni_discovery is not None and (
                (
                    native_protection_config is not None
                    and getattr(native_protection_config, "enabled", False)
                )
                or (
                    runtime_defense_config is not None
                    and getattr(runtime_defense_config, "enabled", False)
                )
            ):
                vlt_excluded_structural = {
                    str(lc.library_name)
                    for lc in getattr(jni_discovery, "load_library_calls", ())
                    if not getattr(lc, "is_dynamic_argument", True)
                    and getattr(lc, "library_name", None)
                }
            checks.append(
                self.check_vlt_01(
                    resolved_apk if resolved_apk.is_file() else None,
                    data_protection_config=data_protection_config,
                    protection_analysis=protection_analysis,
                    vault_applied=vault_applied,
                    protected_target_literals=protected_target_literals,
                    vault_ledger=vault_ledger,
                    mapping_summary=mapping_summary,
                    transform_expected=transform_expected,
                    concat_fragments=concat_fragments,
                    excluded_structural_targets=vlt_excluded_structural or None,
                    protected_target_hashes=protected_target_hashes,
                )
                if verification_enabled
                else self._build_disabled_check_result(
                    "CHK-VLT-01",
                    "System B Vault & Target Policy Verification",
                    "data_protection",
                    "vault_verification",
                    verification_enabled,
                    bool(
                        transform_expected
                        or (
                            data_protection_config is not None
                            and data_protection_config.enabled
                        )
                    ),
                )
            )

        np_enabled = bool(
            native_protection_config is not None and native_protection_config.enabled
        )
        native_required = bool(
            np_enabled and native_protection_config.mode in ("compile", "protect")
        )
        if "CHK-NAT-01" in enabled_check_ids or np_enabled or native_ledger is not None:
            checks.append(
                self.check_nat_01(
                    resolved_apk if resolved_apk.is_file() else None,
                    native_protection_config=native_protection_config,
                    native_discovery=native_discovery,
                    native_ledger=native_ledger,
                    native_symbols_out=native_symbols_out,
                )
                if verification_enabled
                else self._build_disabled_check_result(
                    "CHK-NAT-01",
                    "System C3 Native Symbol & JNI Verification",
                    "native_protection",
                    "native_verification",
                    verification_enabled,
                    native_required,
                )
            )

        jni_required = bool(
            native_required
            and getattr(native_protection_config, "verify_jni_bindings", True)
        )
        expected_abis_tuple = tuple(
            getattr(native_ledger, "abis_expected", ())
            or getattr(native_protection_config, "abis", ())
            or ()
        )
        if "CHK-JNI-01" in enabled_check_ids or np_enabled or jni_discovery is not None:
            checks.append(
                self.check_jni_01(
                    resolved_apk if resolved_apk.is_file() else None,
                    native_protection_config=native_protection_config,
                    jni_discovery=jni_discovery,
                    mapping_file=mapping_resolved,
                    expected_abis=expected_abis_tuple,
                )
                if verification_enabled
                else self._build_disabled_check_result(
                    "CHK-JNI-01",
                    "System C4 JNI Binding & R8 Compatibility",
                    "jni_protection",
                    "jni_verification",
                    verification_enabled,
                    jni_required,
                )
            )

        native_16k_required = bool(
            native_required
            and getattr(native_protection_config, "enforce_16k_alignment", False)
            and getattr(native_protection_config, "verify_16k_compliance", True)
        )
        if "CHK-NAT-16K" in enabled_check_ids or native_16k_required:
            checks.append(
                self.check_nat_16k(
                    resolved_apk if resolved_apk.is_file() else None,
                    native_protection_config=native_protection_config,
                    expected_abis=expected_abis_tuple,
                    runtime_16k_verified=runtime_16k_verified,
                )
                if verification_enabled
                else self._build_disabled_check_result(
                    "CHK-NAT-16K",
                    "System C5 16 KB Page-Size Compliance",
                    "native_protection",
                    "native_16k_compliance",
                    verification_enabled,
                    native_16k_required,
                )
            )

        native_integrity_required = bool(
            native_required
            and getattr(native_protection_config, "enable_native_integrity", True)
        )
        if (
            "CHK-NAT-INT" in enabled_check_ids
            or native_integrity_required
            or native_integrity_manifest is not None
        ):
            checks.append(
                self.check_nat_int(
                    resolved_apk if resolved_apk.is_file() else None,
                    native_protection_config=native_protection_config,
                    manifest=native_integrity_manifest,
                    dex_summary=dex_summary,
                    native_discovery=native_discovery,
                    expected_abis=expected_abis_tuple,
                )
                if verification_enabled
                else self._build_disabled_check_result(
                    "CHK-NAT-INT",
                    "System C6 Native Runtime Integrity Foundation",
                    "native_protection",
                    "native_integrity",
                    verification_enabled,
                    native_integrity_required,
                )
            )

        rd_enabled = bool(
            runtime_defense_config is not None and runtime_defense_config.enabled
        )
        rd_required = bool(
            rd_enabled
            and getattr(runtime_defense_config, "mode", "monitor") == "enforce"
        )
        if (
            "CHK-RTD-01" in enabled_check_ids
            or rd_enabled
            or runtime_defense_manifest is not None
        ):
            checks.append(
                self.check_rtd_01(
                    resolved_apk if resolved_apk.is_file() else None,
                    runtime_defense_config=runtime_defense_config,
                    manifest=runtime_defense_manifest,
                    hmac_key=runtime_defense_hmac_key,
                    dex_summary=dex_summary,
                    expected_abis=expected_abis_tuple,
                    runtime_executed=runtime_defense_executed,
                )
                if verification_enabled
                else self._build_disabled_check_result(
                    "CHK-RTD-01",
                    "System D Runtime Defense & Integrity Monitoring",
                    "runtime_defense",
                    "runtime_defense",
                    verification_enabled,
                    rd_required,
                )
            )

        lic_enabled = bool(licensing_config is not None and licensing_config.enabled)
        lic_required = bool(
            lic_enabled and getattr(licensing_config, "mode", "enforce") == "enforce"
        )
        if (
            "CHK-LIC-01" in enabled_check_ids
            or "CHK-AUTH-01" in enabled_check_ids
            or lic_enabled
        ):
            expected_cert_for_auth: str | None = None
            if (
                signing_config is not None
                and signing_config.enabled
                and signing_config.keystore_path is not None
            ):
                try:
                    from appshield.signing import (
                        SigningError,
                        extract_keystore_cert_sha256,
                    )

                    expected_cert_for_auth = extract_keystore_cert_sha256(
                        signing_config
                    )
                except (SigningError, OSError):
                    expected_cert_for_auth = None
            if verification_enabled:
                lic_chk, auth_chk = self.check_lic_auth_01(
                    resolved_apk if resolved_apk.is_file() else None,
                    licensing_config=licensing_config,
                    dex_summary=dex_summary,
                    expected_package_name=expected_package_name,
                    expected_cert_sha256=expected_cert_for_auth,
                    runtime_executed=licensing_runtime_executed,
                )
                checks.extend([lic_chk, auth_chk])
            else:
                checks.append(
                    self._build_disabled_check_result(
                        "CHK-LIC-01",
                        "System E Asymmetric License Verification",
                        "licensing",
                        "licensing",
                        verification_enabled,
                        lic_required,
                    )
                )
                checks.append(
                    self._build_disabled_check_result(
                        "CHK-AUTH-01",
                        "System E Anti-Repackaging & Identity Binding",
                        "authenticity",
                        "authenticity",
                        verification_enabled,
                        lic_required,
                    )
                )

        ks_enabled = bool(
            android_keystore_config is not None and android_keystore_config.enabled
        )
        if "CHK-KS-01" in enabled_check_ids or ks_enabled:
            checks.append(
                self.check_ks_01(
                    resolved_apk if resolved_apk.is_file() else None,
                    keystore_config=android_keystore_config,
                    dex_summary=dex_summary,
                    observed_security_level=keystore_observed_level,
                    runtime_executed=keystore_runtime_executed,
                )
                if verification_enabled
                else self._build_disabled_check_result(
                    "CHK-KS-01",
                    "Opt-In Android Keystore Integration",
                    "android_keystore",
                    "android_keystore",
                    verification_enabled,
                    ks_enabled,
                )
            )

        summary_counts: dict[str, int] = {
            "total_checks": len(checks),
            "passed": sum(1 for c in checks if c.status == "PASS"),
            "failed": sum(1 for c in checks if c.status == "FAIL"),
            "skipped": sum(1 for c in checks if c.status == "SKIPPED"),
            "info": sum(1 for c in checks if c.status == "INFO"),
            "inconclusive": sum(1 for c in checks if c.status == "INCONCLUSIVE"),
        }

        # Determine if verified protected:
        # Requires:
        # 1. Verification enabled (disabled verification NEVER claims verified protected)
        # 2. Real toolchain build (is_real_build is True)
        # 3. No check failures across all checks (summary_counts['failed'] == 0)
        # 4. No inconclusive checks (summary_counts['inconclusive'] == 0)
        # 5. All mandatory security checks actually executed and PASSED
        #    (CHK-BLD-01, CHK-APK-01, CHK-SYM-01, CHK-ALN-01, plus CHK-SIG-01 when signing enabled)
        dp_enabled = bool(
            data_protection_config is not None and data_protection_config.enabled
        )
        vault_required = bool(dp_enabled or transform_expected or vault_applied)
        mandatory_ids = set(MANDATORY_ACCEPTANCE_CHECK_IDS)
        if (
            build_result is None
            and evidence_provenance == "AUTHENTICATED"
            and is_real_build
        ):
            mandatory_ids.discard("CHK-BLD-01")
        if artifact_kind == "aab":
            mandatory_ids.discard("CHK-APK-01")
            mandatory_ids.discard("CHK-ALN-01")
            mandatory_ids.add("CHK-AAB-01")
        if sig_required:
            mandatory_ids.add("CHK-SIG-01")
        if vault_required:
            mandatory_ids.add("CHK-VLT-01")
        if native_required:
            mandatory_ids.add("CHK-NAT-01")
        if jni_required:
            mandatory_ids.add("CHK-JNI-01")
        if native_integrity_required:
            mandatory_ids.add("CHK-NAT-INT")
        if native_16k_required:
            mandatory_ids.add("CHK-NAT-16K")
        if rd_required:
            mandatory_ids.add("CHK-RTD-01")
        if lic_required:
            mandatory_ids.add("CHK-LIC-01")
            mandatory_ids.add("CHK-AUTH-01")
        if ks_enabled:
            mandatory_ids.add("CHK-KS-01")

        mandatory_all_pass = all(
            any(
                c.check_id == req_id
                and c.status == "PASS"
                and (
                    req_id
                    not in ("CHK-VLT-01", "CHK-NAT-01", "CHK-JNI-01", "CHK-NAT-INT")
                    or c.outcome == "VERIFIED"
                )
                for c in checks
            )
            for req_id in mandatory_ids
        )

        no_failures = summary_counts["failed"] == 0
        no_inconclusive = summary_counts["inconclusive"] == 0

        evidence_authenticated = evidence_provenance in ("IN_MEMORY", "AUTHENTICATED")
        is_verified_protected = bool(
            verification_enabled
            and is_real_build
            and evidence_authenticated
            and no_failures
            and no_inconclusive
            and mandatory_all_pass
        )

        # Signature type label
        if signing_config is None or not signing_config.enabled:
            sig_type = "unsigned"
        elif signing_config.is_production:
            sig_type = "production_signed"
        else:
            sig_type = "test_signed"

        now_iso = datetime.now(timezone.utc).isoformat()

        effective_build_id = build_id
        if effective_build_id is None and build_result is not None:
            effective_build_id = build_result.metadata.get("build_id")

        artifact_dict: dict[str, Any] = {
            "name": resolved_apk.name if resolved_apk.is_file() else str(apk_path),
            "path": str(resolved_apk),
            "artifact_kind": artifact_kind,
            "sha256": apk_sha256,
            "size_bytes": apk_size,
            "is_real_build": is_real_build,
            "evidence_provenance": evidence_provenance,
            "signature_type": sig_type,
            "signing_required": sig_required,
            "verification_enabled": verification_enabled,
            "data_protection_enabled": dp_enabled,
            "vault_required": vault_required,
            "native_protection_enabled": np_enabled,
            "native_required": native_required,
            "jni_required": jni_required,
            "native_16k_required": native_16k_required,
            "native_integrity_required": native_integrity_required,
            "runtime_defense_enabled": rd_enabled,
            "runtime_defense_required": rd_required,
            "licensing_enabled": lic_enabled,
            "licensing_required": lic_required,
            "mapping_sha256": mapping_sha256,
        }
        if effective_build_id:
            artifact_dict["build_id"] = effective_build_id

        return VerificationReport(
            audit_version="1.0",
            project_name=self.project_name,
            generated_at=now_iso,
            artifact=artifact_dict,
            summary=summary_counts,
            objective_checks=checks,
            is_verified_protected=is_verified_protected,
            disclaimer=STANDARD_DISCLAIMER,
        )
