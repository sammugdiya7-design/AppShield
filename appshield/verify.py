"""
AppShield Empirical Verification Engine.
Executes objective empirical checks (symbols, strings, structure, signatures, alignment)
against Android APK binaries and R8 mapping files.
Generates deterministic, auditable audit reports without composite resistance scores.
"""

from __future__ import annotations

import hashlib
import json
import re
import zipfile
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from appshield.aab import (
    AabError,
    inspect_aab,
    inspect_aab_dex,
    inspect_aab_dex_raw_strings,
    inspect_aab_dex_vault_evidence,
)
from appshield.artifacts import ArtifactTypeError, detect_artifact_kind
from appshield.config import (
    CANONICAL_VERIFICATION_CHECKS,
    CHECK_KEY_TO_ID,
    MANDATORY_ACCEPTANCE_CHECK_IDS,
    DataProtectionConfig,
    OverwriteError,
    SigningConfig,
    VerificationConfig,
    validate_data_protection_invariants,
    validate_verification_checks,
)
from appshield.data_protection import (
    DataProtectionAnalysisReport,
    redact_diagnostic_text,
)
from appshield.dex import (
    ApkDexSummary,
    DexError,
    class_to_descriptor,
    encode_mutf8,
    inspect_apk_dex,
    inspect_apk_dex_raw_strings,
    inspect_apk_dex_vault_evidence,
)
from appshield.gradle import GradleBuildResult
from appshield.mapping import MappingParseError, R8MappingSummary, parse_r8_mapping
from appshield.signing import (
    find_apksigner,
    find_jarsigner,
    find_zipalign,
    verify_aab_signature,
    verify_apk_signature,
    verify_zipalign,
)
from appshield.vault_engine import VaultTransformLedger

OutcomeType = Literal["VERIFIED", "HEURISTIC", "INFORMATIONAL", "FAILED", "UNSUPPORTED"]
StatusType = Literal["PASS", "FAIL", "SKIPPED", "INFO", "INCONCLUSIVE"]

STANDARD_DISCLAIMER = (
    "All measurements represent empirical evidence from automated static checks. "
    "A high renaming ratio or clean string scan increases reverse-engineering work factors, "
    "but does NOT prove the binary is impossible to reverse engineer. "
    "Reverse engineering of client-side code running on user-controlled devices remains possible."
)

DEFAULT_SENSITIVE_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AWS Access Key ID"),
    (
        re.compile(r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----"),
        "PEM Private Key Header",
    ),
    (re.compile(r"\bghp_[a-zA-Z0-9]{36}\b"), "GitHub Personal Access Token"),
    (
        re.compile(
            r"\beyJ[a-zA-Z0-9_-]{10,}\.eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}\b"
        ),
        "JSON Web Token (JWT)",
    ),
]

FIXTURE_TEST_STRINGS = [
    "APP_SHIELD_TEST_STRING_LITERAL_XYZ",
    "DISPOSABLE_TEST_PAYMENT_SECRET_TOKEN",
    "NON_SENSITIVE_VALIDATION_SCHEME_V1",
]


@dataclass(frozen=True)
class ObjectiveCheckResult:
    """Detailed result of a single empirical verification check."""

    check_id: str
    name: str
    category: str
    outcome: OutcomeType
    status: StatusType
    what_it_proves: str
    what_it_does_not_prove: str
    observed_metric: str
    details: dict[str, Any] = field(default_factory=dict)
    recommendation: str | None = None


@dataclass(frozen=True)
class VerificationPolicyResult:
    """Consistent CLI exit and release status outcome for protect and verify."""

    command_exit_code: int
    status_label: Literal["PROTECTED", "STATIC_PASSED", "UNVERIFIED", "REJECTED"]
    mandatory_checks_ok: bool
    missing_or_failed_mandatory: list[str]
    non_mandatory_failures: list[str]
    message: str


@dataclass(frozen=True)
class VerificationReport:
    """Structured, reproducible verification audit report."""

    audit_version: str
    project_name: str
    generated_at: str
    artifact: dict[str, Any]
    summary: dict[str, int]
    objective_checks: list[ObjectiveCheckResult]
    is_verified_protected: bool
    disclaimer: str

    @property
    def build_succeeded(self) -> bool:
        """Whether an actual toolchain build executed and passed CHK-BLD-01."""
        is_real = bool(self.artifact.get("is_real_build", True))
        return is_real and any(
            c.check_id == "CHK-BLD-01" and c.status == "PASS"
            for c in self.objective_checks
        )

    @property
    def is_symbol_verified(self) -> bool:
        """Whether dual-evidence R8 symbol renaming passed CHK-SYM-01."""
        return any(
            c.check_id == "CHK-SYM-01"
            and c.status == "PASS"
            and c.outcome == "VERIFIED"
            for c in self.objective_checks
        )

    @property
    def is_vault_protected(self) -> bool:
        """
        Whether System B string Vault protection was enabled, applied, verified
        in DEX bytecode (CHK-VLT-01 PASS/VERIFIED), and all acceptance checks passed.
        """
        if not self.is_verified_protected:
            return False
        if not bool(self.artifact.get("data_protection_enabled", False)):
            return False
        return any(
            c.check_id == "CHK-VLT-01"
            and c.status == "PASS"
            and c.outcome == "VERIFIED"
            for c in self.objective_checks
        )

    @property
    def vault_verification_status(self) -> str:
        """Precise System B Vault verification status separate from baseline R8 checks."""
        dp_enabled = bool(self.artifact.get("data_protection_enabled", False))
        vlt_chk = next(
            (c for c in self.objective_checks if c.check_id == "CHK-VLT-01"), None
        )
        if not dp_enabled and (vlt_chk is None or vlt_chk.status == "SKIPPED"):
            return "DISABLED"
        if self.is_vault_protected:
            return "VERIFIED"
        if vlt_chk is None:
            return "MISSING_EVIDENCE"
        metric_lower = vlt_chk.observed_metric.lower()
        if "coverage" in metric_lower or "partial" in metric_lower:
            return "PARTIAL_COVERAGE"
        if (
            vlt_chk.status == "SKIPPED"
            or vlt_chk.details.get("vault_applied") is False
            or "unavailable" in metric_lower
            or "missing" in metric_lower
            or "disabled" in metric_lower
            or "no target" in metric_lower
            or "zero non-empty" in metric_lower
        ):
            return "MISSING_EVIDENCE"
        if vlt_chk.status == "INCONCLUSIVE":
            return "INCONCLUSIVE"
        if vlt_chk.status == "FAIL":
            return "FAILED"
        return "INCOMPLETE"

    @property
    def is_native_verified(self) -> bool:
        """Whether System C3 native symbol visibility & JNI export verification passed CHK-NAT-01."""
        if not self.is_verified_protected:
            return False
        if not bool(self.artifact.get("native_protection_enabled", False)):
            return False
        return any(
            c.check_id == "CHK-NAT-01"
            and c.status == "PASS"
            and c.outcome == "VERIFIED"
            for c in self.objective_checks
        )

    @property
    def native_verification_status(self) -> str:
        """Precise System C native verification status separate from R8 and System B Vault."""
        np_enabled = bool(self.artifact.get("native_protection_enabled", False))
        nat_chk = next(
            (c for c in self.objective_checks if c.check_id == "CHK-NAT-01"), None
        )
        if not np_enabled and (nat_chk is None or nat_chk.status == "SKIPPED"):
            return "DISABLED"
        if self.is_native_verified:
            return "VERIFIED"
        if nat_chk is None:
            return "MISSING_EVIDENCE"
        metric_lower = nat_chk.observed_metric.lower()
        if "partial" in metric_lower or "coverage" in metric_lower:
            return "PARTIAL_COVERAGE"
        if nat_chk.status == "SKIPPED":
            return (
                "DISCOVERY_ONLY"
                if not self.artifact.get("native_required", False)
                else "MISSING_EVIDENCE"
            )
        if nat_chk.status == "INCONCLUSIVE":
            return "INCONCLUSIVE"
        if nat_chk.status == "FAIL":
            return "FAILED"
        return "INCOMPLETE"

    @property
    def is_jni_verified(self) -> bool:
        """Whether System C4 JNI discovery, R8 compatibility & ABI bindings passed CHK-JNI-01."""
        if not self.is_verified_protected:
            return False
        if not bool(self.artifact.get("native_protection_enabled", False)):
            return False
        return any(
            c.check_id == "CHK-JNI-01"
            and c.status == "PASS"
            and c.outcome == "VERIFIED"
            for c in self.objective_checks
        )

    @property
    def jni_verification_status(self) -> str:
        """Precise System C4 JNI verification status separate from CHK-NAT-01."""
        np_enabled = bool(self.artifact.get("native_protection_enabled", False))
        jni_chk = next(
            (c for c in self.objective_checks if c.check_id == "CHK-JNI-01"), None
        )
        if not np_enabled and (jni_chk is None or jni_chk.status == "SKIPPED"):
            return "DISABLED"
        if self.is_jni_verified:
            return "VERIFIED"
        if jni_chk is None:
            return "MISSING_EVIDENCE"
        metric_lower = jni_chk.observed_metric.lower()
        if "partial" in metric_lower or "incomplete" in metric_lower:
            return "PARTIAL_COVERAGE"
        if jni_chk.status == "SKIPPED":
            return (
                "DISCOVERY_ONLY"
                if not self.artifact.get("jni_required", False)
                else "MISSING_EVIDENCE"
            )
        if jni_chk.status == "INCONCLUSIVE":
            return "INCONCLUSIVE"
        if jni_chk.status == "FAIL":
            return "FAILED"
        return "INCOMPLETE"

    @property
    def page_size_16k_status(self) -> str:
        """System C5 16 KB page-size compliance status separate from 4 KB zipalign."""
        np_enabled = bool(self.artifact.get("native_protection_enabled", False))
        chk = next(
            (c for c in self.objective_checks if c.check_id == "CHK-NAT-16K"), None
        )
        if not np_enabled and (chk is None or chk.status == "SKIPPED"):
            return "DISABLED"
        if chk is None:
            return "NOT_RUN"
        if chk.status == "SKIPPED":
            return "SKIPPED"
        return str(chk.details.get("compliance_status", chk.status))

    @property
    def is_native_integrity_verified(self) -> bool:
        """Whether System C6 native integrity manifest & APK verification passed CHK-NAT-INT."""
        if not self.is_verified_protected:
            return False
        if not bool(self.artifact.get("native_protection_enabled", False)):
            return False
        return any(
            c.check_id == "CHK-NAT-INT"
            and c.status == "PASS"
            and c.outcome == "VERIFIED"
            for c in self.objective_checks
        )

    @property
    def native_integrity_status(self) -> str:
        """System C6 native runtime integrity status separate from C3/C4/C5."""
        np_enabled = bool(self.artifact.get("native_protection_enabled", False))
        chk = next(
            (c for c in self.objective_checks if c.check_id == "CHK-NAT-INT"), None
        )
        if not np_enabled and (chk is None or chk.status == "SKIPPED"):
            return "DISABLED"
        if self.is_native_integrity_verified:
            return "VERIFIED"
        if chk is None:
            return "MISSING_EVIDENCE"
        if chk.status == "SKIPPED":
            return (
                "DISCOVERY_ONLY"
                if not self.artifact.get("native_integrity_required", False)
                else "MISSING_EVIDENCE"
            )
        if chk.status == "INCONCLUSIVE":
            return "INCONCLUSIVE"
        if chk.status == "FAIL":
            return "FAILED"
        return "INCOMPLETE"

    @property
    def is_runtime_defense_verified(self) -> bool:
        """Whether System D runtime defense artifact & trust-anchor check CHK-RTD-01 passed."""
        if not self.is_verified_protected:
            return False
        if not bool(self.artifact.get("runtime_defense_enabled", False)):
            return False
        return any(
            c.check_id == "CHK-RTD-01" and c.status == "PASS"
            for c in self.objective_checks
        )

    @property
    def runtime_defense_status(self) -> str:
        """System D runtime defense status separate from Systems A, B, and C."""
        rd_enabled = bool(self.artifact.get("runtime_defense_enabled", False))
        chk = next(
            (c for c in self.objective_checks if c.check_id == "CHK-RTD-01"), None
        )
        if not rd_enabled and (chk is None or chk.status == "SKIPPED"):
            return "DISABLED"
        if chk is None:
            return "MISSING_EVIDENCE"
        if chk.status == "PASS":
            return str(
                chk.details.get("rtd_status", "ARTIFACT_VERIFIED_RUNTIME_NOT_EXECUTED")
            )
        if chk.status == "INCONCLUSIVE":
            return "INCONCLUSIVE"
        if chk.status == "FAIL":
            return "FAILED"
        return "SKIPPED"

    @property
    def is_licensing_verified(self) -> bool:
        """Whether System E asymmetric licensing artifact check CHK-LIC-01 passed."""
        if not self.is_verified_protected:
            return False
        if not bool(self.artifact.get("licensing_enabled", False)):
            return False
        return any(
            c.check_id == "CHK-LIC-01" and c.status == "PASS"
            for c in self.objective_checks
        )

    @property
    def is_authenticity_verified(self) -> bool:
        """Whether System E anti-repackaging & identity binding check CHK-AUTH-01 passed."""
        if not self.is_verified_protected:
            return False
        if not bool(self.artifact.get("licensing_enabled", False)):
            return False
        return any(
            c.check_id == "CHK-AUTH-01" and c.status == "PASS"
            for c in self.objective_checks
        )

    @property
    def licensing_status(self) -> str:
        """System E licensing & authenticity status separate from Systems A–D."""
        lic_enabled = bool(self.artifact.get("licensing_enabled", False))
        chk = next(
            (c for c in self.objective_checks if c.check_id == "CHK-LIC-01"), None
        )
        if not lic_enabled and (chk is None or chk.status == "SKIPPED"):
            return "DISABLED"
        if chk is None:
            return "MISSING_EVIDENCE"
        if chk.status == "PASS":
            return (
                "ARTIFACT_AND_RUNTIME_VERIFIED"
                if bool(chk.details.get("runtime_executed", False))
                else "ARTIFACT_VERIFIED_RUNTIME_NOT_EXECUTED"
            )
        if chk.status == "INCONCLUSIVE":
            return "INCONCLUSIVE"
        if chk.status == "FAIL":
            return "FAILED"
        return "SKIPPED"

    @property
    def protection_tier(self) -> str:
        """Explicit protection tier distinguishing R8 baseline vs full Vault + R8."""
        if self.is_verified_protected and self.is_vault_protected:
            return "R8_AND_VAULT_PROTECTED"
        if self.is_verified_protected:
            return "R8_SYMBOL_ONLY"
        return "UNVERIFIED"

    @property
    def verification_status(self) -> str:
        """Distinguish verified protection, static-only inspection, unverified warnings, and rejected/incomplete operations."""
        if self.is_verified_protected:
            if self.is_vault_protected:
                return "VERIFIED PROTECTED (R8 + System B Vault)"
            return "VERIFIED PROTECTED (R8 Symbol Obfuscation Only — Vault Disabled)"
        if not self.artifact.get("is_real_build", True):
            return "INCOMPLETE (Simulated Build)"

        sig_required = bool(
            self.artifact.get(
                "signing_required",
                self.artifact.get("signature_type", "unsigned") != "unsigned",
            )
        )
        ver_enabled = bool(self.artifact.get("verification_enabled", True))
        if not ver_enabled:
            return "REJECTED (Verification Disabled)"

        checks_by_id = {c.check_id: c for c in self.objective_checks}
        static_mandatory = {"CHK-APK-01", "CHK-SYM-01", "CHK-ALN-01"}
        if sig_required:
            static_mandatory.add("CHK-SIG-01")
        if self.artifact.get("data_protection_enabled", False) or self.artifact.get(
            "vault_required", False
        ):
            static_mandatory.add("CHK-VLT-01")
        if self.artifact.get("native_protection_enabled", False) and self.artifact.get(
            "native_required", False
        ):
            static_mandatory.add("CHK-NAT-01")
        if self.artifact.get("native_protection_enabled", False) and self.artifact.get(
            "jni_required", False
        ):
            static_mandatory.add("CHK-JNI-01")
        if self.artifact.get("native_protection_enabled", False) and self.artifact.get(
            "native_integrity_required", False
        ):
            static_mandatory.add("CHK-NAT-INT")
        if self.artifact.get("native_protection_enabled", False) and self.artifact.get(
            "native_16k_required", False
        ):
            static_mandatory.add("CHK-NAT-16K")
        if self.artifact.get("runtime_defense_enabled", False) and self.artifact.get(
            "runtime_defense_required", False
        ):
            static_mandatory.add("CHK-RTD-01")

        if any(c.status == "INCONCLUSIVE" for c in self.objective_checks):
            return "REJECTED (Inconclusive Check Evidence)"
        if any(
            (
                checks_by_id.get(cid) is None
                or checks_by_id[cid].status != "PASS"
                or (cid == "CHK-VLT-01" and checks_by_id[cid].outcome != "VERIFIED")
                or (cid == "CHK-NAT-01" and checks_by_id[cid].outcome != "VERIFIED")
                or (cid == "CHK-JNI-01" and checks_by_id[cid].outcome != "VERIFIED")
                or (cid == "CHK-NAT-INT" and checks_by_id[cid].outcome != "VERIFIED")
            )
            for cid in static_mandatory
        ):
            return "REJECTED (Mandatory Check Failed or Skipped)"
        if any(c.status == "FAIL" for c in self.objective_checks):
            return "UNVERIFIED (Non-Mandatory Check Failed)"
        bld_chk = checks_by_id.get("CHK-BLD-01")
        if bld_chk is not None and bld_chk.status == "SKIPPED":
            return "STATIC CHECKS PASSED (Build Session Not Attached)"
        return "REJECTED (Incomplete Mandatory Evidence)"

    @property
    def is_installation_ready(self) -> bool:
        """
        Determines whether the APK artifact can be installed on an Android device.
        Android Package Manager strictly requires an active signature (v1/v2).
        Unsigned APKs strictly cannot be installed on any device or emulator.
        """
        sig_type = self.artifact.get("signature_type", "unsigned")
        has_valid_sig = sig_type in ("test_signed", "production_signed")
        is_aab = self.artifact.get("artifact_kind") == "aab" or any(
            c.check_id == "CHK-AAB-01" for c in self.objective_checks
        )
        sig_check_passed = any(
            c.check_id == "CHK-SIG-01" and c.status == "PASS"
            for c in self.objective_checks
        )
        pkg_check_id = "CHK-AAB-01" if is_aab else "CHK-APK-01"
        apk_check_passed = any(
            c.check_id == pkg_check_id and c.status == "PASS"
            for c in self.objective_checks
        )
        aln_check_passed = is_aab or any(
            c.check_id == "CHK-ALN-01" and c.status == "PASS"
            for c in self.objective_checks
        )
        return bool(
            has_valid_sig and sig_check_passed and apk_check_passed and aln_check_passed
        )

    @property
    def installation_readiness_status(self) -> str:
        """Human-readable installation readiness description."""
        sig_type = self.artifact.get("signature_type", "unsigned")
        if self.is_installation_ready:
            if sig_type == "test_signed":
                return "TEST / EMULATOR ONLY (Signed with disposable test key; not suitable for production release)"
            return "READY (Production signed and 4-byte aligned)"
        if sig_type == "unsigned":
            return "NOT READY (Unsigned artifact; Android OS requires an APK signature for installation)"
        return "NOT READY (APK structure, alignment, or signature checks incomplete)"

    def to_dict(self) -> dict[str, Any]:
        return {
            "audit_version": self.audit_version,
            "project_name": self.project_name,
            "generated_at": self.generated_at,
            "artifact": self.artifact,
            "summary": self.summary,
            "build_succeeded": self.build_succeeded,
            "is_symbol_verified": self.is_symbol_verified,
            "is_vault_protected": self.is_vault_protected,
            "vault_verification_status": self.vault_verification_status,
            "is_native_verified": self.is_native_verified,
            "native_verification_status": self.native_verification_status,
            "is_jni_verified": self.is_jni_verified,
            "jni_verification_status": self.jni_verification_status,
            "page_size_16k_status": self.page_size_16k_status,
            "is_native_integrity_verified": self.is_native_integrity_verified,
            "native_integrity_status": self.native_integrity_status,
            "is_runtime_defense_verified": self.is_runtime_defense_verified,
            "runtime_defense_status": self.runtime_defense_status,
            "is_licensing_verified": self.is_licensing_verified,
            "is_authenticity_verified": self.is_authenticity_verified,
            "licensing_status": self.licensing_status,
            "protection_tier": self.protection_tier,
            "is_verified_protected": self.is_verified_protected,
            "verification_status": self.verification_status,
            "is_installation_ready": self.is_installation_ready,
            "installation_readiness_status": self.installation_readiness_status,
            "objective_checks": [asdict(c) for c in self.objective_checks],
            "disclaimer": self.disclaimer,
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent)


STANDARD_LIBRARY_DESCRIPTOR_PREFIXES = (
    "android.",
    "androidx.",
    "java.",
    "javax.",
    "kotlin.",
    "kotlinx.",
    "dalvik.",
    "sun.",
    "com.android.",
    "com.google.",
    "org.jetbrains.",
    "org.intellij.",
)
OBFUSCATED_SHORT_DESCRIPTOR_REGEX = re.compile(
    r"^(?:[a-z]{1,2}\.)*[a-z]{1,2}(?:\$.+)?$"
)


def _descriptor_to_class_name(descriptor: str) -> str:
    if descriptor.startswith("L") and descriptor.endswith(";"):
        return descriptor[1:-1].replace("/", ".")
    return descriptor


def _is_obfuscated_or_app_descriptor(descriptor: str, app_packages: set[str]) -> bool:
    cls_name = _descriptor_to_class_name(descriptor)
    for pkg in app_packages:
        if cls_name == pkg or cls_name.startswith(f"{pkg}."):
            return True
    if cls_name.startswith(STANDARD_LIBRARY_DESCRIPTOR_PREFIXES):
        return False
    if "." not in cls_name:
        return True
    return bool(OBFUSCATED_SHORT_DESCRIPTOR_REGEX.match(cls_name))


def evaluate_verification_policy(
    report: VerificationReport,
    verification_config: VerificationConfig | None = None,
    *,
    require_build_check: bool = False,
) -> VerificationPolicyResult:
    """
    Evaluate consistent protection and exit policy across `protect` and `verify`.

    Security invariant:
      `fail_on_check_failure: false` ONLY suppresses non-zero command exit on
      non-mandatory check failures once all applicable mandatory checks pass.
      It NEVER allows missing/failed mandatory checks to produce exit code 0 or
      an unverified APK to be marked/exported as protected.
    """
    ver_enabled = (
        verification_config.enabled
        if verification_config is not None
        else bool(report.artifact.get("verification_enabled", True))
    )
    fail_on_failure = (
        verification_config.fail_on_check_failure
        if verification_config is not None
        else True
    )
    sig_required = bool(
        report.artifact.get(
            "signing_required",
            report.artifact.get("signature_type", "unsigned") != "unsigned",
        )
    )

    if not ver_enabled:
        return VerificationPolicyResult(
            command_exit_code=1,
            status_label="REJECTED",
            mandatory_checks_ok=False,
            missing_or_failed_mandatory=sorted(MANDATORY_ACCEPTANCE_CHECK_IDS),
            non_mandatory_failures=[],
            message=(
                "Verification is disabled in configuration ('verification.enabled: false'); "
                "mandatory protection checks were skipped and artifact is REJECTED."
            ),
        )

    is_aab = report.artifact.get("artifact_kind") == "aab" or any(
        c.check_id == "CHK-AAB-01" for c in report.objective_checks
    )
    applicable_mandatory = (
        {"CHK-AAB-01", "CHK-SYM-01"}
        if is_aab
        else {"CHK-APK-01", "CHK-SYM-01", "CHK-ALN-01"}
    )
    if require_build_check:
        applicable_mandatory.add("CHK-BLD-01")
    if sig_required:
        applicable_mandatory.add("CHK-SIG-01")
    vault_required = bool(
        report.artifact.get("data_protection_enabled", False)
        or report.artifact.get("vault_required", False)
    )
    if vault_required:
        applicable_mandatory.add("CHK-VLT-01")
    native_required = bool(
        report.artifact.get("native_protection_enabled", False)
        and report.artifact.get("native_required", False)
    )
    if native_required:
        applicable_mandatory.add("CHK-NAT-01")

    checks_by_id = {c.check_id: c for c in report.objective_checks}
    missing_or_failed: list[str] = []
    for cid in sorted(applicable_mandatory):
        chk = checks_by_id.get(cid)
        if chk is None or chk.status != "PASS":
            missing_or_failed.append(f"{cid}:{chk.status if chk else 'MISSING'}")
        elif cid in ("CHK-VLT-01", "CHK-NAT-01") and chk.outcome != "VERIFIED":
            missing_or_failed.append(f"{cid}:{chk.outcome}")

    # If build check ran and failed/was disabled explicitly by config, always treat as mandatory failure
    bld_chk = checks_by_id.get("CHK-BLD-01")
    if (
        not require_build_check
        and bld_chk is not None
        and (
            bld_chk.status in ("FAIL", "INCONCLUSIVE")
            or (
                bld_chk.status == "SKIPPED"
                and bld_chk.details.get("disabled_by_config")
            )
        )
    ):
        entry = f"CHK-BLD-01:{bld_chk.status}"
        if entry not in missing_or_failed:
            missing_or_failed.append(entry)

    # Inconclusive checks or non-real build execution always block mandatory acceptance
    inconclusive_ids = [
        f"{c.check_id}:INCONCLUSIVE"
        for c in report.objective_checks
        if c.status == "INCONCLUSIVE"
    ]
    for inc in inconclusive_ids:
        if inc not in missing_or_failed:
            missing_or_failed.append(inc)

    if require_build_check and not report.artifact.get("is_real_build", False):
        missing_or_failed.append("REAL_BUILD_REQUIRED")

    if missing_or_failed:
        return VerificationPolicyResult(
            command_exit_code=1,
            status_label="REJECTED",
            mandatory_checks_ok=False,
            missing_or_failed_mandatory=missing_or_failed,
            non_mandatory_failures=[],
            message=(
                "Verification REJECTED: mandatory protection checks failed or were skipped "
                f"({', '.join(missing_or_failed)}). 'fail_on_check_failure: false' cannot bypass mandatory checks."
            ),
        )

    non_mandatory_failures = [
        c.check_id
        for c in report.objective_checks
        if c.status == "FAIL" and c.check_id not in applicable_mandatory
    ]
    if non_mandatory_failures:
        exit_code = 1 if fail_on_failure else 0
        suffix = (
            "failing per 'fail_on_check_failure: true'."
            if fail_on_failure
            else "command exited 0 per 'fail_on_check_failure: false', but artifact remains UNVERIFIED and is NOT exported as protected."
        )
        return VerificationPolicyResult(
            command_exit_code=exit_code,
            status_label="UNVERIFIED",
            mandatory_checks_ok=True,
            missing_or_failed_mandatory=[],
            non_mandatory_failures=non_mandatory_failures,
            message=(
                "Verification UNVERIFIED: non-mandatory check(s) failed "
                f"({', '.join(non_mandatory_failures)}); {suffix}"
            ),
        )

    if report.is_verified_protected:
        return VerificationPolicyResult(
            command_exit_code=0,
            status_label="PROTECTED",
            mandatory_checks_ok=True,
            missing_or_failed_mandatory=[],
            non_mandatory_failures=[],
            message="Verified Protected Release: YES (all mandatory checks passed).",
        )

    evidence_prov = str(report.artifact.get("evidence_provenance", "IN_MEMORY"))
    if evidence_prov == "UNVERIFIED_SIDECAR":
        msg = (
            "Advisory static verification checks PASSED using an UNVERIFIED_SIDECAR "
            "evidence bundle (integrity-bound only; pass --evidence-public-key to authenticate)."
        )
    elif evidence_prov == "MISSING":
        msg = (
            "Advisory static verification checks PASSED, but artifact is UNVERIFIED RELEASE "
            "(evidence bundle missing; pass --evidence and --evidence-public-key or run 'appshield protect')."
        )
    else:
        msg = (
            "Static verification checks PASSED, but artifact is UNVERIFIED RELEASE "
            "(no attached Gradle build execution session; use 'appshield protect' for full build-to-APK verification)."
        )

    return VerificationPolicyResult(
        command_exit_code=0,
        status_label="STATIC_PASSED",
        mandatory_checks_ok=True,
        missing_or_failed_mandatory=[],
        non_mandatory_failures=[],
        message=msg,
    )


def _is_aab_artifact(path: Path) -> bool:
    """Safely detect whether `path` is an `.aab` bundle without failing on stub test bytes."""
    if not path.is_file():
        return path.suffix.lower() == ".aab"
    try:
        return detect_artifact_kind(path) == "aab"
    except ArtifactTypeError:
        return path.suffix.lower() == ".aab"


class VerificationEngine:
    """
    Executes the suite of 7 objective empirical verification checks
    against an Android APK artifact, mapping file, and build context.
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

    def check_bld_01(
        self,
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
        self, aab_path: Path, dex_summary: ApkDexSummary | None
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
            summary = inspect_aab(aab_path)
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

        if (
            dex_summary is None
            or dex_summary.errors
            or dex_summary.dex_files_count == 0
        ):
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
        self, apk_path: Path, dex_summary: ApkDexSummary | None
    ) -> ObjectiveCheckResult:
        """
        CHK-APK-01: APK structure and DEX validity.
        Verifies archive packaging and valid Dalvik Executable byte streams.
        """
        proves = "Proves that the APK is a structurally valid Android package archive containing parseable DEX bytecode."
        does_not_prove = "Does not prove the application bytecode is obfuscated, resilient, or bug-free."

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

    def check_sym_01(
        self,
        dex_summary: ApkDexSummary | None,
        mapping: R8MappingSummary | None,
        expected_fixture_classes: list[str] | None = None,
        expected_entry_points: list[str] | None = None,
        mapping_error: str | None = None,
    ) -> ObjectiveCheckResult:
        """
        CHK-SYM-01: Dual-evidence symbol verification.
        Verifies both mapping.txt and compiled DEX class definitions.
        Ensures expected classes were renamed and their mapped descriptors exist in DEX bytecode.
        """
        proves = (
            "Direct evidence that identified class descriptors were renamed: confirms that target class symbols "
            "were renamed in R8 mapping.txt and their mapped obfuscated descriptors exist in compiled DEX class_defs "
            "while original descriptors are absent, and entry points remain retained."
        )
        does_not_prove = (
            "Does NOT prove that reverse engineering is impossible or that the entire application cannot be analyzed. "
            "The broader inference that obfuscation increases reverse-engineering work factors is HEURISTIC. "
            "Verifying that specific class descriptors were renamed provides direct evidence of symbol renaming "
            "for those classes only, not proof of complete application protection or control-flow resistance."
        )

        if mapping_error is not None:
            return ObjectiveCheckResult(
                check_id="CHK-SYM-01",
                name="Dual-Evidence Symbol Verification",
                category="symbols",
                outcome="FAILED",
                status="FAIL",
                what_it_proves=proves,
                what_it_does_not_prove=does_not_prove,
                observed_metric=mapping_error,
                details={
                    "mapping_available": False,
                    "mapping_readable": False,
                    "mapping_error": mapping_error,
                },
                recommendation="Provide a readable, valid R8 mapping.txt generated by the matching release build.",
            )

        if mapping is None:
            return ObjectiveCheckResult(
                check_id="CHK-SYM-01",
                name="Dual-Evidence Symbol Verification",
                category="symbols",
                outcome="UNSUPPORTED",
                status="SKIPPED",
                what_it_proves=proves,
                what_it_does_not_prove=does_not_prove,
                observed_metric="R8 mapping file not provided or unavailable for dual-evidence verification",
                details={"mapping_available": False},
                recommendation="Provide the R8 mapping.txt generated during release compilation.",
            )

        if dex_summary is None or dex_summary.dex_files_count == 0:
            return ObjectiveCheckResult(
                check_id="CHK-SYM-01",
                name="Dual-Evidence Symbol Verification",
                category="symbols",
                outcome="FAILED",
                status="FAIL",
                what_it_proves=proves,
                what_it_does_not_prove=does_not_prove,
                observed_metric="Cannot perform symbol verification: DEX bytecode unavailable",
                details={},
            )

        dex_descriptors = set(dex_summary.unique_class_descriptors)

        # 1. Evaluate aggregate class renaming ratio
        ratio_pct = mapping.class_renaming_ratio * 100.0
        discrepancies: list[str] = []

        if mapping.total_classes == 0:
            discrepancies.append(
                "R8 mapping.txt contains 0 class entries; cannot empirically verify symbol obfuscation."
            )
        elif mapping.renamed_classes_count == 0:
            discrepancies.append(
                f"R8 mapping.txt shows 0 renamed classes across {mapping.total_classes} classes (0.0% renaming ratio); "
                "symbol obfuscation was not applied (check for '-dontobfuscate' or 'minifyEnabled false')."
            )

        # 2. Dual-evidence symbol verification:
        #    When explicit target classes are provided (e.g., fixture validation), verify each one.
        #    Otherwise (general Android project mode), verify renamed classes recorded in mapping.txt
        #    against compiled DEX class_defs so arbitrary applications work without hardcoded names.
        fixture_classes = expected_fixture_classes or []
        entry_points = expected_entry_points or []
        verified_obfuscated_count = 0
        missing_retained_count = 0
        generalized_checked_count = 0
        kept_entries = [
            cls_map for cls_map in mapping.classes.values() if not cls_map.is_renamed
        ]
        verified_kept_count = 0
        missing_kept_count = 0
        unmapped_dex: list[str] = []
        verification_mode = (
            "explicit_targets" if fixture_classes else "generalized_mapping"
        )

        if fixture_classes:
            for full_or_simple_name in fixture_classes:
                target_mapping = None
                for orig_name, cls_map in mapping.classes.items():
                    if orig_name == full_or_simple_name or orig_name.endswith(
                        f".{full_or_simple_name}"
                    ):
                        target_mapping = cls_map
                        break

                if target_mapping is None:
                    discrepancies.append(
                        f"Expected class '{full_or_simple_name}' was not found in R8 mapping.txt."
                    )
                    continue

                orig_desc = class_to_descriptor(target_mapping.original_name)
                obf_desc = class_to_descriptor(target_mapping.obfuscated_name)

                if not target_mapping.is_renamed:
                    discrepancies.append(
                        f"Class '{target_mapping.original_name}' was kept unrenamed in mapping.txt."
                    )
                    continue

                if orig_desc in dex_descriptors:
                    discrepancies.append(
                        f"Original un-obfuscated descriptor '{orig_desc}' still present in DEX class_defs!"
                    )
                    continue

                if obf_desc in dex_descriptors:
                    verified_obfuscated_count += 1
                else:
                    missing_retained_count += 1
                    discrepancies.append(
                        f"Class '{target_mapping.original_name}' is not retained in compiled DEX "
                        f"(neither original nor mapped descriptor '{obf_desc}' found in DEX class_defs)."
                    )
        elif mapping.renamed_classes_count > 0:
            renamed_entries = [
                cls_map for cls_map in mapping.classes.values() if cls_map.is_renamed
            ]
            generalized_checked_count = len(renamed_entries)
            leaked_originals: list[str] = []

            for cls_map in renamed_entries:
                orig_desc = class_to_descriptor(cls_map.original_name)
                obf_desc = class_to_descriptor(cls_map.obfuscated_name)

                if orig_desc in dex_descriptors:
                    leaked_originals.append(orig_desc)
                elif obf_desc in dex_descriptors:
                    verified_obfuscated_count += 1
                else:
                    missing_retained_count += 1

            if leaked_originals:
                preview = ", ".join(leaked_originals[:3])
                discrepancies.append(
                    f"Original un-obfuscated descriptor(s) still present in DEX class_defs: {preview}"
                )

            if verified_obfuscated_count == 0:
                discrepancies.append(
                    "None of the renamed obfuscated descriptors in R8 mapping.txt were found in compiled DEX "
                    "class_defs (mapping does not match APK bytecode or classes were eliminated)."
                )
            elif missing_retained_count > verified_obfuscated_count:
                discrepancies.append(
                    f"Mapping consistency failure: only {verified_obfuscated_count} of {generalized_checked_count} "
                    f"renamed mapping entries matched DEX class_defs ({missing_retained_count} missing); "
                    "mapping appears stale or from a different build."
                )

            # Verify preserved/kept classes corroborate DEX bytecode
            for cls_map in kept_entries:
                kept_desc = class_to_descriptor(cls_map.original_name)
                if kept_desc in dex_descriptors:
                    verified_kept_count += 1
                else:
                    missing_kept_count += 1

            if kept_entries and verified_kept_count == 0:
                discrepancies.append(
                    f"None of the {len(kept_entries)} preserved class(es) in mapping.txt exist in DEX bytecode; "
                    "mapping does not match this APK build."
                )

            # Reverse check: inspect DEX descriptors absent from mapping.txt
            mapped_all_output_descs = {
                class_to_descriptor(c.obfuscated_name) for c in mapping.classes.values()
            }
            app_packages = {ep.rsplit(".", 1)[0] for ep in entry_points if "." in ep}
            unmapped_dex = sorted(
                d for d in dex_descriptors if d not in mapped_all_output_descs
            )
            unmapped_suspicious = [
                d
                for d in unmapped_dex
                if _is_obfuscated_or_app_descriptor(d, app_packages)
            ]
            mapped_dex_count = len(dex_descriptors) - len(unmapped_dex)
            if unmapped_suspicious:
                preview = ", ".join(unmapped_suspicious[:3])
                discrepancies.append(
                    f"APK DEX contains {len(unmapped_suspicious)} obfuscated or application class(es) absent from R8 "
                    f"mapping.txt ({preview}); mapping appears stale or from another build."
                )
            elif len(unmapped_dex) > mapped_dex_count:
                discrepancies.append(
                    f"Majority of APK DEX classes ({len(unmapped_dex)}/{len(dex_descriptors)}) are not present in "
                    "R8 mapping.txt; mapping does not belong to this APK."
                )
            elif unmapped_dex and (
                missing_retained_count > 0 or missing_kept_count > 0
            ):
                discrepancies.append(
                    f"Inconsistent DEX and mapping class sets ({len(unmapped_dex)} unmapped DEX class(es) alongside "
                    f"{missing_retained_count + missing_kept_count} missing mapping entry/entries); "
                    "mapping appears stale or from another build."
                )

        # 3. Check entry points when supplied (from project AndroidManifest.xml or caller)
        for ep in entry_points:
            ep_desc = class_to_descriptor(ep)
            ep_mapping = None
            for orig_name, cls_map in mapping.classes.items():
                if orig_name == ep or orig_name.endswith(f".{ep}"):
                    ep_mapping = cls_map
                    break

            target_desc = (
                class_to_descriptor(ep_mapping.obfuscated_name)
                if ep_mapping
                else ep_desc
            )
            if target_desc not in dex_descriptors:
                discrepancies.append(
                    f"Required application entry point '{ep}' is missing from DEX bytecode!"
                )

        status: StatusType = "PASS"
        outcome: OutcomeType = "VERIFIED"

        if discrepancies:
            status = "FAIL"
            outcome = "FAILED"
            observed = (
                f"{len(discrepancies)} symbol verification discrepancy(ies) detected; "
                f"renaming ratio: {ratio_pct:.1f}%"
            )
        elif fixture_classes:
            observed = (
                f"Direct descriptor renaming verified: {ratio_pct:.1f}% classes renamed "
                f"({mapping.renamed_classes_count}/{mapping.total_classes} in mapping); "
                f"{verified_obfuscated_count} target symbol(s) confirmed renamed and present in DEX "
                "(heuristic inference: symbol renaming raises reverse-engineering work factor)"
            )
        else:
            observed = (
                f"Direct descriptor renaming verified: {ratio_pct:.1f}% classes renamed "
                f"({mapping.renamed_classes_count}/{mapping.total_classes} in mapping); "
                f"{verified_obfuscated_count}/{generalized_checked_count} renamed class descriptor(s) verified in DEX "
                "(heuristic inference: symbol renaming raises reverse-engineering work factor)"
            )

        return ObjectiveCheckResult(
            check_id="CHK-SYM-01",
            name="Dual-Evidence Symbol Verification",
            category="symbols",
            outcome=outcome,
            status=status,
            what_it_proves=proves,
            what_it_does_not_prove=does_not_prove,
            observed_metric=observed,
            details={
                "evidence_classification": "VERIFIED (direct descriptor and mapping match)",
                "security_inference": "HEURISTIC (renaming symbols increases reverse-engineering work factor but does not prevent decompilation or logic analysis)",
                "verification_mode": verification_mode,
                "total_mapping_classes": mapping.total_classes,
                "renamed_mapping_classes": mapping.renamed_classes_count,
                "renaming_ratio": round(mapping.class_renaming_ratio, 4),
                "total_mapping_methods": mapping.total_methods,
                "renamed_mapping_methods": mapping.renamed_methods_count,
                "fixture_classes_checked": len(fixture_classes),
                "fixture_classes_verified": verified_obfuscated_count
                if fixture_classes
                else 0,
                "fixture_classes_missing": missing_retained_count
                if fixture_classes
                else 0,
                "generalized_classes_checked": generalized_checked_count,
                "generalized_classes_verified": verified_obfuscated_count
                if not fixture_classes
                else 0,
                "generalized_classes_missing": missing_retained_count
                if not fixture_classes
                else 0,
                "kept_classes_checked": len(kept_entries) if not fixture_classes else 0,
                "kept_classes_verified": verified_kept_count
                if not fixture_classes
                else 0,
                "unmapped_dex_classes_count": len(unmapped_dex),
                "entry_points_checked": len(entry_points),
                "discrepancies_count": len(discrepancies),
                "has_discrepancies": bool(discrepancies),
            },
            recommendation=(
                "Check ProGuard/R8 rules for '-dontobfuscate' or overly broad '-keep' directives, "
                "and verify that mapping.txt matches the compiled APK."
                if discrepancies
                else None
            ),
        )

    def check_sig_01(
        self, apk_path: Path, signing_config: SigningConfig | None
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
            jarsigner_bin = find_jarsigner()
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
            aab_sig = verify_aab_signature(apk_path, jarsigner_path=jarsigner_bin)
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

        apksigner_bin = find_apksigner()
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

        sig_res = verify_apk_signature(apk_path, apksigner_path=apksigner_bin)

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

    def check_aln_01(self, apk_path: Path) -> ObjectiveCheckResult:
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

        tool = find_zipalign()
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

        is_aligned = verify_zipalign(apk_path, zipalign_path=tool, alignment=4)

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

    def check_str_01(self, dex_summary: ApkDexSummary | None) -> ObjectiveCheckResult:
        """
        CHK-STR-01: DEX string-pool heuristic scanning.
        Scans all string constants across all DEX files for sensitive patterns and fixture tokens.
        Matched values are redacted in reports to prevent secret exposure.
        """
        proves = (
            "Proves that scanned literal string patterns for sensitive tokens and secrets "
            "were not detected in plaintext in the DEX string constant pool."
        )
        does_not_prove = (
            "Cannot guarantee that no secrets exist in the binary. Sensitive data can be dynamically reconstructed, "
            "split across arrays, or missed by pattern filters."
        )

        if dex_summary is None or dex_summary.dex_files_count == 0:
            return ObjectiveCheckResult(
                check_id="CHK-STR-01",
                name="String Constant Pool Scan",
                category="strings",
                outcome="UNSUPPORTED",
                status="SKIPPED",
                what_it_proves=proves,
                what_it_does_not_prove=does_not_prove,
                observed_metric="DEX string pool unavailable for scanning",
                details={},
            )

        total_strings = len(dex_summary.unique_strings)
        flagged_sensitive_categories: list[dict[str, Any]] = []
        informational_fixture_categories: list[dict[str, Any]] = []

        # Scan against regular expression sensitive patterns
        for pattern, label in self.sensitive_patterns:
            matches_count = 0
            for s in dex_summary.unique_strings:
                if pattern.search(s):
                    matches_count += 1
            if matches_count > 0:
                flagged_sensitive_categories.append(
                    {
                        "category": label,
                        "match_count": matches_count,
                        "redacted_preview": "[REDACTED_SECRET_PATTERN]",
                    }
                )

        # Scan against known, explicitly documented fixture test tokens
        fixture_matches_count = 0
        for token in self.fixture_tokens:
            for s in dex_summary.unique_strings:
                if token in s:
                    fixture_matches_count += 1
                    break

        if fixture_matches_count > 0:
            informational_fixture_categories.append(
                {
                    "category": "Fixture Test Tokens",
                    "match_count": fixture_matches_count,
                    "redacted_preview": "[REDACTED_FIXTURE_TOKEN]",
                }
            )

        all_categories = flagged_sensitive_categories + informational_fixture_categories

        if not all_categories:
            return ObjectiveCheckResult(
                check_id="CHK-STR-01",
                name="String Constant Pool Scan",
                category="strings",
                outcome="HEURISTIC",
                status="PASS",
                what_it_proves=proves,
                what_it_does_not_prove=does_not_prove,
                observed_metric=f"0 flagged secret patterns detected across {total_strings} string constants",
                details={
                    "total_strings_scanned": total_strings,
                    "flagged_categories_count": 0,
                    "flagged_categories": [],
                    "sensitive_findings": [],
                    "informational_findings": [],
                },
            )

        if flagged_sensitive_categories:
            total_flagged = sum(c["match_count"] for c in flagged_sensitive_categories)
            return ObjectiveCheckResult(
                check_id="CHK-STR-01",
                name="String Constant Pool Scan",
                category="strings",
                outcome="HEURISTIC",
                status="FAIL",
                what_it_proves=proves,
                what_it_does_not_prove=does_not_prove,
                observed_metric=f"{total_flagged} flagged pattern match(es) (sensitive credentials) detected across {total_strings} strings",
                details={
                    "total_strings_scanned": total_strings,
                    "flagged_categories_count": len(all_categories),
                    "flagged_categories": all_categories,
                    "sensitive_findings": flagged_sensitive_categories,
                    "informational_findings": informational_fixture_categories,
                },
                recommendation="Review hardcoded strings; avoid embedding API tokens or credentials in source code.",
            )

        # Only benign fixture markers detected: classify as informational finding
        total_fixture = sum(c["match_count"] for c in informational_fixture_categories)
        return ObjectiveCheckResult(
            check_id="CHK-STR-01",
            name="String Constant Pool Scan",
            category="strings",
            outcome="HEURISTIC",
            status="INFO",
            what_it_proves=proves,
            what_it_does_not_prove=does_not_prove,
            observed_metric=f"{total_fixture} documented fixture test marker(s) detected across {total_strings} strings (informational)",
            details={
                "total_strings_scanned": total_strings,
                "flagged_categories_count": len(informational_fixture_categories),
                "flagged_categories": informational_fixture_categories,
                "sensitive_findings": [],
                "informational_findings": informational_fixture_categories,
            },
            recommendation="Documented fixture test markers retained for verification testing. Not a sensitive credential finding.",
        )

    def check_cmp_01(self, dex_summary: ApkDexSummary | None) -> ObjectiveCheckResult:
        """
        CHK-CMP-01: Informational structural inspection.
        Confirms that bytecode structures comply with Dalvik/ART executable specifications.
        """
        proves = (
            "Provides informational confirmation that DEX bytecode structures comply with static Dalvik/ART header "
            "and table boundary specifications without binary corruption."
        )
        does_not_prove = (
            "Does NOT prove that the application runs, launches, or executes correctly at runtime. "
            "Structural static inspection cannot guarantee runtime functional correctness; runtime verification "
            "requires execution testing on an actual Android device or emulator."
        )

        if dex_summary is None or dex_summary.dex_files_count == 0:
            return ObjectiveCheckResult(
                check_id="CHK-CMP-01",
                name="Informational Structural Inspection",
                category="compatibility",
                outcome="INFORMATIONAL",
                status="INFO",
                what_it_proves=proves,
                what_it_does_not_prove=does_not_prove,
                observed_metric="DEX structures unavailable for structural inspection",
                details={
                    "static_inspection_only": True,
                    "runtime_execution_tested": False,
                },
            )

        dex_versions = [info.header.version for info in dex_summary.dex_files]
        endian_flags = [info.header.is_little_endian for info in dex_summary.dex_files]
        all_little_endian = all(endian_flags)

        observed = (
            f"Informational static inspection: All {dex_summary.dex_files_count} DEX file(s) conform to Dalvik specifications "
            f"(DEX version: {', '.join(set(dex_versions))}, standard little-endian; runtime execution not tested)"
        )

        return ObjectiveCheckResult(
            check_id="CHK-CMP-01",
            name="Informational Structural Inspection",
            category="compatibility",
            outcome="INFORMATIONAL",
            status="INFO",
            what_it_proves=proves,
            what_it_does_not_prove=does_not_prove,
            observed_metric=observed,
            details={
                "static_inspection_only": True,
                "runtime_execution_tested": False,
                "dex_files_count": dex_summary.dex_files_count,
                "dex_versions": list(set(dex_versions)),
                "all_little_endian": all_little_endian,
                "total_classes": dex_summary.total_classes_count,
            },
        )

    def check_vlt_01(
        self,
        apk_path: Path | None,
        data_protection_config: DataProtectionConfig | None = None,
        protection_analysis: DataProtectionAnalysisReport | None = None,
        *,
        vault_applied: bool = False,
        protected_target_literals: list[str] | None = None,
        vault_ledger: VaultTransformLedger | None = None,
        mapping_summary: R8MappingSummary | None = None,
        transform_expected: bool = False,
        concat_fragments: list[str] | None = None,
        excluded_structural_targets: set[str] | frozenset[str] | None = None,
        protected_target_hashes: list[str] | None = None,
    ) -> ObjectiveCheckResult:
        """
        CHK-VLT-01: System B Data Protection Policy, Coverage, Redacted Diagnostics,
        Vault Presence, and Exact MUTF-8 / Dalvik Bytecode Leak Verification.
        """
        effective_vault_applied = bool(
            vault_applied or (vault_ledger is not None and vault_ledger.vault_applied)
        )
        proves = (
            "Verifies System B configuration invariants, multi-module coverage completeness, "
            "diagnostic redaction, presence of the generated Vault runtime class in classes*.dex "
            "(accounting for R8 mapping), and absence of exact MUTF-8 bytes, Dalvik const-string "
            "literals, and >=4-byte substring fragments of protected targets across all DEX pools."
        )
        does_not_prove = (
            "Does NOT prove runtime decryption on a live ART/Android device or prevent dynamic "
            "memory hooking or runtime plaintext extraction on rooted/debugged devices."
            if (effective_vault_applied or transform_expected)
            else "When 'vault_applied=False' (Phase B1 foundation), does NOT prove that string "
            "literals were encrypted or removed from DEX; runtime Vault decryption is not "
            "implemented in B1."
        )

        # 1. Configuration validation gate (unified invariant validation)
        if data_protection_config is not None:
            cfg_errors = validate_data_protection_invariants(data_protection_config)
            if cfg_errors:
                return ObjectiveCheckResult(
                    check_id="CHK-VLT-01",
                    name="System B Vault & Target Policy Verification",
                    category="data_protection",
                    outcome="FAILED",
                    status="FAIL",
                    what_it_proves=proves,
                    what_it_does_not_prove=does_not_prove,
                    observed_metric="Invalid data_protection configuration: "
                    + "; ".join(cfg_errors),
                    details={
                        "config_errors": cfg_errors,
                        "vault_applied": effective_vault_applied,
                    },
                    recommendation="Correct the 'data_protection' configuration settings before proceeding.",
                )

            if (
                not data_protection_config.enabled
                and not effective_vault_applied
                and not transform_expected
                and vault_ledger is None
            ):
                return ObjectiveCheckResult(
                    check_id="CHK-VLT-01",
                    name="System B Vault & Target Policy Verification",
                    category="data_protection",
                    outcome="UNSUPPORTED",
                    status="SKIPPED",
                    what_it_proves="System B data protection is disabled by configuration.",
                    what_it_does_not_prove=does_not_prove,
                    observed_metric="System B data protection disabled ('data_protection.enabled: false').",
                    details={
                        "data_protection_enabled": False,
                        "vault_applied": False,
                    },
                    recommendation="Set 'data_protection.enabled: true' to activate System B protection.",
                )

        # Merge protected targets + concat fragments cleanly (deduplicated, order-preserving)
        merged_targets: list[str] = list(
            dict.fromkeys(
                [
                    *(protected_target_literals or []),
                    *(list(vault_ledger.targets_plaintext) if vault_ledger else []),
                ]
            )
        )
        merged_concat_fragments: list[str] = list(
            dict.fromkeys(
                [
                    *(concat_fragments or []),
                    *(
                        list(vault_ledger.concat_fragments_plaintext)
                        if vault_ledger
                        else []
                    ),
                ]
            )
        )
        sensitive_check_literals = list(
            dict.fromkeys(
                [s for s in [*merged_targets, *merged_concat_fragments] if len(s) >= 4]
            )
        )

        # 2. Redacted diagnostic, coverage, and unsupported gates
        analysis_dict: dict[str, Any] = {}
        ledger_summary_dict: dict[str, Any] = (
            vault_ledger.to_redacted_summary() if vault_ledger is not None else {}
        )
        forbidden_unredacted_keys = {
            "targets_plaintext",
            "targets_base64",
            "concat_fragments_plaintext",
            "concat_fragments_base64",
            "reflection_preserved_plaintext",
            "reflection_preserved_base64",
            "literal_value",
        }
        static_diag_words = {
            "Encrypted",
            "Replaced",
            "Desugared",
            "Vault",
            "ConstantValue",
            "string",
            "constant",
            "invocation",
            "field",
            "Preserved",
            "plaintext",
            "target",
            "Verified",
        }
        static_diag_templates = {
            "Failed to parse JVM classfile header/constant pool.",
            "Inspect classfile compiler target.",
            "Remove module from 'data_protection.exclude_modules' to instrument it.",
            "Preserved @kotlin.Metadata annotation attributes untouched.",
            "No action required.",
            "Preserved serialization-annotated constant field.",
            "Keep wire contract field names unchanged.",
            "Encrypted static final field ConstantValue into Vault.",
            "Verified in CHK-VLT-01.",
            "Keep reflective identifier unencrypted.",
            "Replaced LDC string constant with Vault invocation.",
            "Left makeConcatWithConstants intact per concat_mode=exclude.",
            "Enable concat_mode='desugar' to hide static template chunks.",
            "makeConcatWithConstants encountered under concat_mode=fail.",
            "Set concat_mode='desugar' or remove dynamic concatenation.",
            "Desugared makeConcatWithConstants fragment into Vault call.",
            "Unpaired UTF-16 surrogate in target string literal.",
            "Normalize UTF-16 string literal encoding.",
            "Processed by System B Vault AES-GCM bytecode transformer when enabled.",
        }

        summary_msg_pattern = re.compile(
            r"^System B preflight target classification \(source heuristic\): "
            r"\d+ eligible, \d+ safely/policy excluded, \d+ unsupported "
            r"across \d+ module\(s\) \(coverage=(?:complete|partial|none)\)\.$"
        )

        def _lit_leaks_in_text(lit: str, text: str) -> bool:
            if len(lit) >= 8:
                return lit in text
            return bool(
                re.search(
                    rf"(?<![A-Za-z0-9_]){re.escape(lit)}(?![A-Za-z0-9_])",
                    text,
                )
            )

        def _has_forbidden_key(obj: Any) -> bool:
            if isinstance(obj, dict):
                for k, v in obj.items():
                    if str(k) in forbidden_unredacted_keys or _has_forbidden_key(v):
                        return True
            elif isinstance(obj, list):
                return any(_has_forbidden_key(item) for item in obj)
            return False

        def _diag_free_text_leaks(
            diagnostics: Any,
            *,
            extra_texts: list[str] | None = None,
        ) -> bool:
            filtered_lits = [
                lit for lit in sensitive_check_literals if lit not in static_diag_words
            ]
            if not filtered_lits:
                return False
            for txt in extra_texts or []:
                if (
                    not txt
                    or txt in static_diag_templates
                    or summary_msg_pattern.match(txt)
                ):
                    continue
                for lit in filtered_lits:
                    if _lit_leaks_in_text(lit, txt):
                        return True
            if isinstance(diagnostics, list):
                for d in diagnostics:
                    if not isinstance(d, dict):
                        continue
                    structural_tokens = {
                        str(d.get("class_name", "")),
                        str(d.get("symbol_name", "")),
                        str(d.get("module", "")),
                        str(d.get("reason_code", "")),
                    }
                    for field_key in ("reason", "remediation"):
                        val = d.get(field_key)
                        if not isinstance(val, str) or val in static_diag_templates:
                            continue
                        # Strip known static wrapper clauses around interpolated symbol/API names
                        check_val = val
                        if check_val.startswith("Target '") and check_val.endswith(
                            "' satisfies selection policy and bytecode compatibility rules."
                        ):
                            continue
                        if check_val.startswith(
                            "Preserved plaintext target consumed by "
                        ):
                            continue
                        for lit in filtered_lits:
                            if lit in structural_tokens:
                                continue
                            if _lit_leaks_in_text(lit, check_val):
                                return True
            return False

        if ledger_summary_dict and (
            _has_forbidden_key(ledger_summary_dict)
            or _diag_free_text_leaks(ledger_summary_dict.get("diagnostics"))
        ):
            return ObjectiveCheckResult(
                check_id="CHK-VLT-01",
                name="System B Vault & Target Policy Verification",
                category="data_protection",
                outcome="FAILED",
                status="FAIL",
                what_it_proves=proves,
                what_it_does_not_prove=does_not_prove,
                observed_metric="Ledger redaction invariant violated: plaintext target detected in ledger summary.",
                details={"redaction_violation": True},
                recommendation="Ensure redacted summaries never embed plaintext targets.",
            )

        if protection_analysis is not None:
            analysis_dict = protection_analysis.to_redacted_dict()
            extra_analysis_texts = [
                str(analysis_dict.get("summary_message", "")),
                *[
                    str(n)
                    for n in (
                        analysis_dict.get("discovery", {}).get("coverage_notes") or []
                    )
                ],
            ]
            if _has_forbidden_key(analysis_dict) or _diag_free_text_leaks(
                analysis_dict.get("diagnostics"), extra_texts=extra_analysis_texts
            ):
                return ObjectiveCheckResult(
                    check_id="CHK-VLT-01",
                    name="System B Vault & Target Policy Verification",
                    category="data_protection",
                    outcome="FAILED",
                    status="FAIL",
                    what_it_proves=proves,
                    what_it_does_not_prove=does_not_prove,
                    observed_metric="Diagnostic redaction invariant violated: plaintext target detected in diagnostics.",
                    details={"redaction_violation": True},
                    recommendation="Ensure target literals are scrubbed from diagnostics before export.",
                )

            if protection_analysis.discovery.coverage_status == "none":
                return ObjectiveCheckResult(
                    check_id="CHK-VLT-01",
                    name="System B Vault & Target Policy Verification",
                    category="data_protection",
                    outcome="FAILED",
                    status="FAIL",
                    what_it_proves=proves,
                    what_it_does_not_prove=does_not_prove,
                    observed_metric=(
                        "Multi-module instrumentation coverage is 'none': "
                        + redact_diagnostic_text(
                            "; ".join(protection_analysis.discovery.coverage_notes)
                            or "no active Android application module covered.",
                            sensitive_check_literals,
                        )
                    ),
                    details={
                        "vault_applied": effective_vault_applied,
                        "analysis": analysis_dict,
                    },
                    recommendation="Include an Android application module in 'data_protection.include_modules'.",
                )

            if protection_analysis.has_blocking_partial_coverage:
                return ObjectiveCheckResult(
                    check_id="CHK-VLT-01",
                    name="System B Vault & Target Policy Verification",
                    category="data_protection",
                    outcome="FAILED",
                    status="FAIL",
                    what_it_proves=proves,
                    what_it_does_not_prove=does_not_prove,
                    observed_metric=(
                        f"Data protection blocked build: module coverage is "
                        f"'{protection_analysis.discovery.coverage_status}' with "
                        f"'fail_on_partial_coverage: true' "
                        f"(uncovered={protection_analysis.discovery.uncovered_modules})."
                    ),
                    details={
                        "vault_applied": effective_vault_applied,
                        "analysis": analysis_dict,
                    },
                    recommendation="Link/include uncovered modules or set 'fail_on_partial_coverage: false'.",
                )

            if protection_analysis.has_blocking_unsupported:
                return ObjectiveCheckResult(
                    check_id="CHK-VLT-01",
                    name="System B Vault & Target Policy Verification",
                    category="data_protection",
                    outcome="FAILED",
                    status="FAIL",
                    what_it_proves=proves,
                    what_it_does_not_prove=does_not_prove,
                    observed_metric=(
                        f"Data protection preflight blocked build: {protection_analysis.unsupported_targets_count} "
                        "unsupported construct(s) encountered with 'fail_on_unsupported: true'."
                    ),
                    details={
                        "vault_applied": effective_vault_applied,
                        "analysis": analysis_dict,
                    },
                    recommendation="Refactor or explicitly exclude unsupported string patterns, or set 'fail_on_unsupported: false'.",
                )

        if (
            data_protection_config is not None
            and data_protection_config.fail_on_unsupported
            and vault_ledger is not None
            and vault_ledger.unsupported_count > 0
        ):
            return ObjectiveCheckResult(
                check_id="CHK-VLT-01",
                name="System B Vault & Target Policy Verification",
                category="data_protection",
                outcome="FAILED",
                status="FAIL",
                what_it_proves=proves,
                what_it_does_not_prove=does_not_prove,
                observed_metric=(
                    f"Bytecode transformation reported {vault_ledger.unsupported_count} unsupported "
                    "construct(s) with 'fail_on_unsupported: true'."
                ),
                details={
                    "vault_applied": effective_vault_applied,
                    "vault_ledger": ledger_summary_dict,
                    "analysis": analysis_dict,
                },
                recommendation="Resolve or exclude unsupported constructs reported in Vault ledger.",
            )

        # 3. Barrier when Vault was NOT applied
        if not effective_vault_applied:
            if transform_expected:
                return ObjectiveCheckResult(
                    check_id="CHK-VLT-01",
                    name="System B Vault & Target Policy Verification",
                    category="data_protection",
                    outcome="FAILED",
                    status="FAIL",
                    what_it_proves=proves,
                    what_it_does_not_prove=does_not_prove,
                    observed_metric=(
                        "System B Vault transformation was expected for enabled data protection, "
                        "but no Vault transform ledger or applied flag was produced."
                    ),
                    details={
                        "vault_applied": False,
                        "transform_expected": True,
                        "analysis": analysis_dict,
                    },
                    recommendation="Verify Gradle init-script execution and pre-R8 ScopedArtifacts transform logs.",
                )

            if protection_analysis is not None:
                cov = protection_analysis.discovery.coverage_status
                metric = (
                    f"Phase B1 preflight only (string encryption NOT implemented): "
                    f"{protection_analysis.eligible_targets_count} eligible, "
                    f"{protection_analysis.excluded_targets_count} excluded, "
                    f"{protection_analysis.unsupported_targets_count} unsupported "
                    f"(module_coverage={cov}, duplicate_vault_risk={protection_analysis.discovery.duplicate_vault_risk})"
                )
            else:
                metric = "Phase B1 foundation active; runtime Vault encryption not applied in B1."
            return ObjectiveCheckResult(
                check_id="CHK-VLT-01",
                name="System B Vault & Target Policy Verification",
                category="data_protection",
                outcome="UNSUPPORTED",
                status="SKIPPED",
                what_it_proves=(
                    "Phase B1 configuration, deterministic target classification, redacted diagnostics, "
                    "and multi-module coverage checks completed cleanly."
                ),
                what_it_does_not_prove=does_not_prove,
                observed_metric=metric,
                details={
                    "vault_implemented": False,
                    "vault_applied": False,
                    "analysis": analysis_dict,
                },
                recommendation="Enable System B bytecode transformation to apply runtime Vault protection.",
            )

        # 4. Real Vault Verification Path (when vault_applied=True)
        if apk_path is None or not apk_path.is_file():
            return ObjectiveCheckResult(
                check_id="CHK-VLT-01",
                name="System B Vault & Target Policy Verification",
                category="data_protection",
                outcome="UNSUPPORTED",
                status="INCONCLUSIVE",
                what_it_proves=proves,
                what_it_does_not_prove=does_not_prove,
                observed_metric="APK artifact unavailable for exact MUTF-8 DEX string verification.",
                details={
                    "vault_applied": True,
                    "vault_ledger": ledger_summary_dict,
                    "analysis": analysis_dict,
                },
                recommendation="Provide a valid built APK artifact for CHK-VLT-01 verification.",
            )

        if protection_analysis is not None:
            if protection_analysis.discovery.coverage_status != "complete":
                return ObjectiveCheckResult(
                    check_id="CHK-VLT-01",
                    name="System B Vault & Target Policy Verification",
                    category="data_protection",
                    outcome="FAILED",
                    status="FAIL",
                    what_it_proves=proves,
                    what_it_does_not_prove=does_not_prove,
                    observed_metric=(
                        f"Vault completeness check failed: multi-module coverage is "
                        f"'{protection_analysis.discovery.coverage_status}' "
                        f"(uncovered={protection_analysis.discovery.uncovered_modules})."
                    ),
                    details={
                        "vault_applied": True,
                        "vault_ledger": ledger_summary_dict,
                        "analysis": analysis_dict,
                    },
                    recommendation="Ensure full module instrumentation scope across app and library modules.",
                )
            if protection_analysis.discovery.duplicate_vault_risk:
                return ObjectiveCheckResult(
                    check_id="CHK-VLT-01",
                    name="System B Vault & Target Policy Verification",
                    category="data_protection",
                    outcome="FAILED",
                    status="FAIL",
                    what_it_proves=proves,
                    what_it_does_not_prove=does_not_prove,
                    observed_metric="Vault collision check failed: duplicate Vault class generation risk across modules.",
                    details={
                        "vault_applied": True,
                        "vault_ledger": ledger_summary_dict,
                        "analysis": analysis_dict,
                    },
                    recommendation="Use centralized ScopedArtifacts.Scope.ALL on base :app to emit a single Vault.",
                )

        if transform_expected and vault_ledger is None:
            return ObjectiveCheckResult(
                check_id="CHK-VLT-01",
                name="System B Vault & Target Policy Verification",
                category="data_protection",
                outcome="FAILED",
                status="FAIL",
                what_it_proves=proves,
                what_it_does_not_prove=does_not_prove,
                observed_metric="Expected Vault transform ledger was missing despite Vault build expectation.",
                details={
                    "vault_applied": True,
                    "transform_expected": True,
                    "analysis": analysis_dict,
                },
                recommendation="Inspect build logs to ensure System B wrote appshield_vault_targets.json.",
            )

        if vault_ledger is not None:
            violated_excl = sorted(
                set(vault_ledger.excluded_modules)
                & set(vault_ledger.transformed_modules)
            )
            if violated_excl:
                return ObjectiveCheckResult(
                    check_id="CHK-VLT-01",
                    name="System B Vault & Target Policy Verification",
                    category="data_protection",
                    outcome="FAILED",
                    status="FAIL",
                    what_it_proves=proves,
                    what_it_does_not_prove=does_not_prove,
                    observed_metric=(
                        "Module exclusion boundary violated: explicitly excluded module(s) "
                        f"were transformed ({violated_excl})."
                    ),
                    details={
                        "vault_applied": True,
                        "excluded_module_violations": violated_excl,
                        "vault_ledger": ledger_summary_dict,
                        "analysis": analysis_dict,
                    },
                    recommendation="Ensure excluded module classes and packages are isolated from transform scope.",
                )

        # Finding 2.1 remediation: NEVER return PASS/VERIFIED when target evidence is missing/empty!
        non_empty_targets = [t for t in merged_targets if t != ""]
        non_empty_hashes = [
            h.strip().lower()
            for h in (protected_target_hashes or [])
            if isinstance(h, str) and len(h.strip()) == 64
        ]
        if not non_empty_targets and not non_empty_hashes:
            if (
                protection_analysis is not None
                and protection_analysis.eligible_targets_count > 0
            ):
                return ObjectiveCheckResult(
                    check_id="CHK-VLT-01",
                    name="System B Vault & Target Policy Verification",
                    category="data_protection",
                    outcome="FAILED",
                    status="FAIL",
                    what_it_proves=proves,
                    what_it_does_not_prove=does_not_prove,
                    observed_metric=(
                        f"Preflight found {protection_analysis.eligible_targets_count} eligible target(s), "
                        "but 0 protected target literals were reported for Vault verification."
                    ),
                    details={
                        "vault_applied": True,
                        "targets_checked": 0,
                        "vault_ledger": ledger_summary_dict,
                        "analysis": analysis_dict,
                    },
                    recommendation="Investigate module discovery, ownership policy, or bytecode transformer output.",
                )

            if (
                vault_ledger is not None
                and vault_ledger.entries_count == 0
                and vault_ledger.transformed_calls_count == 0
                and not merged_targets
            ):
                return ObjectiveCheckResult(
                    check_id="CHK-VLT-01",
                    name="System B Vault & Target Policy Verification",
                    category="data_protection",
                    outcome="UNSUPPORTED",
                    status="SKIPPED",
                    what_it_proves=(
                        "System B bytecode transformer executed and found 0 eligible strings "
                        "matching the configured selection policy."
                    ),
                    what_it_does_not_prove=does_not_prove,
                    observed_metric=(
                        "Vault transform applied cleanly with 0 matching targets "
                        "(zero-target build; no encrypted entries required)."
                    ),
                    details={
                        "vault_applied": True,
                        "targets_checked": 0,
                        "vault_ledger": ledger_summary_dict,
                        "analysis": analysis_dict,
                    },
                    recommendation="Specify include_packages/explicit_targets if strings were expected to be protected.",
                )

            return ObjectiveCheckResult(
                check_id="CHK-VLT-01",
                name="System B Vault & Target Policy Verification",
                category="data_protection",
                outcome="UNSUPPORTED",
                status="INCONCLUSIVE",
                what_it_proves=proves,
                what_it_does_not_prove=does_not_prove,
                observed_metric=(
                    "Vault was marked applied, but zero non-empty protected target literals "
                    "were available for DEX verification (refusing vacuous PASS)."
                ),
                details={
                    "vault_applied": True,
                    "targets_checked": 0,
                    "vault_ledger": ledger_summary_dict,
                    "analysis": analysis_dict,
                },
                recommendation="Provide the ephemeral Vault transform ledger or non-empty target literals.",
            )

        # Build candidate Vault descriptors (original + R8 obfuscated name if mapped)
        expected_vault_descriptors: set[str] = set()
        if vault_ledger is not None and vault_ledger.vault_class:
            expected_vault_descriptors.add(
                class_to_descriptor(vault_ledger.vault_class)
            )
            if mapping_summary is not None:
                mapped_cls = mapping_summary.classes.get(vault_ledger.vault_class)
                if mapped_cls is not None and mapped_cls.obfuscated_name:
                    expected_vault_descriptors.add(
                        class_to_descriptor(mapped_cls.obfuscated_name)
                    )

        try:
            if _is_aab_artifact(apk_path):
                raw_dex_strings = inspect_aab_dex_raw_strings(apk_path)
                dex_summary = inspect_aab_dex(apk_path)
                dex_evidence = inspect_aab_dex_vault_evidence(
                    apk_path,
                    target_vault_descriptors=expected_vault_descriptors or None,
                )
            else:
                raw_dex_strings = inspect_apk_dex_raw_strings(apk_path)
                dex_summary = inspect_apk_dex(apk_path)
                dex_evidence = inspect_apk_dex_vault_evidence(
                    apk_path,
                    target_vault_descriptors=expected_vault_descriptors or None,
                )
        except (DexError, FileNotFoundError, OSError) as exc:
            safe_err = redact_diagnostic_text(str(exc), sensitive_check_literals)
            return ObjectiveCheckResult(
                check_id="CHK-VLT-01",
                name="System B Vault & Target Policy Verification",
                category="data_protection",
                outcome="UNSUPPORTED",
                status="INCONCLUSIVE",
                what_it_proves=proves,
                what_it_does_not_prove=does_not_prove,
                observed_metric=f"DEX inspection failed during Vault check: {safe_err}",
                details={
                    "vault_applied": True,
                    "vault_ledger": ledger_summary_dict,
                    "analysis": analysis_dict,
                },
            )

        # Verify compiled Vault class + invoke-static/AES-GCM presence when ledger identifies a Vault
        if (
            vault_ledger is not None
            and vault_ledger.entries_count > 0
            and vault_ledger.vault_class
        ):
            if not dex_evidence.vault_dex_files:
                return ObjectiveCheckResult(
                    check_id="CHK-VLT-01",
                    name="System B Vault & Target Policy Verification",
                    category="data_protection",
                    outcome="FAILED",
                    status="FAIL",
                    what_it_proves=proves,
                    what_it_does_not_prove=does_not_prove,
                    observed_metric=(
                        f"Vault presence check FAILED: expected Vault class descriptor not found "
                        f"in any classes*.dex across {dex_summary.dex_files_count} DEX file(s)."
                    ),
                    details={
                        "vault_applied": True,
                        "vault_dex_files": dex_evidence.vault_dex_files,
                        "vault_ledger": ledger_summary_dict,
                        "analysis": analysis_dict,
                    },
                    recommendation="Ensure R8 keeps/compiles the generated Vault class and ScopedArtifacts output JAR.",
                )
            if (
                dex_evidence.vault_invoke_static_count == 0
                and not dex_evidence.has_aes_gcm_cipher_ref
            ):
                return ObjectiveCheckResult(
                    check_id="CHK-VLT-01",
                    name="System B Vault & Target Policy Verification",
                    category="data_protection",
                    outcome="FAILED",
                    status="FAIL",
                    what_it_proves=proves,
                    what_it_does_not_prove=does_not_prove,
                    observed_metric=(
                        "Vault runtime integrity check FAILED: Vault class existed in DEX, but neither "
                        "invoke-static Vault calls nor AES/GCM/NoPadding references were observed."
                    ),
                    details={
                        "vault_applied": True,
                        "vault_dex_files": dex_evidence.vault_dex_files,
                        "vault_invoke_static_count": dex_evidence.vault_invoke_static_count,
                        "has_aes_gcm_cipher_ref": dex_evidence.has_aes_gcm_cipher_ref,
                        "vault_ledger": ledger_summary_dict,
                        "analysis": analysis_dict,
                    },
                    recommendation="Inspect ProGuard/R8 rules and Vault class instrumentation output.",
                )

        descriptor_bytes = {
            encode_mutf8(desc) for desc in dex_summary.unique_class_descriptors
        }
        non_descriptor_raw = (
            dex_evidence.non_structural_raw_bytes
            if dex_evidence.non_structural_raw_bytes
            else [raw for raw in raw_dex_strings if raw not in descriptor_bytes]
        )
        const_string_set = set(dex_evidence.const_string_raw_bytes)

        leaks: list[dict[str, Any]] = []
        for idx, target in enumerate(non_empty_targets):
            if excluded_structural_targets and target in excluded_structural_targets:
                continue
            target_mutf8 = encode_mutf8(target)
            target_fp = hashlib.sha256(
                f"{idx}:{target}".encode("utf-8", errors="surrogatepass")
            ).hexdigest()[:12]
            exact_hit = len(target_mutf8) >= 2 and any(
                raw == target_mutf8 for raw in non_descriptor_raw
            )
            bytecode_hit = target_mutf8 in const_string_set
            fragment_hit = len(target_mutf8) >= 4 and any(
                target_mutf8 in raw for raw in non_descriptor_raw
            )
            if exact_hit or bytecode_hit or fragment_hit:
                match_type = (
                    "exact"
                    if exact_hit
                    else "const_string_bytecode"
                    if bytecode_hit
                    else "substring_fragment"
                )
                leaks.append(
                    {
                        "kind": "target",
                        "target_fingerprint": target_fp,
                        "byte_length": len(target_mutf8),
                        "match_type": match_type,
                    }
                )

        checked_concat_frags: list[str] = [
            f for f in merged_concat_fragments if len(encode_mutf8(f)) >= 4
        ]
        for idx, frag in enumerate(checked_concat_frags):
            frag_mutf8 = encode_mutf8(frag)
            frag_fp = hashlib.sha256(
                f"frag:{idx}:{frag}".encode("utf-8", errors="surrogatepass")
            ).hexdigest()[:12]
            exact_hit = any(raw == frag_mutf8 for raw in non_descriptor_raw)
            bytecode_hit = frag_mutf8 in const_string_set
            fragment_hit = any(frag_mutf8 in raw for raw in non_descriptor_raw)
            if exact_hit or bytecode_hit or fragment_hit:
                match_type = (
                    "exact"
                    if exact_hit
                    else "const_string_bytecode"
                    if bytecode_hit
                    else "substring_fragment"
                )
                leaks.append(
                    {
                        "kind": "concat_fragment",
                        "target_fingerprint": frag_fp,
                        "byte_length": len(frag_mutf8),
                        "match_type": match_type,
                    }
                )

        if not non_empty_targets and non_empty_hashes:
            raw_hash_set = {
                hashlib.sha256(raw).hexdigest().lower()
                for raw in non_descriptor_raw
                if len(raw) >= 2
            }
            const_hash_set = {
                hashlib.sha256(raw).hexdigest().lower() for raw in const_string_set
            }
            for th in non_empty_hashes:
                if th in const_hash_set or th in raw_hash_set:
                    leaks.append(
                        {
                            "kind": "target_hash",
                            "target_fingerprint": th[:12],
                            "byte_length": 0,
                            "match_type": (
                                "const_string_hash"
                                if th in const_hash_set
                                else "exact_hash"
                            ),
                        }
                    )

        targets_checked_count = (
            len(non_empty_targets) if non_empty_targets else len(non_empty_hashes)
        )

        if leaks:
            return ObjectiveCheckResult(
                check_id="CHK-VLT-01",
                name="System B Vault & Target Policy Verification",
                category="data_protection",
                outcome="FAILED",
                status="FAIL",
                what_it_proves=proves,
                what_it_does_not_prove=does_not_prove,
                observed_metric=(
                    f"Vault plaintext leak check FAILED: {len(leaks)} protected target/fragment "
                    "entry(ies) remained recoverable in DEX string pools or Dalvik const-string "
                    "bytecode (values redacted)."
                ),
                details={
                    "vault_applied": True,
                    "targets_checked": targets_checked_count,
                    "concat_fragments_checked": len(checked_concat_frags),
                    "leaks_detected_count": len(leaks),
                    "leaks": leaks,
                    "dex_files_inspected": dex_summary.dex_files_count,
                    "vault_dex_files": dex_evidence.vault_dex_files,
                    "vault_invoke_static_count": dex_evidence.vault_invoke_static_count,
                    "has_aes_gcm_cipher_ref": dex_evidence.has_aes_gcm_cipher_ref,
                    "vault_ledger": ledger_summary_dict,
                    "analysis": analysis_dict,
                },
                recommendation="Investigate excluded call sites, multi-module scope, or uninstrumented concatenation.",
            )

        return ObjectiveCheckResult(
            check_id="CHK-VLT-01",
            name="System B Vault & Target Policy Verification",
            category="data_protection",
            outcome="VERIFIED",
            status="PASS",
            what_it_proves=proves,
            what_it_does_not_prove=does_not_prove,
            observed_metric=(
                f"Verified 0 plaintext MUTF-8 matches, const-string bytecode leaks, or substring "
                f"fragments across {targets_checked_count} protected target(s) "
                f"and {len(checked_concat_frags)} concat fragment(s) in "
                f"{dex_summary.dex_files_count} DEX file(s)."
            ),
            details={
                "vault_applied": True,
                "targets_checked": targets_checked_count,
                "concat_fragments_checked": len(checked_concat_frags),
                "leaks_detected_count": 0,
                "dex_files_inspected": dex_summary.dex_files_count,
                "vault_dex_files": dex_evidence.vault_dex_files,
                "vault_invoke_static_count": dex_evidence.vault_invoke_static_count,
                "has_aes_gcm_cipher_ref": dex_evidence.has_aes_gcm_cipher_ref,
                "vault_ledger": ledger_summary_dict,
                "analysis": analysis_dict,
            },
        )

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

    def check_nat_01(
        self,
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

        if native_ledger is None or not getattr(
            native_ledger, "protection_applied", False
        ):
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
        expected_source_jni = set(
            getattr(native_ledger, "expected_jni_symbols", ()) or ()
        )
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
        self,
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
                    "Incomplete JNI coverage: "
                    + "; ".join(summary.incomplete_reasons[:4])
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
        self,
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
        self,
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

    def check_rtd_01(
        self,
        apk_path: Path | None,
        *,
        runtime_defense_config: Any = None,
        manifest: Any = None,
        hmac_key: bytes | None = None,
        dex_summary: ApkDexSummary | None = None,
        expected_abis: tuple[str, ...] = (),
        runtime_executed: bool = False,
    ) -> ObjectiveCheckResult:
        """
        CHK-RTD-01: System D Runtime Defense & Integrity Monitoring Verification.

        Verifies authenticated runtime manifest, libappshield_rtd.so + JNI export,
        DEX runtime classes, AndroidManifest.xml init provider, and signing trust
        anchor. Never claims runtime execution from DEX presence alone.
        """
        proves = (
            "Verifies System D authenticated runtime manifest HMAC-SHA256, "
            "libappshield_rtd.so across expected ABIs, AppShieldRuntimeDefense DEX "
            "presence, AndroidManifest init provider, and signing certificate pin."
        )
        does_not_prove = (
            "Static/packaging verification alone does not prove runtime execution; "
            "client-side runtime checks can be bypassed by a sufficiently capable attacker."
        )

        if runtime_defense_config is None or not getattr(
            runtime_defense_config, "enabled", False
        ):
            return ObjectiveCheckResult(
                check_id="CHK-RTD-01",
                name="System D Runtime Defense & Integrity Monitoring",
                category="runtime_defense",
                outcome="UNSUPPORTED",
                status="SKIPPED",
                what_it_proves=proves,
                what_it_does_not_prove=does_not_prove,
                observed_metric="Runtime defense disabled (runtime_defense.enabled=false).",
                details={"runtime_defense_enabled": False},
            )

        if apk_path is None or not apk_path.is_file():
            return ObjectiveCheckResult(
                check_id="CHK-RTD-01",
                name="System D Runtime Defense & Integrity Monitoring",
                category="runtime_defense",
                outcome="FAILED",
                status="INCONCLUSIVE",
                what_it_proves=proves,
                what_it_does_not_prove=does_not_prove,
                observed_metric="APK artifact unavailable for System D verification.",
                details={"apk_present": False},
            )

        from appshield.runtime_defense import verify_runtime_defense_artifact

        ok, rtd_status, failures, details = verify_runtime_defense_artifact(
            apk_path=apk_path,
            dex_summary=dex_summary,
            runtime_config=runtime_defense_config,
            manifest=manifest,
            hmac_key=hmac_key,
            expected_abis=expected_abis,
            runtime_executed=runtime_executed,
        )
        details["rtd_status"] = rtd_status

        if not ok:
            return ObjectiveCheckResult(
                check_id="CHK-RTD-01",
                name="System D Runtime Defense & Integrity Monitoring",
                category="runtime_defense",
                outcome="FAILED",
                status="FAIL",
                what_it_proves=proves,
                what_it_does_not_prove=does_not_prove,
                observed_metric="; ".join(failures[:4]),
                details=details,
                recommendation="Rebuild with System D enabled so libappshield_rtd.so, DEX classes, and authenticated manifest are staged.",
            )

        return ObjectiveCheckResult(
            check_id="CHK-RTD-01",
            name="System D Runtime Defense & Integrity Monitoring",
            category="runtime_defense",
            outcome="VERIFIED" if runtime_executed else "HEURISTIC",
            status="PASS",
            what_it_proves=proves,
            what_it_does_not_prove=does_not_prove,
            observed_metric=(
                f"System D artifacts verified ({rtd_status}; ABIs={details.get('rtd_library_abis', [])}, "
                f"manifest_authenticated={details.get('manifest_authenticated')}, "
                f"runtime_executed={runtime_executed})."
            ),
            details=details,
        )

    def check_lic_auth_01(
        self,
        apk_path: Path | None,
        *,
        licensing_config: Any = None,
        dex_summary: ApkDexSummary | None = None,
        expected_package_name: str | None = None,
        expected_cert_sha256: str | None = None,
        runtime_executed: bool = False,
    ) -> tuple[ObjectiveCheckResult, ObjectiveCheckResult]:
        """Execute System E checks `CHK-LIC-01` and `CHK-AUTH-01`."""
        from appshield.config import LicensingConfig
        from appshield.licensing import verify_licensing_and_authenticity_artifacts

        cfg = (
            licensing_config
            if isinstance(licensing_config, LicensingConfig)
            else LicensingConfig()
        )
        if not cfg.enabled:
            return (
                ObjectiveCheckResult(
                    check_id="CHK-LIC-01",
                    name="System E Asymmetric License Verification",
                    category="licensing",
                    outcome="UNSUPPORTED",
                    status="SKIPPED",
                    what_it_proves="Licensing verification was skipped because licensing is disabled.",
                    what_it_does_not_prove="Does not verify license or public-key presence.",
                    observed_metric="System E licensing disabled.",
                    details={"enabled": False},
                ),
                ObjectiveCheckResult(
                    check_id="CHK-AUTH-01",
                    name="System E Anti-Repackaging & Identity Binding",
                    category="authenticity",
                    outcome="UNSUPPORTED",
                    status="SKIPPED",
                    what_it_proves="Authenticity binding check skipped because licensing is disabled.",
                    what_it_does_not_prove="Does not verify package/certificate/manifest identity binding.",
                    observed_metric="System E authenticity disabled.",
                    details={"enabled": False},
                ),
            )
        if apk_path is None or not apk_path.is_file():
            return (
                ObjectiveCheckResult(
                    check_id="CHK-LIC-01",
                    name="System E Asymmetric License Verification",
                    category="licensing",
                    outcome="VERIFIED",
                    status="FAIL",
                    what_it_proves="Licensing artifact verification failed because APK is missing.",
                    what_it_does_not_prove="No APK artifact was available.",
                    observed_metric="APK file missing.",
                    recommendation="Ensure release APK build succeeds before licensing verification.",
                ),
                ObjectiveCheckResult(
                    check_id="CHK-AUTH-01",
                    name="System E Anti-Repackaging & Identity Binding",
                    category="authenticity",
                    outcome="VERIFIED",
                    status="FAIL",
                    what_it_proves="Authenticity binding failed because APK is missing.",
                    what_it_does_not_prove="No APK artifact was available.",
                    observed_metric="APK file missing.",
                    recommendation="Ensure release APK build succeeds before authenticity verification.",
                ),
            )

        (
            lic_ok,
            auth_ok,
            lic_metric,
            auth_metric,
            lic_notes,
            auth_notes,
            details,
        ) = verify_licensing_and_authenticity_artifacts(
            apk_path=apk_path,
            dex_summary=dex_summary,
            licensing_config=cfg,
            expected_package_name=expected_package_name or cfg.expected_package_name,
            expected_cert_sha256=expected_cert_sha256
            or cfg.expected_signing_cert_sha256,
            apksigner_path=find_apksigner(),
            runtime_executed=runtime_executed,
        )

        lic_res = ObjectiveCheckResult(
            check_id="CHK-LIC-01",
            name="System E Asymmetric License Verification",
            category="licensing",
            outcome="VERIFIED" if runtime_executed else "HEURISTIC",
            status="PASS" if lic_ok else "FAIL",
            what_it_proves=(
                "Packaged ECDSA P-256 public verification key, signed license payload, and "
                "AppShieldLicenseVerifier DEX class are present and valid."
                if lic_ok
                else f"System E license artifact check failed: {'; '.join(lic_notes)}"
            ),
            what_it_does_not_prove=(
                "Static artifact verification does not prove runtime execution or prevent client-side public-key patching."
            ),
            observed_metric=lic_metric,
            recommendation="; ".join(lic_notes) if not lic_ok else None,
            details=details,
        )
        auth_res = ObjectiveCheckResult(
            check_id="CHK-AUTH-01",
            name="System E Anti-Repackaging & Identity Binding",
            category="authenticity",
            outcome="VERIFIED" if auth_ok else "HEURISTIC",
            status="PASS" if auth_ok else "FAIL",
            what_it_proves=(
                "APK signing certificate, C6 native integrity manifest, and signed license "
                "package/certificate claims are mutually consistent."
                if auth_ok
                else f"System E authenticity binding failed: {'; '.join(auth_notes + lic_notes)}"
            ),
            what_it_does_not_prove=(
                "Does not prevent determined attackers from replacing both the APK public key and signing certificate without external server attestation."
            ),
            observed_metric=auth_metric,
            recommendation="; ".join(auth_notes + lic_notes) if not auth_ok else None,
            details=details,
        )
        return lic_res, auth_res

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
                    inspect_aab_dex(resolved_apk)
                    if artifact_kind == "aab"
                    else inspect_apk_dex(resolved_apk)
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
                mapping_summary = parse_r8_mapping(mapping_resolved)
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
            f"Protection Tier            : {report.protection_tier}",
            f"Protected Release Verified : {'YES' if report.is_verified_protected else 'NO'}",
            f"Android Installation Ready : {report.installation_readiness_status}",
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
