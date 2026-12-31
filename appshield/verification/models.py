"""Verification report dataclasses and outcome types."""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field
from typing import Any, Literal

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
        if vlt_chk.status == "PASS" and vlt_chk.outcome == "VERIFIED":
            return "STATIC_VERIFIED_UNAUTHENTICATED"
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
        if nat_chk.status == "PASS" and nat_chk.outcome == "VERIFIED":
            return "STATIC_VERIFIED_UNAUTHENTICATED"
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
        if jni_chk.status == "PASS" and jni_chk.outcome == "VERIFIED":
            return "STATIC_VERIFIED_UNAUTHENTICATED"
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
        if chk.status == "PASS" and chk.outcome == "VERIFIED":
            return "STATIC_VERIFIED_UNAUTHENTICATED"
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
        evidence_prov = str(self.artifact.get("evidence_provenance", "IN_MEMORY"))
        if evidence_prov == "UNVERIFIED_SIDECAR":
            return "STATIC CHECKS PASSED (Advisory — Unauthenticated Sidecar Evidence)"
        if evidence_prov == "MISSING":
            return "STATIC CHECKS PASSED (Advisory — Evidence Bundle Missing)"
        bld_chk = checks_by_id.get("CHK-BLD-01")
        if bld_chk is not None and (
            bld_chk.status == "SKIPPED"
            or (
                bld_chk.status == "INFO"
                and bld_chk.details.get("has_build_result") is False
            )
        ):
            return "STATIC CHECKS PASSED (Build Session Not Attached)"
        return "REJECTED (Incomplete Mandatory Evidence)"

    @property
    def evidence_authenticity(self) -> str:
        """Human/JSON authenticity classification derived from evidence_provenance."""
        prov = str(self.artifact.get("evidence_provenance", "IN_MEMORY"))
        if prov == "IN_MEMORY":
            return "IN_MEMORY"
        if prov == "AUTHENTICATED":
            return "AUTHENTICATED"
        if prov == "UNVERIFIED_SIDECAR":
            return "UNVERIFIED"
        return "MISSING"

    @property
    def runtime_execution_status(self) -> str:
        """Whether runtime checks were actually executed on a device/emulator."""
        if any(
            c.check_id in ("CHK-RTD-01", "CHK-LIC-01")
            and c.status == "PASS"
            and bool(c.details.get("runtime_executed", False))
            for c in self.objective_checks
        ):
            return "VERIFIED"
        return "NOT_VERIFIED"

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

    @property
    def android_keystore_status(self) -> str:
        """Opt-in Android Keystore status distinguishing config, local level, and attestation."""
        ks_chk = next(
            (c for c in self.objective_checks if c.check_id == "CHK-KS-01"), None
        )
        if ks_chk is None or ks_chk.status == "SKIPPED":
            return "UNAVAILABLE"
        if ks_chk.status == "FAIL":
            return "UNAVAILABLE (FAILED)"
        ks_status = str(
            ks_chk.details.get("ks_status") or "RUNTIME_VERIFICATION_PENDING"
        )
        att = bool(ks_chk.details.get("hardware_attestation_verified", False))
        return f"{ks_status} (hardware_attestation_verified={att})"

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
            "android_keystore_status": self.android_keystore_status,
            "protection_tier": self.protection_tier,
            "is_verified_protected": self.is_verified_protected,
            "verification_status": self.verification_status,
            "evidence_authenticity": self.evidence_authenticity,
            "runtime_execution_status": self.runtime_execution_status,
            "is_installation_ready": self.is_installation_ready,
            "installation_readiness_status": self.installation_readiness_status,
            "objective_checks": [asdict(c) for c in self.objective_checks],
            "disclaimer": self.disclaimer,
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent)
