"""Verification policy evaluation extracted from `appshield.verify`."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Literal

from appshield.config import MANDATORY_ACCEPTANCE_CHECK_IDS, VerificationConfig

if TYPE_CHECKING:
    from appshield.verify import VerificationReport


@dataclass(frozen=True)
class VerificationPolicyResult:
    """Consistent CLI exit and release status outcome for protect and verify."""

    command_exit_code: int
    status_label: Literal["PROTECTED", "STATIC_PASSED", "UNVERIFIED", "REJECTED"]
    mandatory_checks_ok: bool
    missing_or_failed_mandatory: list[str]
    non_mandatory_failures: list[str]
    message: str
    static_checks_status: Literal["PASSED", "FAILED"] = "PASSED"
    evidence_authenticity: Literal[
        "IN_MEMORY", "AUTHENTICATED", "UNVERIFIED", "MISSING"
    ] = "IN_MEMORY"
    protected_release_verified: bool = False
    runtime_execution_status: Literal["VERIFIED", "NOT_VERIFIED"] = "NOT_VERIFIED"
    result_label: Literal["VERIFIED", "ADVISORY", "UNVERIFIED", "REJECTED"] = "REJECTED"


def _map_evidence_authenticity(
    evidence_prov: str,
) -> Literal["IN_MEMORY", "AUTHENTICATED", "UNVERIFIED", "MISSING"]:
    if evidence_prov == "IN_MEMORY":
        return "IN_MEMORY"
    if evidence_prov == "AUTHENTICATED":
        return "AUTHENTICATED"
    if evidence_prov == "UNVERIFIED_SIDECAR":
        return "UNVERIFIED"
    return "MISSING"


def evaluate_verification_policy(
    report: VerificationReport,
    verification_config: VerificationConfig | None = None,
    *,
    require_build_check: bool = False,
    strict: bool = False,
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
    evidence_prov = str(report.artifact.get("evidence_provenance", "IN_MEMORY"))
    evidence_auth = _map_evidence_authenticity(evidence_prov)
    runtime_exec: Literal["VERIFIED", "NOT_VERIFIED"] = (
        "VERIFIED"
        if any(
            c.check_id in ("CHK-RTD-01", "CHK-LIC-01")
            and c.status == "PASS"
            and bool(c.details.get("runtime_executed", False))
            for c in report.objective_checks
        )
        else "NOT_VERIFIED"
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
            static_checks_status="FAILED",
            evidence_authenticity=evidence_auth,
            protected_release_verified=False,
            runtime_execution_status=runtime_exec,
            result_label="REJECTED",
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
            static_checks_status="FAILED",
            evidence_authenticity=evidence_auth,
            protected_release_verified=False,
            runtime_execution_status=runtime_exec,
            result_label="REJECTED",
        )

    non_mandatory_failures = [
        c.check_id
        for c in report.objective_checks
        if c.status == "FAIL" and c.check_id not in applicable_mandatory
    ]
    if non_mandatory_failures:
        exit_code = 1 if (fail_on_failure or strict) else 0
        suffix = (
            "failing per 'fail_on_check_failure: true'."
            if (fail_on_failure or strict)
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
            static_checks_status="FAILED",
            evidence_authenticity=evidence_auth,
            protected_release_verified=False,
            runtime_execution_status=runtime_exec,
            result_label="REJECTED" if strict else "UNVERIFIED",
        )

    if report.is_verified_protected:
        return VerificationPolicyResult(
            command_exit_code=0,
            status_label="PROTECTED",
            mandatory_checks_ok=True,
            missing_or_failed_mandatory=[],
            non_mandatory_failures=[],
            message="Verified Protected Release: YES (all mandatory checks passed).",
            static_checks_status="PASSED",
            evidence_authenticity=evidence_auth,
            protected_release_verified=True,
            runtime_execution_status=runtime_exec,
            result_label="VERIFIED",
        )

    if strict:
        return VerificationPolicyResult(
            command_exit_code=1,
            status_label="REJECTED",
            mandatory_checks_ok=True,
            missing_or_failed_mandatory=[f"EVIDENCE:{evidence_prov}"],
            non_mandatory_failures=[],
            message=(
                "Strict verification REJECTED: standalone protected-release verification requires "
                f"trusted authenticated evidence (provenance={evidence_prov}); pass signed --evidence "
                "and a trusted --evidence-public-key."
            ),
            static_checks_status="PASSED",
            evidence_authenticity=evidence_auth,
            protected_release_verified=False,
            runtime_execution_status=runtime_exec,
            result_label="REJECTED",
        )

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
        static_checks_status="PASSED",
        evidence_authenticity=evidence_auth,
        protected_release_verified=False,
        runtime_execution_status=runtime_exec,
        result_label="ADVISORY",
    )
