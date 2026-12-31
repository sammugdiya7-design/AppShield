"""Runtime defense and licensing verification checks (CHK-RTD-01, CHK-LIC-01, CHK-AUTH-01)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from appshield.dex import ApkDexSummary
from appshield.signing import find_apksigner
from appshield.verification.models import ObjectiveCheckResult


def check_rtd_01(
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
        expected_cert_sha256=expected_cert_sha256 or cfg.expected_signing_cert_sha256,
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


def check_ks_01(
    apk_path: Path | None,
    *,
    keystore_config: Any = None,
    dex_summary: ApkDexSummary | None = None,
    observed_security_level: Any = None,
    runtime_executed: bool = False,
) -> ObjectiveCheckResult:
    """
    CHK-KS-01: Opt-In Android Keystore Integration Verification.

    Verifies staged AppShieldKeystoreManager DEX presence and
    appshield_keystore_config.json policy asset. Explicitly distinguishes
    config support, local observed KeyInfo security level, and unverified
    remote hardware attestation.
    """
    from appshield.android_keystore import verify_android_keystore_artifact
    from appshield.config import AndroidKeystoreConfig

    proves = (
        "Verifies AppShieldKeystoreManager DEX presence and packaged "
        "appshield_keystore_config.json policy consistency."
    )
    does_not_prove = (
        "Static packaging does not prove on-device TEE/StrongBox hardware availability "
        "or independently verified hardware attestation, nor can device-generated keys "
        "protect packaged build-time secrets without external provisioning."
    )

    cfg = (
        keystore_config
        if isinstance(keystore_config, AndroidKeystoreConfig)
        else AndroidKeystoreConfig()
    )
    if not cfg.enabled:
        return ObjectiveCheckResult(
            check_id="CHK-KS-01",
            name="Opt-In Android Keystore Integration",
            category="android_keystore",
            outcome="UNSUPPORTED",
            status="SKIPPED",
            what_it_proves=proves,
            what_it_does_not_prove=does_not_prove,
            observed_metric="Android Keystore disabled (android_keystore.enabled=false).",
            details={"enabled": False, "status": "UNAVAILABLE"},
        )

    ok, ks_status, failures, details = verify_android_keystore_artifact(
        apk_path=apk_path,
        dex_summary=dex_summary,
        keystore_config=cfg,
        observed_security_level=observed_security_level,
        runtime_executed=runtime_executed,
    )
    details["ks_status"] = ks_status

    if not ok:
        return ObjectiveCheckResult(
            check_id="CHK-KS-01",
            name="Opt-In Android Keystore Integration",
            category="android_keystore",
            outcome="FAILED",
            status="FAIL",
            what_it_proves=proves,
            what_it_does_not_prove=does_not_prove,
            observed_metric="; ".join(failures[:4]),
            details=details,
            recommendation="Rebuild with android_keystore.enabled: true and ensure R8 preserves com.appshield.keystore.**.",
        )

    return ObjectiveCheckResult(
        check_id="CHK-KS-01",
        name="Opt-In Android Keystore Integration",
        category="android_keystore",
        outcome="VERIFIED" if runtime_executed else "HEURISTIC",
        status="PASS",
        what_it_proves=proves,
        what_it_does_not_prove=does_not_prove,
        observed_metric=(
            f"Android Keystore staged (preferred={cfg.preferred_security_level}, "
            f"fallback={cfg.fallback_policy}, runtime_status={ks_status}, "
            f"hardware_attestation_verified=False)."
        ),
        details=details,
    )
