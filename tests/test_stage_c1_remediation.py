"""Stage C1 regression tests for FND-01 (verification consistency/--strict) and FND-04 (doctor)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import zipfile
from pathlib import Path
from unittest import mock

import pytest

from appshield.doctor import (
    get_offline_dependency_cache_reports,
    run_doctor_checks,
)
from appshield.evidence_bundle import (
    build_portable_evidence_bundle,
    export_portable_evidence_bundle,
    sign_portable_evidence_bundle,
)
from appshield.gradle import check_gradle_cache_dependencies
from appshield.licensing import generate_ecdsa_keypair
from appshield.native_toolchain import discover_native_toolchain
from appshield.verify import ObjectiveCheckResult, VerificationReport
from appshield.verify_formatters import format_report_terminal
from appshield.verify_policy import evaluate_verification_policy


def _make_check(
    cid: str,
    *,
    status: str = "PASS",
    outcome: str = "VERIFIED",
    details: dict[str, object] | None = None,
) -> ObjectiveCheckResult:
    return ObjectiveCheckResult(
        check_id=cid,
        name=cid,
        category="test",
        outcome=outcome,  # type: ignore[arg-type]
        status=status,  # type: ignore[arg-type]
        what_it_proves="test",
        what_it_does_not_prove="test",
        observed_metric="ok",
        details=details or {},
    )


def _make_report(
    *,
    provenance: str,
    is_real_build: bool = True,
    artifact_kind: str = "apk",
    checks: list[ObjectiveCheckResult] | None = None,
    vault_enabled: bool = False,
    native_enabled: bool = False,
) -> VerificationReport:
    if checks is None:
        base = (
            [_make_check("CHK-AAB-01")]
            if artifact_kind == "aab"
            else [_make_check("CHK-APK-01"), _make_check("CHK-ALN-01")]
        )
        base.extend(
            [
                _make_check(
                    "CHK-BLD-01",
                    status="INFO",
                    outcome="INFORMATIONAL",
                    details={"has_build_result": False, "is_real_build": is_real_build},
                ),
                _make_check("CHK-SYM-01"),
                _make_check("CHK-SIG-01"),
            ]
        )
        if vault_enabled:
            base.append(_make_check("CHK-VLT-01"))
        if native_enabled:
            base.append(_make_check("CHK-NAT-01"))
            base.append(_make_check("CHK-JNI-01"))
        checks = base

    failed = sum(1 for c in checks if c.status == "FAIL")
    inconclusive = sum(1 for c in checks if c.status == "INCONCLUSIVE")
    passed = sum(1 for c in checks if c.status == "PASS")
    evidence_auth = provenance in ("IN_MEMORY", "AUTHENTICATED")
    is_verified = bool(
        is_real_build and evidence_auth and failed == 0 and inconclusive == 0
    )
    return VerificationReport(
        audit_version="1.0",
        project_name="StageC1Test",
        generated_at="2026-12-26T00:00:00+00:00",
        artifact={
            "name": f"app-release-protected.{artifact_kind}",
            "path": f"/tmp/app-release-protected.{artifact_kind}",
            "artifact_kind": artifact_kind,
            "sha256": "a" * 64,
            "size_bytes": 1234,
            "is_real_build": is_real_build,
            "evidence_provenance": provenance,
            "signature_type": "test_signed",
            "signing_required": True,
            "verification_enabled": True,
            "data_protection_enabled": vault_enabled,
            "vault_required": vault_enabled,
            "native_protection_enabled": native_enabled,
            "native_required": native_enabled,
            "jni_required": native_enabled,
        },
        summary={
            "total_checks": len(checks),
            "passed": passed,
            "failed": failed,
            "skipped": 0,
            "info": sum(1 for c in checks if c.status == "INFO"),
            "inconclusive": inconclusive,
        },
        objective_checks=checks,
        is_verified_protected=is_verified,
        disclaimer="test",
    )


@pytest.mark.unit
@pytest.mark.parametrize(
    "provenance,strict,is_real_build,artifact_kind,vault_enabled,native_enabled,fail_check,expected_rc,expected_result,expected_auth,expected_prot",
    [
        (
            "AUTHENTICATED",
            False,
            True,
            "apk",
            False,
            False,
            None,
            0,
            "VERIFIED",
            "AUTHENTICATED",
            True,
        ),
        (
            "AUTHENTICATED",
            True,
            True,
            "apk",
            False,
            False,
            None,
            0,
            "VERIFIED",
            "AUTHENTICATED",
            True,
        ),
        (
            "AUTHENTICATED",
            True,
            True,
            "aab",
            True,
            False,
            None,
            0,
            "VERIFIED",
            "AUTHENTICATED",
            True,
        ),
        (
            "AUTHENTICATED",
            True,
            True,
            "apk",
            False,
            True,
            None,
            0,
            "VERIFIED",
            "AUTHENTICATED",
            True,
        ),
        (
            "UNVERIFIED_SIDECAR",
            False,
            True,
            "apk",
            True,
            False,
            None,
            0,
            "ADVISORY",
            "UNVERIFIED",
            False,
        ),
        (
            "UNVERIFIED_SIDECAR",
            True,
            True,
            "apk",
            True,
            False,
            None,
            1,
            "REJECTED",
            "UNVERIFIED",
            False,
        ),
        (
            "MISSING",
            False,
            False,
            "apk",
            False,
            False,
            None,
            0,
            "ADVISORY",
            "MISSING",
            False,
        ),
        (
            "MISSING",
            True,
            False,
            "apk",
            False,
            False,
            None,
            1,
            "REJECTED",
            "MISSING",
            False,
        ),
        (
            "AUTHENTICATED",
            False,
            True,
            "apk",
            False,
            False,
            "CHK-SYM-01",
            1,
            "REJECTED",
            "AUTHENTICATED",
            False,
        ),
        (
            "AUTHENTICATED",
            True,
            True,
            "apk",
            True,
            False,
            "CHK-VLT-01",
            1,
            "REJECTED",
            "AUTHENTICATED",
            False,
        ),
        (
            "AUTHENTICATED",
            True,
            True,
            "apk",
            False,
            True,
            "CHK-NAT-01",
            1,
            "REJECTED",
            "AUTHENTICATED",
            False,
        ),
    ],
)
def test_verification_decision_matrix(
    provenance: str,
    strict: bool,
    is_real_build: bool,
    artifact_kind: str,
    vault_enabled: bool,
    native_enabled: bool,
    fail_check: str | None,
    expected_rc: int,
    expected_result: str,
    expected_auth: str,
    expected_prot: bool,
) -> None:
    rep = _make_report(
        provenance=provenance,
        is_real_build=is_real_build,
        artifact_kind=artifact_kind,
        vault_enabled=vault_enabled,
        native_enabled=native_enabled,
    )
    if fail_check is not None:
        new_checks = [
            _make_check(c.check_id, status="FAIL", outcome="FAILED")
            if c.check_id == fail_check
            else c
            for c in rep.objective_checks
        ]
        rep = _make_report(
            provenance=provenance,
            is_real_build=is_real_build,
            artifact_kind=artifact_kind,
            checks=new_checks,
            vault_enabled=vault_enabled,
            native_enabled=native_enabled,
        )

    pol = evaluate_verification_policy(rep, strict=strict)
    assert pol.command_exit_code == expected_rc
    assert pol.result_label == expected_result
    assert pol.evidence_authenticity == expected_auth
    assert pol.protected_release_verified is expected_prot
    assert pol.runtime_execution_status == "NOT_VERIFIED"

    # Terminal/JSON consistency: UNVERIFIED_SIDECAR with passing static checks must NOT say REJECTED in report
    if provenance == "UNVERIFIED_SIDECAR" and fail_check is None:
        assert "REJECTED" not in rep.verification_status
        assert "STATIC CHECKS PASSED" in rep.verification_status
        if vault_enabled:
            assert rep.vault_verification_status == "STATIC_VERIFIED_UNAUTHENTICATED"
        term = format_report_terminal(rep)
        assert "REJECTED" not in term
        d = rep.to_dict()
        assert d["evidence_authenticity"] == "UNVERIFIED"
        assert d["runtime_execution_status"] == "NOT_VERIFIED"


def _make_minimal_apk(path: Path) -> Path:
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"manifest")
        zf.writestr("classes.dex", b"dex\n037\x00" + b"\x00" * 104)
    return path


@pytest.mark.unit
@pytest.mark.parametrize(
    "scenario",
    [
        "invalid_signature",
        "wrong_public_key",
        "artifact_mismatch",
        "malformed_json",
        "unsupported_version",
    ],
)
def test_cli_verify_rejects_bad_evidence_subprocess(
    tmp_path: Path, scenario: str
) -> None:
    apk = _make_minimal_apk(tmp_path / "app-release-protected.apk")
    priv_file = tmp_path / "ev_priv.b64"
    pub_file = tmp_path / "ev_pub.b64"
    generate_ecdsa_keypair(priv_file, pub_file)
    priv = priv_file.read_text(encoding="utf-8")

    bundle = build_portable_evidence_bundle(
        apk_path=apk,
        artifact_kind="apk",
        is_real_build=True,
    )
    signed = sign_portable_evidence_bundle(bundle, priv)
    ev_path = tmp_path / "app-release-protected.evidence.json"

    if scenario == "invalid_signature":
        signed["bundle_signature_b64"] = "AAAA"
        export_portable_evidence_bundle(signed, ev_path, allow_overwrite=True)
    elif scenario == "wrong_public_key":
        other_priv = tmp_path / "other_priv.b64"
        other_pub = tmp_path / "other_pub.b64"
        generate_ecdsa_keypair(other_priv, other_pub)
        pub_file = other_pub
        export_portable_evidence_bundle(signed, ev_path, allow_overwrite=True)
    elif scenario == "artifact_mismatch":
        signed["apk_sha256"] = "0" * 64
        export_portable_evidence_bundle(signed, ev_path, allow_overwrite=True)
    elif scenario == "malformed_json":
        ev_path.write_text("{not valid json", encoding="utf-8")
    elif scenario == "unsupported_version":
        signed["schema_version"] = "99.0"
        ev_path.write_text(json.dumps(signed), encoding="utf-8")

    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "appshield.cli",
            "verify",
            str(apk),
            "--evidence",
            str(ev_path),
            "--evidence-public-key",
            str(pub_file),
            "--strict",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 1
    assert "Evidence Bundle Error" in proc.stderr


@pytest.mark.unit
def test_gradle_cache_r8_distinguishes_available_unknown_not_found(
    tmp_path: Path,
) -> None:
    # 1. NOT_FOUND when cache is missing
    empty_home = tmp_path / "empty_gradle"
    res_empty = check_gradle_cache_dependencies(gradle_user_home=empty_home)
    assert res_empty["r8_status"] == "NOT_FOUND"
    assert res_empty["r8_cached"] is False

    # 2. UNKNOWN when AGP gradle plugin is cached but neither builder nor r8 exists
    unk_home = tmp_path / "unk_gradle"
    (
        unk_home
        / "caches"
        / "modules-2"
        / "files-2.1"
        / "com.android.tools.build"
        / "gradle"
        / "8.2.2"
    ).mkdir(parents=True)
    res_unk = check_gradle_cache_dependencies(gradle_user_home=unk_home)
    assert res_unk["agp_cached"] is True
    assert res_unk["r8_status"] == "UNKNOWN"
    assert res_unk["r8_cached"] is False

    # 3. AVAILABLE via AGP-managed com.android.tools.build:builder
    (
        unk_home
        / "caches"
        / "modules-2"
        / "files-2.1"
        / "com.android.tools.build"
        / "builder"
        / "8.2.2"
    ).mkdir(parents=True)
    res_builder = check_gradle_cache_dependencies(gradle_user_home=unk_home)
    assert res_builder["r8_status"] == "AVAILABLE"
    assert res_builder["r8_cached"] is True
    assert "builder" in str(res_builder["r8_source"])

    reports = get_offline_dependency_cache_reports(gradle_user_home=unk_home)
    r8_rep = next(r for r in reports if r.name == "Gradle Offline Cache (R8)")
    assert r8_rep.is_available is True
    assert "AVAILABLE" in (r8_rep.version or "")


@pytest.mark.unit
def test_doctor_windows_sdk_discovery_precedence_and_clean_ndk_text(
    tmp_path: Path,
) -> None:
    local_app = tmp_path / "LocalAppData"
    win_sdk = local_app / "Android" / "Sdk"
    win_sdk.mkdir(parents=True)

    proj = tmp_path / "proj"
    proj.mkdir()
    lp_sdk = tmp_path / "LocalPropsSdk"
    lp_sdk.mkdir()
    (proj / "local.properties").write_text(
        f"sdk.dir={str(lp_sdk).replace(os.sep, '/')}\n", encoding="utf-8"
    )

    # local.properties takes precedence over LOCALAPPDATA when ANDROID_HOME is unset
    with (
        mock.patch.dict(os.environ, {"LOCALAPPDATA": str(local_app)}, clear=True),
        mock.patch("appshield.doctor.shutil.which", return_value=None),
    ):
        reps = run_doctor_checks(project_dir=proj)
    sdk_rep = next(r for r in reps if r.name == "Android SDK (ANDROID_HOME)")
    assert sdk_rep.is_available is True
    assert Path(sdk_rep.path or "") == lp_sdk

    # Obsolete C1/C2 candidate text removed from native_toolchain
    tc = discover_native_toolchain(
        sdk_dir=win_sdk,
        allow_path_fallback=False,
        system_name="Windows",
        machine_name="AMD64",
    )
    ndk_entry = tc.tool_map()["ndk"]
    assert "C2 must verify" not in ndk_entry.detail
    assert "future LTS candidate" not in ndk_entry.detail
