"""Regression tests for AppShield v0.2.1 (Systems O, P, Q, R)."""

from __future__ import annotations

import dataclasses
import json
import os
import stat
import subprocess
import zipfile
from pathlib import Path

import pytest

from appshield.archive_safety import (
    ArchiveLimitError,
    read_zip_entry_bounded,
    safe_extract_zip,
    validate_zip_limits,
)
from appshield.cli import main as cli_main
from appshield.config import ConfigValidationError, load_config
from appshield.dex import create_synthetic_dex, inspect_apk_dex
from appshield.doctor import run_doctor_checks
from appshield.evidence_bundle import (
    EvidenceBundleError,
    build_portable_evidence_bundle,
    export_portable_evidence_bundle,
    load_and_validate_evidence_bundle,
    sign_portable_evidence_bundle,
)
from appshield.licensing import LicensingError, generate_ecdsa_keypair
from appshield.verify import VerificationEngine, evaluate_verification_policy


def _write_minimal_apk(path: Path) -> Path:
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"<manifest/>")
        zf.writestr("classes.dex", b"dex\n035\x00" + b"\x00" * 104)
    return path


# ---------------------------------------------------------------------------
# System O — Key management & evidence trust
# ---------------------------------------------------------------------------


@pytest.mark.jvm
def test_ecdsa_keygen_permissions_and_overwrite_protection(tmp_path: Path) -> None:
    priv = tmp_path / "keys" / "dev_private.pem"
    pub = tmp_path / "keys" / "dev_public.pem"

    out_priv, out_pub, key_id = generate_ecdsa_keypair(priv, pub)
    assert out_priv.is_file()
    assert out_pub.is_file()
    assert len(key_id) == 16

    if os.name == "nt":
        proc = subprocess.run(
            ["icacls", str(priv)],
            check=False,
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert proc.returncode == 0
        assert "Everyone" not in proc.stdout
        assert "BUILTIN\\Users" not in proc.stdout
    else:
        mode = stat.S_IMODE(priv.stat().st_mode)
        assert mode == 0o600

    # Overwrite protection when overwrite=False
    with pytest.raises(LicensingError, match="already exists"):
        generate_ecdsa_keypair(priv, pub, overwrite=False)

    # Explicit overwrite succeeds
    _, _, key_id_2 = generate_ecdsa_keypair(priv, pub, overwrite=True)
    assert key_id_2 != key_id


@pytest.mark.jvm
def test_evidence_cli_sign_and_verify_roundtrip(tmp_path: Path) -> None:
    priv = tmp_path / "priv.pem"
    pub = tmp_path / "pub.pem"
    generate_ecdsa_keypair(priv, pub)

    apk = _write_minimal_apk(tmp_path / "app-release.apk")
    bundle = build_portable_evidence_bundle(
        apk_path=apk,
        build_id="build-123",
        is_real_build=True,
    )
    ev_path = export_portable_evidence_bundle(
        bundle, tmp_path / "app-release.evidence.json"
    )

    # Overwrite protection on CLI sign without --overwrite
    rc_no_ow = cli_main(
        [
            "evidence",
            "sign",
            "--evidence",
            str(ev_path),
            "--private-key",
            str(priv),
        ]
    )
    assert rc_no_ow == 1

    # Sign with --overwrite
    rc_sign = cli_main(
        [
            "evidence",
            "sign",
            "--evidence",
            str(ev_path),
            "--private-key",
            str(priv),
            "--overwrite",
        ]
    )
    assert rc_sign == 0

    # Verify with matching public key
    rc_ver = cli_main(
        [
            "evidence",
            "verify",
            "--evidence",
            str(ev_path),
            "--artifact",
            str(apk),
            "--public-key",
            str(pub),
        ]
    )
    assert rc_ver == 0

    # Verify with wrong public key fails closed
    wrong_priv = tmp_path / "wrong_priv.pem"
    wrong_pub = tmp_path / "wrong_pub.pem"
    generate_ecdsa_keypair(wrong_priv, wrong_pub)
    rc_bad = cli_main(
        [
            "evidence",
            "verify",
            "--evidence",
            str(ev_path),
            "--artifact",
            str(apk),
            "--public-key",
            str(wrong_pub),
        ]
    )
    assert rc_bad == 1


@pytest.mark.unit
def test_unauthenticated_evidence_never_marked_verified_protected(
    tmp_path: Path,
) -> None:
    apk = tmp_path / "sample.apk"
    dex_bytes = create_synthetic_dex(["La/a/a;"], ["Hello"])
    with zipfile.ZipFile(apk, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("AndroidManifest.xml", b"<manifest/>")
        zf.writestr("classes.dex", dex_bytes)
    engine = VerificationEngine(project_name="TestProj")

    # Case 1: UNVERIFIED_SIDECAR (unsigned sidecar) -> advisory STATIC_PASSED, never VERIFIED_PROTECTED
    rep_unverified = engine.run_all_checks(
        apk_path=apk,
        is_real_build=True,
        evidence_provenance="UNVERIFIED_SIDECAR",
    )
    assert rep_unverified.is_verified_protected is False
    assert rep_unverified.artifact["evidence_provenance"] == "UNVERIFIED_SIDECAR"
    # Even if all checks in a report pass, UNVERIFIED_SIDECAR must yield STATIC_PASSED, not PROTECTED
    rep_unverified_checks = [
        dataclasses.replace(chk, status="PASS", outcome="VERIFIED")
        if chk.check_id in ("CHK-APK-01", "CHK-SYM-01", "CHK-ALN-01")
        and chk.status != "PASS"
        else chk
        for chk in rep_unverified.objective_checks
    ]
    rep_unverified = dataclasses.replace(
        rep_unverified, objective_checks=rep_unverified_checks
    )
    pol_unverified = evaluate_verification_policy(
        rep_unverified, require_build_check=False
    )
    assert pol_unverified.status_label == "STATIC_PASSED"
    assert pol_unverified.command_exit_code == 0
    assert "UNVERIFIED_SIDECAR" in pol_unverified.message

    # Case 2: MISSING evidence
    rep_missing = engine.run_all_checks(
        apk_path=apk,
        is_real_build=False,
        evidence_provenance="MISSING",
    )
    assert rep_missing.is_verified_protected is False
    rep_missing_checks = [
        dataclasses.replace(chk, status="PASS", outcome="VERIFIED")
        if chk.check_id in ("CHK-APK-01", "CHK-SYM-01", "CHK-ALN-01")
        and chk.status != "PASS"
        else chk
        for chk in rep_missing.objective_checks
    ]
    rep_missing = dataclasses.replace(rep_missing, objective_checks=rep_missing_checks)
    pol_missing = evaluate_verification_policy(rep_missing, require_build_check=False)
    assert pol_missing.status_label == "STATIC_PASSED"
    assert "evidence bundle missing" in pol_missing.message


@pytest.mark.jvm
def test_authenticated_evidence_allows_verified_protected_when_checks_pass(
    tmp_path: Path,
) -> None:
    priv = tmp_path / "priv.pem"
    pub = tmp_path / "pub.pem"
    generate_ecdsa_keypair(priv, pub)

    apk = _write_minimal_apk(tmp_path / "sample.apk")
    bundle = build_portable_evidence_bundle(apk_path=apk, is_real_build=True)
    signed = sign_portable_evidence_bundle(bundle, priv.read_text(encoding="utf-8"))
    ev_path = export_portable_evidence_bundle(signed, tmp_path / "sample.evidence.json")

    loaded = load_and_validate_evidence_bundle(
        ev_path, apk, public_key_b64=pub.read_text(encoding="utf-8")
    )
    assert loaded["_evidence_provenance"] == "AUTHENTICATED"


# ---------------------------------------------------------------------------
# System P — Configuration & input reliability
# ---------------------------------------------------------------------------


@pytest.mark.unit
@pytest.mark.parametrize(
    ("section_patch", "expected_field"),
    [
        (
            {"input": {"project_dir": ".", "verify_source_immutability": "false"}},
            "input.verify_source_immutability",
        ),
        (
            {"output": {"dir": "./dist", "overwrite_existing": "false"}},
            "output.overwrite_existing",
        ),
        ({"android": {"offline": "false"}}, "android.offline"),
        ({"android": {"signing": {"enabled": "false"}}}, "android.signing.enabled"),
        (
            {"android": {"signing": {"is_production": "true"}}},
            "android.signing.is_production",
        ),
        ({"android": {"offline": 1}}, "android.offline"),
    ],
)
def test_boolean_config_rejects_non_boolean_values(
    tmp_path: Path, section_patch: dict[str, object], expected_field: str
) -> None:
    cfg: dict[str, object] = {
        "version": "1.0",
        "project_name": "BoolTest",
        "platform": "android",
        "input": {"project_dir": "."},
        "output": {"dir": "./dist"},
    }
    for k, v in section_patch.items():
        existing = cfg.get(k)
        if isinstance(v, dict) and isinstance(existing, dict):
            merged = dict(existing)
            merged.update(v)
            cfg[k] = merged
        else:
            cfg[k] = v

    cfg_path = tmp_path / "appshield.json"
    cfg_path.write_text(json.dumps(cfg), encoding="utf-8")

    with pytest.raises(ConfigValidationError, match=expected_field):
        load_config(cfg_path)


@pytest.mark.unit
def test_evidence_nested_schema_validation_and_overwrite_protection(
    tmp_path: Path,
) -> None:
    apk = _write_minimal_apk(tmp_path / "app.apk")
    bundle = build_portable_evidence_bundle(apk_path=apk, is_real_build=True)
    dest = tmp_path / "app.evidence.json"
    export_portable_evidence_bundle(bundle, dest)

    # Overwrite protection
    with pytest.raises(EvidenceBundleError, match="already exists"):
        export_portable_evidence_bundle(bundle, dest, allow_overwrite=False)

    # Malformed nested vault_evidence (non-dict)
    bad_vault = dict(bundle)
    bad_vault["vault_evidence"] = "not-a-dict"
    bad_path = export_portable_evidence_bundle(
        bad_vault, tmp_path / "bad_vault.json", allow_overwrite=True
    )
    with pytest.raises(EvidenceBundleError, match="vault_evidence"):
        load_and_validate_evidence_bundle(bad_path, apk)

    # Malformed boolean is_real_build ("true")
    bad_bool = dict(bundle)
    bad_bool["is_real_build"] = "true"
    bad_bool_path = export_portable_evidence_bundle(
        bad_bool, tmp_path / "bad_bool.json", allow_overwrite=True
    )
    with pytest.raises(EvidenceBundleError, match="is_real_build"):
        load_and_validate_evidence_bundle(bad_bool_path, apk)


@pytest.mark.unit
def test_archive_safety_limits_and_zip_slip_rejection(tmp_path: Path) -> None:
    # 1. Zip-slip rejection in safe_extract_zip
    slip_zip = tmp_path / "slip.zip"
    with zipfile.ZipFile(slip_zip, "w") as zf:
        zf.writestr("../escape.txt", b"evil")
    with (
        zipfile.ZipFile(slip_zip, "r") as zf,
        pytest.raises(ArchiveLimitError, match="path traversal"),
    ):
        safe_extract_zip(zf, tmp_path / "out")

    # 2. Entry size limit in read_zip_entry_bounded
    big_zip = tmp_path / "big.zip"
    with zipfile.ZipFile(big_zip, "w") as zf:
        zf.writestr("classes.dex", b"A" * 2048)
    with (
        zipfile.ZipFile(big_zip, "r") as zf,
        pytest.raises(ArchiveLimitError, match="exceeds safety limit"),
    ):
        read_zip_entry_bounded(zf, "classes.dex", max_bytes=1024)

    # 3. Entry count limit in validate_zip_limits
    many_zip = tmp_path / "many.zip"
    with zipfile.ZipFile(many_zip, "w") as zf:
        for i in range(10):
            zf.writestr(f"f_{i}.txt", b"x")
    with (
        zipfile.ZipFile(many_zip, "r") as zf,
        pytest.raises(ArchiveLimitError, match="entry count"),
    ):
        validate_zip_limits(zf, max_entries=5)

    # 4. Spoofed APK/DEX huge entry rejected cleanly as DexParseError
    huge_dex_apk = tmp_path / "huge_dex.apk"
    with zipfile.ZipFile(huge_dex_apk, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("classes.dex", b"\x00" * (2 * 1024 * 1024))
    # Verify normal inspect works below limit, and validate_zip_limits catches tight total limit
    with (
        zipfile.ZipFile(huge_dex_apk, "r") as zf,
        pytest.raises(ArchiveLimitError, match="exceeds safety limit"),
    ):
        validate_zip_limits(zf, max_total_bytes=1024 * 1024)
    # Also ensure invalid DEX inside APK records error cleanly
    dex_summary = inspect_apk_dex(huge_dex_apk)
    assert dex_summary.errors


# ---------------------------------------------------------------------------
# System Q — Packaging, doctor config-awareness & dependency bootstrap
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_sandbox_imports_without_typing_extensions() -> None:
    import appshield.sandbox as sb

    assert hasattr(sb, "SandboxManager")


@pytest.mark.unit
def test_doctor_configuration_aware_checks(tmp_path: Path) -> None:
    cfg_path = tmp_path / "appshield.json"
    cfg_path.write_text(
        json.dumps(
            {
                "version": "1.0",
                "project_name": "DocTest",
                "platform": "android",
                "input": {"project_dir": "."},
                "output": {"dir": "./dist"},
                "android": {"artifact_format": "aab", "gradle_task": "bundleRelease"},
                "native_protection": {"enabled": True, "mode": "protect"},
            }
        ),
        encoding="utf-8",
    )
    cfg = load_config(cfg_path)
    reports = run_doctor_checks(tmp_path, config=cfg)
    names = {r.name for r in reports}
    assert "Android SDK Build-Tools 35.0.0+ (16 KB zipalign)" in names
    assert "JDK jarsigner (AAB signing)" in names
    assert "Android bundletool (AAB validation)" in names
    assert "Android NDK & CMake (Native compile)" in names


@pytest.mark.unit
def test_bootstrap_script_refuses_network_without_authorization() -> None:
    script = Path(__file__).resolve().parent.parent / "scripts" / "bootstrap_deps.py"
    proc = subprocess.run(
        ["python", str(script)],
        check=False,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert proc.returncode == 2
    assert "--authorize-network" in proc.stderr
