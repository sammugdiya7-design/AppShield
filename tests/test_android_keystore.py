"""Tests for Stage E1 Opt-In Android Keystore Integration (FR-022)."""

from __future__ import annotations

import zipfile
from argparse import Namespace
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

from appshield.android_keystore import (
    KEYSTORE_CONFIG_ASSET,
    KEYSTORE_MANAGER_CLASS,
    AndroidKeystoreError,
    build_keystore_status_report,
    stage_android_keystore,
    verify_android_keystore_artifact,
)
from appshield.cli import cmd_doctor, cmd_keys
from appshield.config import (
    AndroidKeystoreConfig,
    ConfigValidationError,
    load_config,
    validate_android_keystore_config,
)
from appshield.dex import ApkDexSummary
from appshield.doctor import get_android_keystore_doctor_report
from appshield.verification.engine import VerificationEngine
from appshield.verify_formatters import format_report_markdown, format_report_terminal


def test_android_keystore_config_defaults_and_validation(tmp_path: Path) -> None:
    default_cfg = validate_android_keystore_config(None)
    assert default_cfg.enabled is False
    assert default_cfg.preferred_security_level == "tee"
    assert default_cfg.fallback_policy == "fail_closed"

    cfg_path = tmp_path / "appshield.yaml"
    proj_dir = tmp_path / "proj"
    proj_dir.mkdir()
    cfg_path.write_text(
        "\n".join(
            [
                "version: '1.0'",
                "project_name: KeystoreUnit",
                "platform: android",
                "input:",
                f"  project_dir: {proj_dir}",
                "output:",
                f"  dir: {tmp_path / 'out'}",
                "android_keystore:",
                "  enabled: true",
                "  key_alias_prefix: my_app_key",
                "  preferred_security_level: strongbox",
                "  fallback_policy: tee_only",
                "  require_user_authentication: true",
                "  invalidated_by_biometric_enrollment: true",
                "  allow_backup_of_encrypted_blobs: false",
                "  min_sdk_for_keystore: 28",
                "  rotation_retain_previous_generations: 2",
            ]
        ),
        encoding="utf-8",
    )
    loaded = load_config(cfg_path)
    assert loaded.android_keystore.enabled is True
    assert loaded.android_keystore.preferred_security_level == "strongbox"
    assert loaded.android_keystore.fallback_policy == "tee_only"
    assert loaded.android_keystore.min_sdk_for_keystore == 28
    assert loaded.to_dict()["android_keystore"]["key_alias_prefix"] == "my_app_key"


@pytest.mark.parametrize(
    "raw_ks",
    [
        "not_a_dict",
        {"unknown_key": True},
        {"enabled": "yes"},
        {"key_alias_prefix": "bad prefix!"},
        {"preferred_security_level": "hsm"},
        {"fallback_policy": "silent_downgrade"},
        {"min_sdk_for_keystore": 21},
        {"rotation_retain_previous_generations": 99},
    ],
)
def test_android_keystore_config_rejects_invalid_inputs(raw_ks: object) -> None:
    with pytest.raises(ConfigValidationError):
        validate_android_keystore_config(raw_ks)


def test_keystore_status_report_separates_local_and_attestation() -> None:
    disabled = build_keystore_status_report(AndroidKeystoreConfig(enabled=False))
    assert disabled.config_status == "UNAVAILABLE"
    assert disabled.hardware_attestation_verified is False

    pending = build_keystore_status_report(AndroidKeystoreConfig(enabled=True))
    assert pending.config_status == "SUPPORTED_BY_CONFIG"
    assert pending.local_observed_security_level == "RUNTIME_CAPABILITY_UNKNOWN"
    assert pending.runtime_verification_status == "RUNTIME_VERIFICATION_PENDING"
    assert pending.hardware_attestation_verified is False

    sw_rejected = build_keystore_status_report(
        AndroidKeystoreConfig(enabled=True, fallback_policy="fail_closed"),
        observed_level="SOFTWARE_BACKED",
        runtime_verified=True,
    )
    assert sw_rejected.local_observed_security_level == "SOFTWARE_BACKED"
    assert sw_rejected.runtime_verification_status == "SOFTWARE_BACKED"
    assert sw_rejected.hardware_attestation_verified is False
    assert any("allow_software" in r for r in sw_rejected.recovery_instructions)


def test_stage_and_verify_android_keystore_artifact(tmp_path: Path) -> None:
    with pytest.raises(AndroidKeystoreError):
        stage_android_keystore(
            app_module_dir=tmp_path / "app",
            cfg=AndroidKeystoreConfig(enabled=False),
        )

    cfg = AndroidKeystoreConfig(
        enabled=True,
        preferred_security_level="tee",
        fallback_policy="allow_software",
    )
    app_dir = tmp_path / "app"
    staged = stage_android_keystore(app_module_dir=app_dir, cfg=cfg)
    assert Path(staged["java_path"]).is_file()
    assert Path(staged["config_asset_path"]).is_file()
    java_src = Path(staged["java_path"]).read_text(encoding="utf-8")
    assert "class AppShieldKeystoreManager" in java_src
    assert "StrongBoxUnavailableException" in java_src
    assert "KeyPermanentlyInvalidatedException" in java_src

    apk_path = tmp_path / "sample.apk"
    with zipfile.ZipFile(apk_path, "w") as zf:
        zf.write(staged["config_asset_path"], f"assets/{KEYSTORE_CONFIG_ASSET}")

    desc = f"L{KEYSTORE_MANAGER_CLASS.replace('.', '/')};"
    dex_ok = ApkDexSummary(
        dex_files_count=1,
        dex_names=["classes.dex"],
        total_classes_count=1,
        total_strings_count=1,
        unique_class_descriptors=[desc],
        unique_strings=[],
        dex_files=[],
    )
    ok, status, failures, details = verify_android_keystore_artifact(
        apk_path=apk_path,
        dex_summary=dex_ok,
        keystore_config=cfg,
        observed_security_level="SOFTWARE_BACKED",
        runtime_executed=True,
    )
    assert ok is True
    assert status == "SOFTWARE_BACKED"
    assert failures == []
    assert details["hardware_attestation_verified"] is False

    # Missing DEX class fails closed
    dex_missing = ApkDexSummary(
        dex_files_count=1,
        dex_names=["classes.dex"],
        total_classes_count=0,
        total_strings_count=0,
        unique_class_descriptors=[],
        unique_strings=[],
        dex_files=[],
    )
    ok2, _, failures2, _ = verify_android_keystore_artifact(
        apk_path=apk_path,
        dex_summary=dex_missing,
        keystore_config=cfg,
    )
    assert ok2 is False
    assert any("Missing DEX class" in f for f in failures2)

    # VerificationEngine check_ks_01 + formatter coverage
    engine = VerificationEngine("KeystoreUnit")
    chk_skip = engine.check_ks_01(
        apk_path, keystore_config=AndroidKeystoreConfig(enabled=False)
    )
    assert chk_skip.status == "SKIPPED"

    chk_pass = engine.check_ks_01(
        apk_path,
        keystore_config=cfg,
        dex_summary=dex_ok,
        observed_security_level="SOFTWARE_BACKED",
        runtime_executed=True,
    )
    assert chk_pass.status == "PASS"
    assert chk_pass.outcome == "VERIFIED"

    report = engine.run_all_checks(
        apk_path=apk_path,
        android_keystore_config=cfg,
    )
    assert "android_keystore_status" in report.to_dict()
    assert "Android Keystore (FR-022)" in format_report_terminal(report)
    assert "Android Keystore (FR-022)" in format_report_markdown(report)


def test_doctor_and_keys_cli_keystore_reporting(
    capsys: pytest.CaptureFixture[str],
) -> None:
    doc = get_android_keystore_doctor_report(None)
    assert doc["config_status"] == "UNAVAILABLE"
    assert doc["hardware_attestation_verified"] is False

    rc_keys = cmd_keys(Namespace(keys_command="assess-hardware"))
    assert rc_keys == 0
    out_keys = capsys.readouterr().out
    assert "Android Keystore Status" in out_keys
    assert "REQUIRES_LIVE_DEVICE_ATTESTATION" in out_keys

    cmd_doctor(project_dir=None, config=None)
    out_doc = capsys.readouterr().out
    assert "Android Keystore Status" in out_doc
    assert "Hardware Attestation Verified : False" in out_doc
