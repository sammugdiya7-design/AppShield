"""Additional regression tests for Workstream F coverage toward 90%."""

from __future__ import annotations

import json
import zipfile
from pathlib import Path

import pytest

from appshield.adapters.android_preflight import (
    contains_dontobfuscate_directive,
    contains_dontshrink_directive,
    contains_unobfuscated_keep_directive,
    extract_manifest_entry_points,
    validate_prebuild_signing_config,
)
from appshield.config import SigningConfig
from appshield.verification.engine import VerificationEngine

pytestmark = pytest.mark.unit


def test_android_preflight_directives_and_manifest_extraction(tmp_path: Path) -> None:
    assert contains_dontobfuscate_directive("# comment\n-dontobfuscate\n") is True
    assert contains_dontobfuscate_directive("# -dontobfuscate\n-keep class A") is False
    assert contains_dontshrink_directive("-dontshrink") is True
    assert contains_dontshrink_directive("# -dontshrink") is False
    assert contains_unobfuscated_keep_directive("-keep class Foo { *; }", "Foo") is True
    assert (
        contains_unobfuscated_keep_directive(
            "-keep,allowobfuscation class Foo { *; }", "Foo"
        )
        is False
    )

    proj = tmp_path / "proj"
    man = proj / "app" / "src" / "main" / "AndroidManifest.xml"
    man.parent.mkdir(parents=True)
    man.write_text(
        """<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.demo">
  <application>
    <activity android:name=".MainActivity"/>
    <service android:name="com.example.demo.SyncService"/>
  </application>
</manifest>""",
        encoding="utf-8",
    )
    entries = extract_manifest_entry_points(proj)
    assert "com.example.demo.MainActivity" in entries
    assert "com.example.demo.SyncService" in entries


def test_signing_validation_error_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bad_ks = tmp_path / "empty.jks"
    bad_ks.write_bytes(b"")
    cfg = SigningConfig(
        enabled=True,
        is_production=False,
        keystore_path=bad_ks,
        key_alias="alias",
        keystore_password_env="MISSING_KS_ENV_VAR_XYZ",
        key_password_env="MISSING_KEY_ENV_VAR_XYZ",
    )
    monkeypatch.delenv("MISSING_KS_ENV_VAR_XYZ", raising=False)
    monkeypatch.delenv("MISSING_KEY_ENV_VAR_XYZ", raising=False)
    errs = validate_prebuild_signing_config(cfg, allow_production_signing=False)
    assert len(errs) >= 1


def test_verification_engine_disabled_checks_and_aab_path(tmp_path: Path) -> None:
    aab = tmp_path / "app.aab"
    with zipfile.ZipFile(aab, "w") as zf:
        zf.writestr("BundleConfig.pb", b"cfg")
        zf.writestr("base/manifest/AndroidManifest.xml", b"man")

    engine = VerificationEngine("CovTest")
    from appshield.config import VerificationConfig

    rep = engine.run_all_checks(
        apk_path=aab,
        verification_config=VerificationConfig(enabled=False),
    )
    assert rep.is_verified_protected is False
    assert rep.summary["skipped"] > 0
    assert json.loads(rep.to_json())["project_name"] == "CovTest"
