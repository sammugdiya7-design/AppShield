"""
System G — Security Remediation, Packaging & Release Readiness Tests.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from appshield.config import RuntimeDefenseConfig
from appshield.runtime_defense import (
    generate_hmac_key_and_shares,
    stage_runtime_defense_android,
)

pytestmark = pytest.mark.unit


def test_g2_rtd_nat_01_checks_packaged_apk_libs_and_allowed_list(
    tmp_path: Path,
) -> None:
    app_dir = tmp_path / "app"
    (app_dir / "src" / "main").mkdir(parents=True)
    (app_dir / "src" / "main" / "AndroidManifest.xml").write_text(
        '<manifest package="com.example.app"><application /></manifest>',
        encoding="utf-8",
    )
    cfg = RuntimeDefenseConfig(
        enabled=True,
        mode="enforce",
        allowed_unexpected_libraries=["libcustom_ok.so"],
    )
    key, sa, sb = generate_hmac_key_and_shares()
    java_path, _, _ = stage_runtime_defense_android(
        staging_dir=tmp_path,
        app_module_dir=app_dir,
        cfg=cfg,
        expected_cert_sha256="a" * 64,
        expected_lib_names=("libnative_app.so",),
        hmac_key=key,
        share_a=sa,
        share_b=sb,
        licensing_enabled=True,
    )
    src = java_path.read_text(encoding="utf-8")
    assert 'extractJsonString(nativeJson, "abi")' in src
    assert "new ZipFile(sourceDir)" in src
    assert "allowedSet.contains(pkgLib)" in src
    assert "libcustom_ok.so" in src
