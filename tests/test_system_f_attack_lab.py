"""
System F — Independent Attack Lab Regression Tests.
"""

from __future__ import annotations

import json
import zipfile
from pathlib import Path

import pytest

from appshield.attack_lab import (
    detect_environment_capabilities,
    run_static_and_artifact_attack_suite,
)
from appshield.licensing import (
    LICENSE_ASSET_PATH,
    LICENSE_PUBKEY_ASSET_PATH,
    generate_ecdsa_keypair,
    normalize_public_key_b64,
    sign_license,
)

pytestmark = pytest.mark.jvm


def test_attack_lab_detects_capabilities_and_runs_isolated_suite(
    tmp_path: Path,
) -> None:
    caps = detect_environment_capabilities()
    assert caps.arm64_runtime_available is False
    assert caps.ps16k_runtime_available is False

    priv = tmp_path / "priv.b64"
    pub = tmp_path / "pub.b64"
    generate_ecdsa_keypair(priv, pub)
    cert_hex = "a" * 64
    env = sign_license(
        private_key_path=priv,
        public_key_path=pub,
        package_name="com.appshield.nativefixture",
        expected_cert_sha256=cert_hex,
        issued_at="2026-01-01T00:00:00Z",
        expires_at="2030-01-01T00:00:00Z",
    )

    apk = tmp_path / "sample.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("classes.dex", b"dex\n037\x00" + b"\x00" * 64)
        zf.writestr(
            LICENSE_PUBKEY_ASSET_PATH,
            normalize_public_key_b64(pub.read_text(encoding="utf-8")) + "\n",
        )
        zf.writestr(LICENSE_ASSET_PATH, env.to_json())

    report = run_static_and_artifact_attack_suite(
        apk_path=apk,
        public_key_path=pub,
        expected_package_name="com.appshield.nativefixture",
        expected_cert_sha256=cert_hex,
    )
    counts = report.summary_counts()
    assert counts["TEST_ERROR"] == 0
    by_id = {r.scenario_id: r for r in report.results}
    assert by_id["F2-STR-01"].outcome == "ATTACK_BLOCKED"
    assert by_id["F2-RES-01"].outcome == "ATTACK_BLOCKED"
    assert by_id["F5-LIC-DUP-01"].outcome == "ATTACK_DETECTED"
    assert by_id["F5-LIC-PKG-01"].outcome == "ATTACK_DETECTED"
    assert by_id["F5-BYPASS-PUBKEY-01"].outcome == "ATTACK_SUCCESSFUL"
    assert any(f.finding_id == "FND-SYS-E-01" for f in report.findings)
    parsed = json.loads(report.to_json())
    assert parsed["summary"]["ATTACK_SUCCESSFUL"] >= 1
