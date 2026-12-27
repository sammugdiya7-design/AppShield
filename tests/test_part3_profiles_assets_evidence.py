"""Regression tests for Part 3: FR-021 profiles, FR-023 asset vault, evidence trust, and concurrency."""

import concurrent.futures
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from appshield.asset_vault import (
    ASSET_VAULT_INDEX,
    stage_asset_vault_android,
    verify_asset_vault_apk,
)
from appshield.config import (
    AppShieldConfig,
    ConfigValidationError,
    DataProtectionConfig,
    InputConfig,
    OutputConfig,
    apply_protection_profile,
)
from appshield.evidence_bundle import (
    EvidenceBundleError,
    build_portable_evidence_bundle,
    export_portable_evidence_bundle,
    load_and_validate_evidence_bundle,
    sign_portable_evidence_bundle,
)
from appshield.licensing import generate_ecdsa_keypair
from appshield.server_auth import EntitlementRecord, ServerAuthorizationService

pytestmark = pytest.mark.jvm


def _base_cfg(tmp_path: Path) -> AppShieldConfig:
    return AppShieldConfig(
        version="1.0",
        project_name="test_proj",
        platform="android",
        input=InputConfig(project_dir=tmp_path),
        output=OutputConfig(dir=tmp_path / "out"),
    )


def test_fr021_protection_profiles(tmp_path: Path) -> None:
    cfg_std = apply_protection_profile(_base_cfg(tmp_path), "standard")
    assert cfg_std.profile == "standard"
    assert cfg_std.verification.enabled is True
    assert cfg_std.data_protection.enabled is False

    cfg_enh = apply_protection_profile(_base_cfg(tmp_path), "enhanced")
    assert cfg_enh.profile == "enhanced"
    assert cfg_enh.data_protection.enabled is True
    assert cfg_enh.native_protection.enabled is True
    assert cfg_enh.native_protection.mode == "protect"
    assert cfg_enh.native_protection.enable_native_integrity is True

    cfg_max = apply_protection_profile(_base_cfg(tmp_path), "maximum")
    assert cfg_max.profile == "maximum"
    assert cfg_max.data_protection.vault_assets is True
    assert cfg_max.runtime_defense.enabled is True
    assert cfg_max.runtime_defense.detect_debugger is True
    assert cfg_max.licensing.enabled is False  # No key path -> does not fabricate key

    with pytest.raises(ConfigValidationError, match="Unsupported protection profile"):
        apply_protection_profile(_base_cfg(tmp_path), "ultra_fake")


def test_fr023_asset_vault_encrypts_and_verifies_apk(tmp_path: Path) -> None:
    mod_dir = tmp_path / "app"
    assets_dir = mod_dir / "src" / "main" / "assets"
    assets_dir.mkdir(parents=True)
    secret_json = assets_dir / "config_secrets.json"
    secret_json.write_text('{"api_secret":"PART3_ASSET_SECRET"}', encoding="utf-8")
    lic_json = assets_dir / "appshield_license.json"
    lic_json.write_text('{"keep":"system_e"}', encoding="utf-8")

    dp_cfg = DataProtectionConfig(enabled=True, vault_assets=True)
    ledger = stage_asset_vault_android(app_module_dir=mod_dir, cfg=dp_cfg)
    assert ledger.applied is True
    assert len(ledger.entries) == 1
    assert "appshield_license.json" in ledger.skipped_assets
    assert not secret_json.exists()
    enc_file = assets_dir / "config_secrets.json.enc"
    assert enc_file.is_file()
    assert b"PART3_ASSET_SECRET" not in enc_file.read_bytes()
    assert (
        mod_dir
        / "src"
        / "main"
        / "java"
        / "com"
        / "appshield"
        / "vault"
        / "AppShieldAssetVault.java"
    ).is_file()

    # Build valid APK zip
    apk_ok = tmp_path / "ok.apk"
    with zipfile.ZipFile(apk_ok, "w") as zf:
        zf.write(enc_file, "assets/config_secrets.json.enc")
        zf.write(assets_dir / ASSET_VAULT_INDEX, f"assets/{ASSET_VAULT_INDEX}")
    ok, issues = verify_asset_vault_apk(apk_ok, ledger)
    assert ok is True
    assert issues == []

    # Build leaked plaintext APK zip -> must FAIL
    apk_bad = tmp_path / "bad.apk"
    with zipfile.ZipFile(apk_bad, "w") as zf:
        zf.write(enc_file, "assets/config_secrets.json.enc")
        zf.writestr("assets/config_secrets.json", '{"api_secret":"PART3_ASSET_SECRET"}')
        zf.write(assets_dir / ASSET_VAULT_INDEX, f"assets/{ASSET_VAULT_INDEX}")
    bad_ok, bad_issues = verify_asset_vault_apk(apk_bad, ledger)
    assert bad_ok is False
    assert any("Plaintext asset leaked" in msg for msg in bad_issues)


def test_evidence_bundle_provenance_duplicate_keys_and_signature(
    tmp_path: Path,
) -> None:
    apk = tmp_path / "sample.apk"
    apk.write_bytes(b"PK\x03\x04sample")
    priv_p = tmp_path / "ev_priv.pem"
    pub_p = tmp_path / "ev_pub.b64"
    generate_ecdsa_keypair(priv_p, pub_p, overwrite=True)
    priv_b64 = priv_p.read_text(encoding="utf-8")
    pub_b64 = pub_p.read_text(encoding="utf-8")

    bundle = build_portable_evidence_bundle(apk_path=apk, vault_applied=False)
    unsigned_path = export_portable_evidence_bundle(bundle, tmp_path / "unsigned.json")

    loaded_unverified = load_and_validate_evidence_bundle(unsigned_path, apk)
    assert loaded_unverified["_evidence_provenance"] == "UNVERIFIED_SIDECAR"

    # Public key provided -> unsigned bundle MUST fail closed
    with pytest.raises(EvidenceBundleError, match="unsigned"):
        load_and_validate_evidence_bundle(unsigned_path, apk, public_key_b64=pub_b64)

    # Signed bundle -> AUTHENTICATED
    signed = sign_portable_evidence_bundle(bundle, priv_b64)
    signed_path = export_portable_evidence_bundle(signed, tmp_path / "signed.json")
    loaded_auth = load_and_validate_evidence_bundle(
        signed_path, apk, public_key_b64=pub_b64
    )
    assert loaded_auth["_evidence_provenance"] == "AUTHENTICATED"

    # Tampered signed bundle -> MUST fail
    tampered = dict(signed)
    tampered["build_id"] = "evil_override"
    tampered_path = export_portable_evidence_bundle(
        tampered, tmp_path / "tampered.json"
    )
    with pytest.raises(EvidenceBundleError, match="signature verification FAILED"):
        load_and_validate_evidence_bundle(tampered_path, apk, public_key_b64=pub_b64)

    # Duplicate JSON keys -> MUST fail
    dup_path = tmp_path / "dup.json"
    dup_path.write_text(
        '{"schema_version":"1.0","schema_version":"2.0","apk_sha256":"'
        + "a" * 64
        + '"}',
        encoding="utf-8",
    )
    with pytest.raises(EvidenceBundleError, match="Duplicate"):
        load_and_validate_evidence_bundle(dup_path, apk)


def test_server_auth_concurrent_single_use_nonce(tmp_path: Path) -> None:
    priv_p = tmp_path / "srv_priv.pem"
    pub_p = tmp_path / "srv_pub.b64"
    generate_ecdsa_keypair(priv_p, pub_p, overwrite=True)
    svc = ServerAuthorizationService(
        server_private_key_b64=priv_p.read_text(encoding="utf-8"),
        server_public_key_b64=pub_p.read_text(encoding="utf-8"),
    )
    svc.register_entitlement(
        EntitlementRecord(
            license_id="lic-conc",
            package_name="com.example.conc",
            expected_cert_sha256="aa" * 32,
            expires_at_utc=datetime.now(timezone.utc) + timedelta(days=10),
        )
    )
    nonce = svc.issue_challenge()["nonce"]

    def _call(_: int) -> int:
        code, _env = svc.authorize(
            {
                "nonce": nonce,
                "license_id": "lic-conc",
                "package_name": "com.example.conc",
                "signing_cert_sha256": "aa" * 32,
            }
        )
        return code

    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as pool:
        codes = list(pool.map(_call, range(10)))

    assert codes.count(200) == 1
    assert codes.count(403) == 9
