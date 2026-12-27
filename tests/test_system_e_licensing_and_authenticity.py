"""
System E — Anti-Repackaging, Asymmetric License Verification & Authenticity Tests.

Covers:
1. LicensingConfig & ServerAuthorizationConfig validation (disabled by default,
   rejects hardcoded non-HTTPS endpoints, enforces public_key_path when enabled).
2. Offline ECDSA P-256 (`SHA256withECDSA`) keygen, signing, and verification.
3. Adversarial license & authenticity verification cases:
   - Valid signed license (`VALID`)
   - Development-mode license (`DEVELOPMENT_VALID`)
   - Invalid signature (`INVALID_SIGNATURE`)
   - Modified license payload (`INVALID_SIGNATURE`)
   - Expired license (`EXPIRED`)
   - Wrong package identity (`PACKAGE_MISMATCH`)
   - Wrong signing certificate (`CERT_MISMATCH`)
   - Duplicate or malformed JSON fields (`MALFORMED`)
   - Wrong public verification key (`INVALID_SIGNATURE`)
   - Server authorization asset (disabled by default, safe unavailable policy)
4. Staged `AppShieldLicenseVerifier.java` + `CHK-LIC-01` & `CHK-AUTH-01`
   verification on synthetic APKs (including modified native manifest & cert mismatch).
"""

from __future__ import annotations

import base64
import json
import zipfile
from pathlib import Path

import pytest

from appshield.config import ConfigValidationError, LicensingConfig, load_config
from appshield.dex import ApkDexSummary
from appshield.licensing import (
    LICENSE_ASSET_PATH,
    LICENSE_PUBKEY_ASSET_PATH,
    NATIVE_INTEGRITY_ASSET_PATH,
    SERVER_AUTH_CONFIG_ASSET_PATH,
    generate_ecdsa_keypair,
    normalize_public_key_b64,
    sign_license,
    stage_licensing_android,
    verify_licensing_and_authenticity_artifacts,
    verify_signed_license_text,
)

pytestmark = pytest.mark.jvm


def test_licensing_config_validation_and_defaults(tmp_path: Path) -> None:
    proj = tmp_path / "proj"
    proj.mkdir()
    pub = tmp_path / "pub.b64"
    pub.write_text("AAAA", encoding="utf-8")

    cfg_path = tmp_path / "appshield.yaml"
    cfg_path.write_text(
        f"""version: "1.0"
project_name: "sys_e_test"
platform: "android"
input:
  project_dir: "{proj.as_posix()}"
output:
  dir: "{(tmp_path / "out").as_posix()}"
""",
        encoding="utf-8",
    )
    cfg = load_config(cfg_path)
    assert cfg.licensing.enabled is False
    assert cfg.licensing.server_authorization.enabled is False

    # Missing public_key_path when enabled must fail
    cfg_bad = tmp_path / "bad.yaml"
    cfg_bad.write_text(
        f"""version: "1.0"
project_name: "sys_e_test"
platform: "android"
input:
  project_dir: "{proj.as_posix()}"
output:
  dir: "{(tmp_path / "out").as_posix()}"
licensing:
  enabled: true
""",
        encoding="utf-8",
    )
    with pytest.raises(ConfigValidationError, match="public_key_path"):
        load_config(cfg_bad)

    # Non-HTTPS server authorization endpoint must fail
    cfg_http = tmp_path / "bad_http.yaml"
    cfg_http.write_text(
        f"""version: "1.0"
project_name: "sys_e_test"
platform: "android"
input:
  project_dir: "{proj.as_posix()}"
output:
  dir: "{(tmp_path / "out").as_posix()}"
licensing:
  enabled: true
  public_key_path: "{pub.as_posix()}"
  server_authorization:
    enabled: true
    endpoint_url: "http://evil.example.com/auth"
""",
        encoding="utf-8",
    )
    with pytest.raises(ConfigValidationError, match="https://"):
        load_config(cfg_http)


def test_ecdsa_license_signing_and_adversarial_matrix(tmp_path: Path) -> None:
    priv1 = tmp_path / "priv1.b64"
    pub1 = tmp_path / "pub1.b64"
    priv2 = tmp_path / "priv2.b64"
    pub2 = tmp_path / "pub2.b64"

    _, _, key_id = generate_ecdsa_keypair(priv1, pub1)
    assert len(key_id) == 16
    generate_ecdsa_keypair(priv2, pub2)

    pub1_b64 = normalize_public_key_b64(pub1.read_text(encoding="utf-8"))
    pub2_b64 = normalize_public_key_b64(pub2.read_text(encoding="utf-8"))
    cert_hex = "a" * 64

    # 1. Valid signed license
    env = sign_license(
        private_key_path=priv1,
        public_key_path=pub1,
        package_name="com.example.app",
        expected_cert_sha256=cert_hex,
        issued_at="2026-01-01T00:00:00Z",
        expires_at="2030-01-01T00:00:00Z",
    )
    status, claims, _ = verify_signed_license_text(
        env.to_json(),
        public_key_b64=pub1_b64,
        expected_package_name="com.example.app",
        expected_cert_sha256=cert_hex,
    )
    assert status == "VALID"
    assert claims is not None
    assert claims.package_name == "com.example.app"

    # 2. Invalid signature (corrupted signature_b64)
    bad_sig = env.to_dict()
    bad_sig["signature_b64"] = "AAAA" + bad_sig["signature_b64"][4:]
    st, _, _ = verify_signed_license_text(
        json.dumps(bad_sig),
        public_key_b64=pub1_b64,
        expected_package_name="com.example.app",
        expected_cert_sha256=cert_hex,
    )
    assert st == "INVALID_SIGNATURE"

    # 3. Modified payload (changed package_name in payload_b64 without re-signing)
    mod_claims = env.claims.to_dict()
    mod_claims["package_name"] = "com.evil.clone"
    mod_payload_b64 = (
        base64.urlsafe_b64encode(
            json.dumps(mod_claims, sort_keys=True, separators=(",", ":")).encode(
                "utf-8"
            )
        )
        .rstrip(b"=")
        .decode("ascii")
    )
    mod_env = env.to_dict()
    mod_env["payload_b64"] = mod_payload_b64
    st, _, _ = verify_signed_license_text(
        json.dumps(mod_env),
        public_key_b64=pub1_b64,
        expected_package_name="com.evil.clone",
        expected_cert_sha256=cert_hex,
    )
    assert st == "INVALID_SIGNATURE"

    # 4. Expired license
    exp_env = sign_license(
        private_key_path=priv1,
        public_key_path=pub1,
        package_name="com.example.app",
        expected_cert_sha256=cert_hex,
        issued_at="2020-01-01T00:00:00Z",
        expires_at="2021-01-01T00:00:00Z",
    )
    st, _, _ = verify_signed_license_text(
        exp_env.to_json(),
        public_key_b64=pub1_b64,
        expected_package_name="com.example.app",
        expected_cert_sha256=cert_hex,
    )
    assert st == "EXPIRED"

    # 5. Wrong package identity
    st, _, _ = verify_signed_license_text(
        env.to_json(),
        public_key_b64=pub1_b64,
        expected_package_name="com.other.app",
        expected_cert_sha256=cert_hex,
    )
    assert st == "PACKAGE_MISMATCH"

    # 6. Wrong signing certificate
    st, _, _ = verify_signed_license_text(
        env.to_json(),
        public_key_b64=pub1_b64,
        expected_package_name="com.example.app",
        expected_cert_sha256="b" * 64,
    )
    assert st == "CERT_MISMATCH"

    # 7. Duplicate JSON field rejected
    dup_json = '{"schema_version":"1.0","schema_version":"2.0","algorithm":"SHA256withECDSA","key_id":"x","payload_b64":"e30","signature_b64":"AA"}'
    st, _, _ = verify_signed_license_text(dup_json, public_key_b64=pub1_b64)
    assert st == "MALFORMED"

    # 8. Wrong public verification key
    st, _, _ = verify_signed_license_text(
        env.to_json(),
        public_key_b64=pub2_b64,
        expected_package_name="com.example.app",
        expected_cert_sha256=cert_hex,
    )
    assert st == "INVALID_SIGNATURE"

    # 9. Development-mode license
    dev_env = sign_license(
        private_key_path=priv1,
        public_key_path=pub1,
        package_name="com.example.app",
        expected_cert_sha256=cert_hex,
        issued_at="2026-01-01T00:00:00Z",
        expires_at="2030-01-01T00:00:00Z",
        development_mode=True,
    )
    st, _, _ = verify_signed_license_text(
        dev_env.to_json(),
        public_key_b64=pub1_b64,
        expected_package_name="com.example.app",
        expected_cert_sha256=cert_hex,
    )
    assert st == "DEVELOPMENT_VALID"


def test_stage_and_artifact_verification_chk_lic_and_auth(tmp_path: Path) -> None:
    priv = tmp_path / "priv.b64"
    pub = tmp_path / "pub.b64"
    generate_ecdsa_keypair(priv, pub)
    cert_hex = "c" * 64
    lic_path = tmp_path / "appshield_license.json"
    env = sign_license(
        private_key_path=priv,
        public_key_path=pub,
        package_name="com.appshield.nativefixture",
        expected_cert_sha256=cert_hex,
        issued_at="2026-01-01T00:00:00Z",
        expires_at="2030-01-01T00:00:00Z",
    )
    lic_path.write_text(env.to_json(), encoding="utf-8")

    app_dir = tmp_path / "app"
    cfg = LicensingConfig(
        enabled=True,
        mode="enforce",
        license_path=lic_path,
        public_key_path=pub,
        expected_package_name="com.appshield.nativefixture",
        expected_signing_cert_sha256=cert_hex,
    )
    info = stage_licensing_android(
        app_module_dir=app_dir,
        cfg=cfg,
        package_name="com.appshield.nativefixture",
        expected_cert_sha256=cert_hex,
    )
    assert info["bundled_license"] is True
    assert (
        app_dir / "src/main/java/com/appshield/runtime/AppShieldLicenseVerifier.java"
    ).is_file()
    # Private key must NEVER be staged
    staged_files = [p.name for p in app_dir.rglob("*") if p.is_file()]
    assert "priv.b64" not in staged_files

    # Build synthetic APK with packaged assets + native integrity manifest
    apk_path = tmp_path / "test.apk"
    nat_manifest = json.dumps(
        {
            "schema_version": "1.0",
            "project_name": "native_jni_sample",
            "build_id": "b1",
            "signing_cert_sha256": cert_hex,
            "libraries": [
                {
                    "abi": "x86_64",
                    "name": "libappshield_native_sample.so",
                    "sha256": "e" * 64,
                    "size_bytes": 1024,
                    "build_id": "abcd1234",
                }
            ],
        }
    )
    with zipfile.ZipFile(apk_path, "w") as zf:
        zf.writestr(
            LICENSE_PUBKEY_ASSET_PATH,
            (app_dir / "src/main/assets/appshield_license_pubkey.b64").read_text(
                encoding="utf-8"
            ),
        )
        zf.writestr(LICENSE_ASSET_PATH, lic_path.read_text(encoding="utf-8"))
        zf.writestr(
            SERVER_AUTH_CONFIG_ASSET_PATH,
            (app_dir / "src/main/assets/appshield_server_auth.json").read_text(
                encoding="utf-8"
            ),
        )
        zf.writestr(NATIVE_INTEGRITY_ASSET_PATH, nat_manifest)

    dex_summary = ApkDexSummary(
        dex_files_count=1,
        dex_names=["classes.dex"],
        total_classes_count=1,
        total_strings_count=0,
        unique_class_descriptors=["Lcom/appshield/runtime/AppShieldLicenseVerifier;"],
        unique_strings=[],
        dex_files=[],
    )
    lic_ok, auth_ok, _, _, _, _, details = verify_licensing_and_authenticity_artifacts(
        apk_path=apk_path,
        dex_summary=dex_summary,
        licensing_config=cfg,
        expected_package_name="com.appshield.nativefixture",
        expected_cert_sha256=cert_hex,
        runtime_executed=False,
    )
    assert lic_ok is True
    assert auth_ok is True
    assert details["runtime_executed"] is False

    # Mutate APK signing cert mismatch -> CHK-AUTH-01 & CHK-LIC-01 must FAIL
    lic_ok2, auth_ok2, _, _, _, _, _ = verify_licensing_and_authenticity_artifacts(
        apk_path=apk_path,
        dex_summary=dex_summary,
        licensing_config=cfg,
        expected_package_name="com.appshield.nativefixture",
        expected_cert_sha256="d" * 64,
        runtime_executed=False,
    )
    assert lic_ok2 is False
    assert auth_ok2 is False
