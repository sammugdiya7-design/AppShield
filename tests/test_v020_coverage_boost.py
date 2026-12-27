"""Additional regression and edge-case tests for AppShield v0.2.0 (coverage & verification correctness)."""

from __future__ import annotations

import zipfile
from pathlib import Path
from unittest.mock import patch

import pytest

from appshield.aab import AabError, inspect_aab
from appshield.artifacts import (
    ArtifactTypeError,
    describe_artifact,
    detect_artifact_kind,
)
from appshield.asset_vault import (
    AssetVaultEntry,
    AssetVaultLedger,
    verify_asset_vault_apk,
)
from appshield.bundletool import (
    BundletoolError,
    BundletoolInfo,
    build_apks_from_aab,
    find_bundletool,
    get_device_spec,
    install_apks,
)
from appshield.config import SigningConfig
from appshield.gradle import (
    ArtifactExtractionError,
    locate_build_aab,
    validate_aab_file,
)
from appshield.licensing import (
    generate_ecdsa_keypair,
    sign_license,
    verify_licensing_and_authenticity_artifacts,
)
from appshield.mapping import parse_r8_mapping
from appshield.signing import (
    ProductionSigningError,
    SigningCredentialError,
    SigningError,
    sign_aab,
    sign_and_verify_aab,
    verify_aab_signature,
    verify_artifact_signature,
)
from appshield.verify import VerificationEngine

pytestmark = pytest.mark.jvm


def _make_minimal_dex(
    class_desc: str = "Lcom/example/MainActivity;", extra_str: str = "hello"
) -> bytes:
    """Build a minimal valid DEX 035 byte stream with 2 strings and 1 class."""
    import struct
    import zlib

    strings = sorted({class_desc, extra_str})
    string_data = bytearray()
    string_offs: list[int] = []
    n_str = len(strings)
    str_ids_off = 112
    type_ids_off = str_ids_off + 4 * n_str
    class_defs_off = type_ids_off + 4
    data_off = class_defs_off + 32

    for s in strings:
        string_offs.append(data_off + len(string_data))
        b = s.encode("utf-8")
        string_data.append(len(b))
        string_data.extend(b)
        string_data.append(0)

    while len(string_data) % 4 != 0:
        string_data.append(0)

    total_size = data_off + len(string_data)
    buf = bytearray(total_size)
    buf[0:8] = b"dex\n035\x00"
    struct.pack_into("<I", buf, 32, total_size)
    struct.pack_into("<I", buf, 36, 112)
    struct.pack_into("<I", buf, 40, 0x12345678)
    struct.pack_into("<I", buf, 56, n_str)
    struct.pack_into("<I", buf, 60, str_ids_off)
    struct.pack_into("<I", buf, 64, 1)
    struct.pack_into("<I", buf, 68, type_ids_off)
    struct.pack_into("<I", buf, 96, 1)
    struct.pack_into("<I", buf, 100, class_defs_off)
    struct.pack_into("<I", buf, 104, len(string_data))
    struct.pack_into("<I", buf, 108, data_off)

    for idx, off in enumerate(string_offs):
        struct.pack_into("<I", buf, str_ids_off + 4 * idx, off)

    cls_str_idx = strings.index(class_desc)
    struct.pack_into("<I", buf, type_ids_off, cls_str_idx)
    struct.pack_into("<IIIIIIII", buf, class_defs_off, 0, 1, 0xFFFFFFFF, 0, 0, 0, 0, 0)
    buf[data_off:] = string_data

    adler = zlib.adler32(buf[12:]) & 0xFFFFFFFF
    struct.pack_into("<I", buf, 8, adler)
    return bytes(buf)


def _write_synthetic_aab(
    path: Path,
    *,
    with_bundle_config: bool = True,
    with_dex: bool = True,
    extra_entries: dict[str, bytes] | None = None,
) -> Path:
    dex_bytes = _make_minimal_dex()
    with zipfile.ZipFile(path, "w") as zf:
        if with_bundle_config:
            zf.writestr("BundleConfig.pb", b"\x08\x01")
        zf.writestr("base/manifest/AndroidManifest.xml", b"<manifest/>")
        zf.writestr("base/resources.pb", b"\x00")
        if with_dex:
            zf.writestr("base/dex/classes.dex", dex_bytes)
        zf.writestr("base/assets/config.json", b'{"ok":true}')
        if extra_entries:
            for k, v in extra_entries.items():
                zf.writestr(k, v)
    return path


def test_artifacts_split_apk_and_errors(tmp_path: Path) -> None:
    missing = tmp_path / "missing.apk"
    with pytest.raises(ArtifactTypeError):
        detect_artifact_kind(missing)

    bad_zip = tmp_path / "not_a_zip.apk"
    bad_zip.write_bytes(b"not a zip")
    with pytest.raises(ArtifactTypeError):
        detect_artifact_kind(bad_zip)

    split_apk = tmp_path / "split_config.arm64_v8a.apk"
    with zipfile.ZipFile(split_apk, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"<manifest/>")
        zf.writestr("lib/arm64-v8a/libfoo.so", b"\x7fELF")
    assert detect_artifact_kind(split_apk) == "split_apk"
    desc = describe_artifact(split_apk)
    assert desc.kind == "split_apk"
    assert "arm64-v8a" in desc.abis


def test_aab_and_gradle_error_paths(tmp_path: Path) -> None:
    bad_aab = tmp_path / "corrupt.aab"
    bad_aab.write_bytes(b"corrupt")
    with pytest.raises(AabError):
        inspect_aab(bad_aab)
    with pytest.raises(ArtifactExtractionError):
        validate_aab_file(bad_aab)

    empty_aab = tmp_path / "empty.aab"
    empty_aab.write_bytes(b"")
    with pytest.raises(ArtifactExtractionError):
        validate_aab_file(empty_aab)

    # Ambiguous AABs in bundle output directory
    bundle_dir = tmp_path / "app" / "build" / "outputs" / "bundle" / "release"
    bundle_dir.mkdir(parents=True)
    _write_synthetic_aab(bundle_dir / "other-one.aab")
    _write_synthetic_aab(bundle_dir / "other-two.aab")
    with pytest.raises(ArtifactExtractionError):
        locate_build_aab(tmp_path, module_name="app", build_variant="release")


def test_bundletool_error_and_device_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bt_jar = tmp_path / "bundletool-all-1.17.2.jar"
    bt_jar.write_bytes(b"PK\x03\x04")
    monkeypatch.setenv("APPSHIELD_BUNDLETOOL_PATH", str(bt_jar))
    with patch("appshield.bundletool._probe_bundletool_version", return_value="1.17.2"):
        found = find_bundletool()
    assert found is not None and found.path == bt_jar.resolve()

    bt = BundletoolInfo("jar", bt_jar, "1.17.2")
    aab = _write_synthetic_aab(tmp_path / "app.aab")
    out_apks = tmp_path / "out.apks"

    # Missing device spec
    with pytest.raises(BundletoolError):
        build_apks_from_aab(aab, out_apks, bundletool=bt, mode="device_spec")

    # Incomplete signing config
    with pytest.raises(BundletoolError):
        build_apks_from_aab(
            aab,
            out_apks,
            bundletool=bt,
            signing_config=SigningConfig(enabled=True),
        )

    # Unset password env vars
    ks = tmp_path / "k.jks"
    ks.write_bytes(b"jks")
    monkeypatch.delenv("MISSING_KS_ENV", raising=False)
    monkeypatch.delenv("MISSING_KEY_ENV", raising=False)
    with pytest.raises(BundletoolError):
        build_apks_from_aab(
            aab,
            out_apks,
            bundletool=bt,
            signing_config=SigningConfig(
                enabled=True,
                keystore_path=ks,
                key_alias="k",
                keystore_password_env="MISSING_KS_ENV",
                key_password_env="MISSING_KEY_ENV",
            ),
        )

    # Overwrite guard
    out_apks.write_bytes(b"exists")
    with pytest.raises(BundletoolError):
        build_apks_from_aab(aab, out_apks, bundletool=bt, overwrite=False)

    # get_device_spec and install_apks success & failure
    spec_out = tmp_path / "spec.json"
    with patch("appshield.bundletool.subprocess.run") as mock_run:

        def _write_spec(_cmd, **_kwargs):  # type: ignore[no-untyped-def]
            spec_out.write_text('{"supportedAbis":["x86_64"]}', encoding="utf-8")
            return type("R", (), {"returncode": 0, "stdout": "ok", "stderr": ""})()

        mock_run.side_effect = _write_spec
        assert get_device_spec(spec_out, bundletool=bt) == spec_out.resolve()
        assert spec_out.is_file()

        mock_run.side_effect = None
        mock_run.return_value.returncode = 0
        mock_run.return_value.stdout = "ok"
        mock_run.return_value.stderr = ""
        ok_inst, _ = install_apks(out_apks, bundletool=bt, device_id="emulator-5554")
        assert ok_inst is True

        mock_run.return_value.returncode = 1
        mock_run.return_value.stderr = "adb error"
        with pytest.raises(BundletoolError):
            get_device_spec(spec_out, bundletool=bt)
        ok_fail, _ = install_apks(out_apks, bundletool=bt)
        assert ok_fail is False


def test_aab_signing_guards_and_mocked_jarsigner(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    aab = _write_synthetic_aab(tmp_path / "app-unsigned.aab")
    ks = tmp_path / "test.jks"
    ks.write_bytes(b"jks")
    monkeypatch.setenv("TEST_KS_PW", "secret")

    # Production signing guard
    with pytest.raises(ProductionSigningError):
        sign_aab(
            aab,
            tmp_path / "prod.aab",
            ks,
            "alias",
            "TEST_KS_PW",
            is_production=True,
            allow_production_signing=False,
        )

    # Missing credentials
    with pytest.raises(SigningCredentialError):
        sign_and_verify_aab(
            aab,
            tmp_path / "out",
            signing_config=SigningConfig(enabled=True),
        )

    # Mocked jarsigner sign + verify
    fake_js = tmp_path / "jarsigner.exe"
    fake_js.write_bytes(b"exe")
    out_signed = tmp_path / "signed.aab"

    def _fake_js(cmd, **_kwargs):  # type: ignore[no-untyped-def]
        if "-signedjar" in cmd:
            _write_synthetic_aab(out_signed)
            return type(
                "R", (), {"returncode": 0, "stdout": "jar signed.", "stderr": ""}
            )()
        return type(
            "R",
            (),
            {
                "returncode": 0,
                "stdout": "X.509, CN=Test\njar verified.",
                "stderr": "",
            },
        )()

    with patch("appshield.signing.subprocess.run", side_effect=_fake_js):
        res_path = sign_aab(
            aab,
            out_signed,
            ks,
            "alias",
            "TEST_KS_PW",
            jarsigner_path=fake_js,
            overwrite=True,
        )
        assert res_path.is_file()
        ver = verify_aab_signature(res_path, jarsigner_path=fake_js)
        assert ver.is_valid is True
        assert ver.signer_certificate_dn == "CN=Test"

    # jarsigner failure
    with patch("appshield.signing.subprocess.run") as mock_run:
        mock_run.return_value.returncode = 1
        mock_run.return_value.stdout = "unsigned"
        mock_run.return_value.stderr = ""
        ver_fail = verify_aab_signature(out_signed, jarsigner_path=fake_js)
        assert ver_fail.is_valid is False
        with pytest.raises(SigningError):
            sign_aab(
                aab,
                out_signed,
                ks,
                "alias",
                "TEST_KS_PW",
                jarsigner_path=fake_js,
                overwrite=True,
            )


def test_verify_chk_aab_01_failures_and_asset_vault_aab(tmp_path: Path) -> None:
    engine = VerificationEngine(project_name="demo")
    # Missing AAB
    r_missing = engine.check_aab_01(tmp_path / "missing.aab", None)
    assert r_missing.status == "FAIL"

    # Missing BundleConfig.pb
    no_bc = _write_synthetic_aab(tmp_path / "no_bc.aab", with_bundle_config=False)
    r_no_bc = engine.check_aab_01(no_bc, None)
    assert r_no_bc.status == "FAIL"

    # No DEX
    no_dex = _write_synthetic_aab(tmp_path / "no_dex.aab", with_dex=False)
    r_no_dex = engine.check_aab_01(no_dex, None)
    assert r_no_dex.status == "FAIL"

    # Asset vault AAB verification (pass + leak detection)
    aab_ok = _write_synthetic_aab(
        tmp_path / "asset_ok.aab",
        extra_entries={
            "base/assets/appshield_asset_vault.json": b"{}",
            "base/assets/secret.json.enc": b"0" * 32,
        },
    )
    ledger = AssetVaultLedger(
        applied=True,
        entries=[
            AssetVaultEntry(
                original_rel_path="secret.json",
                encrypted_rel_path="secret.json.enc",
                plaintext_sha256="a" * 64,
                plaintext_size=10,
                encrypted_size=32,
            )
        ],
    )
    ok, issues = verify_asset_vault_apk(aab_ok, ledger)
    assert ok is True and issues == []

    # Plaintext leak in AAB
    aab_leak = _write_synthetic_aab(
        tmp_path / "asset_leak.aab",
        extra_entries={
            "base/assets/appshield_asset_vault.json": b"{}",
            "base/assets/secret.json": b"plaintext",
            "base/assets/secret.json.enc": b"0" * 32,
        },
    )
    ok_leak, issues_leak = verify_asset_vault_apk(aab_leak, ledger)
    assert ok_leak is False
    assert any("Plaintext asset leaked" in i for i in issues_leak)
    assert _make_minimal_dex()


def test_compose_hyphenated_r8_mapping_and_aab_licensing(tmp_path: Path) -> None:
    map_file = tmp_path / "mapping.txt"
    map_file.write_text(
        "com.appshield.compose.ComposableSingletons$MainActivityKt$lambda-1$1 -> s4:\n"
        "    void invoke-lambda-0(androidx.compose.runtime.Composer) -> a\n"
        "    int $stable-tag -> a\n",
        encoding="utf-8",
    )
    summary = parse_r8_mapping(map_file)
    assert (
        "com.appshield.compose.ComposableSingletons$MainActivityKt$lambda-1$1"
        in summary.classes
    )

    priv_k, pub_k, _ = generate_ecdsa_keypair(
        tmp_path / "priv.b64", tmp_path / "pub.b64", overwrite=True
    )
    cert_sha = "a" * 64
    lic_env = sign_license(
        private_key_path=priv_k,
        public_key_path=pub_k,
        package_name="com.example.aab",
        expected_cert_sha256=cert_sha,
        enabled_features=("string_vault",),
        license_id="reg-aab-01",
        valid_days=10,
        development_mode=True,
    )
    aab_lic = _write_synthetic_aab(
        tmp_path / "licensed.aab",
        extra_entries={
            "base/assets/appshield_license_pubkey.b64": pub_k.read_bytes(),
            "base/assets/appshield_license.json": lic_env.to_json().encode("utf-8"),
            "base/assets/appshield_server_auth.json": b'{"enabled":false}',
        },
    )
    from types import SimpleNamespace

    from appshield.config import LicensingConfig
    from appshield.signing import ApkSignatureVerificationResult

    fake_dex = SimpleNamespace(
        unique_class_descriptors=["Lcom/appshield/licensing/AppShieldLicenseVerifier;"]
    )
    fake_sig = ApkSignatureVerificationResult(
        is_valid=True,
        v1_scheme_signed=True,
        signer_certificate_dn="CN=Test",
        signer_cert_sha256=cert_sha,
    )
    with patch("appshield.licensing.verify_artifact_signature", return_value=fake_sig):
        lic_ok, auth_ok, _lm, _am, _ln, _an, details = (
            verify_licensing_and_authenticity_artifacts(
                apk_path=aab_lic,
                dex_summary=fake_dex,  # type: ignore[arg-type]
                licensing_config=LicensingConfig(enabled=True, mode="development"),
                expected_package_name="com.example.aab",
                expected_cert_sha256=cert_sha,
            )
        )
    assert lic_ok is True
    assert auth_ok is True
    assert details["license_status"] == "DEVELOPMENT_VALID"

    with patch("appshield.signing.verify_aab_signature") as mock_aab_sig:
        mock_aab_sig.return_value.is_valid = True
        mock_aab_sig.return_value.jar_verified = True
        mock_aab_sig.return_value.signer_certificate_dn = "CN=Test"
        mock_aab_sig.return_value.signer_cert_sha256 = cert_sha
        mock_aab_sig.return_value.errors = []
        mock_aab_sig.return_value.raw_output = "jar verified."
        sig_out = verify_artifact_signature(aab_lic)
        assert sig_out.is_valid is True
        assert sig_out.signer_cert_sha256 == cert_sha
