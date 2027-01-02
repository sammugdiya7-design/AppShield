"""Tests for Objective 2 (Android Key Attestation) and >=90% Python coverage."""

from __future__ import annotations

import json
import subprocess
import zipfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from appshield.aab import AabError, inspect_aab
from appshield.adapters.android import AndroidPipelineAdapter
from appshield.bundletool import BundletoolError, BundletoolInfo, build_apks_from_aab
from appshield.cli import main as cli_main
from appshield.config import (
    ConfigValidationError,
    LicensingConfig,
    SigningConfig,
    VerificationConfig,
    load_config,
)
from appshield.gradle import ArtifactExtractionError
from appshield.key_attestation import (
    build_key_description_der,
    parse_key_description_der,
    verify_android_key_attestation,
)
from appshield.licensing import _ensure_crypto_helper_dir
from appshield.signing import find_jarsigner, validate_aab_file, verify_aab_signature
from appshield.verification.engine import VerificationEngine

pytestmark = pytest.mark.unit


def _tlv(tag: int, val: bytes) -> bytes:
    n = len(val)
    lb = (
        bytes([n])
        if n < 0x80
        else bytes([0x80 | len(n.to_bytes((n.bit_length() + 7) // 8, "big"))])
        + n.to_bytes((n.bit_length() + 7) // 8, "big")
    )
    return bytes([tag]) + lb + val


def _build_key_desc_with_app_id(
    package_name: str, challenge: bytes = b"ch-rot"
) -> bytes:
    pkg_info = _tlv(
        0x30, _tlv(0x04, package_name.encode("utf-8")) + _tlv(0x02, b"\x01")
    )
    app_id_seq = _tlv(0x30, _tlv(0x31, pkg_info) + _tlv(0x31, _tlv(0x04, b"\xaa" * 32)))
    # Tag 709 (0xBF 0x85 0x45 in ASN.1 high-tag form) inside softwareEnforced
    tag_709 = b"\xbf\x85\x45"
    n = len(app_id_seq)
    lb = bytes([n]) if n < 0x80 else bytes([0x81, n])
    sw_seq = _tlv(0x30, tag_709 + lb + app_id_seq)
    base = build_key_description_der(
        attestation_version=4,
        attestation_security_level=1,
        keymaster_version=41,
        keymaster_security_level=1,
        attestation_challenge=challenge,
    )
    # Replace empty softwareEnforced (last 4 bytes: 30 00 30 00) with sw_seq + 30 00
    assert base.endswith(b"\x30\x00\x30\x00")
    inner = base[2:-4] + sw_seq + b"\x30\x00"
    return _tlv(0x30, inner)


def _gen_self_signed_cert_pem(tmp_path: Path, name: str, cn: str) -> str:
    import shutil

    java_bin, _ = _ensure_crypto_helper_dir()
    kt = shutil.which("keytool") or str(
        Path(java_bin).with_name(
            "keytool.exe" if Path(java_bin).suffix == ".exe" else "keytool"
        )
    )
    p12 = tmp_path / f"{name}.p12"
    pem = tmp_path / f"{name}.pem"
    subprocess.run(
        [
            kt,
            "-genkeypair",
            "-alias",
            name,
            "-keyalg",
            "EC",
            "-groupname",
            "secp256r1",
            "-dname",
            f"CN={cn}",
            "-validity",
            "2",
            "-keystore",
            str(p12),
            "-storetype",
            "PKCS12",
            "-storepass",
            "changeit",
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    subprocess.run(
        [
            kt,
            "-exportcert",
            "-rfc",
            "-alias",
            name,
            "-keystore",
            str(p12),
            "-storepass",
            "changeit",
            "-file",
            str(pem),
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    return pem.read_text(encoding="utf-8")


def test_key_attestation_root_rotation_and_app_id_decoding(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    desc_der = _build_key_desc_with_app_id("com.appshield.verified", b"ch-123")
    parsed = parse_key_description_der(desc_der)
    assert 709 in parsed.software_enforced_tags
    assert parsed.attestation_application_packages == ("com.appshield.verified",)

    root1 = _gen_self_signed_cert_pem(tmp_path, "r1", "Root1")
    root2 = _gen_self_signed_cert_pem(tmp_path, "r2", "Root2")

    # Root rotation: leaf is root2, trusted_roots_pem contains [root1, root2]
    monkeypatch.setattr(
        "appshield.key_attestation._verify_x509_chain_with_jdk",
        lambda chain, roots, check_revocation=False: (
            True,
            "OK",
            desc_der,
            ["12ab", "ff00"],
        ),
    )
    ok = verify_android_key_attestation(
        cert_chain_pem=[root2],
        trusted_roots_pem=[root1, root2],
        expected_challenge=b"ch-123",
        expected_package_name="com.appshield.verified",
        is_google_hardware_root=False,
    )
    assert ok.verified is True
    assert ok.trust_mode == "FIXTURE_TESTED_ATTESTATION"
    assert ok.is_google_root_verified is False
    assert ok.details["chain_serials"] == ["12ab", "ff00"]

    # Package mismatch rejected
    mismatch = verify_android_key_attestation(
        cert_chain_pem=[root2],
        trusted_roots_pem=[root1, root2],
        expected_challenge=b"ch-123",
        expected_package_name="com.other.app",
    )
    assert mismatch.verified is False
    assert mismatch.reason_code == "ATTESTATION_APP_ID_MISMATCH"

    # Intermediate cert serial in revoked_serials rejected
    revoked = verify_android_key_attestation(
        cert_chain_pem=[root2],
        trusted_roots_pem=[root1, root2],
        expected_challenge=b"ch-123",
        revoked_serials={"FF00"},
    )
    assert revoked.verified is False
    assert revoked.reason_code == "ATTESTATION_CERTIFICATE_REVOKED"


def test_signing_jarsigner_and_aab_verify_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    custom_js = tmp_path / "jarsigner.exe"
    custom_js.write_text("stub", encoding="utf-8")
    assert find_jarsigner(custom_js) == custom_js.resolve()

    jh = tmp_path / "jdk"
    (jh / "bin").mkdir(parents=True)
    js_bin = jh / "bin" / ("jarsigner.exe" if Path("C:/").exists() else "jarsigner")
    js_bin.write_text("stub", encoding="utf-8")
    monkeypatch.setenv("JAVA_HOME", str(jh))
    assert find_jarsigner() is not None

    monkeypatch.delenv("JAVA_HOME", raising=False)
    monkeypatch.setattr("shutil.which", lambda name: None)
    assert find_jarsigner() is None

    aab = tmp_path / "app.aab"
    with zipfile.ZipFile(aab, "w") as zf:
        zf.writestr("BundleConfig.pb", b"cfg")
        zf.writestr("base/manifest/AndroidManifest.xml", b"man")
        zf.writestr("base/dex/classes.dex", b"dex\n035\x00")

    # Missing jarsigner -> error
    res_no_tool = verify_aab_signature(aab)
    assert res_no_tool.is_valid is False

    # Valid jarsigner + keytool sha256
    monkeypatch.setattr("appshield.signing.find_keytool", lambda p=None: custom_js)

    def _fake_sub(cmd: list[str], **kw: object) -> SimpleNamespace:
        if "-verify" in cmd:
            return SimpleNamespace(
                returncode=0, stdout="X.509, CN=Test\njar verified.", stderr=""
            )
        return SimpleNamespace(
            returncode=0, stdout="SHA256: " + ":".join(["AB"] * 32), stderr=""
        )

    monkeypatch.setattr("subprocess.run", _fake_sub)
    res_ok = verify_aab_signature(aab, jarsigner_path=custom_js)
    assert res_ok.is_valid is True and res_ok.signer_cert_sha256 == "ab" * 32

    # Subprocess error -> clean failure
    def _raise_sub(*a: object, **kw: object) -> SimpleNamespace:
        raise OSError("boom")

    monkeypatch.setattr("subprocess.run", _raise_sub)
    assert verify_aab_signature(aab, jarsigner_path=custom_js).is_valid is False


def test_bundletool_and_aab_error_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bad_aab = tmp_path / "bad.aab"
    bad_aab.write_bytes(b"not-a-zip")
    with pytest.raises(ArtifactExtractionError):
        validate_aab_file(bad_aab)
    with pytest.raises(AabError):
        inspect_aab(tmp_path / "missing.aab")

    aab = tmp_path / "ok.aab"
    with zipfile.ZipFile(aab, "w") as zf:
        zf.writestr("BundleConfig.pb", b"cfg")
        zf.writestr("base/manifest/AndroidManifest.xml", b"man")
        zf.writestr("base/dex/classes.dex", b"dex\n035\x00")
    info = inspect_aab(aab)
    assert info.has_bundle_config is True

    bt_jar = tmp_path / "bundletool.jar"
    bt_jar.write_bytes(b"jar")
    bt = BundletoolInfo(executable_type="jar", path=bt_jar, version="1.17.2")
    out_apks = tmp_path / "out.apks"
    out_apks.write_bytes(b"exists")
    with pytest.raises(BundletoolError):
        build_apks_from_aab(aab, out_apks, bundletool=bt, overwrite=False)

    with pytest.raises(BundletoolError):
        build_apks_from_aab(
            aab,
            tmp_path / "ds.apks",
            bundletool=bt,
            mode="device_spec",
            device_spec_path=None,
        )

    with pytest.raises(BundletoolError):
        build_apks_from_aab(
            aab,
            tmp_path / "sig.apks",
            bundletool=bt,
            signing_config=SigningConfig(enabled=True),
        )

    ks = tmp_path / "k.jks"
    ks.write_bytes(b"ks")
    sc = SigningConfig(
        enabled=True,
        keystore_path=ks,
        key_alias="a",
        keystore_password_env="UNSET_KS",
        key_password_env="UNSET_K",
    )
    with pytest.raises(BundletoolError):
        build_apks_from_aab(
            aab, tmp_path / "sig2.apks", bundletool=bt, signing_config=sc
        )

    monkeypatch.setenv("UNSET_KS", "pw1")
    monkeypatch.setenv("UNSET_K", "pw1")
    monkeypatch.setattr("appshield.bundletool._resolve_java_bin", lambda: "java")

    def _fake_bt(cmd: list[str], **kw: object) -> SimpleNamespace:
        with zipfile.ZipFile(tmp_path / "sig2.apks", "w") as zf:
            zf.writestr("universal.apk", b"apk-bytes")
        return SimpleNamespace(returncode=0, stdout="OK", stderr="")

    monkeypatch.setattr("subprocess.run", _fake_bt)
    res = build_apks_from_aab(
        aab, tmp_path / "sig2.apks", bundletool=bt, signing_config=sc, overwrite=True
    )
    assert "universal.apk" in res.generated_apk_hashes


def test_android_adapter_validation_and_engine_disabled_checks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    adapter = AndroidPipelineAdapter()
    f = tmp_path / "not_a_dir.txt"
    f.write_text("x", encoding="utf-8")
    assert adapter.validate_project(f).is_supported is False

    empty_dir = tmp_path / "empty_proj"
    empty_dir.mkdir()
    insp = adapter.validate_project(empty_dir)
    assert insp.is_supported is False and len(insp.errors) >= 3

    # VerificationEngine with verification_enabled=False exercises _build_disabled_check_result
    apk = tmp_path / "min.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"man")
        zf.writestr("classes.dex", b"dex\n035\x00" + b"\x00" * 32)
    eng = VerificationEngine(project_name="DisabledChecks")
    rep = eng.run_all_checks(
        apk_path=apk,
        verification_config=VerificationConfig(enabled=False),
        licensing_config=LicensingConfig(enabled=True, mode="enforce"),
    )
    assert any(
        c.check_id == "CHK-LIC-01" and c.status == "SKIPPED"
        for c in rep.objective_checks
    )

    # CLI protect/verify error branches
    assert cli_main(["protect", "-c", str(tmp_path / "missing.yaml")]) != 0
    assert (
        cli_main(
            [
                "verify",
                str(apk),
                "--strict",
            ]
        )
        != 0
    )

    # Load valid android config + reject debug variant in stage_and_protect
    sample_proj = Path("tests/fixtures/sample_android_gradle_project").resolve()
    cfg_p = tmp_path / "and.json"
    cfg_p.write_text(
        json.dumps(
            {
                "version": "1.0",
                "project_name": "AndDbg",
                "platform": "android",
                "input": {"project_dir": str(sample_proj)},
                "output": {"dir": str(tmp_path / "out")},
                "android": {"build_variant": "debug"},
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(ConfigValidationError):
        load_config(cfg_p)


def test_server_auth_outage_and_denial_branches(tmp_path: Path) -> None:
    from datetime import datetime, timedelta, timezone

    from appshield.licensing import generate_ecdsa_keypair
    from appshield.server_auth import (
        AuthorizationPolicy,
        EntitlementRecord,
        ServerAuthorizationService,
        evaluate_outage_fallback,
    )

    now = datetime.now(timezone.utc)
    st_fc, rc_fc = evaluate_outage_fallback(
        last_verified_at_utc=now,
        policy=AuthorizationPolicy(outage_behavior="fail_closed"),
        now_utc=now,
    )
    assert st_fc is False and "FAIL_CLOSED" in rc_fc

    st_gw_ok, rc_gw_ok = evaluate_outage_fallback(
        last_verified_at_utc=now - timedelta(seconds=60),
        policy=AuthorizationPolicy(
            outage_behavior="grace_window", allow_offline_grace_seconds=300
        ),
        now_utc=now,
    )
    assert st_gw_ok is True and "GRACE" in rc_gw_ok

    st_gw_exp, rc_gw_exp = evaluate_outage_fallback(
        last_verified_at_utc=now - timedelta(seconds=120),
        policy=AuthorizationPolicy(
            outage_behavior="grace_window", allow_offline_grace_seconds=60
        ),
        now_utc=now,
    )
    assert st_gw_exp is False and "EXPIRED" in rc_gw_exp

    priv = tmp_path / "sp.pem"
    pub = tmp_path / "su.pem"
    generate_ecdsa_keypair(priv, pub)
    svc = ServerAuthorizationService(
        server_private_key_b64=priv.read_text(encoding="utf-8"),
        server_public_key_b64=pub.read_text(encoding="utf-8"),
    )
    svc.register_entitlement(
        EntitlementRecord(
            license_id="lic-1",
            package_name="com.app.one",
            expected_cert_sha256="a" * 64,
            expires_at_utc=now + timedelta(hours=1),
        )
    )
    # Unknown nonce
    sc_bad_n, _ = svc.authorize(
        {
            "nonce": "unknown-nonce",
            "license_id": "lic-1",
            "package_name": "com.app.one",
            "signing_cert_sha256": "a" * 64,
        }
    )
    assert sc_bad_n == 403

    # Package mismatch
    ch1 = svc.issue_challenge()
    sc_pkg, _ = svc.authorize(
        {
            "nonce": ch1["nonce"],
            "license_id": "lic-1",
            "package_name": "com.wrong",
            "signing_cert_sha256": "a" * 64,
        }
    )
    assert sc_pkg == 403

    # Cert mismatch
    ch2 = svc.issue_challenge()
    sc_cert, _ = svc.authorize(
        {
            "nonce": ch2["nonce"],
            "license_id": "lic-1",
            "package_name": "com.app.one",
            "signing_cert_sha256": "b" * 64,
        }
    )
    assert sc_cert == 403

    assert svc.revoke_license("nonexistent") is False


def test_verification_report_verified_protected_branches() -> None:
    from appshield.verification.models import ObjectiveCheckResult, VerificationReport

    def _c(cid: str) -> ObjectiveCheckResult:
        return ObjectiveCheckResult(
            check_id=cid,
            name=cid,
            category="unit",
            outcome="VERIFIED",
            status="PASS",
            observed_metric="ok",
            what_it_proves="p",
            what_it_does_not_prove="np",
        )

    rep = VerificationReport(
        audit_version="1.0",
        project_name="p",
        generated_at="2027-01-01T00:00:00Z",
        artifact={
            "evidence_provenance": "AUTHENTICATED",
            "signature_type": "production_signed",
            "native_protection_enabled": True,
        },
        summary={},
        is_verified_protected=True,
        disclaimer="d",
        objective_checks=[
            _c("CHK-APK-01"),
            _c("CHK-SIG-01"),
            _c("CHK-ALN-01"),
            _c("CHK-NAT-01"),
            _c("CHK-JNI-01"),
            _c("CHK-16K-01"),
        ],
    )
    assert rep.is_native_verified is True
    assert rep.is_jni_verified is True
    assert rep.native_verification_status == "VERIFIED"
    assert rep.jni_verification_status == "VERIFIED"
    assert rep.is_installation_ready is True
    assert "READY (Production signed" in rep.installation_readiness_status


def test_native_toolchain_discovery_mocked(tmp_path: Path) -> None:
    from appshield.native_toolchain import (
        _inspect_side_by_side_ndks,
        _parse_ndk_source_properties,
    )

    sdk = tmp_path / "sdk"
    ndk1 = sdk / "ndk" / "30.0.16248370"
    ndk1.mkdir(parents=True)
    (ndk1 / "source.properties").write_text(
        "Pkg.Desc = Android NDK\nPkg.Revision = 30.0.16248370\n",
        encoding="utf-8",
    )
    ndk_bad = sdk / "ndk" / "bad_ndk"
    ndk_bad.mkdir(parents=True)
    (ndk_bad / "source.properties").write_text(
        "Pkg.Revision = not-semver\n", encoding="utf-8"
    )
    ndk_missing = sdk / "ndk" / "no_props"
    ndk_missing.mkdir(parents=True)

    rev, err = _parse_ndk_source_properties(ndk1 / "source.properties")
    assert rev == "30.0.16248370" and err == ""
    rev_b, _ = _parse_ndk_source_properties(ndk_bad / "source.properties")
    assert rev_b is None
    rev_m, _ = _parse_ndk_source_properties(ndk_missing / "source.properties")
    assert rev_m is None

    installs = _inspect_side_by_side_ndks(sdk, ("windows-x86_64", "linux-x86_64"))
    assert len(installs) == 3


def test_evidence_bundle_validation_errors(tmp_path: Path) -> None:
    from appshield.evidence_bundle import (
        EvidenceBundleError,
        load_and_validate_evidence_bundle,
    )

    dummy_apk = tmp_path / "dummy.apk"
    dummy_apk.write_bytes(b"apk")
    bad_json = tmp_path / "bad.evidence.json"
    bad_json.write_text("{not-json", encoding="utf-8")
    with pytest.raises(EvidenceBundleError):
        load_and_validate_evidence_bundle(bad_json, dummy_apk)

    bad_vault = tmp_path / "bad_vault.evidence.json"
    bad_vault.write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "apk_sha256": "a" * 64,
                "is_real_build": True,
                "build_id": "b1",
                "vault_evidence": "not-a-dict",
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(EvidenceBundleError):
        load_and_validate_evidence_bundle(bad_vault, dummy_apk)


def test_play_integrity_token_exchange_and_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import urllib.error
    import urllib.request

    from appshield.play_integrity import PlayIntegrityError, ServiceAccountTokenProvider

    java_bin, helper_dir = _ensure_crypto_helper_dir()
    gen_cls = helper_dir / "GenRsaPem.class"
    if not gen_cls.is_file():
        gen_java = helper_dir / "GenRsaPem.java"
        gen_java.write_text(
            """
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.Base64;
public final class GenRsaPem {
    public static void main(String[] args) throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair kp = kpg.generateKeyPair();
        System.out.println("-----BEGIN PRIVATE KEY-----");
        System.out.println(Base64.getEncoder().encodeToString(kp.getPrivate().getEncoded()));
        System.out.println("-----END PRIVATE KEY-----");
    }
}
""",
            encoding="utf-8",
        )
        javac_bin = str(
            Path(java_bin).with_name(
                "javac.exe" if Path(java_bin).suffix == ".exe" else "javac"
            )
        )
        subprocess.run([javac_bin, str(gen_java)], check=True)

    proc = subprocess.run(
        [java_bin, "-cp", str(helper_dir), "GenRsaPem"],
        capture_output=True,
        text=True,
        check=True,
    )
    sa_path = tmp_path / "sa.json"
    sa_path.write_text(
        json.dumps(
            {
                "type": "service_account",
                "client_email": "ci@example.iam.gserviceaccount.com",
                "private_key": proc.stdout,
                "token_uri": "https://oauth2.googleapis.com/token",
            }
        ),
        encoding="utf-8",
    )
    provider = ServiceAccountTokenProvider.from_json_file(sa_path)

    class _FakeResp:
        def __init__(self, body: bytes) -> None:
            self._b = body

        def __enter__(self) -> object:
            return self

        def __exit__(self, *a: object) -> None:
            return None

        def read(self) -> bytes:
            return self._b

    monkeypatch.setattr(
        urllib.request,
        "urlopen",
        lambda req, timeout=10: _FakeResp(
            json.dumps({"access_token": "tok-abc", "expires_in": 3600}).encode("utf-8")
        ),
    )
    assert provider() == "tok-abc"
    # Second call hits cache
    assert provider() == "tok-abc"

    # Missing access_token fails closed
    provider._cached_token = None
    monkeypatch.setattr(
        urllib.request,
        "urlopen",
        lambda req, timeout=10: _FakeResp(b"{}"),
    )
    with pytest.raises(PlayIntegrityError):
        provider()

    # URLError fails closed
    def _fail_url(*a: object, **kw: object) -> object:
        raise urllib.error.URLError("offline")

    monkeypatch.setattr(urllib.request, "urlopen", _fail_url)
    with pytest.raises(PlayIntegrityError):
        provider()


def test_cli_protect_overrides_and_error_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from appshield.adapters.base import ProtectionResult

    sample_proj = Path("tests/fixtures/sample_android_gradle_project").resolve()
    out_dir = tmp_path / "prot_out"
    cfg_p = tmp_path / "prot.json"
    cfg_p.write_text(
        json.dumps(
            {
                "version": "1.0",
                "project_name": "CliMock",
                "platform": "android",
                "input": {"project_dir": str(sample_proj)},
                "output": {"dir": str(out_dir), "overwrite_existing": True},
            }
        ),
        encoding="utf-8",
    )

    def _fake_stage(
        self: object, config: object = None, **kw: object
    ) -> ProtectionResult:
        out_dir.mkdir(parents=True, exist_ok=True)
        art = out_dir / "CliMock-release-protected.aab"
        art.write_bytes(b"aab")
        return ProtectionResult(
            success=True,
            protected_artifact_path=art,
            logs=["ok"],
            is_verified_protected=True,
        )

    monkeypatch.setattr("appshield.cli.cmd_doctor", lambda *a, **kw: 0)
    monkeypatch.setattr(AndroidPipelineAdapter, "stage_and_protect", _fake_stage)
    rc_ok = cli_main(
        [
            "protect",
            "-c",
            str(cfg_p),
            "--project-dir",
            str(sample_proj),
            "--output-dir",
            str(out_dir),
            "--profile",
            "standard",
            "--format",
            "aab",
            "--overwrite",
        ]
    )
    assert rc_ok == 0

    # Failure branch
    monkeypatch.setattr("appshield.cli.cmd_doctor", lambda *a, **kw: 0)
    monkeypatch.setattr(
        AndroidPipelineAdapter,
        "stage_and_protect",
        lambda self, config=None, **kw: ProtectionResult(
            success=False,
            protected_artifact_path=None,
            logs=["fail"],
            error_message="mock failure",
        ),
    )
    assert cli_main(["protect", "-c", str(cfg_p)]) == 1

    # Unsupported platform override raises SystemExit(2) from argparse
    with pytest.raises(SystemExit):
        cli_main(["protect", "-c", str(cfg_p), "--platform", "freebsd"])
    # Missing project dir override
    assert (
        cli_main(["protect", "-c", str(cfg_p), "--project-dir", str(tmp_path / "nope")])
        != 0
    )


def test_native_16k_package_malformed_and_compressed_so(tmp_path: Path) -> None:
    from appshield.native_page_size import evaluate_16k_compliance

    apk = tmp_path / "bad_16k.apk"
    with zipfile.ZipFile(apk, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("lib/arm64-v8a/libbad.so", b"not-an-elf-binary")
    res = evaluate_16k_compliance(apk)
    assert res.compliance_status != "PASS"
    assert any("ELF parse failed" in f for f in res.failures)

    # Compressed / malformed .so inside AAB
    aab = tmp_path / "bad_16k.aab"
    with zipfile.ZipFile(aab, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("BundleConfig.pb", b"cfg")
        zf.writestr("base/manifest/AndroidManifest.xml", b"man")
        zf.writestr("base/lib/arm64-v8a/libbad.so", b"not-an-elf")
    res_aab = evaluate_16k_compliance(aab)
    assert res_aab.compliance_status != "PASS"


def test_gradle_runner_timeout_and_failure_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from appshield.gradle import GradleExecutionError, GradleRunner, GradleTimeoutError

    proj = tmp_path / "gproj"
    (proj / "gradle" / "wrapper").mkdir(parents=True)
    (proj / "gradlew").write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
    (proj / "gradlew.bat").write_text("@exit /b 1\n", encoding="utf-8")
    (proj / "gradle" / "wrapper" / "gradle-wrapper.jar").write_bytes(b"jar")
    runner = GradleRunner(proj, offline=True, timeout_seconds=5)

    with pytest.raises(GradleExecutionError):
        runner.run_task("assembleRelease")

    def _timeout(*a: object, **kw: object) -> object:
        raise subprocess.TimeoutExpired(cmd=["gradlew"], timeout=5)

    monkeypatch.setattr("subprocess.Popen", _timeout)
    with pytest.raises(GradleTimeoutError):
        runner.run_task("assembleRelease")


def _make_minimal_android_project(root: Path) -> Path:
    proj = root / "android_proj"
    (proj / "app" / "src" / "main" / "java" / "com" / "example" / "app").mkdir(
        parents=True
    )
    (proj / "gradle" / "wrapper").mkdir(parents=True)
    (proj / "settings.gradle").write_text(
        'rootProject.name = "SampleApp"\ninclude ":app"\n', encoding="utf-8"
    )
    (proj / "build.gradle").write_text("// root\n", encoding="utf-8")
    (proj / "gradlew").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    (proj / "gradlew.bat").write_text("@exit /b 0\n", encoding="utf-8")
    (proj / "gradle" / "wrapper" / "gradle-wrapper.jar").write_bytes(b"jar")
    (proj / "app" / "build.gradle").write_text(
        "plugins {\n    id 'com.android.application'\n}\nandroid {\n"
        "    namespace 'com.example.app'\n    compileSdk 34\n"
        "    defaultConfig {\n        applicationId 'com.example.app'\n"
        "        minSdk 24\n        targetSdk 34\n    }\n"
        "    buildTypes {\n        release {\n            minifyEnabled true\n"
        "            proguardFiles getDefaultProguardFile('proguard-android-optimize.txt'), 'proguard-rules.pro'\n"
        "        }\n    }\n}\n",
        encoding="utf-8",
    )
    (proj / "app" / "proguard-rules.pro").write_text(
        "-keep class com.example.app.MainActivity { *; }\n", encoding="utf-8"
    )
    (proj / "app" / "src" / "main" / "AndroidManifest.xml").write_text(
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android">\n'
        "    <application>\n"
        '        <activity android:name=".MainActivity" android:exported="true">\n'
        "            <intent-filter>\n"
        '                <action android:name="android.intent.action.MAIN" />\n'
        '                <category android:name="android.intent.category.LAUNCHER" />\n'
        "            </intent-filter>\n"
        "        </activity>\n"
        "    </application>\n"
        "</manifest>\n",
        encoding="utf-8",
    )
    (
        proj
        / "app"
        / "src"
        / "main"
        / "java"
        / "com"
        / "example"
        / "app"
        / "MainActivity.java"
    ).write_text(
        "package com.example.app;\npublic class MainActivity {}\n", encoding="utf-8"
    )
    return proj


def test_android_adapter_stage_and_protect_mocked_runner_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import zipfile

    from appshield.adapters.android import AndroidPipelineAdapter
    from appshield.config import (
        AndroidConfig,
        AppShieldConfig,
        InputConfig,
        OutputConfig,
        RuntimeDefenseConfig,
        SigningConfig,
    )
    from appshield.gradle import GradleBuildResult
    from appshield.signing import ApkSignatureVerificationResult, SigningResult

    proj = _make_minimal_android_project(tmp_path)
    out_dir = tmp_path / "out"
    cfg = AppShieldConfig(
        version="1.0",
        platform="android",
        project_name="SampleApp",
        input=InputConfig(project_dir=proj),
        output=OutputConfig(dir=out_dir, overwrite_existing=True),
        android=AndroidConfig(
            gradle_task="assembleRelease",
            build_variant="release",
            offline=True,
            signing=SigningConfig(),
        ),
        runtime_defense=RuntimeDefenseConfig(enabled=True),
    )

    class _FailRunner:
        def __init__(self, project_dir: Path, **kw: object) -> None:
            self.project_dir = Path(project_dir)

        def run_task(
            self,
            task: str,
            extra_args: list[str] | None = None,
            extra_env: dict[str, str] | None = None,
        ) -> GradleBuildResult:
            return GradleBuildResult(
                success=False,
                exit_code=1,
                stdout="",
                stderr="Could not resolve com.example:dep:1.0 in offline mode",
                duration_seconds=0.1,
                command=["gradlew", task],
                is_simulated=False,
            )

    adapter = AndroidPipelineAdapter()
    fail_res = adapter.stage_and_protect(
        config=cfg,
        runner=_FailRunner(proj),  # type: ignore[arg-type]
    )
    assert not fail_res.success
    assert "allow-network-dependencies" in (fail_res.error_message or "")

    # Missing mapping.txt path
    class _NoMapRunner:
        def __init__(self, project_dir: Path, **kw: object) -> None:
            self.project_dir = Path(project_dir)

        def run_task(
            self,
            task: str,
            extra_args: list[str] | None = None,
            extra_env: dict[str, str] | None = None,
        ) -> GradleBuildResult:
            apk_dir = self.project_dir / "app" / "build" / "outputs" / "apk" / "release"
            apk_dir.mkdir(parents=True, exist_ok=True)
            apk = apk_dir / "app-release-unsigned.apk"
            with zipfile.ZipFile(apk, "w") as zf:
                zf.writestr("AndroidManifest.xml", b"manifest")
                zf.writestr("classes.dex", b"dex\n035\x00" + b"\x00" * 32)
                assets_dir = self.project_dir / "app" / "src" / "main" / "assets"
                if assets_dir.is_dir():
                    for af in assets_dir.rglob("*"):
                        if af.is_file():
                            rel = af.relative_to(assets_dir).as_posix()
                            zf.write(af, f"assets/{rel}")
            return GradleBuildResult(
                success=True,
                exit_code=0,
                stdout="BUILD SUCCESSFUL",
                stderr="",
                duration_seconds=0.2,
                command=["gradlew", task],
                apk_path=apk,
                is_simulated=False,
            )

    monkeypatch.setattr("appshield.adapters.android.validate_apk_file", lambda p: None)
    no_map_res = adapter.stage_and_protect(
        config=cfg,
        runner=_NoMapRunner(proj),  # type: ignore[arg-type]
    )
    assert not no_map_res.success
    assert no_map_res.metadata.get("error_type") == "MissingMappingFile"

    # Full success path with mocked signing & verification
    class _OkRunner:
        def __init__(self, project_dir: Path, **kw: object) -> None:
            self.project_dir = Path(project_dir)

        def run_task(
            self,
            task: str,
            extra_args: list[str] | None = None,
            extra_env: dict[str, str] | None = None,
        ) -> GradleBuildResult:
            apk_dir = self.project_dir / "app" / "build" / "outputs" / "apk" / "release"
            apk_dir.mkdir(parents=True, exist_ok=True)
            apk = apk_dir / "app-release-unsigned.apk"
            with zipfile.ZipFile(apk, "w") as zf:
                zf.writestr("AndroidManifest.xml", b"manifest")
                zf.writestr("classes.dex", b"dex\n035\x00" + b"\x00" * 32)
                assets_dir = self.project_dir / "app" / "src" / "main" / "assets"
                if assets_dir.is_dir():
                    for af in assets_dir.rglob("*"):
                        if af.is_file():
                            rel = af.relative_to(assets_dir).as_posix()
                            zf.write(af, f"assets/{rel}")
            map_dir = (
                self.project_dir / "app" / "build" / "outputs" / "mapping" / "release"
            )
            map_dir.mkdir(parents=True, exist_ok=True)
            mp = map_dir / "mapping.txt"
            mp.write_text("com.example.app.MainActivity -> a.a:\n", encoding="utf-8")
            return GradleBuildResult(
                success=True,
                exit_code=0,
                stdout="BUILD SUCCESSFUL",
                stderr="",
                duration_seconds=0.2,
                command=["gradlew", task],
                apk_path=apk,
                mapping_file=mp,
                is_simulated=False,
            )

    def _fake_sign(
        unsigned_apk: Path,
        output_dir: Path,
        signing_config: object,
        allow_production_signing: bool = False,
        overwrite: bool = True,
        page_size_kb: int = 4,
    ) -> SigningResult:
        output_dir.mkdir(parents=True, exist_ok=True)
        signed = output_dir / "app-release-signed.apk"
        signed.write_bytes(unsigned_apk.read_bytes())
        return SigningResult(
            success=True,
            signature_type="test_signed",
            aligned_apk_path=signed,
            final_apk_path=signed,
            is_aligned=True,
            signature_verification=ApkSignatureVerificationResult(
                is_valid=True,
                v1_scheme_signed=False,
                v2_scheme_signed=True,
                v3_scheme_signed=False,
                v4_scheme_signed=False,
                signer_cert_sha256="aa" * 32,
                raw_output="Verified",
            ),
        )

    monkeypatch.setattr("appshield.adapters.android.align_and_sign_apk", _fake_sign)
    ok_res = adapter.stage_and_protect(
        config=cfg,
        runner=_OkRunner(proj),  # type: ignore[arg-type]
    )
    assert ok_res.verification_report is not None
    assert ok_res.audit_report_path is not None


def test_cli_verify_error_and_strict_paths(tmp_path: Path) -> None:
    import zipfile

    from appshield.cli import cmd_verify

    # Missing artifact
    assert cmd_verify(tmp_path / "missing.apk") == 1
    # Directory instead of file
    assert cmd_verify(tmp_path) == 1

    apk = tmp_path / "sample.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"man")
        zf.writestr("classes.dex", b"dex\n035\x00" + b"\x00" * 32)

    # Missing mapping / dir mapping
    assert cmd_verify(apk, mapping_file=tmp_path / "missing.txt") == 1
    assert cmd_verify(apk, mapping_file=tmp_path) == 1

    mp = tmp_path / "mapping.txt"
    mp.write_text("com.example.App -> a.a:\n", encoding="utf-8")
    report_out = tmp_path / "verify_report.json"
    rc = cmd_verify(
        apk, mapping_file=mp, output_path=report_out, overwrite=True, strict=True
    )
    assert rc == 1  # unsigned / synthetic apk fails strict verification
    assert report_out.is_file()


def test_sandbox_security_and_immutability_paths(tmp_path: Path) -> None:
    from appshield.sandbox import (
        SandboxManager,
        SecurityError,
        SourceImmutabilityError,
        is_path_excluded,
        safe_remove_tree,
    )

    assert is_path_excluded(Path("local.properties"), ["local.properties"])
    assert is_path_excluded(Path("app/build/outputs/a.apk"), ["**/build/**"])

    with pytest.raises(SecurityError):
        safe_remove_tree(tmp_path, tmp_path)
    with pytest.raises(SecurityError):
        safe_remove_tree(tmp_path.parent, tmp_path)

    src = tmp_path / "src_proj"
    src.mkdir()
    target_file = src / "Main.java"
    target_file.write_text("class Main {}", encoding="utf-8")
    with (
        pytest.raises(SourceImmutabilityError),
        SandboxManager(src, staging_parent=tmp_path / "staging") as sb,
    ):
        assert (sb.staging_dir / "Main.java").is_file()
        target_file.write_text("class Main { int x; }", encoding="utf-8")
        sb.verify_source_integrity()


def test_native_checks_failure_branches(tmp_path: Path) -> None:
    import types
    import zipfile

    from appshield.config import NativeProtectionConfig
    from appshield.verification.native_checks import check_nat_01

    apk = tmp_path / "nat.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"man")
        zf.writestr("lib/arm64-v8a/appshield_native_ledger.json", b"leak")

    nat_cfg = NativeProtectionConfig(enabled=True, mode="protect")
    ledger_leak = types.SimpleNamespace(
        protection_applied=True,
        retained_symbol_files={},
        abis_expected=("arm64-v8a",),
        expected_jni_symbols=(),
        allowed_exports=(),
        unstripped_internal_symbols={},
    )
    res_leak = check_nat_01(
        apk, native_protection_config=nat_cfg, native_ledger=ledger_leak
    )
    assert res_leak.status == "FAIL"
    assert "leaked into APK" in res_leak.observed_metric

    apk_no_so = tmp_path / "nat_noso.apk"
    with zipfile.ZipFile(apk_no_so, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"man")
    res_noso = check_nat_01(
        apk_no_so, native_protection_config=nat_cfg, native_ledger=ledger_leak
    )
    assert res_noso.status == "FAIL"
    assert "No packaged .so" in res_noso.observed_metric


def test_android_adapter_full_systems_mocked_stage_and_protect(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import types
    import zipfile

    from appshield.adapters.android import AndroidPipelineAdapter
    from appshield.cli import main as cli_main
    from appshield.config import (
        AndroidConfig,
        AndroidKeystoreConfig,
        AppShieldConfig,
        DataProtectionConfig,
        InputConfig,
        LicensingConfig,
        NativeProtectionConfig,
        OutputConfig,
        RuntimeDefenseConfig,
        SigningConfig,
    )
    from appshield.gradle import GradleBuildResult
    from appshield.signing import ApkSignatureVerificationResult, SigningResult

    lic_priv = tmp_path / "lic.private.pem"
    lic_pub = tmp_path / "lic.public.pem"
    assert (
        cli_main(
            [
                "license",
                "keygen",
                "--private-out",
                str(lic_priv),
                "--public-out",
                str(lic_pub),
            ]
        )
        == 0
    )

    proj = _make_minimal_android_project(tmp_path)
    (proj / "app" / "src" / "main" / "cpp").mkdir(parents=True)
    (proj / "app" / "src" / "main" / "cpp" / "CMakeLists.txt").write_text(
        "cmake_minimum_required(VERSION 3.22.1)\nproject(native)\n"
        "add_library(native-lib SHARED native-lib.c)\n",
        encoding="utf-8",
    )
    (proj / "app" / "src" / "main" / "cpp" / "native-lib.c").write_text(
        "int helper(void) { return 42; }\n", encoding="utf-8"
    )
    (proj / "app" / "src" / "main" / "assets").mkdir(parents=True)
    (proj / "app" / "src" / "main" / "assets" / "secret.json").write_text(
        '{"api":"ok"}', encoding="utf-8"
    )
    # Add externalNativeBuild to build.gradle so native_discovery detects :app
    bg = proj / "app" / "build.gradle"
    bg.write_text(
        bg.read_text(encoding="utf-8")
        + "\nandroid.externalNativeBuild.cmake.path 'src/main/cpp/CMakeLists.txt'\n",
        encoding="utf-8",
    )

    out_dir = tmp_path / "out_full"
    cfg = AppShieldConfig(
        version="1.0",
        platform="android",
        project_name="SampleFullApp",
        input=InputConfig(project_dir=proj),
        output=OutputConfig(dir=out_dir, overwrite_existing=True),
        android=AndroidConfig(
            gradle_task="assembleRelease",
            build_variant="release",
            offline=True,
            signing=SigningConfig(),
        ),
        data_protection=DataProtectionConfig(
            enabled=True,
            selection_mode="explicit",
            explicit_targets=["com.example.app.MainActivity"],
            vault_assets=True,
        ),
        native_protection=NativeProtectionConfig(
            enabled=True,
            mode="protect",
            enable_native_integrity=True,
            stage_runtime_integrity_verifier=True,
        ),
        runtime_defense=RuntimeDefenseConfig(enabled=True),
        licensing=LicensingConfig(
            enabled=True,
            mode="offline_signed",
            public_key_path=lic_pub,
            require_license=False,
            expected_package_name="com.example.app",
            expected_signing_cert_sha256="aa" * 32,
        ),
        android_keystore=AndroidKeystoreConfig(enabled=True),
    )

    class _FullRunner:
        def __init__(self, project_dir: Path) -> None:
            self.project_dir = Path(project_dir)

        def run_task(
            self,
            task: str,
            extra_args: list[str] | None = None,
            extra_env: dict[str, str] | None = None,
        ) -> GradleBuildResult:
            apk_dir = self.project_dir / "app" / "build" / "outputs" / "apk" / "release"
            apk_dir.mkdir(parents=True, exist_ok=True)
            apk = apk_dir / "app-release-unsigned.apk"
            with zipfile.ZipFile(apk, "w") as zf:
                zf.writestr("AndroidManifest.xml", b"manifest")
                zf.writestr("classes.dex", b"dex\n035\x00" + b"\x00" * 32)
                assets_dir = self.project_dir / "app" / "src" / "main" / "assets"
                if assets_dir.is_dir():
                    for af in assets_dir.rglob("*"):
                        if af.is_file():
                            rel = af.relative_to(assets_dir).as_posix()
                            zf.write(af, f"assets/{rel}")
            map_dir = (
                self.project_dir / "app" / "build" / "outputs" / "mapping" / "release"
            )
            map_dir.mkdir(parents=True, exist_ok=True)
            mp = map_dir / "mapping.txt"
            mp.write_text("com.example.app.MainActivity -> a.a:\n", encoding="utf-8")
            return GradleBuildResult(
                success=True,
                exit_code=0,
                stdout="BUILD SUCCESSFUL",
                stderr="",
                duration_seconds=0.2,
                command=["gradlew", task],
                apk_path=apk,
                mapping_file=mp,
                is_simulated=False,
            )

    def _fake_sign(
        unsigned_apk: Path,
        output_dir: Path,
        signing_config: object,
        allow_production_signing: bool = False,
        overwrite: bool = True,
        page_size_kb: int = 4,
    ) -> SigningResult:
        output_dir.mkdir(parents=True, exist_ok=True)
        signed = output_dir / "app-release-signed.apk"
        signed.write_bytes(unsigned_apk.read_bytes())
        return SigningResult(
            success=True,
            signature_type="test_signed",
            aligned_apk_path=signed,
            final_apk_path=signed,
            is_aligned=True,
            signature_verification=ApkSignatureVerificationResult(
                is_valid=True,
                v1_scheme_signed=False,
                v2_scheme_signed=True,
                v3_scheme_signed=False,
                v4_scheme_signed=False,
                signer_cert_sha256="aa" * 32,
                raw_output="Verified",
            ),
        )

    monkeypatch.setattr("appshield.adapters.android.align_and_sign_apk", _fake_sign)
    monkeypatch.setattr(
        "appshield.adapters.android.extract_keystore_cert_sha256",
        lambda sc: "aa" * 32,
    )
    monkeypatch.setattr(
        "appshield.native_protection.collect_and_retain_native_symbols",
        lambda **kw: types.SimpleNamespace(
            protection_applied=True,
            unstripped_hashes={"arm64-v8a/libnative-lib.so": "00" * 32},
            retained_symbol_files={},
            abis_expected=("arm64-v8a",),
            expected_jni_symbols=(),
            allowed_exports=(),
            unstripped_internal_symbols={},
        ),
    )
    monkeypatch.setattr(
        "appshield.native_integrity.build_native_integrity_manifest",
        lambda **kw: types.SimpleNamespace(
            libraries=(),
            schema_version="1.0",
            build_id="build-1",
            signing_cert_sha256="aa" * 32,
            to_dict=lambda: {"libraries": []},
            to_json=lambda indent=2: '{"libraries": []}',
        ),
    )

    res = AndroidPipelineAdapter().stage_and_protect(
        config=cfg,
        runner=_FullRunner(proj),  # type: ignore[arg-type]
    )
    assert res.verification_report is not None
    assert res.audit_report_path is not None


def test_cli_license_and_evidence_subcommands(tmp_path: Path) -> None:
    from appshield.cli import main as cli_main

    priv = tmp_path / "k1.private.pem"
    pub = tmp_path / "k1.public.pem"
    assert (
        cli_main(
            [
                "license",
                "keygen",
                "--private-out",
                str(priv),
                "--public-out",
                str(pub),
            ]
        )
        == 0
    )
    lic_out = tmp_path / "license.json"
    assert (
        cli_main(
            [
                "license",
                "sign",
                "--private-key",
                str(priv),
                "--package-name",
                "com.example.app",
                "--cert-sha256",
                "aa" * 32,
                "--out",
                str(lic_out),
            ]
        )
        == 0
    )
    assert (
        cli_main(
            [
                "license",
                "inspect",
                "--license",
                str(lic_out),
                "--public-key",
                str(pub),
            ]
        )
        == 0
    )
    assert cli_main(["keys", "assess-hardware"]) == 0
    assert (
        cli_main(
            [
                "evidence",
                "verify",
                "--evidence",
                str(tmp_path / "missing.json"),
                "--artifact",
                str(tmp_path / "missing.apk"),
            ]
        )
        == 1
    )


def test_cli_evidence_sign_verify_and_keys_lifecycle(tmp_path: Path) -> None:
    import json

    from appshield.cli import main as cli_main

    priv = tmp_path / "ev.private.pem"
    pub = tmp_path / "ev.public.pem"
    assert (
        cli_main(
            [
                "license",
                "keygen",
                "--private-out",
                str(priv),
                "--public-out",
                str(pub),
            ]
        )
        == 0
    )

    from appshield.evidence_bundle import build_portable_evidence_bundle

    apk = tmp_path / "app.apk"
    apk.write_bytes(b"PK\x03\x04dummy-apk")

    ev_path = tmp_path / "app.evidence.json"
    ev_path.write_text(
        json.dumps(build_portable_evidence_bundle(apk_path=apk)),
        encoding="utf-8",
    )

    # Sign missing evidence / missing key / overwrite guard / success
    assert (
        cli_main(
            [
                "evidence",
                "sign",
                "--evidence",
                str(tmp_path / "nope.json"),
                "--private-key",
                str(priv),
            ]
        )
        == 1
    )
    assert (
        cli_main(
            [
                "evidence",
                "sign",
                "--evidence",
                str(ev_path),
                "--private-key",
                str(tmp_path / "nope.pem"),
            ]
        )
        == 1
    )
    assert (
        cli_main(
            [
                "evidence",
                "sign",
                "--evidence",
                str(ev_path),
                "--private-key",
                str(priv),
            ]
        )
        == 1
    )  # exists without --overwrite
    signed_out = tmp_path / "signed.evidence.json"
    assert (
        cli_main(
            [
                "evidence",
                "sign",
                "--evidence",
                str(ev_path),
                "--private-key",
                str(priv),
                "--out",
                str(signed_out),
            ]
        )
        == 0
    )
    assert (
        cli_main(
            [
                "evidence",
                "verify",
                "--evidence",
                str(signed_out),
                "--artifact",
                str(apk),
                "--public-key",
                str(tmp_path / "missing_pub.pem"),
            ]
        )
        == 1
    )
    assert (
        cli_main(
            [
                "evidence",
                "verify",
                "--evidence",
                str(signed_out),
                "--artifact",
                str(apk),
                "--public-key",
                str(pub),
            ]
        )
        == 0
    )

    # Keys register / list / rotate / revoke
    reg = tmp_path / "registry.json"
    assert (
        cli_main(
            [
                "keys",
                "register",
                "--registry",
                str(reg),
                "--public-key",
                str(pub),
                "--role",
                "license_signing",
                "--owner",
                "ci-team",
            ]
        )
        == 0
    )
    assert cli_main(["keys", "list", "--registry", str(reg)]) == 0
    from appshield.key_lifecycle import load_key_registry

    old_kid = next(iter(load_key_registry(reg).keys.keys()))
    new_priv = tmp_path / "ev2.private.pem"
    new_pub = tmp_path / "ev2.public.pem"
    assert (
        cli_main(
            [
                "keys",
                "rotate",
                "--registry",
                str(reg),
                "--old-key-id",
                old_kid,
                "--new-private-out",
                str(new_priv),
                "--new-public-out",
                str(new_pub),
                "--owner",
                "ci-team",
            ]
        )
        == 0
    )
    new_kid = next(kid for kid in load_key_registry(reg).keys if kid != old_kid)
    assert (
        cli_main(
            [
                "keys",
                "revoke",
                "--registry",
                str(reg),
                "--key-id",
                new_kid,
                "--reason",
                "test-cleanup",
            ]
        )
        == 0
    )


def test_signing_aab_and_auth_server_main_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:

    from appshield.auth_server_app import main as auth_main
    from appshield.config import SigningConfig
    from appshield.signing import (
        AabSignatureVerificationResult,
        SigningCredentialError,
        sign_and_verify_aab,
    )

    # auth_server_app.main invalid env -> exit 2
    monkeypatch.setenv("APPSHIELD_AUTH_MODE", "production")
    monkeypatch.delenv("APPSHIELD_AUTH_DB_PATH", raising=False)
    assert auth_main() == 2

    import zipfile

    # sign_and_verify_aab validation & mocked jarsigner success
    aab = tmp_path / "app.aab"
    with zipfile.ZipFile(aab, "w") as zf:
        zf.writestr("BundleConfig.pb", b"cfg")
        zf.writestr("base/manifest/AndroidManifest.xml", b"man")
    ks = tmp_path / "test.jks"
    ks.write_bytes(b"jks")

    monkeypatch.setattr("appshield.signing.find_jarsigner", lambda: Path("jarsigner"))
    with pytest.raises(SigningCredentialError):
        sign_and_verify_aab(
            unsigned_aab=aab,
            output_dir=tmp_path / "out",
            signing_config=SigningConfig(enabled=True, keystore_path=None),
        )
    with pytest.raises(SigningCredentialError):
        sign_and_verify_aab(
            unsigned_aab=aab,
            output_dir=tmp_path / "out",
            signing_config=SigningConfig(enabled=True, keystore_path=ks, key_alias=""),
        )

    def _fake_sign_aab(**kw: object) -> None:
        out_p = Path(str(kw["output_aab"]))
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_bytes(b"PK\x03\x04signed-aab")

    monkeypatch.setattr("appshield.signing.sign_aab", _fake_sign_aab)
    monkeypatch.setattr(
        "appshield.signing.verify_aab_signature",
        lambda p, jarsigner_path=None: AabSignatureVerificationResult(
            is_valid=True,
            raw_output="jar verified.",
        ),
    )
    sres = sign_and_verify_aab(
        unsigned_aab=aab,
        output_dir=tmp_path / "out_aab",
        signing_config=SigningConfig(
            enabled=True,
            keystore_path=ks,
            key_alias="alias",
            keystore_password_env="PASS_ENV",
        ),
    )
    assert sres.success
    assert sres.signature_type == "test_signed"

    # cmd_protect overwrite guards and non-android platform error path
    from appshield.cli import main as cli_main

    win_cfg = tmp_path / "win_cfg.yaml"
    win_proj = tmp_path / "win_proj"
    win_proj.mkdir()
    win_out = tmp_path / "win_out"
    win_cfg.write_text(
        f"version: '1.0'\nproject_name: WinApp\nplatform: windows\n"
        f"input:\n  project_dir: '{win_proj.as_posix()}'\n"
        f"output:\n  dir: '{win_out.as_posix()}'\n",
        encoding="utf-8",
    )
    assert cli_main(["protect", "--config", str(win_cfg)]) == 1

    # Native symbols out inside output dir error
    and_proj = _make_minimal_android_project(tmp_path)
    and_out = tmp_path / "and_out"
    and_out.mkdir()
    (and_out / "audit_report.json").write_text("{}", encoding="utf-8")
    and_cfg = tmp_path / "and_cfg.yaml"
    and_cfg.write_text(
        f"version: '1.0'\nproject_name: AndApp\nplatform: android\n"
        f"input:\n  project_dir: '{and_proj.as_posix()}'\n"
        f"output:\n  dir: '{and_out.as_posix()}'\n"
        f"  overwrite_existing: false\n",
        encoding="utf-8",
    )
    assert (
        cli_main(
            [
                "protect",
                "--config",
                str(and_cfg),
                "--native-symbols-out",
                str(and_out / "syms"),
            ]
        )
        == 1
    )
    assert cli_main(["protect", "--config", str(and_cfg)]) == 1


def test_cli_verify_with_full_evidence_and_data_protection_ownership(
    tmp_path: Path,
) -> None:
    import json
    import zipfile

    from appshield.cli import cmd_verify
    from appshield.data_protection import (
        TargetCandidate,
        _is_generated_class_name,
        _matches_explicit_target,
        classify_code_ownership,
    )
    from appshield.evidence_bundle import build_portable_evidence_bundle

    # Data protection ownership & target matching branches
    assert classify_code_ownership("android.app.Activity") == "android_platform"
    assert classify_code_ownership("com.example.R$id") == "generated"
    assert (
        classify_code_ownership("com.google.gson.Gson") == "external_maven_dependency"
    )
    assert (
        classify_code_ownership(
            "com.example.Lib",
            app_packages={"com.example.*"},
            module_type="android_dynamic_feature",
        )
        == "dynamic_feature"
    )
    assert (
        classify_code_ownership(
            "com.example.Lib",
            app_packages={"com.example.*"},
            module_type="android_library",
        )
        == "app_library"
    )
    assert (
        classify_code_ownership(
            "com.example.Lib",
            app_packages={"com.example.*"},
            module_type="jvm_kotlin_library",
        )
        == "app_jvm"
    )
    assert (
        classify_code_ownership(
            "com.other.Ext",
            app_packages={"com.example.*"},
            from_external_dependency=True,
        )
        == "external_maven_dependency"
    )
    assert (
        classify_code_ownership("com.other.Unknown", app_packages={"com.example.*"})
        == "unclassified"
    )
    assert (
        classify_code_ownership("com.other.Ext", from_external_dependency=True)
        == "external_maven_dependency"
    )
    assert (
        classify_code_ownership("com.a.B", module_type="android_dynamic_feature")
        == "dynamic_feature"
    )
    assert (
        classify_code_ownership("com.a.B", module_type="android_library")
        == "app_library"
    )
    assert (
        classify_code_ownership("com.a.B", module_type="jvm_java_library") == "app_jvm"
    )
    assert classify_code_ownership("com.a.B", module_type="android_app") == "app_owned"
    assert classify_code_ownership("com.a.B") == "unclassified"
    assert _is_generated_class_name("com.example.BuildConfig")

    cand = TargetCandidate(
        module_name=":app",
        source_file="Foo.java",
        class_name="com.example.Foo",
        field_name="SECRET",
    )
    assert _matches_explicit_target(cand, ["com.example.Foo#SECRET"])
    assert _matches_explicit_target(cand, ["com.example.*"])
    assert _matches_explicit_target(cand, ["com.example.Foo"])
    assert not _matches_explicit_target(cand, ["com.other.Bar"])

    # CLI verify with full evidence bundle (vault, native, jni, integrity)
    apk = tmp_path / "ev_full.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"man")
        zf.writestr("classes.dex", b"dex\n035\x00" + b"\x00" * 32)
    bundle = build_portable_evidence_bundle(
        apk_path=apk,
        vault_applied=True,
        vault_class="com.appshield.vault.Vault",
        vault_entries_count=2,
        vault_transformed_calls_count=3,
        protected_target_literals=["secret1"],
        native_integrity_manifest_dict={
            "schema_version": "1.0",
            "project_name": "P",
            "build_id": "b1",
            "libraries": [
                {
                    "abi": "arm64-v8a",
                    "name": "libnative.so",
                    "sha256": "1" * 64,
                    "size_bytes": 64,
                }
            ],
        },
        native_protection_evidence={
            "protection_applied": True,
            "abis_expected": ["arm64-v8a"],
        },
        jni_discovery_evidence={
            "source_native_methods": [],
            "dynamic_registrations": [],
            "load_library_calls": [],
        },
    )
    ev_file = tmp_path / "full.evidence.json"
    ev_file.write_text(json.dumps(bundle), encoding="utf-8")
    assert cmd_verify(apk, evidence_file=ev_file) == 1


def test_attack_lab_elf_and_native_manifest_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import types
    import zipfile

    from appshield.attack_lab import (
        EnvironmentCapabilities,
        run_static_and_artifact_attack_suite,
    )

    apk = tmp_path / "lab_nat.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"man")
        zf.writestr("lib/arm64-v8a/libnative.so", b"\x7fELF" + b"\x00" * 60)
        zf.writestr(
            "assets/appshield_native_integrity.json",
            '{"schema_version":"1.0","project_name":"P","build_id":"b1","libraries":[{"abi":"arm64-v8a","name":"libnative.so","sha256":"'
            + ("1" * 64)
            + '"}]}',
        )

    caps = EnvironmentCapabilities(
        llvm_readelf="llvm-readelf",
        llvm_nm="llvm-nm",
        dexdump=None,
        apksigner=None,
        zipalign=None,
        adb=None,
        jadx=None,
        frida=None,
        apktool=None,
    )

    def _fake_run(cmd: list[str], **kw: object) -> types.SimpleNamespace:
        if "-l" in cmd:
            return types.SimpleNamespace(
                returncode=0,
                stdout="  LOAD  0x000000 0x0000000000000000 0x0000000000000000 0x1000 0x1000 R E 0x4000\n",
                stderr="",
            )
        return types.SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr("appshield.attack_lab._run_tool", _fake_run)
    report = run_static_and_artifact_attack_suite(apk_path=apk, capabilities=caps)
    ids = {r.scenario_id for r in report.results}
    assert "F3-ELF-01" in ids
    assert "F6-ELF-16K-01" in ids
    assert "F3-MAN-01" in ids


def test_aab_sig_checks_rn_prereqs_and_cli_info_doctor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import zipfile

    from appshield.adapters.react_native import ReactNativeAndroidAdapter
    from appshield.cli import main as cli_main
    from appshield.config import SigningConfig
    from appshield.signing import AabSignatureVerificationResult
    from appshield.verification.artifact_checks import check_sig_01

    aab = tmp_path / "app.aab"
    with zipfile.ZipFile(aab, "w") as zf:
        zf.writestr("BundleConfig.pb", b"cfg")
        zf.writestr("base/manifest/AndroidManifest.xml", b"man")

    sc = SigningConfig(enabled=True)
    monkeypatch.setattr("appshield.verify.find_jarsigner", lambda: None)
    assert check_sig_01(aab, sc).status == "SKIPPED"

    monkeypatch.setattr("appshield.verify.find_jarsigner", lambda: Path("jarsigner"))
    monkeypatch.setattr(
        "appshield.verify.verify_aab_signature",
        lambda p, jarsigner_path=None: AabSignatureVerificationResult(
            is_valid=False, errors=["unsigned"], raw_output="no sig"
        ),
    )
    assert check_sig_01(aab, sc).status == "FAIL"

    monkeypatch.setattr(
        "appshield.verify.verify_aab_signature",
        lambda p, jarsigner_path=None: AabSignatureVerificationResult(
            is_valid=True, raw_output="jar verified."
        ),
    )
    assert check_sig_01(aab, sc).status == "PASS"

    rn_proj = tmp_path / "rn_app"
    (rn_proj / "android").mkdir(parents=True)
    monkeypatch.setattr(
        "appshield.adapters.react_native.shutil.which", lambda name: f"/usr/bin/{name}"
    )
    monkeypatch.setattr(
        "appshield.adapters.react_native.check_command_version", lambda cmd: "v20.0.0"
    )
    rn_checks = ReactNativeAndroidAdapter().check_prerequisites(rn_proj)
    assert any(c.tool_name == "Node.js (node)" and c.is_available for c in rn_checks)

    assert cli_main(["info"]) == 0
    with pytest.raises(SystemExit):
        cli_main(["--version"])
    and_proj = _make_minimal_android_project(tmp_path)
    cli_main(["doctor", "--project-dir", str(and_proj)])

    # Cover server_auth outage fallback branches
    from datetime import datetime, timedelta, timezone

    from appshield.server_auth import (
        AuthorizationPolicy,
        evaluate_outage_fallback,
    )

    now = datetime.now(timezone.utc)
    p_fail = AuthorizationPolicy(outage_behavior="fail_closed")
    assert not evaluate_outage_fallback(None, policy=p_fail, now_utc=now)[0]
    p_grace = AuthorizationPolicy(
        outage_behavior="grace_window", allow_offline_grace_seconds=60
    )
    assert not evaluate_outage_fallback(None, policy=p_grace, now_utc=now)[0]
    assert evaluate_outage_fallback(
        now - timedelta(seconds=10), policy=p_grace, now_utc=now
    )[0]
    assert not evaluate_outage_fallback(
        now - timedelta(seconds=120), policy=p_grace, now_utc=now
    )[0]
    with pytest.raises(ValueError):
        AuthorizationPolicy(outage_behavior="fail_open")
    with pytest.raises(ValueError):
        AuthorizationPolicy(allow_offline_grace_seconds=-1)
    empty_dir = tmp_path / "empty_proj"
    empty_dir.mkdir()
    assert cli_main(["doctor", "--project-dir", str(empty_dir)]) == 1
    assert cli_main(["doctor", "--config", str(tmp_path / "missing.yaml")]) == 1

    from appshield.config import (
        AndroidConfig,
        AppShieldConfig,
        ConfigValidationError,
        InputConfig,
        OutputConfig,
        apply_protection_profile,
    )

    base_cfg = AppShieldConfig(
        version="1.0",
        project_name="ProfApp",
        platform="android",
        input=InputConfig(project_dir=and_proj),
        output=OutputConfig(dir=tmp_path / "p_out"),
        android=AndroidConfig(),
    )
    assert apply_protection_profile(base_cfg, "maximum").runtime_defense.enabled
    assert apply_protection_profile(base_cfg, "enhanced").data_protection.enabled
    assert apply_protection_profile(base_cfg, "standard").data_protection.enabled
    with pytest.raises(ConfigValidationError):
        apply_protection_profile(base_cfg, "unknown")
