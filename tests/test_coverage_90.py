"""Targeted unit tests to raise coverage toward 90% across adapters, CLI, auth, and inspectors."""

from __future__ import annotations

import json
import struct
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Mapping
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from appshield.adapters.ios import IosPipelineAdapter
from appshield.adapters.windows import WindowsPipelineAdapter, discover_windows_project
from appshield.auth_server_app import (
    AuthServerConfig,
    AuthServerConfigError,
    ProductionAuthBackend,
)
from appshield.cli import main as cli_main
from appshield.config import OverwriteError, load_config
from appshield.key_attestation import (
    KeyAttestationError,
    build_key_description_der,
    parse_key_description_der,
)
from appshield.licensing import generate_ecdsa_keypair
from appshield.macho_inspector import (
    LC_CODE_SIGNATURE,
    LC_UUID,
    inspect_codesign_and_entitlements,
)
from appshield.pe_inspector import (
    inspect_pe_file,
    verify_authenticode_signature,
)
from appshield.play_integrity import (
    GooglePlayIntegrityClient,
    PlayIntegrityPolicy,
)

pytestmark = pytest.mark.unit


def _synthetic_pe(
    *, pe32_plus: bool = True, with_clr: bool = True, with_auth: bool = False
) -> bytes:
    buf = bytearray(512)
    buf[0:2] = b"MZ"
    pe_off = 0x80
    struct.pack_into("<I", buf, 0x3C, pe_off)
    buf[pe_off : pe_off + 4] = b"PE\x00\x00"
    coff_off = pe_off + 4
    opt_size = 240 if pe32_plus else 224
    struct.pack_into(
        "<HHIIIHH",
        buf,
        coff_off,
        0x8664 if pe32_plus else 0x014C,
        1,
        0x11223344,
        0,
        0,
        opt_size,
        0x0022,
    )
    opt_off = coff_off + 20
    struct.pack_into("<H", buf, opt_off, 0x20B if pe32_plus else 0x10B)
    struct.pack_into("<H", buf, opt_off + 68, 3)
    num_rva_off = opt_off + (108 if pe32_plus else 92)
    dd_off = opt_off + (112 if pe32_plus else 96)
    struct.pack_into("<I", buf, num_rva_off, 16)
    if with_auth:
        struct.pack_into("<II", buf, dd_off + 4 * 8, 0x2000, 128)
    if with_clr:
        struct.pack_into("<II", buf, dd_off + 14 * 8, 0x3000, 72)
    sec_off = opt_off + opt_size
    buf[sec_off : sec_off + 5] = b".text"
    return bytes(buf)


def _synthetic_macho64() -> bytes:
    uuid_cmd = struct.pack("<II", LC_UUID, 24) + bytes(range(16))
    sig_cmd = struct.pack("<IIII", LC_CODE_SIGNATURE, 16, 0x1000, 64)
    cmds = uuid_cmd + sig_cmd
    hdr = struct.pack(
        "<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, 2, len(cmds), 0x200000, 0
    )
    return hdr + cmds + b"\x00" * 64


def test_windows_adapter_stage_and_protect_mocked_and_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    proj = tmp_path / "win_proj"
    proj.mkdir()
    (proj / "App.sln").write_text(
        "Microsoft Visual Studio Solution File", encoding="utf-8"
    )
    (proj / "App.csproj").write_text(
        "<Project Sdk='Microsoft.NET.Sdk'><PropertyGroup>"
        "<TargetFramework>net8.0</TargetFramework><OutputType>Exe</OutputType>"
        "</PropertyGroup></Project>",
        encoding="utf-8",
    )
    (proj / "Program.cs").write_text('Console.WriteLine("ok");', encoding="utf-8")
    info = discover_windows_project(proj)
    assert len(info.sln_files) == 1

    out_dir = tmp_path / "win_out"
    cfg_path = tmp_path / "win_cfg.json"
    cfg_path.write_text(
        json.dumps(
            {
                "version": "1.0",
                "project_name": "WinMock",
                "platform": "windows",
                "input": {"project_dir": str(proj), "verify_source_immutability": True},
                "output": {"dir": str(out_dir), "overwrite_existing": False},
            }
        ),
        encoding="utf-8",
    )
    cfg = load_config(cfg_path)
    adapter = WindowsPipelineAdapter()

    # Debug rejected
    cfg_dbg = load_config(cfg_path)
    cfg_dbg.android.build_variant = "debug"
    dbg_res = adapter.stage_and_protect(cfg_dbg)
    assert dbg_res.success is False and "Debug" in (dbg_res.error_message or "")

    # Missing dotnet
    monkeypatch.setattr("shutil.which", lambda name: None)
    no_dotnet = adapter.stage_and_protect(cfg)
    assert no_dotnet.success is False and "dotnet" in (no_dotnet.error_message or "")

    # Mock dotnet build success
    monkeypatch.setattr(
        "shutil.which",
        lambda name: "C:/dotnet/dotnet.exe" if name == "dotnet" else None,
    )

    def fake_run(cmd: list[str], **kwargs: object) -> SimpleNamespace:
        rel_out = Path(str(kwargs["cwd"])) / "bin" / "Release" / "net8.0"
        rel_out.mkdir(parents=True, exist_ok=True)
        (rel_out / "App.exe").write_bytes(_synthetic_pe(pe32_plus=True, with_clr=True))
        (rel_out / "App.dll").write_bytes(_synthetic_pe(pe32_plus=False, with_clr=True))
        (rel_out / "App.runtimeconfig.json").write_text("{}", encoding="utf-8")
        (rel_out / "appsettings.json").write_text('{"v":1}', encoding="utf-8")
        return SimpleNamespace(returncode=0, stdout="Build succeeded.", stderr="")

    monkeypatch.setattr("subprocess.run", fake_run)
    res = adapter.stage_and_protect(cfg)
    assert res.success is True
    assert res.audit_report_path is not None and res.audit_report_path.is_file()
    assert res.audit_report_path is not None
    rep = json.loads(res.audit_report_path.read_text(encoding="utf-8"))
    assert rep["artifacts_count"] == 2
    assert (out_dir / "windows_release" / "appsettings.json").is_file()

    # Overwrite guard triggers on second run with overwrite_existing=False
    with pytest.raises(OverwriteError):
        adapter.stage_and_protect(cfg)

    # Production signing blocked when allow_production_signing=False
    cfg_prod = load_config(cfg_path)
    cfg_prod.output.overwrite_existing = True
    cfg_prod.android.signing.enabled = True
    cfg_prod.android.signing.is_production = True
    prod_res = adapter.stage_and_protect(cfg_prod, allow_production_signing=False)
    assert prod_res.success is False and "explicit authorization" in (
        prod_res.error_message or ""
    )

    # Non-zero dotnet build returns failure
    monkeypatch.setattr(
        "subprocess.run",
        lambda cmd, **kw: SimpleNamespace(
            returncode=1, stdout="", stderr="MSBUILD err"
        ),
    )
    cfg_fail = load_config(cfg_path)
    cfg_fail.output.overwrite_existing = True
    fail_res = adapter.stage_and_protect(cfg_fail)
    assert fail_res.success is False


def test_ios_adapter_stage_and_protect_mocked_and_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fixture = Path("tests/fixtures/ios_swift_sample").resolve()
    out_dir = tmp_path / "ios_out"
    cfg_path = tmp_path / "ios_cfg.json"
    cfg_path.write_text(
        json.dumps(
            {
                "version": "1.0",
                "project_name": "IosMock",
                "platform": "ios",
                "input": {
                    "project_dir": str(fixture),
                    "verify_source_immutability": True,
                },
                "output": {"dir": str(out_dir), "overwrite_existing": False},
            }
        ),
        encoding="utf-8",
    )
    cfg = load_config(cfg_path)
    adapter = IosPipelineAdapter()

    # Debug rejected
    cfg_dbg = load_config(cfg_path)
    cfg_dbg.android.build_variant = "debug"
    assert adapter.stage_and_protect(cfg_dbg).success is False

    # Non-darwin rejected
    monkeypatch.setattr(sys, "platform", "win32")
    assert adapter.stage_and_protect(cfg).success is False

    # Darwin without xcodebuild
    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setattr("shutil.which", lambda name: None)
    assert adapter.stage_and_protect(cfg).success is False

    # Darwin with mocked xcodebuild
    monkeypatch.setattr(
        "shutil.which",
        lambda name: "/usr/bin/xcodebuild" if name == "xcodebuild" else None,
    )

    def fake_xcode(cmd: list[str], **kwargs: object) -> SimpleNamespace:
        cwd = Path(str(kwargs["cwd"]))
        derived = cwd / ".appshield_derived"
        app = (
            derived
            / "Build"
            / "Products"
            / "Release-iphonesimulator"
            / "IosSampleApp.app"
        )
        app.mkdir(parents=True, exist_ok=True)
        (app / "IosSampleApp").write_bytes(_synthetic_macho64())
        (app / "SampleConfig.json").write_text('{"version":"v1"}', encoding="utf-8")
        (derived / "IosSampleApp.app.dSYM").mkdir(parents=True, exist_ok=True)
        return SimpleNamespace(returncode=0, stdout="BUILD SUCCEEDED", stderr="")

    monkeypatch.setattr("subprocess.run", fake_xcode)
    res = adapter.stage_and_protect(cfg)
    assert res.success is True
    assert res.audit_report_path is not None
    assert res.audit_report_path is not None
    rep = json.loads(res.audit_report_path.read_text(encoding="utf-8"))
    assert "SampleConfig.json" in rep["resource_bundle_files"]
    assert rep["dsym_count"] >= 1

    # OverwriteError when output exists
    with pytest.raises(OverwriteError):
        adapter.stage_and_protect(cfg)


def test_pe_and_macho_inspector_extra_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pe32 = tmp_path / "x86.dll"
    pe32.write_bytes(_synthetic_pe(pe32_plus=False, with_clr=True, with_auth=True))
    meta = inspect_pe_file(pe32)
    assert meta.is_pe32_plus is False and meta.is_managed_dotnet is True

    monkeypatch.setattr(
        "appshield.pe_inspector.find_signtool", lambda: Path("C:/signtool.exe")
    )
    monkeypatch.setattr(
        "subprocess.run",
        lambda *a, **kw: SimpleNamespace(
            returncode=0, stdout="Successfully verified", stderr=""
        ),
    )
    assert verify_authenticode_signature(pe32)["signed"] is True

    monkeypatch.setattr(
        "subprocess.run",
        lambda *a, **kw: SimpleNamespace(
            returncode=1, stdout="", stderr="No signature found"
        ),
    )
    assert verify_authenticode_signature(pe32)["status"] == "AUTHENTICODE_INVALID"

    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setattr(
        "shutil.which", lambda name: "/usr/bin/codesign" if name == "codesign" else None
    )
    monkeypatch.setattr(
        "subprocess.run",
        lambda *a, **kw: SimpleNamespace(
            returncode=0, stdout="", stderr="Identifier=com.test"
        ),
    )
    cs = inspect_codesign_and_entitlements(tmp_path / "Fake.app")
    assert cs["status"] == "SIGNED" and cs["signed"] is True


def test_play_integrity_decode_verdict_branches(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client = GooglePlayIntegrityClient(
        access_token_provider=lambda: "tok",
        endpoint_template="https://playintegrity.invalid/{package_name}:decodeIntegrityToken",
    )

    def _mock_resp(payload: Mapping[str, object]) -> None:
        class _Resp:
            def __enter__(self) -> object:
                return self

            def __exit__(self, *args: object) -> None:
                return None

            def read(self) -> bytes:
                return json.dumps(payload).encode("utf-8")

        class _Opener:
            def open(self, *args: object, **kwargs: object) -> _Resp:
                return _Resp()

        monkeypatch.setattr(urllib.request, "_opener", None)
        monkeypatch.setattr(urllib.request, "build_opener", lambda *a: _Opener())

    cert_sha = "a" * 64
    base_payload = {
        "tokenPayloadExternal": {
            "requestDetails": {
                "requestPackageName": "com.app",
                "nonce": "n1",
                "timestampMillis": str(int(time.time() * 1000)),
            },
            "appIntegrity": {
                "packageName": "com.app",
                "appRecognitionVerdict": "PLAY_RECOGNIZED",
                "certificateSha256Digest": [cert_sha],
            },
            "deviceIntegrity": {"deviceRecognitionVerdict": ["MEETS_STRONG_INTEGRITY"]},
        }
    }
    _mock_resp(base_payload)
    ok = client.decode_and_evaluate(
        integrity_token="t",
        expected_package_name="com.app",
        expected_cert_sha256=cert_sha,
        expected_nonce="n1",
        policy=PlayIntegrityPolicy(
            allowed_device_recognition_verdicts=("MEETS_STRONG_INTEGRITY",)
        ),
    )
    assert ok.passed is True

    # Nonce mismatch
    bad_nonce = client.decode_and_evaluate(
        integrity_token="t",
        expected_package_name="com.app",
        expected_cert_sha256=cert_sha,
        expected_nonce="wrong",
        policy=PlayIntegrityPolicy(),
    )
    assert (
        bad_nonce.passed is False
        and bad_nonce.reason_code == "PLAY_INTEGRITY_NONCE_MISMATCH"
    )

    # Package mismatch
    bad_pkg = client.decode_and_evaluate(
        integrity_token="t",
        expected_package_name="com.other",
        expected_cert_sha256=cert_sha,
        expected_nonce="n1",
        policy=PlayIntegrityPolicy(),
    )
    assert (
        bad_pkg.passed is False
        and bad_pkg.reason_code == "PLAY_INTEGRITY_PACKAGE_MISMATCH"
    )

    # Cert mismatch
    bad_cert = client.decode_and_evaluate(
        integrity_token="t",
        expected_package_name="com.app",
        expected_cert_sha256="b" * 64,
        expected_nonce="n1",
        policy=PlayIntegrityPolicy(),
    )
    assert (
        bad_cert.passed is False
        and bad_cert.reason_code == "PLAY_INTEGRITY_CERT_MISMATCH"
    )

    # Empty response -> missing tokenPayloadExternal
    _mock_resp({})
    client2 = GooglePlayIntegrityClient(
        access_token_provider=lambda: "tok",
        endpoint_template="https://playintegrity.invalid/{package_name}:decodeIntegrityToken",
    )
    empty = client2.decode_and_evaluate(
        integrity_token="t2",
        expected_package_name="com.app",
        expected_cert_sha256=cert_sha,
        expected_nonce="n1",
        policy=PlayIntegrityPolicy(),
    )
    assert empty.passed is False


def test_auth_server_app_http_error_and_admin_paths(tmp_path: Path) -> None:
    priv = tmp_path / "p.pem"
    pub = tmp_path / "u.pem"
    generate_ecdsa_keypair(priv, pub)

    # Dev config from env + invalid port
    dev_cfg = AuthServerConfig.from_env(
        {
            "APPSHIELD_AUTH_MODE": "development",
            "APPSHIELD_AUTH_DB_PATH": ":memory:",
            "APPSHIELD_AUTH_PRIVATE_KEY_PATH": str(priv),
            "APPSHIELD_AUTH_PUBLIC_KEY_PATH": str(pub),
        }
    )
    assert dev_cfg.mode == "development"
    with pytest.raises(AuthServerConfigError):
        AuthServerConfig.from_env(
            {
                "APPSHIELD_AUTH_MODE": "development",
                "APPSHIELD_AUTH_PORT": "99999",
                "APPSHIELD_AUTH_PRIVATE_KEY_PATH": str(priv),
                "APPSHIELD_AUTH_PUBLIC_KEY_PATH": str(pub),
            }
        )

    admin_tok = "admin-token-0123456789abcdef"
    cfg = AuthServerConfig(
        mode="development",
        host="127.0.0.1",
        port=0,
        db_path=tmp_path / "a.db",
        private_key_path=priv,
        public_key_path=pub,
        admin_token=admin_tok,
        rate_limit_per_minute=20,
    )
    backend = ProductionAuthBackend(cfg)
    host, port = backend.start()
    base = f"http://{host}:{port}"
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def _raw(
        method: str,
        path: str,
        body: bytes | None = None,
        hdrs: dict[str, str] | None = None,
    ) -> int:
        req = urllib.request.Request(
            f"{base}{path}", data=body, headers=hdrs or {}, method=method
        )
        try:
            with opener.open(req, timeout=5) as r:
                return int(r.status)
        except urllib.error.HTTPError as e:
            return int(e.code)

    try:
        assert _raw("GET", "/v1/entitlements") == 401
        assert (
            _raw(
                "GET", "/v1/entitlements", hdrs={"Authorization": f"Bearer {admin_tok}"}
            )
            == 200
        )
        assert _raw("GET", "/unknown") == 404
        assert _raw("POST", "/v1/challenge", body=b"{bad-json") == 400
        assert _raw("POST", "/v1/attest-key", body=b"{}") == 503
        assert _raw("POST", "/v1/entitlements/register", body=b"{}") == 401
        assert _raw("POST", "/v1/unknown", body=b"{}") == 404
    finally:
        backend.stop()


def test_key_attestation_der_edge_cases() -> None:
    der = build_key_description_der(
        attestation_version=4,
        attestation_security_level=0,
        keymaster_version=41,
        keymaster_security_level=0,
        attestation_challenge=b"x" * 140,  # forces multi-byte DER length (>= 0x80)
    )
    # Wrap in OCTET STRING (0x04) to exercise X.509 extension wrapper unwrapping
    wrapped = b"\x04\x81" + bytes([len(der)]) + der
    parsed = parse_key_description_der(wrapped)
    assert parsed.attestation_security_level_name == "SOFTWARE"
    assert len(parsed.attestation_challenge) == 140

    with pytest.raises(KeyAttestationError):
        parse_key_description_der(b"")


def test_cli_smoke_commands(tmp_path: Path) -> None:
    with pytest.raises(SystemExit) as ver_exc:
        cli_main(["--version"])
    assert ver_exc.value.code == 0
    assert cli_main(["info"]) == 0
    assert cli_main(["doctor"]) in (0, 1)
    assert cli_main(["keys", "assess-hardware"]) == 0

    priv = tmp_path / "lic_priv.b64"
    pub = tmp_path / "lic_pub.b64"
    lic = tmp_path / "lic.json"
    reg = tmp_path / "registry.json"
    assert (
        cli_main(
            ["license", "keygen", "--private-out", str(priv), "--public-out", str(pub)]
        )
        == 0
    )
    assert (
        cli_main(
            [
                "license",
                "sign",
                "--private-key",
                str(priv),
                "--public-key",
                str(pub),
                "--package-name",
                "com.example.cli",
                "--cert-sha256",
                "a" * 64,
                "--out",
                str(lic),
            ]
        )
        == 0
    )
    assert (
        cli_main(["license", "verify", "--license", str(lic), "--public-key", str(pub)])
        == 0
    )
    assert (
        cli_main(
            ["license", "inspect", "--license", str(lic), "--public-key", str(pub)]
        )
        == 0
    )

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
                "ci-test",
            ]
        )
        == 0
    )
    assert cli_main(["keys", "list", "--registry", str(reg)]) == 0

    # Verify missing artifact returns non-zero cleanly
    rc = cli_main(["verify", str(tmp_path / "missing.apk")])
    assert rc != 0

    # Key rotation & revocation via CLI
    rot_priv = tmp_path / "rot_priv.b64"
    rot_pub = tmp_path / "rot_pub.b64"
    reg_data = json.loads(reg.read_text(encoding="utf-8"))
    keys_obj = reg_data["keys"]
    old_kid = (
        next(iter(keys_obj.keys()))
        if isinstance(keys_obj, dict)
        else keys_obj[0]["key_id"]
    )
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
                str(rot_priv),
                "--new-public-out",
                str(rot_pub),
            ]
        )
        == 0
    )
    assert (
        cli_main(
            [
                "keys",
                "revoke",
                "--registry",
                str(reg),
                "--key-id",
                old_kid,
                "--reason",
                "rotation_complete",
            ]
        )
        == 0
    )

    # Doctor with explicit Android project dir
    assert cli_main(
        [
            "doctor",
            "--project-dir",
            str(Path("tests/fixtures/sample_android_gradle_project").resolve()),
        ]
    ) in (0, 1)


def test_verification_report_status_properties() -> None:
    from appshield.verification.models import ObjectiveCheckResult, VerificationReport

    def _chk(
        cid: str,
        status: Any = "PASS",
        outcome: Any = "VERIFIED",
        metric: str = "ok",
        details: dict[str, object] | None = None,
    ) -> ObjectiveCheckResult:
        return ObjectiveCheckResult(
            check_id=cid,
            name=cid,
            category="unit",
            status=status,
            observed_metric=metric,
            what_it_proves="p",
            what_it_does_not_prove="np",
            outcome=outcome,
            details=details or {},
        )

    for prov, expected_auth in (
        ("IN_MEMORY", "IN_MEMORY"),
        ("AUTHENTICATED", "AUTHENTICATED"),
        ("UNVERIFIED_SIDECAR", "UNVERIFIED"),
        ("MISSING", "MISSING"),
    ):
        rep = VerificationReport(
            audit_version="1.0",
            project_name="p",
            generated_at="2027-01-01T00:00:00Z",
            artifact={"evidence_provenance": prov, "signature_type": "unsigned"},
            summary={},
            is_verified_protected=False,
            disclaimer="d",
            objective_checks=[
                _chk(
                    "CHK-BLD-01",
                    "SKIPPED",
                    "UNVERIFIED",
                    details={"has_build_result": False},
                )
            ],
        )
        assert rep.evidence_authenticity == expected_auth
        assert rep.runtime_execution_status == "NOT_VERIFIED"
        assert "UNSIGNED" in rep.installation_readiness_status.upper()
        assert rep.android_keystore_status == "UNAVAILABLE"
        _ = rep.to_dict()

    # Native & JNI & Keystore status branches
    for status, outcome, metric in (
        ("PASS", "VERIFIED", "ok"),
        ("PASS", "VERIFIED", "partial coverage"),
        ("SKIPPED", "UNVERIFIED", "skipped"),
        ("INCONCLUSIVE", "UNVERIFIED", "inconclusive"),
        ("FAIL", "FAILED", "failed"),
        ("INFO", "UNVERIFIED", "other"),
    ):
        rep2 = VerificationReport(
            audit_version="1.0",
            project_name="p",
            generated_at="2027-01-01T00:00:00Z",
            artifact={
                "evidence_provenance": "UNVERIFIED_SIDECAR",
                "native_protection_enabled": True,
                "native_required": True,
                "jni_required": True,
                "signature_type": "test_signed",
            },
            summary={},
            is_verified_protected=False,
            disclaimer="d",
            objective_checks=[
                _chk("CHK-NAT-01", status, outcome, metric),
                _chk("CHK-JNI-01", status, outcome, metric),
                _chk(
                    "CHK-KS-01",
                    "PASS" if status == "PASS" else "FAIL",
                    outcome,
                    details={
                        "ks_status": "TEE_OK",
                        "hardware_attestation_verified": True,
                    },
                ),
                _chk(
                    "CHK-RTD-01", "PASS", "VERIFIED", details={"runtime_executed": True}
                ),
            ],
        )
        _ = rep2.native_verification_status
        _ = rep2.jni_verification_status
        _ = rep2.android_keystore_status
        assert rep2.runtime_execution_status == "VERIFIED"
        assert "NOT READY" in rep2.installation_readiness_status


def test_windows_dev_signing_and_signing_cert_extraction(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from appshield.config import SigningConfig
    from appshield.signing import extract_keystore_cert_sha256

    ks = tmp_path / "test.jks"
    ks.write_bytes(b"fake-ks")
    monkeypatch.setenv("APPSHIELD_TEST_KS_PW", "secret")
    sc = SigningConfig(
        enabled=True,
        is_production=False,
        keystore_path=ks,
        key_alias="alias",
        keystore_password_env="APPSHIELD_TEST_KS_PW",
    )
    assert extract_keystore_cert_sha256(SigningConfig(enabled=False)) is None
    monkeypatch.setattr(
        "appshield.signing.find_keytool", lambda p=None: Path("C:/keytool.exe")
    )
    fp_colon = ":".join(["AA"] * 32)
    monkeypatch.setattr(
        "subprocess.run",
        lambda *a, **kw: SimpleNamespace(
            returncode=0, stdout=f"SHA256: {fp_colon}", stderr=""
        ),
    )
    assert extract_keystore_cert_sha256(sc) == "aa" * 32

    monkeypatch.setattr(
        "subprocess.run",
        lambda *a, **kw: SimpleNamespace(returncode=1, stdout="", stderr="err"),
    )
    assert extract_keystore_cert_sha256(sc) is None

    # Windows dev Authenticode signing path
    proj = tmp_path / "win_sign"
    proj.mkdir()
    (proj / "App.csproj").write_text(
        "<Project Sdk='Microsoft.NET.Sdk'><PropertyGroup>"
        "<TargetFramework>net8.0</TargetFramework><OutputType>Exe</OutputType>"
        "</PropertyGroup></Project>",
        encoding="utf-8",
    )
    (proj / "Program.cs").write_text('Console.WriteLine("ok");', encoding="utf-8")
    pfx = tmp_path / "dev.pfx"
    pfx.write_bytes(b"pfx")
    out_dir = tmp_path / "out_signed"
    cfg_path = tmp_path / "cfg_sign.json"
    cfg_path.write_text(
        json.dumps(
            {
                "version": "1.0",
                "project_name": "WinSign",
                "platform": "windows",
                "input": {"project_dir": str(proj), "verify_source_immutability": True},
                "output": {"dir": str(out_dir), "overwrite_existing": True},
                "android": {
                    "signing": {
                        "enabled": True,
                        "is_production": False,
                        "keystore_path": str(pfx),
                        "keystore_password_env": "APPSHIELD_TEST_KS_PW",
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    cfg = load_config(cfg_path)
    cfg.android.signing.enabled = True
    cfg.android.signing.is_production = False
    cfg.android.signing.keystore_path = pfx
    cfg.android.signing.keystore_password_env = "APPSHIELD_TEST_KS_PW"
    monkeypatch.setattr(
        "shutil.which",
        lambda name: "C:/dotnet/dotnet.exe" if name == "dotnet" else None,
    )
    monkeypatch.setattr(
        "appshield.adapters.windows.find_signtool", lambda: Path("C:/signtool.exe")
    )

    def fake_sign_run(cmd: list[str], **kwargs: object) -> SimpleNamespace:
        if "dotnet" in str(cmd[0]):
            rel_out = Path(str(kwargs["cwd"])) / "bin" / "Release" / "net8.0"
            rel_out.mkdir(parents=True, exist_ok=True)
            (rel_out / "App.exe").write_bytes(
                _synthetic_pe(pe32_plus=True, with_clr=True, with_auth=True)
            )
            return SimpleNamespace(returncode=0, stdout="OK", stderr="")
        return SimpleNamespace(returncode=0, stdout="Signed OK", stderr="")

    monkeypatch.setattr("subprocess.run", fake_sign_run)
    res = WindowsPipelineAdapter().stage_and_protect(cfg)
    assert res.success is True
    assert res.audit_report_path is not None
    rep = json.loads(res.audit_report_path.read_text(encoding="utf-8"))
    assert rep["signing_mode"] == "development_self_signed"


def test_auth_server_extra_400_404_413_429_paths(tmp_path: Path) -> None:
    priv = tmp_path / "p2.pem"
    pub = tmp_path / "u2.pem"
    generate_ecdsa_keypair(priv, pub)
    admin_tok = "admin-token-extra-0123456789"
    cfg = AuthServerConfig(
        mode="development",
        host="127.0.0.1",
        port=0,
        db_path=tmp_path / "a2.db",
        private_key_path=priv,
        public_key_path=pub,
        admin_token=admin_tok,
        rate_limit_per_minute=5,
        max_request_bytes=128,
    )
    backend = ProductionAuthBackend(cfg)
    host, port = backend.start()
    base = f"http://{host}:{port}"
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def _raw(
        method: str,
        path: str,
        body: bytes | None = None,
        hdrs: dict[str, str] | None = None,
    ) -> int:
        req = urllib.request.Request(
            f"{base}{path}", data=body, headers=hdrs or {}, method=method
        )
        try:
            with opener.open(req, timeout=5) as r:
                return int(r.status)
        except urllib.error.HTTPError as e:
            return int(e.code)

    auth_h = {"Authorization": f"Bearer {admin_tok}"}
    try:
        assert _raw("POST", "/v1/entitlements/register", body=b"{}", hdrs=auth_h) == 400
        assert (
            _raw(
                "POST",
                "/v1/entitlements/revoke",
                body=b'{"license_id":"missing"}',
                hdrs=auth_h,
            )
            == 404
        )
        assert _raw("POST", "/v1/entitlements/renew", body=b"{}", hdrs=auth_h) == 400
        assert _raw("POST", "/v1/challenge", body=b"x" * 256) == 413
        # Exhaust rate limit (5 per min) -> 429
        codes = [_raw("GET", "/v1/health") for _ in range(4)]
        assert 429 in codes
    finally:
        backend.stop()


def test_android_adapter_stage_rules_and_error_paths(tmp_path: Path) -> None:
    from appshield.adapters.android import AndroidPipelineAdapter, RuleStagingError

    adapter = AndroidPipelineAdapter()
    staging = tmp_path / "stage"
    (staging / "app").mkdir(parents=True)
    with pytest.raises(RuleStagingError):
        adapter.stage_rules(staging)

    (staging / "gradlew").write_text("#!/bin/sh\n", encoding="utf-8")
    (staging / "settings.gradle").write_text("include ':app'\n", encoding="utf-8")
    (staging / "app" / "build.gradle").write_text(
        "plugins { id 'com.android.application' }\n"
        "android { buildTypes { release { minifyEnabled true; proguardFiles 'proguard-rules.pro' } } }\n",
        encoding="utf-8",
    )
    rules = staging / "app" / "proguard-rules.pro"
    rules.write_text("# base\n", encoding="utf-8")
    bad_custom = tmp_path / "bad.pro"
    bad_custom.write_text("-dontobfuscate\n", encoding="utf-8")
    with pytest.raises(RuleStagingError):
        adapter.stage_rules(staging, custom_rules_file=bad_custom)
    with pytest.raises(RuleStagingError):
        adapter.stage_rules(staging, custom_rules="-dontobfuscate")
    with pytest.raises(RuleStagingError):
        adapter.stage_rules(staging, custom_rules_file=tmp_path / "missing.pro")

    good_custom = tmp_path / "good.pro"
    good_custom.write_text("-keep class com.example.KeepMe { *; }\n", encoding="utf-8")
    staged = adapter.stage_rules(
        staging,
        custom_rules_file=good_custom,
        custom_rules="-keepclassmembers class com.example.KeepMe { *; }",
    )
    txt = staged.read_text(encoding="utf-8")
    assert "KeepMe" in txt

    # Invalid project dir -> ProtectionResult(success=False)
    cfg_path = tmp_path / "bad_android.json"
    cfg_path.write_text(
        json.dumps(
            {
                "version": "1.0",
                "project_name": "BadAnd",
                "platform": "android",
                "input": {"project_dir": str(tmp_path / "no_such_proj")},
                "output": {"dir": str(tmp_path / "out")},
            }
        ),
        encoding="utf-8",
    )
    res = adapter.stage_and_protect(load_config(cfg_path))
    assert res.success is False


def test_licensing_verify_and_renew_edge_cases(tmp_path: Path) -> None:
    from datetime import datetime, timedelta, timezone

    from appshield.licensing import (
        renew_signed_license,
        sign_license,
        verify_signed_license_text,
    )

    priv = tmp_path / "lp.b64"
    pub = tmp_path / "lu.b64"
    generate_ecdsa_keypair(priv, pub)
    pub_b64 = pub.read_text(encoding="utf-8")

    env = sign_license(
        private_key_path=priv,
        public_key_path=pub,
        package_name="com.example.lic",
        expected_cert_sha256="a" * 64,
        valid_days=10,
        development_mode=True,
    )
    lic_json = json.dumps(env.to_dict())

    st_ok, _, _ = verify_signed_license_text(
        lic_json,
        public_key_b64=pub_b64,
        expected_package_name="com.example.lic",
        expected_cert_sha256="a" * 64,
    )
    assert st_ok == "DEVELOPMENT_VALID"

    st_pkg, _, _ = verify_signed_license_text(
        lic_json,
        public_key_b64=pub_b64,
        expected_package_name="com.other",
    )
    assert st_pkg == "PACKAGE_MISMATCH"

    st_cert, _, _ = verify_signed_license_text(
        lic_json,
        public_key_b64=pub_b64,
        expected_cert_sha256="b" * 64,
    )
    assert st_cert == "CERT_MISMATCH"

    st_exp, _, _ = verify_signed_license_text(
        lic_json,
        public_key_b64=pub_b64,
        now_utc=datetime.now(timezone.utc) + timedelta(days=30),
    )
    assert st_exp == "EXPIRED"

    # Renew signed license
    renewed = renew_signed_license(
        lic_json,
        private_key_path=priv,
        public_key_path=pub,
        valid_days=60,
    )
    st_ren, _, _ = verify_signed_license_text(
        json.dumps(renewed.to_dict()),
        public_key_b64=pub_b64,
        now_utc=datetime.now(timezone.utc) + timedelta(days=30),
    )
    assert st_ren == "DEVELOPMENT_VALID"


def test_cli_evidence_sign_verify_and_sandbox_exclusions(tmp_path: Path) -> None:
    import hashlib
    import zipfile

    from appshield.sandbox import SandboxManager, SourceImmutabilityError

    # Sandbox exclude_patterns + immutability violation detection
    src = tmp_path / "src_tree"
    src.mkdir()
    (src / "keep.txt").write_text("v1", encoding="utf-8")
    (src / "ignore.tmp").write_text("tmp", encoding="utf-8")
    with (
        pytest.raises(SourceImmutabilityError),
        SandboxManager(
            source_dir=src,
            verify_source_immutability=True,
            exclude_patterns=["*.tmp"],
        ) as sb,
    ):
        assert (sb.staging_dir / "keep.txt").is_file()
        assert not (sb.staging_dir / "ignore.tmp").exists()
        (src / "keep.txt").write_text("mutated", encoding="utf-8")

    # Minimal synthetic APK + evidence sign & verify via CLI
    apk = tmp_path / "app.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"manifest")
        zf.writestr("classes.dex", b"dex\n035\x00" + b"\x00" * 32)
    apk_sha = hashlib.sha256(apk.read_bytes()).hexdigest()

    priv = tmp_path / "ev_priv.b64"
    pub = tmp_path / "ev_pub.b64"
    generate_ecdsa_keypair(priv, pub)
    ev_path = tmp_path / "app.evidence.json"
    ev_path.write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "apk_sha256": apk_sha,
                "is_real_build": True,
                "build_id": "unit-ev-1",
            }
        ),
        encoding="utf-8",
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
                "--out",
                str(ev_path),
                "--overwrite",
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
                str(ev_path),
                "--public-key",
                str(pub),
                "--artifact",
                str(apk),
            ]
        )
        == 0
    )
    out_rep = tmp_path / "rep.json"
    _ = cli_main(
        [
            "verify",
            str(apk),
            "--evidence",
            str(ev_path),
            "--evidence-public-key",
            str(pub),
            "--out",
            str(out_rep),
        ]
    )
    assert out_rep.is_file()
