"""Tests for AppShield v0.2.0: AAB support, bundletool integration, and artifact abstraction."""

from __future__ import annotations

import zipfile
from pathlib import Path
from unittest.mock import patch

import pytest

from appshield.aab import (
    AabError,
    inspect_aab,
    inspect_aab_dex,
    inspect_aab_dex_raw_strings,
    inspect_aab_dex_vault_evidence,
)
from appshield.artifacts import describe_artifact, detect_artifact_kind
from appshield.bundletool import (
    BUNDLETOOL_PINNED_VERSION,
    BundletoolInfo,
    build_apks_from_aab,
    bundletool_missing_remediation,
    find_bundletool,
    validate_bundle_with_bundletool,
)
from appshield.config import (
    ConfigValidationError,
    SigningConfig,
    load_config,
    validate_android_release_task,
)
from appshield.evidence_bundle import (
    build_portable_evidence_bundle,
    export_portable_evidence_bundle,
    load_and_validate_evidence_bundle,
)
from appshield.gradle import (
    ArtifactExtractionError,
    locate_build_aab,
    validate_aab_file,
)
from appshield.signing import find_jarsigner, sign_and_verify_aab
from appshield.verify import VerificationEngine

pytestmark = pytest.mark.unit


def _make_minimal_dex(
    class_desc: str = "Lcom/example/MainActivity;", extra_str: str = "hello"
) -> bytes:
    """Build a minimal valid DEX 035 byte stream with 2 strings and 1 class."""
    import struct
    import zlib

    strings = sorted({class_desc, extra_str})
    # Encode string data items (uleb128 len + mutf8 + 0x00)
    string_data = bytearray()
    string_offs: list[int] = []
    # Reserve header (112) + string_ids (4*N) + type_ids (4*1) + class_defs (32*1)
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
    struct.pack_into("<I", buf, 36, 112)  # header_size
    struct.pack_into("<I", buf, 40, 0x12345678)  # endian_tag
    struct.pack_into("<I", buf, 56, n_str)
    struct.pack_into("<I", buf, 60, str_ids_off)
    struct.pack_into("<I", buf, 64, 1)  # type_ids_size
    struct.pack_into("<I", buf, 68, type_ids_off)
    struct.pack_into("<I", buf, 96, 1)  # class_defs_size
    struct.pack_into("<I", buf, 100, class_defs_off)
    struct.pack_into("<I", buf, 104, len(string_data))
    struct.pack_into("<I", buf, 108, data_off)

    for idx, off in enumerate(string_offs):
        struct.pack_into("<I", buf, str_ids_off + 4 * idx, off)

    cls_str_idx = strings.index(class_desc)
    struct.pack_into("<I", buf, type_ids_off, cls_str_idx)
    # class_def: class_idx=0, access_flags=1, superclass_idx=0xFFFFFFFF, ...
    struct.pack_into("<IIIIIIII", buf, class_defs_off, 0, 1, 0xFFFFFFFF, 0, 0, 0, 0, 0)
    buf[data_off:] = string_data

    # adler32 checksum at offset 8 over [12:]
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


def test_artifact_detection_apk_aab_apks(tmp_path: Path) -> None:
    aab = _write_synthetic_aab(tmp_path / "app.aab")
    assert detect_artifact_kind(aab) == "aab"
    desc = describe_artifact(aab)
    assert desc.kind == "aab"
    assert "base" in desc.modules

    apk = tmp_path / "app.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"<manifest/>")
        zf.writestr("classes.dex", _make_minimal_dex())
        zf.writestr("lib/arm64-v8a/libnative.so", b"\x7fELF")
    assert detect_artifact_kind(apk) == "apk"
    desc_apk = describe_artifact(apk)
    assert desc_apk.kind == "apk"
    assert "arm64-v8a" in desc_apk.abis

    apks = tmp_path / "app.apks"
    with zipfile.ZipFile(apks, "w") as zf:
        zf.writestr("toc.pb", b"\x01")
        zf.writestr("splits/base-master.apk", b"PK")
    assert detect_artifact_kind(apks) == "apks"


def test_aab_inspect_and_dex(tmp_path: Path) -> None:
    aab = _write_synthetic_aab(
        tmp_path / "release.aab",
        extra_entries={"feature_pay/manifest/AndroidManifest.xml": b"<manifest/>"},
    )
    summary = inspect_aab(aab)
    assert summary.has_bundle_config is True
    assert summary.has_base_module is True
    assert "base" in summary.modules
    assert "feature_pay" in summary.feature_modules
    assert summary.dex_files_count == 1

    dex_sum = inspect_aab_dex(aab)
    assert dex_sum.dex_files_count == 1
    assert "Lcom/example/MainActivity;" in dex_sum.unique_class_descriptors

    raw_strs = inspect_aab_dex_raw_strings(aab)
    assert b"hello" in raw_strs

    vault_ev = inspect_aab_dex_vault_evidence(aab)
    assert vault_ev.dex_files_count == 1


def test_aab_validation_rejects_missing_bundle_markers(tmp_path: Path) -> None:
    bad = tmp_path / "bad.aab"
    with zipfile.ZipFile(bad, "w") as zf:
        zf.writestr("random.txt", b"nope")
    with pytest.raises(ArtifactExtractionError):
        validate_aab_file(bad)

    missing_dir = tmp_path / "staging"
    missing_dir.mkdir()
    with pytest.raises(ArtifactExtractionError):
        locate_build_aab(missing_dir)

    with pytest.raises(AabError):
        inspect_aab(tmp_path / "nonexistent.aab")


def test_config_aab_validation(tmp_path: Path) -> None:
    validate_android_release_task("bundleRelease", "release", artifact_format="aab")
    validate_android_release_task(
        ":app:bundleRelease", "release", artifact_format="aab"
    )

    with pytest.raises(ConfigValidationError):
        validate_android_release_task(
            "assembleRelease", "release", artifact_format="aab"
        )
    with pytest.raises(ConfigValidationError):
        validate_android_release_task("bundleDebug", "debug", artifact_format="aab")
    with pytest.raises(ConfigValidationError):
        validate_android_release_task("bundleRelease", "release", artifact_format="apk")

    cfg_path = tmp_path / "appshield.yaml"
    cfg_path.write_text(
        """
version: "1.0"
project_name: demo
platform: android
input:
  project_dir: .
output:
  dir: ./out
android:
  artifact_format: aab
  build_variant: release
  gradle_task: bundleRelease
  signing:
    enabled: false
    play_app_signing_cert_sha256: "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99"
""",
        encoding="utf-8",
    )
    cfg = load_config(cfg_path)
    assert cfg.android.artifact_format == "aab"
    assert cfg.android.gradle_task == "bundleRelease"
    assert cfg.android.signing.play_app_signing_cert_sha256 == (
        "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899"
    )


def test_verify_engine_chk_aab_01(tmp_path: Path) -> None:
    aab = _write_synthetic_aab(tmp_path / "app-release.aab")
    engine = VerificationEngine(project_name="demo")
    report = engine.run_all_checks(
        apk_path=aab,
        signing_config=SigningConfig(enabled=False),
        is_real_build=True,
    )
    check_ids = {c.check_id: c for c in report.objective_checks}
    assert "CHK-AAB-01" in check_ids
    assert check_ids["CHK-AAB-01"].status == "PASS"
    assert check_ids["CHK-ALN-01"].status == "INFO"


def test_sign_and_verify_aab_unsigned(tmp_path: Path) -> None:
    aab = _write_synthetic_aab(tmp_path / "app-release-unsigned.aab")
    res = sign_and_verify_aab(
        unsigned_aab=aab,
        output_dir=tmp_path / "out",
        signing_config=SigningConfig(enabled=False),
        overwrite=True,
    )
    assert res.success is True
    assert res.signature_type == "unsigned"
    assert res.final_apk_path.name == "app-release-unsigned.aab"
    assert res.metadata["artifact_format"] == "aab"


def test_bundletool_discovery_and_mocked_commands(tmp_path: Path) -> None:
    rem = bundletool_missing_remediation()
    assert BUNDLETOOL_PINNED_VERSION in rem
    assert "bundletool-all-" in rem

    fake_jar = tmp_path / f"bundletool-all-{BUNDLETOOL_PINNED_VERSION}.jar"
    fake_jar.write_bytes(b"PK\x03\x04")
    with patch(
        "appshield.bundletool._probe_bundletool_version",
        return_value=BUNDLETOOL_PINNED_VERSION,
    ):
        info = find_bundletool(custom_path=fake_jar)
    assert info is not None
    assert info.executable_type == "jar"
    assert info.version == BUNDLETOOL_PINNED_VERSION

    aab = _write_synthetic_aab(tmp_path / "app.aab")
    bt_info = BundletoolInfo("jar", fake_jar, "1.17.2")
    with patch("appshield.bundletool.subprocess.run") as mock_run:
        mock_run.return_value.returncode = 0
        mock_run.return_value.stdout = "Valid bundle"
        mock_run.return_value.stderr = ""
        res = validate_bundle_with_bundletool(aab, bundletool=bt_info)
        assert res.valid is True

        out_apks = tmp_path / "app.apks"

        def _fake_build_apks(cmd, **_kwargs):  # type: ignore[no-untyped-def]
            with zipfile.ZipFile(out_apks, "w") as zf:
                zf.writestr("splits/base-master.apk", b"PK\x03\x04")
            return type("R", (), {"returncode": 0, "stdout": "ok", "stderr": ""})()

        mock_run.side_effect = _fake_build_apks
        apks_res = build_apks_from_aab(
            aab, out_apks, bundletool=bt_info, mode="universal", overwrite=True
        )
        assert apks_res.apks_path == out_apks.resolve()
        assert "splits/base-master.apk" in apks_res.generated_apk_hashes


def test_evidence_bundle_aab_fields(tmp_path: Path) -> None:
    aab = _write_synthetic_aab(tmp_path / "demo.aab")
    bundle = build_portable_evidence_bundle(
        apk_path=aab,
        artifact_kind="aab",
        apks_sha256="a" * 64,
        generated_apk_hashes={"universal.apk": "b" * 64},
        module_results={"base": {"dex": 1}},
    )
    assert bundle["artifact_kind"] == "aab"
    assert bundle["apks_sha256"] == "a" * 64
    ev_path = export_portable_evidence_bundle(bundle, tmp_path / "demo.evidence.json")
    verified = load_and_validate_evidence_bundle(ev_path, aab)
    assert verified["artifact_kind"] == "aab"
    js = find_jarsigner()
    assert js is None or js.is_file()
