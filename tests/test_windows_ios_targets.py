"""Unit tests for Workstreams C (Windows FR-031) & D (iOS FR-030) targets."""

from __future__ import annotations

import struct
from pathlib import Path

import pytest

from appshield.adapters.ios import IosPipelineAdapter, discover_ios_project
from appshield.adapters.windows import WindowsPipelineAdapter, discover_windows_project
from appshield.config import load_config
from appshield.macho_inspector import (
    LC_CODE_SIGNATURE,
    LC_ENCRYPTION_INFO_64,
    LC_UUID,
    MachOInspectionError,
    inspect_codesign_and_entitlements,
    inspect_macho_file,
)
from appshield.pe_inspector import (
    PeInspectionError,
    inspect_pe_file,
    verify_authenticode_signature,
)

pytestmark = pytest.mark.unit


def _build_synthetic_pe32_plus(
    *, with_clr: bool = True, with_auth: bool = True
) -> bytes:
    buf = bytearray(512)
    buf[0:2] = b"MZ"
    pe_off = 0x80
    struct.pack_into("<I", buf, 0x3C, pe_off)
    buf[pe_off : pe_off + 4] = b"PE\x00\x00"
    coff_off = pe_off + 4
    opt_size = 240
    struct.pack_into(
        "<HHIIIHH", buf, coff_off, 0x8664, 1, 0x12345678, 0, 0, opt_size, 0x0022
    )
    opt_off = coff_off + 20
    struct.pack_into("<H", buf, opt_off, 0x20B)  # PE32+
    struct.pack_into("<H", buf, opt_off + 68, 3)  # CONSOLE
    struct.pack_into("<I", buf, opt_off + 108, 16)  # NumberOfRvaAndSizes
    dd_off = opt_off + 112
    if with_auth:
        struct.pack_into("<II", buf, dd_off + 4 * 8, 0x2000, 128)
    if with_clr:
        struct.pack_into("<II", buf, dd_off + 14 * 8, 0x3000, 72)
    sec_off = opt_off + opt_size
    buf[sec_off : sec_off + 5] = b".text"
    return bytes(buf)


def _build_synthetic_macho64() -> bytes:
    uuid_cmd = struct.pack("<II", LC_UUID, 24) + bytes(range(16))
    sig_cmd = struct.pack("<IIII", LC_CODE_SIGNATURE, 16, 0x1000, 64)
    enc_cmd = struct.pack("<IIIII", LC_ENCRYPTION_INFO_64, 24, 0, 0, 0)
    cmds = uuid_cmd + sig_cmd + enc_cmd
    hdr = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, 3, len(cmds), 0, 0)
    pad = b"\x00" * 64
    # Append trailing dummy 4 bytes to simulate 8-byte aligned tail
    return hdr + cmds + pad


def test_pe_inspector_parses_pe32_plus_and_rejects_invalid(tmp_path: Path) -> None:
    pe_path = tmp_path / "sample.exe"
    pe_path.write_bytes(_build_synthetic_pe32_plus(with_clr=True, with_auth=False))
    meta = inspect_pe_file(pe_path)
    assert meta.machine == "x64"
    assert meta.is_pe32_plus is True
    assert meta.is_managed_dotnet is True
    assert meta.has_authenticode_table is False
    assert ".text" in meta.sections

    auth = verify_authenticode_signature(pe_path)
    assert auth["status"] == "UNSIGNED"

    bad = tmp_path / "not_pe.bin"
    bad.write_bytes(b"NOT_A_PE")
    with pytest.raises(PeInspectionError):
        inspect_pe_file(bad)


def test_windows_adapter_discovery_validation_and_staging(tmp_path: Path) -> None:
    fixture = Path("tests/fixtures/windows_dotnet_sample").resolve()
    info = discover_windows_project(fixture)
    assert len(info.csproj_files) == 2
    assert "net8.0" in info.target_frameworks
    assert "WindowsSampleApp" in info.assembly_names
    assert "WindowsSampleLib" in info.assembly_names

    adapter = WindowsPipelineAdapter()
    assert adapter.platform_name == "windows"
    insp = adapter.validate_project(fixture)
    assert insp.is_supported is True
    assert insp.project_type == "dotnet_msbuild"

    bad_insp = adapter.validate_project(tmp_path)
    assert bad_insp.is_supported is False

    checks = adapter.check_prerequisites(fixture)
    assert any(c.tool_name == ".NET SDK (dotnet)" for c in checks)

    cfg_path = tmp_path / "win.json"
    cfg_path.write_text(
        f'{{"version":"1.0","project_name":"WinSample","platform":"windows",'
        f'"input":{{"project_dir":"{fixture.as_posix()}"}},'
        f'"output":{{"dir":"{(tmp_path / "out").as_posix()}"}}}}',
        encoding="utf-8",
    )
    load_config(cfg_path)
    props = adapter.stage_rules(tmp_path)
    assert props.is_file()
    assert "<Deterministic>true</Deterministic>" in props.read_text(encoding="utf-8")


def test_macho_inspector_parses_64bit_and_fat(tmp_path: Path) -> None:
    m64 = _build_synthetic_macho64()
    m_path = tmp_path / "sample_macho"
    m_path.write_bytes(m64)
    meta = inspect_macho_file(m_path)
    assert meta.is_fat is False
    assert meta.architectures == ("arm64",)
    assert meta.has_code_signature is True
    assert meta.has_encryption_info is True
    assert len(meta.uuids) == 1

    # FAT binary with 1 slice
    slice_off = 64
    fat_hdr = struct.pack(">II", 0xCAFEBABE, 1) + struct.pack(
        ">IIIII", 0x0100000C, 0, slice_off, len(m64), 14
    )
    fat_bytes = fat_hdr + b"\x00" * (slice_off - len(fat_hdr)) + m64
    fat_path = tmp_path / "sample_fat"
    fat_path.write_bytes(fat_bytes)
    fat_meta = inspect_macho_file(fat_path)
    assert fat_meta.is_fat is True
    assert "arm64" in fat_meta.architectures

    bad = tmp_path / "bad_macho"
    bad.write_bytes(b"NOPE12345")
    with pytest.raises(MachOInspectionError):
        inspect_macho_file(bad)

    cs = inspect_codesign_and_entitlements(tmp_path)
    assert "signed" in cs


def test_ios_adapter_discovery_validation_and_staging(tmp_path: Path) -> None:
    fixture = Path("tests/fixtures/ios_swift_sample").resolve()
    info = discover_ios_project(fixture)
    assert len(info.xcodeproj_dirs) == 1
    assert info.swift_files_count >= 1
    assert "IosSampleApp" in info.schemes

    adapter = IosPipelineAdapter()
    assert adapter.platform_name == "ios"
    insp = adapter.validate_project(fixture)
    assert insp.is_supported is True
    assert insp.project_type == "xcode_project"

    bad_insp = adapter.validate_project(tmp_path)
    assert bad_insp.is_supported is False

    checks = adapter.check_prerequisites(fixture)
    assert any(c.tool_name == "xcodebuild" for c in checks)

    cfg_path = tmp_path / "ios.json"
    cfg_path.write_text(
        f'{{"version":"1.0","project_name":"IosSample","platform":"ios",'
        f'"input":{{"project_dir":"{fixture.as_posix()}"}},'
        f'"output":{{"dir":"{(tmp_path / "out").as_posix()}"}}}}',
        encoding="utf-8",
    )
    load_config(cfg_path)
    xcconfig = adapter.stage_rules(tmp_path)
    assert xcconfig.is_file()
    assert "STRIP_INSTALLED_PRODUCT = YES" in xcconfig.read_text(encoding="utf-8")
