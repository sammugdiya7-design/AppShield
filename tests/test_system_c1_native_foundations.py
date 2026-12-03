"""
System C1 Synthetic Test Laboratory:
  - NativeProtectionConfig schema & boundary validation
  - Offline native toolchain discovery (NDK/Clang/LLD/LLVM/CMake/Ninja/ndk-build)
  - Multi-module CMake, ndk-build, jniLibs, and packaged APK/AAR native discovery
  - Defensive ELF32/ELF64 parser & adversarial malformed/truncated ELF tests

All synthetic ELF binaries are constructed strictly inside this test module and
must NEVER be described as real NDK build verification.
"""

from __future__ import annotations

import os
import struct
import zipfile
from pathlib import Path

import pytest

from appshield.adapters.android import AndroidPipelineAdapter
from appshield.config import (
    ConfigValidationError,
    NativeProtectionConfig,
    validate_and_parse_config,
    validate_native_protection_config,
    validate_native_protection_invariants,
)
from appshield.doctor import get_native_toolchain_reports
from appshield.elf import (
    DT_BIND_NOW,
    DT_NEEDED,
    DT_NULL,
    DT_SONAME,
    ELF_MAGIC,
    EM_386,
    EM_AARCH64,
    EM_ARM,
    EM_RISCV,
    EM_X86_64,
    ET_DYN,
    PAGE_SIZE_4K,
    PAGE_SIZE_16K,
    PF_R,
    PF_W,
    PF_X,
    PT_DYNAMIC,
    PT_GNU_RELRO,
    PT_LOAD,
    PT_NOTE,
    SHT_DYNAMIC,
    SHT_DYNSYM,
    SHT_NOTE,
    SHT_NULL,
    SHT_STRTAB,
    SHT_SYMTAB,
    ElfParseError,
    check_packaged_abi_match,
    inspect_elf_bytes,
    inspect_elf_file,
    parse_elf_header,
)

SHT_PROGBITS = 1
from appshield.native_discovery import (
    discover_native_project,
    parse_cmake_project,
    parse_ndk_build_project,
)
from appshield.native_toolchain import (
    RECOMMENDED_NDK_CANDIDATE_REVISION,
    discover_native_toolchain,
)

# ---------------------------------------------------------------------------
# Controlled Test-Only Synthetic ELF32 / ELF64 Builder
# ---------------------------------------------------------------------------


def _build_synthetic_elf(
    *,
    bits: int = 64,
    e_machine: int = EM_AARCH64,
    load_align: int = PAGE_SIZE_16K,
    include_relro: bool = True,
    relro_end_aligned_16k: bool = True,
    needed_libs: tuple[str, ...] = ("liblog.so", "libc.so"),
    soname: str | None = "libnative-sample.so",
    bind_now: bool = True,
    exported_syms: tuple[str, ...] = ("Java_com_acme_Native_ping", "JNI_OnLoad"),
    imported_syms: tuple[str, ...] = ("__android_log_print",),
    symtab_syms: tuple[str, ...] = ("internal_helper",),
    include_debug_section: bool = False,
    gnu_build_id: bytes | None = b"\xde\xad\xbe\xef\x12\x34\x56\x78",
    strip_section_headers: bool = False,
) -> bytes:
    """Build a minimal, structurally valid little-endian ELF32/ELF64 ET_DYN binary."""
    ehsize = 64 if bits == 64 else 52
    phentsize = 56 if bits == 64 else 32
    shentsize = 64 if bits == 64 else 40

    # String tables
    dynstr = bytearray(b"\x00")
    dyn_offsets: dict[str, int] = {}
    for s in (
        *needed_libs,
        *([soname] if soname else []),
        *imported_syms,
        *exported_syms,
    ):
        if s not in dyn_offsets:
            dyn_offsets[s] = len(dynstr)
            dynstr.extend(s.encode("utf-8") + b"\x00")

    strtab = bytearray(b"\x00")
    symtab_offsets: dict[str, int] = {}
    for s in symtab_syms:
        symtab_offsets[s] = len(strtab)
        strtab.extend(s.encode("utf-8") + b"\x00")

    shstr_names = [
        "",
        ".dynsym",
        ".dynstr",
        ".dynamic",
        ".note.gnu.build-id",
        ".shstrtab",
    ]
    if symtab_syms:
        shstr_names.extend([".symtab", ".strtab"])
    if include_debug_section:
        shstr_names.append(".debug_info")
    shstrtab = bytearray(b"\x00")
    shstr_offsets: dict[str, int] = {"": 0}
    for name in shstr_names[1:]:
        shstr_offsets[name] = len(shstrtab)
        shstrtab.extend(name.encode("utf-8") + b"\x00")

    # Symbol tables
    dynsym_bytes = bytearray()
    sym_fmt = "<IBBHQQ" if bits == 64 else "<IIIBBH"
    if bits == 64:
        dynsym_bytes.extend(struct.pack(sym_fmt, 0, 0, 0, 0, 0, 0))
        for imp in imported_syms:
            dynsym_bytes.extend(
                struct.pack(sym_fmt, dyn_offsets[imp], (1 << 4) | 2, 0, 0, 0, 0)
            )
        for exp in exported_syms:
            dynsym_bytes.extend(
                struct.pack(sym_fmt, dyn_offsets[exp], (1 << 4) | 2, 0, 1, 0x1000, 32)
            )
    else:
        dynsym_bytes.extend(struct.pack(sym_fmt, 0, 0, 0, 0, 0, 0))
        for imp in imported_syms:
            dynsym_bytes.extend(
                struct.pack(sym_fmt, dyn_offsets[imp], 0, 0, (1 << 4) | 2, 0, 0)
            )
        for exp in exported_syms:
            dynsym_bytes.extend(
                struct.pack(sym_fmt, dyn_offsets[exp], 0x1000, 32, (1 << 4) | 2, 0, 1)
            )

    symtab_bytes = bytearray()
    if symtab_syms:
        if bits == 64:
            symtab_bytes.extend(struct.pack(sym_fmt, 0, 0, 0, 0, 0, 0))
            for st in symtab_syms:
                symtab_bytes.extend(
                    struct.pack(
                        sym_fmt, symtab_offsets[st], (0 << 4) | 2, 0, 1, 0x2000, 16
                    )
                )
        else:
            symtab_bytes.extend(struct.pack(sym_fmt, 0, 0, 0, 0, 0, 0))
            for st in symtab_syms:
                symtab_bytes.extend(
                    struct.pack(
                        sym_fmt, symtab_offsets[st], 0x2000, 16, (0 << 4) | 2, 0, 1
                    )
                )

    # Note payload
    note_bytes = bytearray()
    if gnu_build_id is not None:
        note_name = b"GNU\x00"
        desc_pad = (4 - (len(gnu_build_id) % 4)) % 4
        note_bytes.extend(struct.pack("<III", len(note_name), len(gnu_build_id), 3))
        note_bytes.extend(note_name)
        note_bytes.extend(gnu_build_id + (b"\x00" * desc_pad))

    # Reserve header + phdrs
    ph_count = 2 + (1 if gnu_build_id is not None else 0) + (1 if include_relro else 0)
    cursor = ehsize + ph_count * phentsize

    def _place(payload: bytes) -> tuple[int, int]:
        nonlocal cursor
        off = cursor
        cursor += len(payload)
        return off, len(payload)

    dynsym_off, dynsym_sz = _place(bytes(dynsym_bytes))
    dynstr_off, dynstr_sz = _place(bytes(dynstr))

    # Dynamic table (needs dynstr vaddr/size if section headers are stripped!)
    dyn_entries: list[tuple[int, int]] = []
    for lib in needed_libs:
        dyn_entries.append((DT_NEEDED, dyn_offsets[lib]))
    if soname:
        dyn_entries.append((DT_SONAME, dyn_offsets[soname]))
    dyn_entries.append(
        (5, dynstr_off)
    )  # DT_STRTAB (identity mapped vaddr == file offset)
    dyn_entries.append((10, dynstr_sz))  # DT_STRSZ
    if bind_now:
        dyn_entries.append((DT_BIND_NOW, 0))
    dyn_entries.append((DT_NULL, 0))

    dyn_fmt = "<qQ" if bits == 64 else "<iI"
    dynamic_bytes = b"".join(struct.pack(dyn_fmt, tag, val) for tag, val in dyn_entries)
    dynamic_off, dynamic_sz = _place(dynamic_bytes)

    note_off, note_sz = _place(bytes(note_bytes)) if note_bytes else (0, 0)
    symtab_off, symtab_sz = _place(bytes(symtab_bytes)) if symtab_bytes else (0, 0)
    strtab_off, strtab_sz = _place(bytes(strtab)) if symtab_bytes else (0, 0)
    debug_off, debug_sz = _place(b"DWARF_TEST") if include_debug_section else (0, 0)
    shstr_off, shstr_sz = _place(bytes(shstrtab))

    total_payload_end = cursor

    # Build program headers
    phdrs_bytes = bytearray()

    def _pack_phdr(
        p_type: int,
        p_flags: int,
        p_offset: int,
        p_vaddr: int,
        p_filesz: int,
        p_memsz: int,
        p_align: int,
    ) -> bytes:
        if bits == 32:
            return struct.pack(
                "<IIIIIIII",
                p_type,
                p_offset,
                p_vaddr,
                p_vaddr,
                p_filesz,
                p_memsz,
                p_flags,
                p_align,
            )
        return struct.pack(
            "<IIQQQQQQ",
            p_type,
            p_flags,
            p_offset,
            p_vaddr,
            p_vaddr,
            p_filesz,
            p_memsz,
            p_align,
        )

    phdrs_bytes.extend(
        _pack_phdr(
            PT_LOAD, PF_R | PF_X, 0, 0, total_payload_end, total_payload_end, load_align
        )
    )
    phdrs_bytes.extend(
        _pack_phdr(
            PT_DYNAMIC, PF_R | PF_W, dynamic_off, dynamic_off, dynamic_sz, dynamic_sz, 8
        )
    )
    if note_sz > 0:
        phdrs_bytes.extend(
            _pack_phdr(PT_NOTE, PF_R, note_off, note_off, note_sz, note_sz, 4)
        )
    if include_relro:
        relro_vaddr = 0x3000
        relro_memsz = 0x1000 if relro_end_aligned_16k else 0x1234
        phdrs_bytes.extend(
            _pack_phdr(PT_GNU_RELRO, PF_R, 0, relro_vaddr, 0, relro_memsz, 1)
        )

    # Assemble section headers
    sections_meta: list[tuple[str, int, int, int, int, int, int, int, int]] = [
        ("", SHT_NULL, 0, 0, 0, 0, 0, 0, 0),
        (
            ".dynsym",
            SHT_DYNSYM,
            0x2,
            dynsym_off,
            dynsym_off,
            dynsym_sz,
            2,
            1 + len(imported_syms),
            24 if bits == 64 else 16,
        ),
        (".dynstr", SHT_STRTAB, 0x2, dynstr_off, dynstr_off, dynstr_sz, 0, 0, 0),
        (
            ".dynamic",
            SHT_DYNAMIC,
            0x3,
            dynamic_off,
            dynamic_off,
            dynamic_sz,
            2,
            0,
            16 if bits == 64 else 8,
        ),
    ]
    if note_sz > 0:
        sections_meta.append(
            (".note.gnu.build-id", SHT_NOTE, 0x2, note_off, note_off, note_sz, 0, 0, 4)
        )
    if symtab_sz > 0:
        strtab_idx = len(sections_meta) + 1
        sections_meta.append(
            (
                ".symtab",
                SHT_SYMTAB,
                0,
                symtab_off,
                0,
                symtab_sz,
                strtab_idx,
                1,
                24 if bits == 64 else 16,
            )
        )
        sections_meta.append(
            (".strtab", SHT_STRTAB, 0, strtab_off, 0, strtab_sz, 0, 0, 0)
        )
    if debug_sz > 0:
        sections_meta.append(
            (".debug_info", SHT_PROGBITS, 0, debug_off, 0, debug_sz, 0, 0, 1)
        )
    shstr_idx = len(sections_meta)
    sections_meta.append((".shstrtab", SHT_STRTAB, 0, shstr_off, 0, shstr_sz, 0, 0, 0))

    shoff = 0 if strip_section_headers else total_payload_end
    shnum = 0 if strip_section_headers else len(sections_meta)
    shstrndx = 0 if strip_section_headers else shstr_idx

    # ELF header
    e_ident = bytes([0x7F, 0x45, 0x4C, 0x46, 2 if bits == 64 else 1, 1, 1, 0]) + (
        b"\x00" * 8
    )
    if bits == 32:
        ehdr = e_ident + struct.pack(
            "<HHIIIIIHHHHHH",
            ET_DYN,
            e_machine,
            1,
            0,
            ehsize,
            shoff,
            0,
            ehsize,
            phentsize,
            ph_count,
            shentsize,
            shnum,
            shstrndx,
        )
    else:
        ehdr = e_ident + struct.pack(
            "<HHIQQQIHHHHHH",
            ET_DYN,
            e_machine,
            1,
            0,
            ehsize,
            shoff,
            0,
            ehsize,
            phentsize,
            ph_count,
            shentsize,
            shnum,
            shstrndx,
        )

    out = bytearray(ehdr)
    out.extend(phdrs_bytes)
    out.extend(dynsym_bytes)
    out.extend(dynstr)
    out.extend(dynamic_bytes)
    out.extend(note_bytes)
    out.extend(symtab_bytes)
    out.extend(strtab)
    if debug_sz > 0:
        out.extend(b"DWARF_TEST")
    out.extend(shstrtab)

    if not strip_section_headers:
        for (
            name,
            stype,
            sflags,
            soff,
            saddr,
            ssz,
            slink,
            sinfo,
            sentsz,
        ) in sections_meta:
            if bits == 32:
                out.extend(
                    struct.pack(
                        "<IIIIIIIIII",
                        shstr_offsets[name],
                        stype,
                        sflags,
                        saddr,
                        soff,
                        ssz,
                        slink,
                        sinfo,
                        4,
                        sentsz,
                    )
                )
            else:
                out.extend(
                    struct.pack(
                        "<IIQQQQIIQQ",
                        shstr_offsets[name],
                        stype,
                        sflags,
                        saddr,
                        soff,
                        ssz,
                        slink,
                        sinfo,
                        4,
                        sentsz,
                    )
                )

    return bytes(out)


def _touch_exe(path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("stub", encoding="utf-8")
    if os.name != "nt":
        path.chmod(0o755)
    return path


def _create_fake_ndk(
    sdk_dir: Path,
    rev: str,
    *,
    host_tag: str = "windows-x86_64",
    is_win: bool = True,
    write_props: bool = True,
    props_text: str | None = None,
    skip_tools: set[str] | None = None,
) -> Path:
    ndk_dir = sdk_dir / "ndk" / rev
    ndk_dir.mkdir(parents=True, exist_ok=True)
    if write_props:
        (ndk_dir / "source.properties").write_text(
            props_text or f"Pkg.Desc = Android NDK\nPkg.Revision = {rev}\n",
            encoding="utf-8",
        )
    bin_dir = ndk_dir / "toolchains" / "llvm" / "prebuilt" / host_tag / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    skip = skip_tools or set()
    ext = ".exe" if is_win else ""
    nb_ext = ".cmd" if is_win else ""
    for tool in (
        "clang",
        "ld.lld",
        "llvm-readelf",
        "llvm-objdump",
        "llvm-nm",
        "llvm-strip",
    ):
        if tool not in skip:
            _touch_exe(bin_dir / f"{tool}{ext}")
    if "ndk-build" not in skip:
        _touch_exe(ndk_dir / f"ndk-build{nb_ext}")
    return ndk_dir


# ---------------------------------------------------------------------------
# 1. Configuration Tests
# ---------------------------------------------------------------------------


def test_native_config_defaults_disabled_and_validates(tmp_path: Path) -> None:
    cfg = validate_and_parse_config(
        {
            "version": "1.0",
            "project_name": "native_demo",
            "platform": "android",
            "input": {"project_dir": str(tmp_path)},
            "output": {"dir": str(tmp_path / "out")},
        }
    )
    assert isinstance(cfg.native_protection, NativeProtectionConfig)
    assert cfg.native_protection.enabled is False
    assert cfg.native_protection.mode == "discover"
    assert cfg.native_protection.abis == []
    assert cfg.to_dict()["native_protection"]["enabled"] is False


def test_native_config_rejects_unknown_keys_bad_abis_duplicates_and_conflicts() -> None:
    with pytest.raises(ConfigValidationError, match="Unknown key"):
        validate_native_protection_config({"enabled": True, "bogus_key": 1})

    with pytest.raises(ConfigValidationError, match="Invalid ABI"):
        validate_native_protection_config({"enabled": True, "abis": ["mips64"]})

    with pytest.raises(ConfigValidationError, match="Invalid 'native_protection.mode'"):
        validate_native_protection_config({"enabled": True, "mode": "obfuscate"})

    with pytest.raises(ConfigValidationError, match="Duplicate entry"):
        validate_native_protection_config(
            {"enabled": True, "include_modules": [":app", ":app"]}
        )

    with pytest.raises(ConfigValidationError, match="Duplicate entry"):
        validate_native_protection_config(
            {"enabled": True, "abis": ["arm64-v8a", "arm64-v8a"]}
        )

    with pytest.raises(ConfigValidationError, match="Configuration conflict"):
        validate_native_protection_config(
            {
                "enabled": True,
                "include_modules": [":app", ":native_core"],
                "exclude_modules": [":native_core"],
            }
        )

    invariants = validate_native_protection_invariants(
        NativeProtectionConfig(
            enabled=True,
            include_modules=[":app"],
            exclude_modules=[":app"],
            abis=["bad-abi"],
        )
    )
    assert len(invariants) == 2


def test_compile_mode_fails_explicitly_as_unimplemented_in_c1(tmp_path: Path) -> None:
    cfg = validate_and_parse_config(
        {
            "version": "1.0",
            "project_name": "native_demo",
            "platform": "android",
            "input": {"project_dir": str(tmp_path)},
            "output": {"dir": str(tmp_path / "out")},
            "native_protection": {"enabled": True, "mode": "compile"},
        }
    )
    res = AndroidPipelineAdapter().stage_and_protect(cfg)
    assert res.success is False
    assert res.protected_artifact_path is None
    assert "not implemented" in (res.error_message or "").lower()
    assert res.metadata.get("error_type") == "UnsupportedNativeCompilation"


# ---------------------------------------------------------------------------
# 2. Toolchain Discovery Tests
# ---------------------------------------------------------------------------


def test_toolchain_no_sdk_and_sdk_without_ndk(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("ANDROID_HOME", raising=False)
    monkeypatch.delenv("ANDROID_SDK_ROOT", raising=False)

    no_sdk = discover_native_toolchain(
        allow_path_fallback=False, system_name="Windows", machine_name="AMD64"
    )
    assert no_sdk.sdk_status == "MISSING"
    assert no_sdk.ndk_candidate_revision == RECOMMENDED_NDK_CANDIDATE_REVISION
    tmap = no_sdk.tool_map()
    assert tmap["ndk"].status == "MISSING"
    assert tmap["cmake"].status == "MISSING"

    empty_sdk = tmp_path / "Sdk"
    empty_sdk.mkdir()
    no_ndk = discover_native_toolchain(
        sdk_dir=empty_sdk,
        allow_path_fallback=False,
        system_name="Windows",
        machine_name="AMD64",
    )
    assert no_ndk.sdk_status == "FOUND"
    assert no_ndk.active_ndk is None
    assert no_ndk.tool_map()["ndk"].status == "MISSING"
    assert no_ndk.tool_map()["ndk_clang"].status == "MISSING"


def test_toolchain_multiple_ndks_spaces_cmake_ninja_and_missing_tools(
    tmp_path: Path,
) -> None:
    sdk_dir = tmp_path / "Android SDK With Spaces"
    sdk_dir.mkdir()
    _create_fake_ndk(sdk_dir, "26.3.11579264", host_tag="windows-x86_64", is_win=True)
    _create_fake_ndk(
        sdk_dir,
        RECOMMENDED_NDK_CANDIDATE_REVISION,
        host_tag="windows-x86_64",
        is_win=True,
        skip_tools={"llvm-nm", "ndk-build"},
    )
    cmake_bin = sdk_dir / "cmake" / "3.22.1" / "bin"
    _touch_exe(cmake_bin / "cmake.exe")
    _touch_exe(cmake_bin / "ninja.exe")

    report = discover_native_toolchain(
        sdk_dir=sdk_dir,
        allow_path_fallback=False,
        system_name="Windows",
        machine_name="AMD64",
    )
    assert report.active_ndk is not None
    assert (
        report.active_ndk.source_properties_revision
        == RECOMMENDED_NDK_CANDIDATE_REVISION
    )
    assert len(report.ndk_installations) == 2
    tmap = report.tool_map()
    assert tmap["ndk"].status == "FOUND"
    assert tmap["ndk_clang"].status == "FOUND"
    assert tmap["ndk_linker"].status == "FOUND"
    assert tmap["llvm_readelf"].status == "FOUND"
    assert tmap["llvm_objdump"].status == "FOUND"
    assert tmap["llvm_strip"].status == "FOUND"
    assert tmap["llvm_nm"].status == "MISSING"
    assert tmap["ndk_build"].status == "MISSING"
    assert tmap["cmake"].status == "FOUND"
    assert tmap["ninja"].status == "FOUND"

    # Build-system scoped NOT_REQUIRED check
    cmake_only = discover_native_toolchain(
        sdk_dir=sdk_dir,
        requested_build_system="cmake",
        allow_path_fallback=False,
        system_name="Windows",
        machine_name="AMD64",
    )
    assert cmake_only.tool_map()["ndk_build"].status == "NOT_REQUIRED"


def test_toolchain_invalid_ndk_metadata_and_non_executable_files(
    tmp_path: Path,
) -> None:
    sdk_dir = tmp_path / "Sdk"
    _create_fake_ndk(
        sdk_dir,
        "bad-ndk",
        host_tag="windows-x86_64",
        is_win=True,
        props_text="Pkg.Revision = not-a-version\n",
    )
    bad_cmake_bin = sdk_dir / "cmake" / "3.22.1" / "bin"
    bad_cmake_bin.mkdir(parents=True)
    # Non-executable filename on Windows
    (bad_cmake_bin / "cmake.txt").write_text("x", encoding="utf-8")
    (bad_cmake_bin / "cmake").write_text("not exe", encoding="utf-8")

    rep = discover_native_toolchain(
        sdk_dir=sdk_dir,
        allow_path_fallback=False,
        system_name="Windows",
        machine_name="AMD64",
    )
    assert rep.active_ndk is None
    assert rep.tool_map()["ndk"].status == "INVALID"
    assert rep.tool_map()["cmake"].status == "INVALID"

    reports = get_native_toolchain_reports(sdk_dir=sdk_dir)
    assert all(not r.required for r in reports)


def test_toolchain_unsupported_host_platform(tmp_path: Path) -> None:
    rep = discover_native_toolchain(
        sdk_dir=tmp_path,
        system_name="Plan9",
        machine_name="mips",
    )
    assert rep.tool_map()["ndk"].status == "UNSUPPORTED"


# ---------------------------------------------------------------------------
# 3. Native Project Discovery Tests
# ---------------------------------------------------------------------------


def test_native_discovery_multimodule_cmake_ndkbuild_jnilibs_exclusions(
    tmp_path: Path,
) -> None:
    proj = tmp_path / "native_app"
    proj.mkdir(parents=True, exist_ok=True)
    (proj / "settings.gradle.kts").write_text(
        """
include(":app", ":native_core", ":legacy_ndk", ":excluded_mod", ":unlinked_mod")
project(":native_core").projectDir = file("libs/native_core")
""",
        encoding="utf-8",
    )
    # :app with CMake + prebuilt jniLibs
    app_dir = proj / "app"
    (app_dir / "src" / "main" / "cpp" / "sub").mkdir(parents=True)
    (app_dir / "src" / "main" / "cpp" / "native-lib.cpp").write_text(
        "int f(){return 1;}\n", encoding="utf-8"
    )
    (app_dir / "src" / "main" / "cpp" / "sub" / "helper.c").write_text(
        "int h(){return 2;}\n", encoding="utf-8"
    )
    (app_dir / "build.gradle.kts").write_text(
        """
plugins { id("com.android.application") }
android {
    defaultConfig {
        ndk { abiFilters += listOf("arm64-v8a", "x86_64") }
    }
    externalNativeBuild {
        cmake { path = file("src/main/cpp/CMakeLists.txt") }
    }
    splits { abi { include("arm64-v8a", "armeabi-v7a") } }
}
dependencies {
    implementation(project(":native_core"))
    implementation(project(":legacy_ndk"))
}
""",
        encoding="utf-8",
    )
    (app_dir / "src" / "main" / "cpp" / "CMakeLists.txt").write_text(
        """
cmake_minimum_required(VERSION 3.22.1)
add_library(app_native SHARED native-lib.cpp)
add_subdirectory(sub)
find_library(log-lib log)
target_link_libraries(app_native ${log-lib})
""",
        encoding="utf-8",
    )
    (app_dir / "src" / "main" / "cpp" / "sub" / "CMakeLists.txt").write_text(
        """
add_library(sub_helper SHARED helper.c)
target_sources(sub_helper PRIVATE helper.c)
""",
        encoding="utf-8",
    )
    # Prebuilt .so in jniLibs (valid arm64-v8a + mismatched x86_64 under arm64-v8a)
    jni_arm64 = app_dir / "src" / "main" / "jniLibs" / "arm64-v8a"
    jni_arm64.mkdir(parents=True)
    (jni_arm64 / "libthirdparty.so").write_bytes(
        _build_synthetic_elf(bits=64, e_machine=EM_AARCH64)
    )

    # :native_core via projectDir override with unresolved GLOB
    core_dir = proj / "libs" / "native_core"
    (core_dir / "cpp").mkdir(parents=True)
    (core_dir / "build.gradle.kts").write_text(
        """
plugins { id("com.android.library") }
android {
    externalNativeBuild { cmake { path = file("cpp/CMakeLists.txt") } }
}
""",
        encoding="utf-8",
    )
    (core_dir / "cpp" / "CMakeLists.txt").write_text(
        """
file(GLOB CORE_SRCS "*.cpp")
add_library(core_native SHARED ${CORE_SRCS})
""",
        encoding="utf-8",
    )

    # :legacy_ndk via ndk-build
    ndk_dir = proj / "legacy_ndk"
    (ndk_dir / "jni").mkdir(parents=True)
    (ndk_dir / "build.gradle").write_text(
        """
apply plugin: 'com.android.library'
android {
    externalNativeBuild { ndkBuild { path 'jni/Android.mk' } }
}
""",
        encoding="utf-8",
    )
    (ndk_dir / "jni" / "legacy.c").write_text("int l(){return 0;}\n", encoding="utf-8")
    (ndk_dir / "jni" / "Android.mk").write_text(
        """
LOCAL_PATH := $(call my-dir)
LOCAL_MODULE := legacy_mod
LOCAL_SRC_FILES := legacy.c \\
  extra.c
LOCAL_CFLAGS := -O2 -Wall
LOCAL_LDFLAGS := -llog
""",
        encoding="utf-8",
    )
    (ndk_dir / "jni" / "Application.mk").write_text(
        "APP_ABI := arm64-v8a x86_64\n", encoding="utf-8"
    )

    # :excluded_mod (excluded by policy)
    exc_dir = proj / "excluded_mod"
    (exc_dir / "src" / "main" / "cpp").mkdir(parents=True)
    (exc_dir / "build.gradle").write_text(
        "apply plugin: 'com.android.library'\n", encoding="utf-8"
    )
    (exc_dir / "src" / "main" / "cpp" / "secret.c").write_text(
        "int s(){return 9;}\n", encoding="utf-8"
    )

    # :unlinked_mod (not depended on by :app)
    unl_dir = proj / "unlinked_mod"
    (unl_dir / "src" / "main" / "cpp").mkdir(parents=True)
    (unl_dir / "build.gradle").write_text(
        "apply plugin: 'com.android.library'\n", encoding="utf-8"
    )
    (unl_dir / "src" / "main" / "cpp" / "orphan.c").write_text(
        "int o(){return 3;}\n", encoding="utf-8"
    )

    # Packaged APK with mismatched ABI library
    apk_path = tmp_path / "sample.apk"
    with zipfile.ZipFile(apk_path, "w") as zf:
        zf.writestr(
            "lib/arm64-v8a/libwrong.so",
            _build_synthetic_elf(bits=64, e_machine=EM_X86_64),
        )

    rep = discover_native_project(
        proj,
        native_config=NativeProtectionConfig(
            enabled=True,
            exclude_modules=[":excluded_mod"],
        ),
        packaged_artifacts=[apk_path],
    )
    assert ":app" in rep.included_modules
    assert ":native_core" in rep.included_modules
    assert ":legacy_ndk" in rep.included_modules
    assert ":excluded_mod" in rep.excluded_modules
    assert ":excluded_mod" in rep.uncovered_modules
    assert ":unlinked_mod" in rep.uncovered_modules
    assert rep.coverage_status == "partial"
    assert {"arm64-v8a", "armeabi-v7a", "x86_64"}.issubset(set(rep.abis_discovered))
    assert any("GLOB" in u for u in rep.unresolved_configuration)
    assert any(
        p.name == "libthirdparty.so" and not p.source_level_protected
        for p in rep.prebuilt_libraries
    )
    assert any(
        p.name == "libwrong.so" and p.abi_matches is False
        for p in rep.packaged_libraries
    )
    assert rep.to_summary_dict()["coverage_status"] == "partial"


def test_cmake_and_ndkbuild_conservative_parsers(tmp_path: Path) -> None:
    cm = tmp_path / "CMakeLists.txt"
    cm.write_text(
        """
if(ANDROID)
  add_library(dyn_lib SHARED a.cpp)
endif()
""",
        encoding="utf-8",
    )
    cm_res = parse_cmake_project(cm)
    assert "dyn_lib" in cm_res.shared_targets
    assert cm_res.has_unresolved is True

    mk = tmp_path / "Android.mk"
    mk.write_text(
        "ifeq ($(TARGET_ARCH),arm64)\nLOCAL_MODULE := m\nendif\n", encoding="utf-8"
    )
    mk_res = parse_ndk_build_project(mk)
    assert mk_res.has_unresolved is True


def test_disposable_native_jni_sample_fixture_discovery() -> None:
    from appshield.config import load_config
    from appshield.doctor import is_android_gradle_project

    fixture_dir = Path(__file__).resolve().parent / "fixtures" / "native_jni_sample"
    assert fixture_dir.is_dir()

    ok, reasons = is_android_gradle_project(fixture_dir)
    assert ok is True, reasons

    cfg = load_config(fixture_dir / "appshield.yaml")
    assert cfg.native_protection.enabled is True
    assert cfg.native_protection.mode == "discover"
    assert cfg.native_protection.abis == ["arm64-v8a", "x86_64"]

    rep = discover_native_project(fixture_dir, native_config=cfg.native_protection)
    assert rep.included_modules == (":app",)
    assert set(rep.abis_discovered) == {"arm64-v8a", "x86_64"}
    assert any(p.name == "native_bridge.cpp" for p in rep.native_sources)
    assert rep.coverage_status == "partial"


# ---------------------------------------------------------------------------
# 4. Defensive Synthetic ELF32 / ELF64 Tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("bits", "machine", "expected_abi"),
    [
        (64, EM_AARCH64, "arm64-v8a"),
        (32, EM_ARM, "armeabi-v7a"),
        (64, EM_X86_64, "x86_64"),
        (32, EM_386, "x86"),
    ],
)
def test_synthetic_elf_valid_all_android_abis(
    tmp_path: Path, bits: int, machine: int, expected_abi: str
) -> None:
    raw = _build_synthetic_elf(
        bits=bits,
        e_machine=machine,
        load_align=PAGE_SIZE_16K,
        include_debug_section=True,
    )
    elf_file = tmp_path / f"libtest_{expected_abi}.so"
    elf_file.write_bytes(raw)
    res = inspect_elf_file(elf_file)

    assert res.header.elf_class == bits
    assert res.header.e_type == ET_DYN
    assert res.header.android_abi == expected_abi
    assert res.has_section_headers is True
    assert res.has_symtab is True
    assert res.has_debug_sections is True
    assert res.dynamic.needed_libraries == ("liblog.so", "libc.so")
    assert res.dynamic.soname == "libnative-sample.so"
    assert res.dynamic.bind_now is True
    assert "Java_com_acme_Native_ping" in res.exported_dynamic_symbols
    assert "__android_log_print" in res.imported_dynamic_symbols
    assert res.gnu_build_id_hex == "deadbeef12345678"
    assert res.page_size_16k.all_load_16k_aligned is True
    assert res.page_size_16k.has_gnu_relro is True
    assert res.page_size_16k.relro_end_16k_aligned is True
    ok, _ = check_packaged_abi_match(res, expected_abi)
    assert ok is True


def test_synthetic_elf_4k_vs_16k_relro_and_missing_section_headers() -> None:
    elf_4k = inspect_elf_bytes(
        _build_synthetic_elf(
            bits=64,
            e_machine=EM_AARCH64,
            load_align=PAGE_SIZE_4K,
            relro_end_aligned_16k=False,
        )
    )
    assert elf_4k.page_size_16k.all_load_16k_aligned is False
    assert elf_4k.page_size_16k.min_load_align == PAGE_SIZE_4K
    assert elf_4k.page_size_16k.relro_end_16k_aligned is False

    # Missing/stripped section headers must parse gracefully via PT_DYNAMIC/PT_NOTE
    stripped = inspect_elf_bytes(
        _build_synthetic_elf(
            bits=64,
            e_machine=EM_AARCH64,
            strip_section_headers=True,
        )
    )
    assert stripped.has_section_headers is False
    assert stripped.sections == ()
    assert stripped.dynsym_symbols == ()
    assert stripped.dynamic.needed_libraries == ("liblog.so", "libc.so")
    assert stripped.gnu_build_id_hex == "deadbeef12345678"
    assert stripped.notes


def test_synthetic_elf_unsupported_architecture_and_abi_mismatch() -> None:
    riscv = inspect_elf_bytes(_build_synthetic_elf(bits=64, e_machine=EM_RISCV))
    assert riscv.header.android_abi is None
    assert riscv.header.e_machine_name == "EM_RISCV"
    ok, msg = check_packaged_abi_match(riscv, "arm64-v8a")
    assert ok is False
    assert "EM_RISCV" in msg


def test_synthetic_elf_rejects_malformed_and_truncated_inputs() -> None:
    valid = bytearray(_build_synthetic_elf(bits=64, e_machine=EM_AARCH64))

    # Truncated header
    with pytest.raises(ElfParseError, match="Truncated ELF"):
        inspect_elf_bytes(bytes(valid[:32]))

    # Bad magic
    bad_magic = bytearray(valid)
    bad_magic[:4] = b"NOPE"
    with pytest.raises(ElfParseError, match="Invalid ELF magic"):
        parse_elf_header(bytes(bad_magic))

    # Big-endian rejected safely
    big_endian = bytearray(valid)
    big_endian[5] = 2
    with pytest.raises(ElfParseError, match="Big-endian"):
        parse_elf_header(bytes(big_endian))

    # Oversized e_phnum
    bad_phnum = bytearray(valid)
    struct.pack_into("<H", bad_phnum, 56, 60000)
    with pytest.raises(ElfParseError, match="exceeds limit"):
        parse_elf_header(bytes(bad_phnum))

    # Out-of-bounds section offset
    bad_shoff = bytearray(valid)
    struct.pack_into("<Q", bad_shoff, 40, len(valid) + 500)
    with pytest.raises(ElfParseError, match="out of bounds"):
        parse_elf_header(bytes(bad_shoff))

    # Corrupt program header p_filesz past EOF
    bad_phdr = bytearray(valid)
    struct.pack_into("<Q", bad_phdr, 64 + 32, len(valid) * 10)
    with pytest.raises(ElfParseError, match="out of bounds"):
        inspect_elf_bytes(bytes(bad_phdr))

    # Corrupt .dynsym string offset past .dynstr end
    parsed = inspect_elf_bytes(bytes(valid))
    dynsym_sec = next(s for s in parsed.sections if s.name == ".dynsym")
    bad_sym = bytearray(valid)
    struct.pack_into("<I", bad_sym, dynsym_sec.sh_offset + 24, 0xFFFFFF)
    with pytest.raises(ElfParseError, match="String table offset"):
        inspect_elf_bytes(bytes(bad_sym))

    # Missing file on disk
    with pytest.raises(ElfParseError, match="not found"):
        inspect_elf_file(Path("nonexistent_c1_lib.so"))

    assert ELF_MAGIC == b"\x7fELF"
