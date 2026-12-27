"""
System C3 Security & Regression Tests:
  - Native symbol visibility & export control (`CHK-NAT-01`)
  - Required JNI export preservation (`JNI_OnLoad` + `Java_*` from DEX)
  - Unexpected internal symbol exports & unstripped `.symtab` rejection
  - Missing version script & invalid symbol configurations
  - Private `--native-symbols-out` path safety, overwrite guards, & APK leak detection
  - ABI-specific verification, partial native coverage, & third-party exclusion
"""

from __future__ import annotations

import json
import struct
import zipfile
from pathlib import Path

import pytest

from appshield.config import (
    ConfigValidationError,
    NativeProtectionConfig,
    OverwriteError,
    validate_native_protection_config,
    validate_native_protection_invariants,
)
from appshield.dex import create_synthetic_dex
from appshield.elf import (
    EM_AARCH64,
    EM_X86_64,
    ET_DYN,
    PAGE_SIZE_16K,
    PF_R,
    PF_X,
    PT_LOAD,
    SHT_DYNSYM,
    SHT_NULL,
    SHT_STRTAB,
    SHT_SYMTAB,
)

pytestmark = pytest.mark.unit

SHT_PROGBITS = 1
from appshield.native_discovery import discover_native_project
from appshield.native_protection import (
    NativeProtectionError,
    NativeProtectionLedger,
    collect_and_retain_native_symbols,
    prepare_native_protection_plan,
    validate_native_symbols_out_path,
)
from appshield.verify import VerificationEngine


def _build_c3_elf64(
    *,
    e_machine: int = EM_AARCH64,
    exported_syms: tuple[str, ...] = ("JNI_OnLoad",),
    symtab_syms: tuple[str, ...] = (),
    include_debug_section: bool = False,
) -> bytes:
    """Self-contained ELF64 builder for C3 visibility, strip, and JNI export tests."""
    ehsize, phentsize, shentsize = 64, 56, 64
    dynstr = bytearray(b"\x00")
    dyn_offs: dict[str, int] = {}
    for sym in exported_syms:
        dyn_offs[sym] = len(dynstr)
        dynstr.extend(sym.encode("utf-8") + b"\x00")

    dynsym = bytearray(struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0))
    for sym in exported_syms:
        dynsym.extend(
            struct.pack("<IBBHQQ", dyn_offs[sym], (1 << 4) | 2, 0, 1, 0x1000, 16)
        )

    strtab = bytearray(b"\x00") if symtab_syms else bytearray()
    symtab = bytearray()
    if symtab_syms:
        symtab.extend(struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0))
        for sym in symtab_syms:
            off_s = len(strtab)
            strtab.extend(sym.encode("utf-8") + b"\x00")
            symtab.extend(struct.pack("<IBBHQQ", off_s, (0 << 4) | 2, 0, 1, 0x2000, 16))

    sec_names = ["", ".dynsym", ".dynstr", ".shstrtab"]
    if symtab_syms:
        sec_names.extend([".symtab", ".strtab"])
    if include_debug_section:
        sec_names.append(".debug_info")
    shstrtab = bytearray(b"\x00")
    sh_offs: dict[str, int] = {"": 0}
    for nm in sec_names[1:]:
        sh_offs[nm] = len(shstrtab)
        shstrtab.extend(nm.encode("utf-8") + b"\x00")

    cursor = ehsize + phentsize
    dynsym_off, dynsym_sz = cursor, len(dynsym)
    cursor += dynsym_sz
    dynstr_off, dynstr_sz = cursor, len(dynstr)
    cursor += dynstr_sz
    symtab_off, symtab_sz = (cursor, len(symtab)) if symtab else (0, 0)
    cursor += symtab_sz
    strtab_off, strtab_sz = (cursor, len(strtab)) if symtab else (0, 0)
    cursor += strtab_sz
    dbg_bytes = b"DWARF" if include_debug_section else b""
    dbg_off, dbg_sz = (cursor, len(dbg_bytes)) if dbg_bytes else (0, 0)
    cursor += dbg_sz
    shstr_off, shstr_sz = cursor, len(shstrtab)
    cursor += shstr_sz
    shoff = cursor

    sections = [
        ("", SHT_NULL, 0, 0, 0, 0, 0, 0, 0),
        (".dynsym", SHT_DYNSYM, 2, dynsym_off, dynsym_off, dynsym_sz, 2, 1, 24),
        (".dynstr", SHT_STRTAB, 2, dynstr_off, dynstr_off, dynstr_sz, 0, 0, 0),
        (".shstrtab", SHT_STRTAB, 0, shstr_off, 0, shstr_sz, 0, 0, 0),
    ]
    if symtab_sz:
        str_idx = len(sections) + 1
        sections.append(
            (".symtab", SHT_SYMTAB, 0, symtab_off, 0, symtab_sz, str_idx, 1, 24)
        )
        sections.append((".strtab", SHT_STRTAB, 0, strtab_off, 0, strtab_sz, 0, 0, 0))
    if dbg_sz:
        sections.append((".debug_info", SHT_PROGBITS, 0, dbg_off, 0, dbg_sz, 0, 0, 1))

    e_ident = bytes([0x7F, 0x45, 0x4C, 0x46, 2, 1, 1, 0]) + (b"\x00" * 8)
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
        1,
        shentsize,
        len(sections),
        3,
    )
    phdr = struct.pack(
        "<IIQQQQQQ", PT_LOAD, PF_R | PF_X, 0, 0, 0, shoff, shoff, PAGE_SIZE_16K
    )
    out = bytearray(
        ehdr + phdr + dynsym + dynstr + symtab + strtab + dbg_bytes + shstrtab
    )
    for nm, stype, sflags, soff, saddr, ssz, slink, sinfo, sentsz in sections:
        out.extend(
            struct.pack(
                "<IIQQQQIIQQ",
                sh_offs[nm],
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


def _make_apk(
    apk_path: Path,
    *,
    entries: dict[str, bytes] | None = None,
) -> Path:
    dex_bytes = create_synthetic_dex(classes=["Lcom/acme/NativeBridge;"])
    with zipfile.ZipFile(apk_path, "w") as zf:
        zf.writestr("classes.dex", dex_bytes)
        for name, data in (entries or {}).items():
            zf.writestr(name, data)
    return apk_path


def test_c3_config_rejects_missing_version_script_and_invalid_exports(
    tmp_path: Path,
) -> None:
    with pytest.raises(
        ConfigValidationError, match="Missing 'native_protection.version_script_path'"
    ):
        validate_native_protection_config(
            {
                "enabled": True,
                "mode": "protect",
                "version_script_path": "missing_exports.map",
            },
            base_dir=tmp_path,
        )

    with pytest.raises(ConfigValidationError, match="Invalid entry"):
        validate_native_protection_config(
            {"enabled": True, "allowed_exports": ["bad;symbol"]}
        )

    with pytest.raises(ConfigValidationError, match="Duplicate entry"):
        validate_native_protection_config(
            {"enabled": True, "allowed_exports": ["JNI_OnLoad", "JNI_OnLoad"]}
        )

    errs = validate_native_protection_invariants(
        NativeProtectionConfig(
            enabled=True,
            version_script_path=tmp_path / "does_not_exist.map",
        )
    )
    assert len(errs) == 1


def test_c3_private_native_symbols_path_safety_and_retention(
    tmp_path: Path,
) -> None:
    out_dir = tmp_path / "dist" / "protected"
    out_dir.mkdir(parents=True)
    staging_dir = tmp_path / "staging"
    staging_dir.mkdir()

    # Reject inside distributable output dir
    with pytest.raises(NativeProtectionError, match="distributable output directory"):
        validate_native_symbols_out_path(
            out_dir / "syms", output_dir=out_dir, staging_dir=staging_dir
        )

    # Reject inside staging dir
    with pytest.raises(NativeProtectionError, match="staging directory"):
        validate_native_symbols_out_path(
            staging_dir / "syms", output_dir=out_dir, staging_dir=staging_dir
        )

    # Overwrite guard on existing non-empty private symbols directory
    priv_dir = tmp_path / "private_syms"
    priv_dir.mkdir()
    (priv_dir / "existing.txt").write_text("old", encoding="utf-8")
    with pytest.raises(OverwriteError):
        validate_native_symbols_out_path(
            priv_dir, output_dir=out_dir, allow_overwrite=False
        )


def test_c3_plan_excludes_third_party_and_excluded_modules(tmp_path: Path) -> None:
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "settings.gradle.kts").write_text(
        'include(":app", ":excluded_native")\n', encoding="utf-8"
    )
    app_dir = proj / "app"
    (app_dir / "src" / "main" / "cpp").mkdir(parents=True)
    (app_dir / "src" / "main" / "java" / "com" / "acme").mkdir(parents=True)
    (
        app_dir / "src" / "main" / "java" / "com" / "acme" / "NativeBridge.java"
    ).write_text(
        "package com.acme;\npublic class NativeBridge { public static native String nativePing(); }\n",
        encoding="utf-8",
    )
    (app_dir / "build.gradle.kts").write_text(
        """
plugins { id("com.android.application") }
android { externalNativeBuild { cmake { path = file("src/main/cpp/CMakeLists.txt") } } }
""",
        encoding="utf-8",
    )
    (app_dir / "src" / "main" / "cpp" / "CMakeLists.txt").write_text(
        "add_library(app_lib SHARED lib.cpp)\n", encoding="utf-8"
    )
    (app_dir / "src" / "main" / "cpp" / "lib.cpp").write_text(
        "int helper(){return 1;}\n", encoding="utf-8"
    )

    # Prebuilt third-party .so + excluded module
    jni_dir = app_dir / "src" / "main" / "jniLibs" / "arm64-v8a"
    jni_dir.mkdir(parents=True)
    (jni_dir / "libvendor.so").write_bytes(_build_c3_elf64(e_machine=EM_AARCH64))
    exc_dir = proj / "excluded_native"
    (exc_dir / "src" / "main" / "cpp").mkdir(parents=True)
    (exc_dir / "build.gradle.kts").write_text(
        'plugins { id("com.android.library") }\n', encoding="utf-8"
    )
    (exc_dir / "src" / "main" / "cpp" / "exc.cpp").write_text(
        "int exc(){return 2;}\n", encoding="utf-8"
    )

    cfg = NativeProtectionConfig(
        enabled=True,
        mode="protect",
        exclude_modules=[":excluded_native"],
        abis=["arm64-v8a"],
    )
    disc = discover_native_project(proj, native_config=cfg)
    plan = prepare_native_protection_plan(staging_dir=proj, cfg=cfg, discovery=disc)
    assert plan.included_modules == (":app",)
    assert ":excluded_native" in plan.excluded_modules
    init_txt = plan.init_script_path.read_text(encoding="utf-8")
    assert '":app"' in init_txt
    assert '":excluded_native"' not in init_txt
    assert plan.version_script_path is not None
    assert (
        "Java_com_acme_NativeBridge_nativePing*"
        in plan.version_script_path.read_text(encoding="utf-8")
    )

    # Collect unstripped intermediates & retain private symbols
    merged = (
        proj
        / "app"
        / "build"
        / "intermediates"
        / "merged_native_libs"
        / "release"
        / "out"
        / "lib"
        / "arm64-v8a"
    )
    merged.mkdir(parents=True)
    (merged / "libapp_lib.so").write_bytes(
        _build_c3_elf64(
            e_machine=EM_AARCH64,
            symtab_syms=("c3_internal_helper",),
            include_debug_section=True,
        )
    )
    priv_out = tmp_path / "private_syms"
    ledger = collect_and_retain_native_symbols(
        plan=plan,
        cfg=cfg,
        build_variant="release",
        output_dir=tmp_path / "dist",
        native_symbols_out=priv_out,
        allow_overwrite=False,
    )
    assert "arm64-v8a/libapp_lib.so" in ledger.unstripped_internal_symbols
    assert (
        "c3_internal_helper"
        in ledger.unstripped_internal_symbols["arm64-v8a/libapp_lib.so"]
    )
    assert (priv_out / "arm64-v8a" / "libapp_lib.so").is_file()
    manifest = json.loads(
        (priv_out / "native_symbols_manifest.json").read_text(encoding="utf-8")
    )
    assert manifest["libraries"][0]["has_symtab"] is True


def test_chk_nat_01_pass_and_failure_gates(tmp_path: Path) -> None:
    engine = VerificationEngine(project_name="c3_test")
    cfg = NativeProtectionConfig(
        enabled=True, mode="protect", abis=["arm64-v8a", "x86_64"]
    )
    ledger = NativeProtectionLedger(
        protection_applied=True,
        included_modules=(":app",),
        abis_expected=("arm64-v8a", "x86_64"),
        c_flags=("-fvisibility=hidden",),
        linker_flags=("-Wl,--exclude-libs,ALL",),
        expected_jni_symbols=("Java_com_acme_NativeBridge_nativePing",),
        unstripped_internal_symbols={
            "arm64-v8a/libtest.so": ("c3_internal_secret",),
            "x86_64/libtest.so": ("c3_internal_secret",),
        },
        retained_symbol_files=("private/arm64-v8a/libtest.so",),
    )

    clean_arm64 = _build_c3_elf64(
        e_machine=EM_AARCH64,
        exported_syms=("JNI_OnLoad", "Java_com_acme_NativeBridge_nativePing"),
        symtab_syms=(),
        include_debug_section=False,
    )
    clean_x86_64 = _build_c3_elf64(
        e_machine=EM_X86_64,
        exported_syms=("JNI_OnLoad", "Java_com_acme_NativeBridge_nativePing"),
        symtab_syms=(),
        include_debug_section=False,
    )
    good_apk = _make_apk(
        tmp_path / "good.apk",
        entries={
            "lib/arm64-v8a/libtest.so": clean_arm64,
            "lib/x86_64/libtest.so": clean_x86_64,
        },
    )
    ok_res = engine.check_nat_01(
        good_apk, native_protection_config=cfg, native_ledger=ledger
    )
    assert ok_res.status == "PASS", ok_res.observed_metric
    assert ok_res.outcome == "VERIFIED"

    # 1. Unexpected internal symbol exported in .dynsym -> FAIL
    leaked_arm64 = _build_c3_elf64(
        e_machine=EM_AARCH64,
        exported_syms=("JNI_OnLoad", "c3_internal_secret"),
        symtab_syms=(),
    )
    bad_export_apk = _make_apk(
        tmp_path / "bad_export.apk",
        entries={
            "lib/arm64-v8a/libtest.so": leaked_arm64,
            "lib/x86_64/libtest.so": clean_x86_64,
        },
    )
    assert (
        engine.check_nat_01(
            bad_export_apk, native_protection_config=cfg, native_ledger=ledger
        ).status
        == "FAIL"
    )

    # 2. Unstripped .symtab remaining in release APK -> FAIL (strip != visibility!)
    unstripped_arm64 = _build_c3_elf64(
        e_machine=EM_AARCH64,
        exported_syms=("JNI_OnLoad",),
        symtab_syms=("c3_internal_secret",),
        include_debug_section=True,
    )
    unstripped_apk = _make_apk(
        tmp_path / "unstripped.apk",
        entries={
            "lib/arm64-v8a/libtest.so": unstripped_arm64,
            "lib/x86_64/libtest.so": clean_x86_64,
        },
    )
    assert (
        engine.check_nat_01(
            unstripped_apk, native_protection_config=cfg, native_ledger=ledger
        ).status
        == "FAIL"
    )

    # 3. Missing JNI exports -> FAIL
    no_jni_arm64 = _build_c3_elf64(
        e_machine=EM_AARCH64,
        exported_syms=(),
        symtab_syms=(),
    )
    no_jni_apk = _make_apk(
        tmp_path / "no_jni.apk",
        entries={
            "lib/arm64-v8a/libtest.so": no_jni_arm64,
            "lib/x86_64/libtest.so": clean_x86_64,
        },
    )
    assert (
        engine.check_nat_01(
            no_jni_apk, native_protection_config=cfg, native_ledger=ledger
        ).status
        == "FAIL"
    )

    # 4. Skipped ABI -> FAIL
    skipped_abi_apk = _make_apk(
        tmp_path / "one_abi.apk",
        entries={"lib/arm64-v8a/libtest.so": clean_arm64},
    )
    assert (
        engine.check_nat_01(
            skipped_abi_apk, native_protection_config=cfg, native_ledger=ledger
        ).status
        == "FAIL"
    )

    # 5. Private symbol leak into APK -> FAIL
    leak_apk = _make_apk(
        tmp_path / "leak.apk",
        entries={
            "lib/arm64-v8a/libtest.so": clean_arm64,
            "lib/x86_64/libtest.so": clean_x86_64,
            "assets/native_symbols_manifest.json": b"{}",
        },
    )
    assert (
        engine.check_nat_01(
            leak_apk, native_protection_config=cfg, native_ledger=ledger
        ).status
        == "FAIL"
    )

    # 6. Missing native build ledger -> FAIL
    assert (
        engine.check_nat_01(
            good_apk, native_protection_config=cfg, native_ledger=None
        ).status
        == "FAIL"
    )
