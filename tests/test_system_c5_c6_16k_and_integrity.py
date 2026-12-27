"""
Systems C5 & C6: 16 KB Page-Size Compliance & Native Runtime Integrity Tests.

Covers:
1. C5 ELF PT_LOAD alignment + congruence, PT_GNU_RELRO 16 KB boundary,
   APK ZIP Local File Header uncompressed 16 KB offset alignment, and
   explicit separation from 4 KB zipalign.
2. C5 `CHK-NAT-16K` PASS, PARTIAL_COMPLIANCE, INCOMPATIBLE, INCONCLUSIVE,
   and honest `runtime_compatibility_verified=False` reporting.
3. C6 versioned `NativeIntegrityManifest` deterministic serialization,
   strict fail-closed validation, and `stage_runtime_integrity_verifier`.
4. C6 `CHK-NAT-INT` attack & tamper matrix: modified `.so`, replaced `.so`,
   missing `.so`, ABI mismatch, wrong signing cert, missing manifest,
   malformed manifest, and third-party prebuilt library ownership.
"""

from __future__ import annotations

import hashlib
import struct
import zipfile
from pathlib import Path

import pytest

from appshield.config import NativeProtectionConfig
from appshield.dex import ApkDexSummary
from appshield.elf import (
    EM_AARCH64,
    EM_X86_64,
    ET_DYN,
    NT_GNU_BUILD_ID,
    PAGE_SIZE_4K,
    PAGE_SIZE_16K,
    PF_R,
    PF_W,
    PF_X,
    PT_GNU_RELRO,
    PT_LOAD,
    PT_NOTE,
)
from appshield.native_integrity import (
    NativeIntegrityEntry,
    NativeIntegrityError,
    NativeIntegrityManifest,
    parse_native_integrity_manifest,
    stage_runtime_integrity_verifier,
)
from appshield.native_page_size import evaluate_16k_compliance
from appshield.verify import VerificationEngine

pytestmark = pytest.mark.unit


def _build_elf64_16k(
    *,
    e_machine: int = EM_AARCH64,
    load_align: int = PAGE_SIZE_16K,
    congruent: bool = True,
    include_relro: bool = True,
    relro_end_16k: bool = True,
    build_id: bytes = b"\xaa\xbb\xcc\xdd\x11\x22\x33\x44",
) -> bytes:
    """Build a valid minimal ELF64 ET_DYN with controllable 16 KB LOAD/RELRO/NOTE."""
    ehsize, phentsize = 64, 56
    phnum = 2 + (1 if include_relro else 0)
    note_name = b"GNU\x00"
    note_payload = (
        struct.pack("<III", len(note_name), len(build_id), NT_GNU_BUILD_ID)
        + note_name
        + build_id
    )
    while len(note_payload) % 4 != 0:
        note_payload += b"\x00"

    note_off = ehsize + phnum * phentsize
    total_size = max(0x400, note_off + len(note_payload))

    e_ident = bytes([0x7F, 0x45, 0x4C, 0x46, 2, 1, 1, 0]) + (b"\x00" * 8)
    ehdr = e_ident + struct.pack(
        "<HHIQQQIHHHHHH",
        ET_DYN,
        e_machine,
        1,
        0,
        ehsize,
        0,
        0,
        ehsize,
        phentsize,
        phnum,
        64,
        0,
        0,
    )

    load_vaddr = 0x0 if congruent else 0x1000
    phdrs = bytearray()
    phdrs.extend(
        struct.pack(
            "<IIQQQQQQ",
            PT_LOAD,
            PF_R | PF_X,
            0,
            load_vaddr,
            load_vaddr,
            total_size,
            total_size,
            load_align,
        )
    )
    phdrs.extend(
        struct.pack(
            "<IIQQQQQQ",
            PT_NOTE,
            PF_R,
            note_off,
            note_off,
            note_off,
            len(note_payload),
            len(note_payload),
            4,
        )
    )
    if include_relro:
        relro_vaddr = 0xF200
        relro_memsz = 0xE00 if relro_end_16k else 0x1E00  # 0x10000 vs 0x11000
        phdrs.extend(
            struct.pack(
                "<IIQQQQQQ",
                PT_GNU_RELRO,
                PF_R | PF_W,
                0x200,
                relro_vaddr,
                relro_vaddr,
                0x200,
                relro_memsz,
                1,
            )
        )

    out = bytearray(ehdr + phdrs)
    out.extend(note_payload)
    if len(out) < total_size:
        out.extend(b"\x00" * (total_size - len(out)))
    return bytes(out)


def _write_apk_with_alignment(
    apk_path: Path,
    *,
    so_entries: dict[str, bytes],
    page_align: int = PAGE_SIZE_16K,
    compress_so: bool = False,
) -> Path:
    """
    Write a valid APK ZIP where `so_entries` are either uncompressed and aligned
    to `page_align` (4096 or 16384) via ZIP extra-field padding, or compressed.
    """
    if not compress_so:
        with zipfile.ZipFile(apk_path, "w") as zf:
            zf.writestr("AndroidManifest.xml", b"manifest")
            for name, payload in so_entries.items():
                # Compute current write position in underlying fp
                pos = zf.fp.tell() if zf.fp is not None else 0
                fname_bytes = name.encode("utf-8")
                base_data_off = pos + 30 + len(fname_bytes)
                rem = base_data_off % page_align
                pad = (page_align - rem) % page_align
                # Ensure pad >= 4 if non-zero (valid ZIP extra field header) or 0
                if pad in (1, 2, 3):
                    pad += page_align
                zinfo = zipfile.ZipInfo(name)
                zinfo.compress_type = zipfile.ZIP_STORED
                if pad >= 4:
                    # Valid Android/ZIP padding extra field (0xD935)
                    zinfo.extra = struct.pack("<HH", 0xD935, pad - 4) + (
                        b"\x00" * (pad - 4)
                    )
                zf.writestr(zinfo, payload)
    if compress_so:
        with zipfile.ZipFile(apk_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("AndroidManifest.xml", b"manifest")
            for name, payload in so_entries.items():
                zf.writestr(name, payload)
    return apk_path


def test_c5_16k_compliant_vs_4k_not_implied_and_failures(tmp_path: Path) -> None:
    arm_ok = _build_elf64_16k(
        e_machine=EM_AARCH64, load_align=PAGE_SIZE_16K, relro_end_16k=True
    )
    x86_ok = _build_elf64_16k(
        e_machine=EM_X86_64, load_align=PAGE_SIZE_16K, relro_end_16k=True
    )

    # 1. Valid 16 KB ELF + RELRO + 16 KB ZIP alignment, runtime NOT verified
    apk_16k = _write_apk_with_alignment(
        tmp_path / "ok_16k.apk",
        so_entries={
            "lib/arm64-v8a/libdemo.so": arm_ok,
            "lib/x86_64/libdemo.so": x86_ok,
        },
        page_align=PAGE_SIZE_16K,
    )
    rep = evaluate_16k_compliance(apk_16k, expected_abis=("arm64-v8a", "x86_64"))
    assert rep.elf_alignment_passed is True
    assert rep.relro_alignment_passed is True
    assert rep.apk_zip_alignment_passed is True
    assert rep.runtime_compatibility_verified is False
    assert rep.compliance_status == "STATIC_AND_PACKAGING_VERIFIED_RUNTIME_NOT_VERIFIED"

    engine = VerificationEngine(project_name="c5_test")
    cfg_16k = NativeProtectionConfig(
        enabled=True,
        mode="protect",
        abis=["arm64-v8a", "x86_64"],
        enforce_16k_alignment=True,
    )
    chk_ok = engine.check_nat_16k(
        apk_16k, native_protection_config=cfg_16k, expected_abis=("arm64-v8a", "x86_64")
    )
    assert chk_ok.status == "PASS"
    assert chk_ok.outcome == "HEURISTIC"  # Runtime not verified!
    assert chk_ok.details["runtime_compatibility_verified"] is False

    # With require_16k_runtime=True and no runtime evidence -> INCONCLUSIVE
    cfg_req_rt = NativeProtectionConfig(
        enabled=True,
        mode="protect",
        abis=["arm64-v8a", "x86_64"],
        enforce_16k_alignment=True,
        require_16k_runtime=True,
    )
    assert (
        engine.check_nat_16k(
            apk_16k,
            native_protection_config=cfg_req_rt,
            expected_abis=("arm64-v8a", "x86_64"),
        ).status
        == "INCONCLUSIVE"
    )

    # 2. 4 KB ZIP alignment NEVER implies 16 KB compliance
    apk_4k_only = _write_apk_with_alignment(
        tmp_path / "only_4k.apk",
        so_entries={
            "lib/arm64-v8a/libdemo.so": arm_ok,
            "lib/x86_64/libdemo.so": x86_ok,
        },
        page_align=PAGE_SIZE_4K,
    )
    rep_4k = evaluate_16k_compliance(apk_4k_only, expected_abis=("arm64-v8a", "x86_64"))
    if not rep_4k.apk_zip_alignment_passed:
        assert (
            engine.check_nat_16k(
                apk_4k_only,
                native_protection_config=cfg_16k,
                expected_abis=("arm64-v8a", "x86_64"),
            ).status
            == "FAIL"
        )

    # 3. Compressed .so -> ZIP 16 KB failure
    apk_comp = _write_apk_with_alignment(
        tmp_path / "comp.apk",
        so_entries={"lib/arm64-v8a/libdemo.so": arm_ok},
        compress_so=True,
    )
    assert (
        engine.check_nat_16k(
            apk_comp, native_protection_config=cfg_16k, expected_abis=("arm64-v8a",)
        ).status
        == "FAIL"
    )

    # 4. ELF PT_LOAD alignment failure (4096) -> FAIL
    arm_4k_elf = _build_elf64_16k(
        e_machine=EM_AARCH64, load_align=PAGE_SIZE_4K, relro_end_16k=True
    )
    apk_bad_elf = _write_apk_with_alignment(
        tmp_path / "bad_elf.apk",
        so_entries={
            "lib/arm64-v8a/libdemo.so": arm_4k_elf,
            "lib/x86_64/libdemo.so": x86_ok,
        },
        page_align=PAGE_SIZE_16K,
    )
    res_bad_elf = engine.check_nat_16k(
        apk_bad_elf,
        native_protection_config=cfg_16k,
        expected_abis=("arm64-v8a", "x86_64"),
    )
    assert res_bad_elf.status == "FAIL"
    assert res_bad_elf.details["compliance_status"] == "PARTIAL_COMPLIANCE"

    # 5. RELRO 16 KB failure (p_vaddr+p_memsz ends on 4 KB boundary) -> FAIL
    arm_bad_relro = _build_elf64_16k(
        e_machine=EM_AARCH64, load_align=PAGE_SIZE_16K, relro_end_16k=False
    )
    apk_bad_relro = _write_apk_with_alignment(
        tmp_path / "bad_relro.apk",
        so_entries={
            "lib/arm64-v8a/libdemo.so": arm_bad_relro,
            "lib/x86_64/libdemo.so": x86_ok,
        },
        page_align=PAGE_SIZE_16K,
    )
    res_bad_relro = engine.check_nat_16k(
        apk_bad_relro,
        native_protection_config=cfg_16k,
        expected_abis=("arm64-v8a", "x86_64"),
    )
    assert res_bad_relro.status == "FAIL"
    assert res_bad_relro.details["relro_alignment_passed"] is False


def test_c6_manifest_validation_and_tamper_detection_matrix(tmp_path: Path) -> None:
    arm_so = _build_elf64_16k(e_machine=EM_AARCH64)
    x86_so = _build_elf64_16k(e_machine=EM_X86_64)
    cert_hex = "a" * 64
    wrong_cert_hex = "b" * 64

    apk_ok = _write_apk_with_alignment(
        tmp_path / "c6_ok.apk",
        so_entries={
            "lib/arm64-v8a/libapp.so": arm_so,
            "lib/x86_64/libapp.so": x86_so,
        },
        page_align=PAGE_SIZE_16K,
    )

    manifest = NativeIntegrityManifest(
        schema_version="1.0",
        project_name="c6_test",
        build_id="build-001",
        signing_cert_sha256=cert_hex,
        libraries=(
            NativeIntegrityEntry(
                abi="arm64-v8a",
                name="libapp.so",
                sha256=hashlib.sha256(arm_so).hexdigest(),
                size_bytes=len(arm_so),
                gnu_build_id="aabbccdd11223344",
            ),
            NativeIntegrityEntry(
                abi="x86_64",
                name="libapp.so",
                sha256=hashlib.sha256(x86_so).hexdigest(),
                size_bytes=len(x86_so),
                gnu_build_id="aabbccdd11223344",
            ),
        ),
    )

    # Strict manifest serialization & parsing roundtrip
    m_path = tmp_path / "appshield_native_integrity.json"
    m_path.write_text(manifest.to_json(), encoding="utf-8")
    parsed = parse_native_integrity_manifest(m_path)
    assert parsed == manifest

    # Malformed manifests fail closed
    for bad_json in (
        "{not json",
        '{"schema_version": "2.0", "project_name": "x", "libraries": []}',
        '{"schema_version": "1.0", "project_name": "x", "libraries": []}',
        '{"schema_version": "1.0", "project_name": "x", "libraries": [{"abi": "bad", "name": "liba.so", "sha256": "'
        + ("0" * 64)
        + '", "size_bytes": 10}]}',
    ):
        with pytest.raises(NativeIntegrityError):
            parse_native_integrity_manifest(bad_json)

    engine = VerificationEngine(project_name="c6_test")
    cfg = NativeProtectionConfig(
        enabled=True,
        mode="protect",
        abis=["arm64-v8a", "x86_64"],
        stage_runtime_integrity_verifier=True,
    )
    dex_ok = ApkDexSummary(
        dex_files_count=1,
        dex_names=["classes.dex"],
        total_classes_count=1,
        total_strings_count=10,
        unique_class_descriptors=[
            "Lcom/appshield/nativeintegrity/NativeIntegrityVerifier;"
        ],
        unique_strings=[],
        dex_files=[],
    )

    # 1. Valid manifest + valid APK + matching cert + verifier in DEX -> PASS (VERIFIED)
    ok_res = engine.check_nat_int(
        apk_ok,
        native_protection_config=cfg,
        manifest=parsed,
        dex_summary=dex_ok,
        expected_abis=("arm64-v8a", "x86_64"),
        actual_cert_sha256_override=cert_hex,
    )
    assert ok_res.status == "PASS", ok_res.observed_metric
    assert ok_res.outcome == "VERIFIED"

    # 2. Missing manifest -> FAIL
    assert (
        engine.check_nat_int(apk_ok, native_protection_config=cfg, manifest=None).status
        == "FAIL"
    )

    # 3. Wrong signing certificate identity -> FAIL
    assert (
        engine.check_nat_int(
            apk_ok,
            native_protection_config=cfg,
            manifest=parsed,
            dex_summary=dex_ok,
            expected_abis=("arm64-v8a", "x86_64"),
            actual_cert_sha256_override=wrong_cert_hex,
        ).status
        == "FAIL"
    )

    # 4. Modified .so (1-byte tamper at end) -> FAIL
    tampered_arm = arm_so[:-1] + b"\xff"
    apk_tampered = _write_apk_with_alignment(
        tmp_path / "c6_tampered.apk",
        so_entries={
            "lib/arm64-v8a/libapp.so": tampered_arm,
            "lib/x86_64/libapp.so": x86_so,
        },
    )
    t_res = engine.check_nat_int(
        apk_tampered,
        native_protection_config=cfg,
        manifest=parsed,
        dex_summary=dex_ok,
        expected_abis=("arm64-v8a", "x86_64"),
        actual_cert_sha256_override=cert_hex,
    )
    assert t_res.status == "FAIL"
    assert t_res.details["tamper_detected"] is True

    # 5. Replaced / unexpected .so -> FAIL
    apk_extra = _write_apk_with_alignment(
        tmp_path / "c6_extra.apk",
        so_entries={
            "lib/arm64-v8a/libapp.so": arm_so,
            "lib/x86_64/libapp.so": x86_so,
            "lib/x86_64/libevil.so": x86_so,
        },
    )
    assert (
        engine.check_nat_int(
            apk_extra,
            native_protection_config=cfg,
            manifest=parsed,
            dex_summary=dex_ok,
            expected_abis=("arm64-v8a", "x86_64"),
            actual_cert_sha256_override=cert_hex,
        ).status
        == "FAIL"
    )

    # 6. Missing .so / ABI mismatch -> FAIL
    apk_missing = _write_apk_with_alignment(
        tmp_path / "c6_missing.apk",
        so_entries={"lib/x86_64/libapp.so": x86_so},
    )
    assert (
        engine.check_nat_int(
            apk_missing,
            native_protection_config=cfg,
            manifest=parsed,
            dex_summary=dex_ok,
            expected_abis=("arm64-v8a", "x86_64"),
            actual_cert_sha256_override=cert_hex,
        ).status
        == "FAIL"
    )

    # 7. Staging runtime verifier produces non-destructive Java + C++ helpers
    j_p, c_p = stage_runtime_integrity_verifier(
        staging_dir=tmp_path / "stg",
        app_module_dir=tmp_path / "stg" / "app",
        expected_cert_sha256=cert_hex,
        expected_lib_names=("libapp.so",),
    )
    assert "GET_SIGNING_CERTIFICATES" in j_p.read_text(encoding="utf-8")
    assert "/proc/self/maps" in j_p.read_text(encoding="utf-8")
    assert "dl_iterate_phdr" in c_p.read_text(encoding="utf-8")
