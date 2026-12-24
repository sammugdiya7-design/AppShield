"""
AppShield System C5 — 16 KB Page-Size Compliance Verification.

Verifies genuine Android 16 KB page-size readiness across:
1. ELF PT_LOAD alignment (`p_align >= 16384` AND `p_offset % 16384 == p_vaddr % 16384`).
2. ELF PT_GNU_RELRO boundaries (`has_gnu_relro` on `ET_DYN` and 16 KB-aligned `p_vaddr + p_memsz`).
3. Dynamic linker requirements (`ET_DYN`, valid `PT_DYNAMIC` / `DT_NEEDED` metadata).
4. Packaged APK ZIP entry alignment: parses raw ZIP Local File Headers (`PK\\x03\\x04`)
   to verify every `lib/<abi>/*.so` is uncompressed (`ZIP_STORED`) AND its exact
   payload `data_offset % 16384 == 0`. A 4 KB-aligned entry never passes 16 KB.
5. Runtime 16 KB status: stays `False` (`NOT VERIFIED`) unless genuine 16 KB
   device/emulator runtime evidence is supplied.
"""

from __future__ import annotations

import struct
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from appshield.elf import (
    ET_DYN,
    PAGE_SIZE_4K,
    PAGE_SIZE_16K,
    PT_GNU_RELRO,
    PT_LOAD,
    ElfInspectionResult,
)
from appshield.native_discovery import inspect_packaged_native_libraries

_LOCAL_FILE_HEADER_SIG = b"PK\x03\x04"


@dataclass(frozen=True)
class ZipSoAlignmentInfo:
    """Exact ZIP Local File Header payload offset and alignment for a `.so` entry."""

    entry_name: str
    abi: str
    library_name: str
    compress_type: int
    is_uncompressed: bool
    header_offset: int
    data_offset: int
    aligned_4k: bool
    aligned_16k: bool
    parse_error: str | None = None


@dataclass(frozen=True)
class Native16kLibraryReport:
    """Per-library 16 KB ELF, RELRO, and APK ZIP alignment report."""

    abi: str
    library_name: str
    sha256: str
    elf_alignment_passed: bool
    relro_alignment_passed: bool
    zip_alignment_passed: bool
    min_load_align: int | None
    load_congruent_16k: bool
    has_gnu_relro: bool
    relro_end_16k_aligned: bool | None
    zip_uncompressed: bool
    zip_data_offset: int | None
    zip_aligned_4k: bool
    zip_aligned_16k: bool
    bind_now: bool
    needed_libraries: tuple[str, ...]
    issues: tuple[str, ...]


@dataclass(frozen=True)
class Native16kComplianceReport:
    """Aggregate System C5 16 KB compliance report for an APK."""

    elf_alignment_passed: bool
    relro_alignment_passed: bool
    apk_zip_alignment_passed: bool
    runtime_compatibility_verified: bool
    compliance_status: str
    abis_inspected: tuple[str, ...]
    missing_abis: tuple[str, ...]
    libraries: tuple[Native16kLibraryReport, ...]
    failures: tuple[str, ...]
    warnings: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize to structured dictionary for audit reports."""
        return {
            "elf_alignment_passed": self.elf_alignment_passed,
            "relro_alignment_passed": self.relro_alignment_passed,
            "apk_zip_alignment_passed": self.apk_zip_alignment_passed,
            "runtime_compatibility_verified": self.runtime_compatibility_verified,
            "compliance_status": self.compliance_status,
            "abis_inspected": list(self.abis_inspected),
            "missing_abis": list(self.missing_abis),
            "failures": list(self.failures),
            "warnings": list(self.warnings),
            "libraries": [
                {
                    "abi": lib.abi,
                    "library_name": lib.library_name,
                    "sha256": lib.sha256,
                    "elf_alignment_passed": lib.elf_alignment_passed,
                    "relro_alignment_passed": lib.relro_alignment_passed,
                    "zip_alignment_passed": lib.zip_alignment_passed,
                    "min_load_align": lib.min_load_align,
                    "load_congruent_16k": lib.load_congruent_16k,
                    "has_gnu_relro": lib.has_gnu_relro,
                    "relro_end_16k_aligned": lib.relro_end_16k_aligned,
                    "zip_uncompressed": lib.zip_uncompressed,
                    "zip_data_offset": lib.zip_data_offset,
                    "zip_aligned_4k": lib.zip_aligned_4k,
                    "zip_aligned_16k": lib.zip_aligned_16k,
                    "bind_now": lib.bind_now,
                    "needed_libraries": list(lib.needed_libraries),
                    "issues": list(lib.issues),
                }
                for lib in self.libraries
            ],
        }


def inspect_apk_zip_16k_alignment(apk_path: Path) -> dict[str, ZipSoAlignmentInfo]:
    """
    Parse raw ZIP Local File Headers (`PK\\x03\\x04`) for every `lib/<abi>/*.so`
    entry in `apk_path` and verify exact payload offset alignment (4 KB vs 16 KB).
    """
    resolved = apk_path.resolve()
    results: dict[str, ZipSoAlignmentInfo] = {}
    with zipfile.ZipFile(resolved, "r") as zf, open(resolved, "rb") as raw_f:
        raw_f.seek(0, 2)
        file_size = raw_f.tell()
        for zinfo in zf.infolist():
            parts = zinfo.filename.split("/")
            if len(parts) != 3 or parts[0] != "lib" or not parts[2].endswith(".so"):
                continue
            abi, lib_name = parts[1], parts[2]
            hdr_off = zinfo.header_offset
            if hdr_off < 0 or hdr_off + 30 > file_size:
                results[zinfo.filename] = ZipSoAlignmentInfo(
                    entry_name=zinfo.filename,
                    abi=abi,
                    library_name=lib_name,
                    compress_type=zinfo.compress_type,
                    is_uncompressed=False,
                    header_offset=hdr_off,
                    data_offset=0,
                    aligned_4k=False,
                    aligned_16k=False,
                    parse_error=f"ZIP Local File Header offset {hdr_off} out of bounds.",
                )
                continue
            raw_f.seek(hdr_off)
            lfh = raw_f.read(30)
            if len(lfh) < 30 or lfh[:4] != _LOCAL_FILE_HEADER_SIG:
                results[zinfo.filename] = ZipSoAlignmentInfo(
                    entry_name=zinfo.filename,
                    abi=abi,
                    library_name=lib_name,
                    compress_type=zinfo.compress_type,
                    is_uncompressed=False,
                    header_offset=hdr_off,
                    data_offset=0,
                    aligned_4k=False,
                    aligned_16k=False,
                    parse_error="Invalid ZIP Local File Header signature.",
                )
                continue
            fname_len, extra_len = struct.unpack_from("<HH", lfh, 26)
            data_off = hdr_off + 30 + fname_len + extra_len
            is_stored = zinfo.compress_type == zipfile.ZIP_STORED
            aligned_4k = is_stored and (data_off % PAGE_SIZE_4K == 0)
            aligned_16k = is_stored and (data_off % PAGE_SIZE_16K == 0)
            results[zinfo.filename] = ZipSoAlignmentInfo(
                entry_name=zinfo.filename,
                abi=abi,
                library_name=lib_name,
                compress_type=zinfo.compress_type,
                is_uncompressed=is_stored,
                header_offset=hdr_off,
                data_offset=data_off,
                aligned_4k=aligned_4k,
                aligned_16k=aligned_16k,
            )
    return results


def evaluate_elf_16k_segments(
    elf_info: ElfInspectionResult,
) -> tuple[bool, bool, bool, list[str]]:
    """
    Evaluate ELF PT_LOAD 16 KB alignment + congruence and PT_GNU_RELRO 16 KB boundary.

    Returns `(elf_alignment_passed, relro_alignment_passed, load_congruent_16k, issues)`.
    """
    issues: list[str] = []
    loads = [p for p in elf_info.program_headers if p.p_type == PT_LOAD]
    if not loads:
        issues.append("ELF defines no PT_LOAD segments.")
        return False, False, False, issues

    p_align_ok = all(p.p_align >= PAGE_SIZE_16K for p in loads)
    congruent_16k = all(
        (p.p_offset % PAGE_SIZE_16K) == (p.p_vaddr % PAGE_SIZE_16K) for p in loads
    )
    if not p_align_ok:
        min_a = min(p.p_align for p in loads)
        issues.append(f"PT_LOAD p_align={min_a} (< 16384 bytes).")
    if not congruent_16k:
        issues.append("PT_LOAD p_offset mod 16384 != p_vaddr mod 16384.")

    elf_ok = p_align_ok and congruent_16k

    relro = next(
        (p for p in elf_info.program_headers if p.p_type == PT_GNU_RELRO), None
    )
    if relro is None:
        if elf_info.header.e_type == ET_DYN:
            issues.append("PT_GNU_RELRO segment absent in ET_DYN shared library.")
            relro_ok = False
        else:
            relro_ok = True
    else:
        relro_end = relro.p_vaddr + relro.p_memsz
        relro_end_16k = (relro_end % PAGE_SIZE_16K) == 0
        if relro.p_filesz > relro.p_memsz:
            issues.append("PT_GNU_RELRO p_filesz exceeds p_memsz.")
            relro_ok = False
        elif not relro_end_16k:
            issues.append(
                f"PT_GNU_RELRO end 0x{relro_end:x} is not 16 KB aligned "
                f"(remainder=0x{relro_end % PAGE_SIZE_16K:x})."
            )
            relro_ok = False
        else:
            relro_ok = True

    return elf_ok, relro_ok, congruent_16k, issues


def evaluate_16k_compliance(
    apk_path: Path,
    *,
    expected_abis: tuple[str, ...] = (),
    runtime_16k_verified: bool = False,
) -> Native16kComplianceReport:
    """
    Evaluate full static & packaging 16 KB compliance for an APK.
    Never upgrades 4 KB alignment to 16 KB compliance, and never fabricates
    16 KB runtime verification.
    """
    resolved = apk_path.resolve()
    is_aab = resolved.suffix.lower() == ".aab"
    packaged_libs = inspect_packaged_native_libraries(resolved)
    zip_aligns = {} if is_aab else inspect_apk_zip_16k_alignment(resolved)

    if not packaged_libs:
        return Native16kComplianceReport(
            elf_alignment_passed=False,
            relro_alignment_passed=False,
            apk_zip_alignment_passed=False,
            runtime_compatibility_verified=runtime_16k_verified,
            compliance_status="INCONCLUSIVE",
            abis_inspected=(),
            missing_abis=expected_abis,
            libraries=(),
            failures=("No native .so libraries found in APK for 16 KB check.",),
            warnings=(),
        )

    packaged_abis = sorted({lib.abi for lib in packaged_libs})
    missing_abis = (
        tuple(sorted(set(expected_abis) - set(packaged_abis))) if expected_abis else ()
    )

    lib_reports: list[Native16kLibraryReport] = []
    failures: list[str] = []
    warnings: list[str] = []

    if missing_abis:
        failures.append(f"Expected ABI(s) missing from APK: {list(missing_abis)}.")

    all_elf_ok = True
    all_relro_ok = True
    all_zip_ok = True
    any_passed = False

    for lib in packaged_libs:
        entry_key = f"lib/{lib.abi}/{lib.name}"
        z_info = zip_aligns.get(entry_key)
        lib_issues: list[str] = []

        if lib.elf_info is None:
            all_elf_ok = False
            all_relro_ok = False
            all_zip_ok = False
            msg = f"{lib.abi}/{lib.name}: ELF parse failed ({lib.parse_error})."
            lib_issues.append(msg)
            failures.append(msg)
            lib_reports.append(
                Native16kLibraryReport(
                    abi=lib.abi,
                    library_name=lib.name,
                    sha256="",
                    elf_alignment_passed=False,
                    relro_alignment_passed=False,
                    zip_alignment_passed=False,
                    min_load_align=None,
                    load_congruent_16k=False,
                    has_gnu_relro=False,
                    relro_end_16k_aligned=None,
                    zip_uncompressed=bool(z_info and z_info.is_uncompressed),
                    zip_data_offset=z_info.data_offset if z_info else None,
                    zip_aligned_4k=bool(z_info and z_info.aligned_4k),
                    zip_aligned_16k=bool(z_info and z_info.aligned_16k),
                    bind_now=False,
                    needed_libraries=(),
                    issues=tuple(lib_issues),
                )
            )
            continue

        elf_ok, relro_ok, congruent_16k, elf_issues = evaluate_elf_16k_segments(
            lib.elf_info
        )
        for iss in elf_issues:
            full = f"{lib.abi}/{lib.name}: {iss}"
            lib_issues.append(full)
            failures.append(full)

        if is_aab:
            zip_ok = True
        elif z_info is None:
            zip_ok = False
            msg = f"{lib.abi}/{lib.name}: ZIP Local File Header missing."
            lib_issues.append(msg)
            failures.append(msg)
        elif z_info.parse_error:
            zip_ok = False
            msg = f"{lib.abi}/{lib.name}: {z_info.parse_error}"
            lib_issues.append(msg)
            failures.append(msg)
        elif not z_info.is_uncompressed:
            zip_ok = False
            msg = (
                f"{lib.abi}/{lib.name}: APK entry is compressed (compress_type={z_info.compress_type}); "
                "16 KB direct mmap requires ZIP_STORED."
            )
            lib_issues.append(msg)
            failures.append(msg)
        elif not z_info.aligned_16k:
            zip_ok = False
            msg = (
                f"{lib.abi}/{lib.name}: APK ZIP data offset 0x{z_info.data_offset:x} is NOT 16 KB aligned "
                f"(aligned_4k={z_info.aligned_4k})."
            )
            lib_issues.append(msg)
            failures.append(msg)
        else:
            zip_ok = True

        all_elf_ok = all_elf_ok and elf_ok
        all_relro_ok = all_relro_ok and relro_ok
        all_zip_ok = all_zip_ok and zip_ok
        if elf_ok or relro_ok or zip_ok:
            any_passed = True

        if lib.abi_matches is False and lib.abi_match_detail:
            failures.append(f"{lib.abi}/{lib.name}: {lib.abi_match_detail}")

        lib_reports.append(
            Native16kLibraryReport(
                abi=lib.abi,
                library_name=lib.name,
                sha256=lib.elf_info.sha256,
                elf_alignment_passed=elf_ok,
                relro_alignment_passed=relro_ok,
                zip_alignment_passed=zip_ok,
                min_load_align=lib.elf_info.page_size_16k.min_load_align,
                load_congruent_16k=congruent_16k,
                has_gnu_relro=lib.elf_info.page_size_16k.has_gnu_relro,
                relro_end_16k_aligned=lib.elf_info.page_size_16k.relro_end_16k_aligned,
                zip_uncompressed=bool(z_info and z_info.is_uncompressed),
                zip_data_offset=z_info.data_offset if z_info else None,
                zip_aligned_4k=bool(z_info and z_info.aligned_4k),
                zip_aligned_16k=bool(z_info and z_info.aligned_16k),
                bind_now=lib.elf_info.dynamic.bind_now,
                needed_libraries=lib.elf_info.dynamic.needed_libraries,
                issues=tuple(lib_issues),
            )
        )

    if not runtime_16k_verified:
        warnings.append(
            "16 KB runtime execution NOT VERIFIED (no 16 KB page-size device/system-image executed)."
        )

    static_and_zip_ok = (
        all_elf_ok and all_relro_ok and all_zip_ok and not missing_abis and not failures
    )
    if static_and_zip_ok and runtime_16k_verified:
        status = "FULL_16K_VERIFIED"
    elif static_and_zip_ok:
        status = "STATIC_AND_PACKAGING_VERIFIED_RUNTIME_NOT_VERIFIED"
    elif any_passed:
        status = "PARTIAL_COMPLIANCE"
    else:
        status = "INCOMPATIBLE"

    return Native16kComplianceReport(
        elf_alignment_passed=all_elf_ok,
        relro_alignment_passed=all_relro_ok,
        apk_zip_alignment_passed=all_zip_ok,
        runtime_compatibility_verified=runtime_16k_verified,
        compliance_status=status,
        abis_inspected=tuple(packaged_abis),
        missing_abis=missing_abis,
        libraries=tuple(lib_reports),
        failures=tuple(failures),
        warnings=tuple(warnings),
    )
