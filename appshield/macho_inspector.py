"""
AppShield FR-030 — Pure-Python Mach-O & FAT Binary Inspector.

Inspects iOS/macOS Mach-O binaries (32-bit, 64-bit, and Universal FAT) without
executing them, extracting architectures, filetype, load command counts,
`LC_CODE_SIGNATURE`, `LC_UUID`, and optional macOS `codesign` / entitlement
diagnostics when running on Darwin.
"""

from __future__ import annotations

import hashlib
import shutil
import struct
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

CPU_TYPE_NAMES: dict[int, str] = {
    7: "x86",
    0x01000007: "x86_64",
    12: "arm",
    0x0100000C: "arm64",
    0x0200000C: "arm64_32",
}

LC_UUID = 0x1B
LC_CODE_SIGNATURE = 0x1D
LC_ENCRYPTION_INFO = 0x21
LC_ENCRYPTION_INFO_64 = 0x2C


class MachOInspectionError(Exception):
    """Raised when a file is not a valid Mach-O or FAT binary."""


@dataclass(frozen=True)
class MachOMetadata:
    """Structured metadata extracted from a Mach-O / FAT binary."""

    path: str
    sha256: str
    size_bytes: int
    is_fat: bool
    architectures: tuple[str, ...]
    filetype: int
    has_code_signature: bool
    has_encryption_info: bool
    uuids: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
            "is_fat": self.is_fat,
            "architectures": list(self.architectures),
            "filetype": self.filetype,
            "has_code_signature": self.has_code_signature,
            "has_encryption_info": self.has_encryption_info,
            "uuids": list(self.uuids),
        }


def _parse_single_macho(
    data: bytes, offset: int
) -> tuple[str, int, bool, bool, str | None]:
    if offset + 28 > len(data):
        raise MachOInspectionError("Truncated Mach-O header.")
    magic_be = struct.unpack_from(">I", data, offset)[0]
    magic_le = struct.unpack_from("<I", data, offset)[0]
    if magic_le in (0xFEEDFACE, 0xFEEDFACF):
        endian = "<"
        is_64 = magic_le == 0xFEEDFACF
    elif magic_be in (0xFEEDFACE, 0xFEEDFACF):
        endian = ">"
        is_64 = magic_be == 0xFEEDFACF
    else:
        raise MachOInspectionError("Invalid Mach-O magic bytes.")

    hdr_size = 32 if is_64 else 28
    if offset + hdr_size > len(data):
        raise MachOInspectionError("Truncated Mach-O 64-bit header.")
    _magic, cputype, _cpusub, filetype, ncmds, _sizeofcmds, _flags = struct.unpack_from(
        f"{endian}IIIIIII", data, offset
    )
    arch = CPU_TYPE_NAMES.get(cputype, f"0x{cputype:08x}")

    pos = offset + hdr_size
    has_sig = False
    has_enc = False
    uuid_str: str | None = None
    for _ in range(min(ncmds, 512)):
        if pos + 8 > len(data):
            break
        cmd, cmdsize = struct.unpack_from(f"{endian}II", data, pos)
        if cmdsize < 8 or pos + cmdsize > len(data):
            break
        if cmd == LC_CODE_SIGNATURE:
            has_sig = True
        elif cmd in (LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64):
            has_enc = True
        elif cmd == LC_UUID and cmdsize >= 24:
            u = data[pos + 8 : pos + 24]
            uuid_str = f"{u[0:4].hex()}-{u[4:6].hex()}-{u[6:8].hex()}-{u[8:10].hex()}-{u[10:16].hex()}".upper()
        pos += cmdsize
    return arch, filetype, has_sig, has_enc, uuid_str


def inspect_macho_file(macho_path: Path) -> MachOMetadata:
    """Parse a Mach-O or Universal FAT binary defensively in pure Python."""
    resolved = macho_path.resolve()
    if not resolved.is_file():
        raise MachOInspectionError(f"Mach-O file not found: '{resolved}'")
    data = resolved.read_bytes()
    if len(data) < 8:
        raise MachOInspectionError(f"File too small to be Mach-O: '{resolved.name}'")

    sha = hashlib.sha256(data).hexdigest()
    magic_be = struct.unpack_from(">I", data, 0)[0]
    if magic_be == 0xCAFEBABE:
        nfat = struct.unpack_from(">I", data, 4)[0]
        if nfat == 0 or nfat > 16 or 8 + nfat * 20 > len(data):
            raise MachOInspectionError("Invalid FAT Mach-O header.")
        archs: list[str] = []
        uuids: list[str] = []
        has_sig = False
        has_enc = False
        filetype = 0
        for i in range(nfat):
            _cpu, _sub, slice_off, _slice_size, _align = struct.unpack_from(
                ">IIIII", data, 8 + i * 20
            )
            a, ft, sig, enc, uid = _parse_single_macho(data, slice_off)
            archs.append(a)
            filetype = ft
            has_sig = has_sig or sig
            has_enc = has_enc or enc
            if uid:
                uuids.append(uid)
        return MachOMetadata(
            path=str(resolved),
            sha256=sha,
            size_bytes=len(data),
            is_fat=True,
            architectures=tuple(dict.fromkeys(archs)),
            filetype=filetype,
            has_code_signature=has_sig,
            has_encryption_info=has_enc,
            uuids=tuple(uuids),
        )

    a, ft, sig, enc, uid = _parse_single_macho(data, 0)
    return MachOMetadata(
        path=str(resolved),
        sha256=sha,
        size_bytes=len(data),
        is_fat=False,
        architectures=(a,),
        filetype=ft,
        has_code_signature=sig,
        has_encryption_info=enc,
        uuids=(uid,) if uid else (),
    )


def inspect_codesign_and_entitlements(app_bundle: Path) -> dict[str, Any]:
    """Inspect Apple code signature and entitlements via `codesign` on macOS."""
    if sys.platform != "darwin":
        return {
            "status": "DARWIN_TOOLS_UNAVAILABLE",
            "signed": False,
            "entitlements": "",
        }
    codesign = shutil.which("codesign")
    if not codesign:
        return {
            "status": "CODESIGN_NOT_FOUND",
            "signed": False,
            "entitlements": "",
        }
    proc = subprocess.run(
        [codesign, "-dv", "--verbose=2", str(app_bundle)],
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    ent_proc = subprocess.run(
        [codesign, "-d", "--entitlements", ":-", str(app_bundle)],
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    signed = proc.returncode == 0
    return {
        "status": "SIGNED" if signed else "UNSIGNED_OR_ADHOC",
        "signed": signed,
        "detail": (proc.stderr or proc.stdout).strip()[:500],
        "entitlements": (ent_proc.stdout or "").strip()[:1000],
    }
