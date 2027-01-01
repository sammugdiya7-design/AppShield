"""
AppShield FR-031 — Pure-Python PE32/PE32+ Inspector & Authenticode Verification.

Inspects Windows Portable Executable (`.exe`, `.dll`) artifacts without executing
untrusted binaries, extracting COFF/Optional header metadata, `.NET` CLR header
presence, and Authenticode `IMAGE_DIRECTORY_ENTRY_SECURITY` presence, plus
`signtool.exe` verification when available on Windows.
"""

from __future__ import annotations

import hashlib
import shutil
import struct
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

PE_MACHINE_NAMES: dict[int, str] = {
    0x014C: "x86",
    0x8664: "x64",
    0xAA64: "arm64",
    0x01C4: "arm",
}


class PeInspectionError(Exception):
    """Raised when a file is not a valid PE32/PE32+ binary."""


@dataclass(frozen=True)
class PeMetadata:
    """Structured metadata extracted from a Windows PE32/PE32+ binary."""

    path: str
    sha256: str
    size_bytes: int
    machine: str
    machine_code: int
    is_pe32_plus: bool
    is_dll: bool
    is_managed_dotnet: bool
    subsystem: int
    sections: tuple[str, ...]
    has_authenticode_table: bool
    authenticode_table_size: int
    time_date_stamp: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
            "machine": self.machine,
            "machine_code": f"0x{self.machine_code:04x}",
            "is_pe32_plus": self.is_pe32_plus,
            "is_dll": self.is_dll,
            "is_managed_dotnet": self.is_managed_dotnet,
            "subsystem": self.subsystem,
            "sections": list(self.sections),
            "has_authenticode_table": self.has_authenticode_table,
            "authenticode_table_size": self.authenticode_table_size,
            "time_date_stamp": self.time_date_stamp,
        }


def inspect_pe_file(pe_path: Path) -> PeMetadata:
    """Parse a Windows PE32/PE32+ file defensively in pure Python."""
    resolved = pe_path.resolve()
    if not resolved.is_file():
        raise PeInspectionError(f"PE file not found: '{resolved}'")
    data = resolved.read_bytes()
    if len(data) < 64 or data[:2] != b"MZ":
        raise PeInspectionError(f"Invalid DOS MZ header in '{resolved.name}'.")

    pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_offset + 24 > len(data) or data[pe_offset : pe_offset + 4] != b"PE\x00\x00":
        raise PeInspectionError(f"Invalid PE signature in '{resolved.name}'.")

    coff_off = pe_offset + 4
    machine, num_sections, time_stamp, _sym_ptr, _num_syms, opt_size, chars = (
        struct.unpack_from("<HHIIIHH", data, coff_off)
    )
    opt_off = coff_off + 20
    if opt_off + opt_size > len(data) or opt_size < 24:
        raise PeInspectionError(f"Truncated PE optional header in '{resolved.name}'.")

    magic = struct.unpack_from("<H", data, opt_off)[0]
    if magic == 0x20B:
        is_pe32_plus = True
        subsystem = (
            struct.unpack_from("<H", data, opt_off + 68)[0] if opt_size >= 70 else 0
        )
        num_rva_off = opt_off + 108
        dd_off = opt_off + 112
    elif magic == 0x10B:
        is_pe32_plus = False
        subsystem = (
            struct.unpack_from("<H", data, opt_off + 68)[0] if opt_size >= 70 else 0
        )
        num_rva_off = opt_off + 92
        dd_off = opt_off + 96
    else:
        raise PeInspectionError(
            f"Unsupported PE optional magic 0x{magic:04x} in '{resolved.name}'."
        )

    num_dd = (
        struct.unpack_from("<I", data, num_rva_off)[0]
        if num_rva_off + 4 <= opt_off + opt_size
        else 0
    )

    auth_size = 0
    if num_dd > 4 and dd_off + (5 * 8) <= opt_off + opt_size:
        _auth_rva, auth_size = struct.unpack_from("<II", data, dd_off + 4 * 8)

    clr_size = 0
    if num_dd > 14 and dd_off + (15 * 8) <= opt_off + opt_size:
        _clr_rva, clr_size = struct.unpack_from("<II", data, dd_off + 14 * 8)

    sec_off = opt_off + opt_size
    sections: list[str] = []
    for i in range(min(num_sections, 96)):
        entry_off = sec_off + i * 40
        if entry_off + 40 > len(data):
            break
        raw_name = data[entry_off : entry_off + 8].split(b"\x00", 1)[0]
        sections.append(raw_name.decode("ascii", errors="replace"))

    return PeMetadata(
        path=str(resolved),
        sha256=hashlib.sha256(data).hexdigest(),
        size_bytes=len(data),
        machine=PE_MACHINE_NAMES.get(machine, f"0x{machine:04x}"),
        machine_code=machine,
        is_pe32_plus=is_pe32_plus,
        is_dll=bool(chars & 0x2000),
        is_managed_dotnet=(clr_size > 0),
        subsystem=subsystem,
        sections=tuple(sections),
        has_authenticode_table=(auth_size > 0),
        authenticode_table_size=auth_size,
        time_date_stamp=time_stamp,
    )


def find_signtool() -> Path | None:
    """Locate Windows SDK `signtool.exe` on PATH or under Windows Kits."""
    on_path = shutil.which("signtool")
    if on_path:
        return Path(on_path)
    kits_root = Path(r"C:\Program Files (x86)\Windows Kits\10\bin")
    if kits_root.is_dir():
        candidates = sorted(kits_root.glob("10.*/x64/signtool.exe"), reverse=True)
        if candidates:
            return candidates[0]
    return None


def verify_authenticode_signature(pe_path: Path) -> dict[str, Any]:
    """
    Verify a Windows PE Authenticode signature using `signtool verify /pa` when
    available, or report `SIGNTOOL_UNAVAILABLE` / `UNSIGNED` honestly.
    """
    meta = inspect_pe_file(pe_path)
    if not meta.has_authenticode_table:
        return {
            "signed": False,
            "verified": False,
            "status": "UNSIGNED",
            "detail": "PE IMAGE_DIRECTORY_ENTRY_SECURITY is empty.",
        }
    signtool = find_signtool()
    if signtool is None:
        return {
            "signed": True,
            "verified": False,
            "status": "SIGNTOOL_UNAVAILABLE",
            "detail": "Authenticode table present, but signtool.exe is unavailable on this host.",
        }
    proc = subprocess.run(
        [str(signtool), "verify", "/pa", str(pe_path)],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    return {
        "signed": True,
        "verified": proc.returncode == 0,
        "status": "AUTHENTICODE_VALID"
        if proc.returncode == 0
        else "AUTHENTICODE_INVALID",
        "detail": (proc.stdout or proc.stderr).strip()[:400],
    }
