"""
AppShield Defensive ELF32/ELF64 Inspector (System C1).

Pure-Python read-only parser for inspecting Android native shared libraries
(`.so`), ELF headers, program headers, sections, `.dynsym`/`.symtab` symbol
tables, `.dynamic` dependencies, GNU build-id notes, ABI compatibility, and
16 KB page-size readiness metadata. Never loads or executes inspected binaries.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

ELF_MAGIC = b"\x7fELF"
ELFCLASS32 = 1
ELFCLASS64 = 2
ELFDATA2LSB = 1
ELFDATA2MSB = 2
EV_CURRENT = 1

ET_NONE = 0
ET_REL = 1
ET_EXEC = 2
ET_DYN = 3
ET_CORE = 4

EM_386 = 3
EM_MIPS = 8
EM_PPC64 = 21
EM_ARM = 40
EM_X86_64 = 62
EM_AARCH64 = 183
EM_RISCV = 243

PT_NULL = 0
PT_LOAD = 1
PT_DYNAMIC = 2
PT_NOTE = 4
PT_GNU_STACK = 0x6474E551
PT_GNU_RELRO = 0x6474E552

PF_X = 0x1
PF_W = 0x2
PF_R = 0x4

SHT_NULL = 0
SHT_SYMTAB = 2
SHT_STRTAB = 3
SHT_DYNAMIC = 6
SHT_NOTE = 7
SHT_DYNSYM = 11

SHN_UNDEF = 0
SHN_ABS = 0xFFF1
SHN_COMMON = 0xFFF2
SHN_XINDEX = 0xFFFF

STB_LOCAL = 0
STB_GLOBAL = 1
STB_WEAK = 2

STV_DEFAULT = 0
STV_INTERNAL = 1
STV_HIDDEN = 2
STV_PROTECTED = 3

DT_NULL = 0
DT_NEEDED = 1
DT_STRTAB = 5
DT_STRSZ = 10
DT_SONAME = 14
DT_BIND_NOW = 24
DT_FLAGS = 30
DT_FLAGS_1 = 0x6FFFFFFB

DF_BIND_NOW = 0x8
DF_1_NOW = 0x1

NT_GNU_BUILD_ID = 3

PAGE_SIZE_4K = 4096
PAGE_SIZE_16K = 16384

# Defensive parser caps against malformed/adversarial inputs
MAX_PHNUM = 4096
MAX_SHNUM = 65535
MAX_SYMBOL_ENTRIES = 500_000
MAX_DYNAMIC_ENTRIES = 100_000
MAX_STRTAB_BYTES = 64 * 1024 * 1024
MAX_NOTE_BYTES = 1024 * 1024

ELF_MACHINE_TO_ANDROID_ABI: dict[int, str] = {
    EM_AARCH64: "arm64-v8a",
    EM_ARM: "armeabi-v7a",
    EM_X86_64: "x86_64",
    EM_386: "x86",
}

ELF_MACHINE_NAMES: dict[int, str] = {
    EM_386: "EM_386",
    EM_MIPS: "EM_MIPS",
    EM_PPC64: "EM_PPC64",
    EM_ARM: "EM_ARM",
    EM_X86_64: "EM_X86_64",
    EM_AARCH64: "EM_AARCH64",
    EM_RISCV: "EM_RISCV",
}

ELF_TYPE_NAMES: dict[int, str] = {
    ET_NONE: "ET_NONE",
    ET_REL: "ET_REL",
    ET_EXEC: "ET_EXEC",
    ET_DYN: "ET_DYN",
    ET_CORE: "ET_CORE",
}

PH_TYPE_NAMES: dict[int, str] = {
    PT_NULL: "PT_NULL",
    PT_LOAD: "PT_LOAD",
    PT_DYNAMIC: "PT_DYNAMIC",
    PT_NOTE: "PT_NOTE",
    PT_GNU_STACK: "PT_GNU_STACK",
    PT_GNU_RELRO: "PT_GNU_RELRO",
}


class ElfError(Exception):
    """Base error for ELF parsing and validation failures."""


class ElfParseError(ElfError):
    """Raised when an ELF binary is truncated, malformed, or violates structural bounds."""


@dataclass(frozen=True)
class ElfHeaderInfo:
    """Parsed ELF32/ELF64 file header metadata."""

    elf_class: Literal[32, 64]
    endianness: Literal["little"]
    ei_version: int
    e_type: int
    e_type_name: str
    e_machine: int
    e_machine_name: str
    android_abi: str | None
    e_version: int
    e_entry: int
    e_phoff: int
    e_shoff: int
    e_flags: int
    e_ehsize: int
    e_phentsize: int
    e_phnum: int
    e_shentsize: int
    e_shnum: int
    e_shstrndx: int


@dataclass(frozen=True)
class ElfProgramHeader:
    """Parsed ELF32/ELF64 program header entry."""

    index: int
    p_type: int
    p_type_name: str
    p_flags: int
    p_offset: int
    p_vaddr: int
    p_paddr: int
    p_filesz: int
    p_memsz: int
    p_align: int

    @property
    def permissions(self) -> str:
        """Human-readable RWX permission string."""
        return (
            ("R" if self.p_flags & PF_R else "-")
            + ("W" if self.p_flags & PF_W else "-")
            + ("X" if self.p_flags & PF_X else "-")
        )


@dataclass(frozen=True)
class ElfSectionHeader:
    """Parsed ELF32/ELF64 section header entry."""

    index: int
    name: str
    sh_name: int
    sh_type: int
    sh_flags: int
    sh_addr: int
    sh_offset: int
    sh_size: int
    sh_link: int
    sh_info: int
    sh_addralign: int
    sh_entsize: int


@dataclass(frozen=True)
class ElfSymbolInfo:
    """Parsed ELF dynamic or static symbol table entry."""

    name: str
    bind: int
    sym_type: int
    visibility: int
    shndx: int
    value: int
    size: int
    table: Literal["dynsym", "symtab"]

    @property
    def is_imported(self) -> bool:
        """Whether symbol is an undefined import (`SHN_UNDEF` with non-empty name)."""
        return self.shndx == SHN_UNDEF and bool(self.name)

    @property
    def is_exported(self) -> bool:
        """Whether symbol is a defined global/weak default-or-protected export."""
        return (
            self.shndx != SHN_UNDEF
            and bool(self.name)
            and self.bind in (STB_GLOBAL, STB_WEAK)
            and self.visibility in (STV_DEFAULT, STV_PROTECTED)
        )


@dataclass(frozen=True)
class ElfDynamicInfo:
    """Dynamic linking metadata parsed from `.dynamic` / `PT_DYNAMIC`."""

    needed_libraries: tuple[str, ...] = ()
    soname: str | None = None
    bind_now: bool = False
    dt_flags: int = 0
    dt_flags_1: int = 0
    entries_count: int = 0


@dataclass(frozen=True)
class PageSize16kAssessment:
    """
    Informational 16 KB ELF page-size readiness metadata.

    NOTE: `all_load_16k_aligned=True` alone does NOT prove full Android 15+
    16 KB page-size compliance; GNU_RELRO boundary layout, uncompressed `.so`
    APK ZIP alignment, AGP 8.5.1+ packaging, and live 16 KB runtime testing are
    also required.
    """

    load_segments_count: int
    min_load_align: int | None
    all_load_16k_aligned: bool
    has_gnu_relro: bool
    relro_vaddr: int | None
    relro_memsz: int | None
    relro_end_16k_aligned: bool | None
    warnings: tuple[str, ...] = ()
    compliance_disclaimer: str = (
        "ELF PT_LOAD p_align >= 16384 is necessary but insufficient alone for full "
        "16 KB Android page-size compliance; GNU_RELRO layout, APK ZIP alignment, "
        "AGP 8.5.1+ packaging, and 16 KB runtime testing are also required."
    )


@dataclass(frozen=True)
class ElfInspectionResult:
    """Complete read-only inspection result for a native ELF artifact."""

    source_name: str
    size_bytes: int
    sha256: str
    header: ElfHeaderInfo
    program_headers: tuple[ElfProgramHeader, ...]
    sections: tuple[ElfSectionHeader, ...]
    has_section_headers: bool
    dynsym_symbols: tuple[ElfSymbolInfo, ...]
    symtab_symbols: tuple[ElfSymbolInfo, ...]
    dynamic: ElfDynamicInfo
    gnu_build_id_hex: str | None
    debug_sections: tuple[str, ...]
    page_size_16k: PageSize16kAssessment
    notes: tuple[str, ...] = ()

    @property
    def exported_dynamic_symbols(self) -> tuple[str, ...]:
        """Sorted unique exported symbol names from `.dynsym`."""
        return tuple(sorted({s.name for s in self.dynsym_symbols if s.is_exported}))

    @property
    def imported_dynamic_symbols(self) -> tuple[str, ...]:
        """Sorted unique imported undefined symbol names from `.dynsym`."""
        return tuple(sorted({s.name for s in self.dynsym_symbols if s.is_imported}))

    @property
    def has_symtab(self) -> bool:
        """Whether a static `.symtab` section was present."""
        return any(s.sh_type == SHT_SYMTAB for s in self.sections)

    @property
    def has_debug_sections(self) -> bool:
        """Whether any `.debug_*` sections were present."""
        return bool(self.debug_sections)


def _read_cstr(table: bytes, offset: int, *, context: str) -> str:
    """Safely read a NUL-terminated UTF-8 string from a bounded string table."""
    if offset < 0 or offset >= len(table):
        raise ElfParseError(
            f"String table offset {offset} out of bounds (table size {len(table)}) in {context}."
        )
    nul_pos = table.find(b"\x00", offset)
    if nul_pos == -1:
        raise ElfParseError(f"Unterminated string at offset {offset} in {context}.")
    return table[offset:nul_pos].decode("utf-8", errors="replace")


def _validate_span(
    data_len: int,
    offset: int,
    size: int,
    *,
    context: str,
) -> None:
    """Validate `[offset, offset + size)` stays within `[0, data_len]`."""
    if offset < 0 or size < 0 or offset + size > data_len:
        raise ElfParseError(
            f"{context} out of bounds: offset={offset}, size={size}, file_size={data_len}."
        )


def parse_elf_header(data: bytes) -> ElfHeaderInfo:
    """Parse and strictly validate an ELF32 or ELF64 header."""
    data_len = len(data)
    if data_len < 52:
        raise ElfParseError(
            f"Truncated ELF header: got {data_len} bytes, need at least 52 bytes."
        )
    if data[:4] != ELF_MAGIC:
        raise ElfParseError(
            f"Invalid ELF magic: {data[:4]!r} (expected {ELF_MAGIC!r})."
        )

    ei_class = data[4]
    if ei_class == ELFCLASS32:
        bits: Literal[32, 64] = 32
        expected_ehsize = 52
        expected_phentsize = 32
        expected_shentsize = 40
    elif ei_class == ELFCLASS64:
        bits = 64
        expected_ehsize = 64
        expected_phentsize = 56
        expected_shentsize = 64
        if data_len < 64:
            raise ElfParseError(
                f"Truncated ELF64 header: got {data_len} bytes, need at least 64 bytes."
            )
    else:
        raise ElfParseError(f"Unsupported or invalid ELF class EI_CLASS={ei_class}.")

    ei_data = data[5]
    if ei_data == ELFDATA2MSB:
        raise ElfParseError(
            "Big-endian ELF (ELFDATA2MSB) is not supported for Android little-endian ABIs."
        )
    if ei_data != ELFDATA2LSB:
        raise ElfParseError(f"Invalid ELF endianness EI_DATA={ei_data}.")

    ei_version = data[6]
    if ei_version != EV_CURRENT:
        raise ElfParseError(f"Unsupported ELF identification version {ei_version}.")

    if bits == 32:
        (
            e_type,
            e_machine,
            e_version,
            e_entry,
            e_phoff,
            e_shoff,
            e_flags,
            e_ehsize,
            e_phentsize,
            e_phnum,
            e_shentsize,
            e_shnum,
            e_shstrndx,
        ) = struct.unpack_from("<HHIIIIIHHHHHH", data, 16)
    else:
        (
            e_type,
            e_machine,
            e_version,
            e_entry,
            e_phoff,
            e_shoff,
            e_flags,
            e_ehsize,
            e_phentsize,
            e_phnum,
            e_shentsize,
            e_shnum,
            e_shstrndx,
        ) = struct.unpack_from("<HHIQQQIHHHHHH", data, 16)

    if e_version != EV_CURRENT:
        raise ElfParseError(f"Unsupported ELF header e_version={e_version}.")
    if e_ehsize != expected_ehsize:
        raise ElfParseError(
            f"Inconsistent ELF{bits} e_ehsize={e_ehsize} (expected {expected_ehsize})."
        )
    if e_phnum > MAX_PHNUM:
        raise ElfParseError(
            f"Program header count e_phnum={e_phnum} exceeds limit {MAX_PHNUM}."
        )
    if e_shnum > MAX_SHNUM:
        raise ElfParseError(
            f"Section header count e_shnum={e_shnum} exceeds limit {MAX_SHNUM}."
        )

    if e_phnum > 0:
        if e_phentsize != expected_phentsize:
            raise ElfParseError(
                f"Inconsistent ELF{bits} e_phentsize={e_phentsize} (expected {expected_phentsize})."
            )
        _validate_span(
            data_len,
            e_phoff,
            e_phnum * e_phentsize,
            context="Program header table",
        )

    if e_shnum > 0 and e_shoff > 0:
        if e_shentsize != expected_shentsize:
            raise ElfParseError(
                f"Inconsistent ELF{bits} e_shentsize={e_shentsize} (expected {expected_shentsize})."
            )
        _validate_span(
            data_len,
            e_shoff,
            e_shnum * e_shentsize,
            context="Section header table",
        )
        if e_shstrndx != 0 and e_shstrndx != SHN_XINDEX and e_shstrndx >= e_shnum:
            raise ElfParseError(
                f"Invalid e_shstrndx={e_shstrndx} for e_shnum={e_shnum}."
            )
    elif e_shoff > 0 and e_shnum == 0:
        raise ElfParseError("Non-zero e_shoff with zero e_shnum.")

    return ElfHeaderInfo(
        elf_class=bits,
        endianness="little",
        ei_version=ei_version,
        e_type=e_type,
        e_type_name=ELF_TYPE_NAMES.get(e_type, f"ET_UNKNOWN(0x{e_type:x})"),
        e_machine=e_machine,
        e_machine_name=ELF_MACHINE_NAMES.get(e_machine, f"EM_UNKNOWN(0x{e_machine:x})"),
        android_abi=ELF_MACHINE_TO_ANDROID_ABI.get(e_machine),
        e_version=e_version,
        e_entry=e_entry,
        e_phoff=e_phoff,
        e_shoff=e_shoff,
        e_flags=e_flags,
        e_ehsize=e_ehsize,
        e_phentsize=e_phentsize,
        e_phnum=e_phnum,
        e_shentsize=e_shentsize,
        e_shnum=e_shnum,
        e_shstrndx=e_shstrndx,
    )


def _parse_program_headers(
    data: bytes,
    header: ElfHeaderInfo,
) -> tuple[ElfProgramHeader, ...]:
    """Parse and bounds-check ELF program headers."""
    if header.e_phnum == 0 or header.e_phoff == 0:
        return ()

    data_len = len(data)
    phdrs: list[ElfProgramHeader] = []
    for idx in range(header.e_phnum):
        off = header.e_phoff + idx * header.e_phentsize
        if header.elf_class == 32:
            (
                p_type,
                p_offset,
                p_vaddr,
                p_paddr,
                p_filesz,
                p_memsz,
                p_flags,
                p_align,
            ) = struct.unpack_from("<IIIIIIII", data, off)
        else:
            (
                p_type,
                p_flags,
                p_offset,
                p_vaddr,
                p_paddr,
                p_filesz,
                p_memsz,
                p_align,
            ) = struct.unpack_from("<IIQQQQQQ", data, off)

        if p_type != PT_NULL and p_filesz > 0:
            _validate_span(
                data_len,
                p_offset,
                p_filesz,
                context=f"Program header[{idx}] ({PH_TYPE_NAMES.get(p_type, hex(p_type))})",
            )

        phdrs.append(
            ElfProgramHeader(
                index=idx,
                p_type=p_type,
                p_type_name=PH_TYPE_NAMES.get(p_type, f"PT_0x{p_type:x}"),
                p_flags=p_flags,
                p_offset=p_offset,
                p_vaddr=p_vaddr,
                p_paddr=p_paddr,
                p_filesz=p_filesz,
                p_memsz=p_memsz,
                p_align=p_align,
            )
        )
    return tuple(phdrs)


def _parse_section_headers(
    data: bytes,
    header: ElfHeaderInfo,
) -> tuple[ElfSectionHeader, ...]:
    """Parse and bounds-check ELF section headers and resolve section names."""
    if header.e_shnum == 0 or header.e_shoff == 0:
        return ()

    data_len = len(data)
    raw_sections: list[tuple[int, int, int, int, int, int, int, int, int, int]] = []
    for idx in range(header.e_shnum):
        off = header.e_shoff + idx * header.e_shentsize
        if header.elf_class == 32:
            vals = struct.unpack_from("<IIIIIIIIII", data, off)
        else:
            vals = struct.unpack_from("<IIQQQQIIQQ", data, off)
        raw_sections.append(vals)
        sh_type = vals[1]
        sh_offset = vals[4]
        sh_size = vals[5]
        # SHT_NOBITS (8) occupies no file space
        if sh_type not in (SHT_NULL, 8) and sh_size > 0:
            _validate_span(
                data_len,
                sh_offset,
                sh_size,
                context=f"Section[{idx}]",
            )

    shstrtab = b""
    if header.e_shstrndx != 0 and header.e_shstrndx != SHN_XINDEX:
        str_sec = raw_sections[header.e_shstrndx]
        if str_sec[1] != SHT_STRTAB:
            raise ElfParseError(
                f"Section header string table at index {header.e_shstrndx} is not SHT_STRTAB."
            )
        if str_sec[5] > MAX_STRTAB_BYTES:
            raise ElfParseError(".shstrtab exceeds maximum allowed size.")
        _validate_span(data_len, str_sec[4], str_sec[5], context=".shstrtab")
        shstrtab = data[str_sec[4] : str_sec[4] + str_sec[5]]

    sections: list[ElfSectionHeader] = []
    for idx, vals in enumerate(raw_sections):
        sh_name_off = vals[0]
        sec_name = (
            _read_cstr(shstrtab, sh_name_off, context=f".shstrtab[{idx}]")
            if shstrtab
            else ""
        )
        sections.append(
            ElfSectionHeader(
                index=idx,
                name=sec_name,
                sh_name=sh_name_off,
                sh_type=vals[1],
                sh_flags=vals[2],
                sh_addr=vals[3],
                sh_offset=vals[4],
                sh_size=vals[5],
                sh_link=vals[6],
                sh_info=vals[7],
                sh_addralign=vals[8],
                sh_entsize=vals[9],
            )
        )
    return tuple(sections)


def _extract_gnu_build_id_from_notes(note_bytes: bytes) -> str | None:
    """Extract hex GNU Build-ID from an aligned ELF NOTE payload."""
    if len(note_bytes) > MAX_NOTE_BYTES:
        raise ElfParseError("ELF NOTE segment/section exceeds safe size limit.")
    pos = 0
    n_len = len(note_bytes)
    while pos + 12 <= n_len:
        namesz, descsz, n_type = struct.unpack_from("<III", note_bytes, pos)
        pos += 12
        name_aligned = (namesz + 3) & ~3
        desc_aligned = (descsz + 3) & ~3
        if pos + name_aligned + desc_aligned > n_len:
            raise ElfParseError("Truncated ELF NOTE entry.")
        name_raw = note_bytes[pos : pos + namesz]
        desc_raw = note_bytes[pos + name_aligned : pos + name_aligned + descsz]
        pos += name_aligned + desc_aligned
        if name_raw.rstrip(b"\x00") == b"GNU" and n_type == NT_GNU_BUILD_ID:
            return desc_raw.hex()
    return None


def _parse_symbol_table(
    data: bytes,
    header: ElfHeaderInfo,
    sections: tuple[ElfSectionHeader, ...],
    sec: ElfSectionHeader,
    table_kind: Literal["dynsym", "symtab"],
) -> tuple[ElfSymbolInfo, ...]:
    """Parse `.dynsym` or `.symtab` safely with full string-table bounds checking."""
    expected_entsize = 16 if header.elf_class == 32 else 24
    entsize = sec.sh_entsize or expected_entsize
    if entsize != expected_entsize:
        raise ElfParseError(
            f"Invalid {table_kind} sh_entsize={entsize} (expected {expected_entsize})."
        )
    if sec.sh_size % entsize != 0:
        raise ElfParseError(
            f"{table_kind} sh_size={sec.sh_size} is not a multiple of sh_entsize={entsize}."
        )
    count = sec.sh_size // entsize
    if count > MAX_SYMBOL_ENTRIES:
        raise ElfParseError(
            f"{table_kind} entry count {count} exceeds maximum {MAX_SYMBOL_ENTRIES}."
        )
    if sec.sh_link >= len(sections):
        raise ElfParseError(f"{table_kind} sh_link={sec.sh_link} out of section range.")
    str_sec = sections[sec.sh_link]
    if str_sec.sh_type != SHT_STRTAB:
        raise ElfParseError(
            f"{table_kind} linked section {sec.sh_link} is not SHT_STRTAB."
        )
    if str_sec.sh_size > MAX_STRTAB_BYTES:
        raise ElfParseError(f"{table_kind} linked strtab exceeds maximum size.")
    strtab = data[str_sec.sh_offset : str_sec.sh_offset + str_sec.sh_size]

    symbols: list[ElfSymbolInfo] = []
    for idx in range(count):
        off = sec.sh_offset + idx * entsize
        if header.elf_class == 32:
            st_name, st_value, st_size, st_info, st_other, st_shndx = (
                struct.unpack_from("<IIIBBH", data, off)
            )
        else:
            st_name, st_info, st_other, st_shndx, st_value, st_size = (
                struct.unpack_from("<IBBHQQ", data, off)
            )
        name = _read_cstr(strtab, st_name, context=f"{table_kind}[{idx}]")
        symbols.append(
            ElfSymbolInfo(
                name=name,
                bind=(st_info >> 4) & 0xF,
                sym_type=st_info & 0xF,
                visibility=st_other & 0x3,
                shndx=st_shndx,
                value=st_value,
                size=st_size,
                table=table_kind,
            )
        )
    return tuple(symbols)


def _parse_dynamic_entries(
    data: bytes,
    header: ElfHeaderInfo,
    sections: tuple[ElfSectionHeader, ...],
    program_headers: tuple[ElfProgramHeader, ...],
) -> ElfDynamicInfo:
    """Parse `.dynamic` (preferred when sections exist) or `PT_DYNAMIC` metadata."""
    dyn_offset: int | None = None
    dyn_size: int = 0
    dynstr = b""

    dyn_sec = next((s for s in sections if s.sh_type == SHT_DYNAMIC), None)
    if dyn_sec is not None:
        dyn_offset = dyn_sec.sh_offset
        dyn_size = dyn_sec.sh_size
        if dyn_sec.sh_link < len(sections):
            linked = sections[dyn_sec.sh_link]
            if linked.sh_type == SHT_STRTAB and linked.sh_size <= MAX_STRTAB_BYTES:
                dynstr = data[linked.sh_offset : linked.sh_offset + linked.sh_size]
    else:
        pt_dyn = next((p for p in program_headers if p.p_type == PT_DYNAMIC), None)
        if pt_dyn is not None:
            dyn_offset = pt_dyn.p_offset
            dyn_size = pt_dyn.p_filesz

    if dyn_offset is None or dyn_size == 0:
        return ElfDynamicInfo()

    entsize = 8 if header.elf_class == 32 else 16
    if dyn_size % entsize != 0:
        raise ElfParseError(
            f"Dynamic table size {dyn_size} is not a multiple of entry size {entsize}."
        )
    count = dyn_size // entsize
    if count > MAX_DYNAMIC_ENTRIES:
        raise ElfParseError(
            f"Dynamic entry count {count} exceeds maximum {MAX_DYNAMIC_ENTRIES}."
        )

    raw_entries: list[tuple[int, int]] = []
    dt_strtab_vaddr: int | None = None
    dt_strsz: int | None = None
    for idx in range(count):
        off = dyn_offset + idx * entsize
        if header.elf_class == 32:
            d_tag, d_val = struct.unpack_from("<iI", data, off)
        else:
            d_tag, d_val = struct.unpack_from("<qQ", data, off)
        raw_entries.append((d_tag, d_val))
        if d_tag == DT_STRTAB:
            dt_strtab_vaddr = d_val
        elif d_tag == DT_STRSZ:
            dt_strsz = d_val
        elif d_tag == DT_NULL:
            break

    # Fallback: resolve DT_STRTAB via PT_LOAD vaddr->offset mapping when section headers stripped
    if not dynstr and dt_strtab_vaddr is not None and dt_strsz is not None:
        if dt_strsz > MAX_STRTAB_BYTES:
            raise ElfParseError("DT_STRSZ exceeds safe string table size.")
        for seg in program_headers:
            if (
                seg.p_type == PT_LOAD
                and seg.p_vaddr <= dt_strtab_vaddr < seg.p_vaddr + seg.p_filesz
            ):
                delta = dt_strtab_vaddr - seg.p_vaddr
                if delta + dt_strsz <= seg.p_filesz:
                    file_off = seg.p_offset + delta
                    _validate_span(len(data), file_off, dt_strsz, context="DT_STRTAB")
                    dynstr = data[file_off : file_off + dt_strsz]
                break

    needed: list[str] = []
    soname: str | None = None
    bind_now = False
    dt_flags = 0
    dt_flags_1 = 0
    for d_tag, d_val in raw_entries:
        if d_tag == DT_NEEDED and dynstr:
            needed.append(_read_cstr(dynstr, d_val, context="DT_NEEDED"))
        elif d_tag == DT_SONAME and dynstr:
            soname = _read_cstr(dynstr, d_val, context="DT_SONAME")
        elif d_tag == DT_BIND_NOW:
            bind_now = True
        elif d_tag == DT_FLAGS:
            dt_flags = d_val
            if d_val & DF_BIND_NOW:
                bind_now = True
        elif d_tag == DT_FLAGS_1:
            dt_flags_1 = d_val
            if d_val & DF_1_NOW:
                bind_now = True

    return ElfDynamicInfo(
        needed_libraries=tuple(needed),
        soname=soname,
        bind_now=bind_now,
        dt_flags=dt_flags,
        dt_flags_1=dt_flags_1,
        entries_count=len(raw_entries),
    )


def _assess_16k_readiness(
    header: ElfHeaderInfo,
    program_headers: tuple[ElfProgramHeader, ...],
) -> PageSize16kAssessment:
    """Compute informational 16 KB page-size readiness signals from ELF segments."""
    loads = [p for p in program_headers if p.p_type == PT_LOAD]
    min_align = min((p.p_align for p in loads), default=None)
    all_16k = bool(loads) and all(p.p_align >= PAGE_SIZE_16K for p in loads)

    relro = next((p for p in program_headers if p.p_type == PT_GNU_RELRO), None)
    relro_end_aligned: bool | None = None
    warnings: list[str] = []

    if not loads:
        warnings.append("ELF defines no PT_LOAD segments.")
    elif not all_16k:
        warnings.append(
            f"Minimum PT_LOAD p_align is {min_align} (< {PAGE_SIZE_16K}); binary is not 16 KB page-aligned."
        )

    if relro is not None:
        relro_end_aligned = ((relro.p_vaddr + relro.p_memsz) % PAGE_SIZE_16K) == 0
        if all_16k and not relro_end_aligned:
            warnings.append(
                "PT_GNU_RELRO end address is not 16 KB aligned; check linker/NDK r28+ layout."
            )
    elif header.e_type == ET_DYN:
        warnings.append("PT_GNU_RELRO segment absent in ET_DYN shared library.")

    return PageSize16kAssessment(
        load_segments_count=len(loads),
        min_load_align=min_align,
        all_load_16k_aligned=all_16k,
        has_gnu_relro=relro is not None,
        relro_vaddr=relro.p_vaddr if relro is not None else None,
        relro_memsz=relro.p_memsz if relro is not None else None,
        relro_end_16k_aligned=relro_end_aligned,
        warnings=tuple(warnings),
    )


def inspect_elf_bytes(
    data: bytes,
    *,
    source_name: str = "<memory>",
) -> ElfInspectionResult:
    """Parse and inspect an untrusted ELF32/ELF64 byte buffer without executing it."""
    header = parse_elf_header(data)
    phdrs = _parse_program_headers(data, header)
    has_sections = header.e_shnum > 0 and header.e_shoff > 0
    sections = _parse_section_headers(data, header) if has_sections else ()

    notes: list[str] = []
    if not has_sections:
        notes.append(
            "Section headers are absent/stripped; .dynsym/.symtab/.debug_* section metadata unavailable."
        )

    dynsym: tuple[ElfSymbolInfo, ...] = ()
    symtab: tuple[ElfSymbolInfo, ...] = ()
    for sec in sections:
        if sec.sh_type == SHT_DYNSYM:
            dynsym = _parse_symbol_table(data, header, sections, sec, "dynsym")
        elif sec.sh_type == SHT_SYMTAB:
            symtab = _parse_symbol_table(data, header, sections, sec, "symtab")

    dynamic_info = _parse_dynamic_entries(data, header, sections, phdrs)

    build_id: str | None = None
    for sec in sections:
        if sec.sh_type == SHT_NOTE and sec.sh_size > 0:
            build_id = _extract_gnu_build_id_from_notes(
                data[sec.sh_offset : sec.sh_offset + sec.sh_size]
            )
            if build_id:
                break
    if build_id is None:
        for ph in phdrs:
            if ph.p_type == PT_NOTE and ph.p_filesz > 0:
                build_id = _extract_gnu_build_id_from_notes(
                    data[ph.p_offset : ph.p_offset + ph.p_filesz]
                )
                if build_id:
                    break

    debug_sections = tuple(
        sec.name for sec in sections if sec.name.startswith(".debug")
    )
    page_16k = _assess_16k_readiness(header, phdrs)

    return ElfInspectionResult(
        source_name=source_name,
        size_bytes=len(data),
        sha256=hashlib.sha256(data).hexdigest(),
        header=header,
        program_headers=phdrs,
        sections=sections,
        has_section_headers=has_sections,
        dynsym_symbols=dynsym,
        symtab_symbols=symtab,
        dynamic=dynamic_info,
        gnu_build_id_hex=build_id,
        debug_sections=debug_sections,
        page_size_16k=page_16k,
        notes=tuple(notes),
    )


def inspect_elf_file(elf_path: Path) -> ElfInspectionResult:
    """Safely read and inspect an ELF file from disk."""
    resolved = elf_path.resolve()
    if not resolved.is_file():
        raise ElfParseError(f"ELF file not found: '{resolved}'.")
    return inspect_elf_bytes(resolved.read_bytes(), source_name=str(resolved))


def check_packaged_abi_match(
    elf_info: ElfInspectionResult,
    packaged_abi: str,
) -> tuple[bool, str]:
    """
    Verify whether an ELF binary's `e_machine` architecture matches its packaged
    Android `lib/<abi>/` directory. Unsupported architectures remain identifiable.
    """
    detected = elf_info.header.android_abi
    if detected is None:
        return (
            False,
            (
                f"Unsupported ELF architecture '{elf_info.header.e_machine_name}' "
                f"(e_machine={elf_info.header.e_machine}) packaged under ABI '{packaged_abi}'."
            ),
        )
    if detected != packaged_abi:
        return (
            False,
            (
                f"ABI mismatch: ELF machine '{elf_info.header.e_machine_name}' ({detected}) "
                f"packaged under 'lib/{packaged_abi}/'."
            ),
        )
    return True, f"ELF architecture {detected} matches packaged ABI '{packaged_abi}'."
