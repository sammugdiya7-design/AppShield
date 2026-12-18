"""
AppShield DEX Inspector and Parser.
Provides robust, defensive parsing of Dalvik Executable (DEX) headers, string identifier tables,
and class definitions across single-dex and multidex APK archives.
Treats all input binary data as untrusted with strict offset and size bounds validation.
"""

from __future__ import annotations

import re
import struct
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

from appshield.archive_safety import (
    MAX_DEX_ENTRY_BYTES,
    ArchiveLimitError,
    read_zip_entry_bounded,
    validate_zip_limits,
)

# DEX format constants
DEX_MAGIC = b"dex\n"
DEX_HEADER_SIZE = 112  # 0x70 bytes

# Standard Dalvik Executable versions supported by the AGP 8.2 / Android API 34 toolchain:
# 035: Android 1.0 - 6.0
# 037: Android 7.0 (Nougat)
# 038: Android 8.0 (Oreo)
# 039: Android 9.0 (Pie)
# 040: Android 10+ (API 29-34)
SUPPORTED_DEX_VERSIONS = {"035\0", "037\0", "038\0", "039\0", "040\0"}

# DEX version 041 (Android 15+ Container DEX) is explicitly UNSUPPORTED in the current release.
# Container DEX uses an altered header and container layout; it must not be parsed using the 112-byte header.
UNSUPPORTED_CONTAINER_DEX_VERSIONS = {"041\0"}
ENDIAN_CONSTANT = 0x12345678
REVERSE_ENDIAN_CONSTANT = 0x78563412

# Safety limits to defend against resource exhaustion from malformed inputs
MAX_DEX_SIZE_BYTES = 100 * 1024 * 1024  # 100 MB per DEX file
MAX_STRINGS_COUNT = 500_000
MAX_CLASSES_COUNT = 100_000
MAX_STRING_LENGTH_BYTES = 65_536  # 64 KB per string constant


class DexError(Exception):
    """Base exception for all DEX parsing and inspection errors."""


class DexParseError(DexError):
    """Raised when DEX binary data is malformed, truncated, or exceeds safety bounds."""


class DexVersionError(DexParseError):
    """Raised when the DEX magic or version identifier is unsupported."""


@dataclass(frozen=True)
class DexHeader:
    """Structured header data from a Dalvik Executable file."""

    magic: bytes
    version: str
    checksum: int
    signature: bytes
    file_size: int
    header_size: int
    endian_tag: int
    link_size: int
    link_off: int
    map_off: int
    string_ids_size: int
    string_ids_off: int
    type_ids_size: int
    type_ids_off: int
    proto_ids_size: int
    proto_ids_off: int
    field_ids_size: int
    field_ids_off: int
    method_ids_size: int
    method_ids_off: int
    class_defs_size: int
    class_defs_off: int
    data_size: int
    data_off: int

    @property
    def is_little_endian(self) -> bool:
        return self.endian_tag == ENDIAN_CONSTANT


@dataclass(frozen=True)
class DexFileInfo:
    """Inspection summary of an individual DEX file."""

    name: str
    header: DexHeader
    classes_count: int
    strings_count: int
    class_descriptors: list[str]
    strings: list[str]


@dataclass(frozen=True)
class ApkDexSummary:
    """Aggregate DEX inspection summary across all DEX files in an APK archive."""

    dex_files_count: int
    dex_names: list[str]
    total_classes_count: int
    total_strings_count: int
    unique_class_descriptors: list[str]
    unique_strings: list[str]
    dex_files: list[DexFileInfo]
    errors: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class DexVaultEvidence:
    """Empirical DEX structural and Dalvik bytecode evidence for System B CHK-VLT-01."""

    dex_files_count: int
    vault_dex_files: list[str]
    vault_method_ids_count: int
    vault_invoke_static_count: int
    const_string_raw_bytes: list[bytes]
    has_aes_gcm_cipher_ref: bool
    scanned_code_items_count: int
    non_structural_raw_bytes: list[bytes] = field(default_factory=list)


def read_uleb128(data: bytes, offset: int) -> tuple[int, int]:
    """
    Decode an unsigned LEB128 (Little-Endian Base 128) integer from binary data.
    Enforces a strict 5-byte maximum to prevent infinite loops on malformed streams.

    Returns:
        (decoded_value, next_offset)
    """
    result = 0
    shift = 0
    pos = offset
    data_len = len(data)

    for _ in range(5):
        if pos >= data_len:
            raise DexParseError(
                f"Unexpected end of file while reading ULEB128 at offset {offset}"
            )
        byte = data[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if (byte & 0x80) == 0:
            return result, pos
        shift += 7

    raise DexParseError(
        f"Malformed ULEB128 sequence exceeding 5 bytes at offset {offset}"
    )


def encode_uleb128(value: int) -> bytes:
    """Helper to encode a non-negative integer as ULEB128."""
    if value == 0:
        return b"\x00"
    out = bytearray()
    val = value
    while val > 0:
        byte = val & 0x7F
        val >>= 7
        if val > 0:
            byte |= 0x80
        out.append(byte)
    return bytes(out)


def parse_dex_header(data: bytes) -> DexHeader:
    """
    Parse and validate a 112-byte DEX file header with defensive sanity checks.
    """
    if len(data) < DEX_HEADER_SIZE:
        raise DexParseError(
            f"DEX data is too small to contain a valid header: {len(data)} bytes (minimum {DEX_HEADER_SIZE})"
        )

    # Magic check: 4 bytes 'dex\n'
    magic_prefix = data[:4]
    if magic_prefix != DEX_MAGIC:
        raise DexVersionError(
            f"Invalid DEX magic prefix: expected {DEX_MAGIC!r}, got {magic_prefix!r}"
        )

    # Version check: 4 bytes (e.g. '035\0')
    version_raw = data[4:8]
    try:
        version_str = version_raw.decode("ascii")
    except UnicodeDecodeError:
        version_str = repr(version_raw)

    if version_str in UNSUPPORTED_CONTAINER_DEX_VERSIONS or version_str == "041\0":
        raise DexVersionError(
            f"Unsupported DEX version {version_str!r} (Container DEX format): "
            "DEX version 041 is unsupported in the current AppShield release. "
            "AppShield MVP targets standard DEX versions 035-040 generated by the supported AGP 8.2 / API 34 toolchain. "
            "Container DEX uses an altered container header layout and must not be parsed using legacy 112-byte headers."
        )

    if version_str not in SUPPORTED_DEX_VERSIONS:
        raise DexVersionError(
            f"Unsupported DEX version: {version_str!r}. Supported versions: {sorted(SUPPORTED_DEX_VERSIONS)}"
        )

    # Unpack header fields (little endian)
    # Total: 8s (8) + I (4) + 20s (20) + 20 * I (80) = 112 bytes
    header_fmt = "<8sI20s" + "I" * 20
    try:
        fields = struct.unpack(header_fmt, data[:DEX_HEADER_SIZE])
    except struct.error as e:
        raise DexParseError(f"Failed to unpack DEX header: {e}") from e

    (
        magic,
        checksum,
        signature,
        file_size,
        header_size,
        endian_tag,
        link_size,
        link_off,
        map_off,
        string_ids_size,
        string_ids_off,
        type_ids_size,
        type_ids_off,
        proto_ids_size,
        proto_ids_off,
        field_ids_size,
        field_ids_off,
        method_ids_size,
        method_ids_off,
        class_defs_size,
        class_defs_off,
        data_size,
        data_off,
    ) = fields

    # Endianness validation
    if endian_tag != ENDIAN_CONSTANT:
        if endian_tag == REVERSE_ENDIAN_CONSTANT:
            raise DexParseError(
                "Big-endian DEX files are not supported in standard Android runtime."
            )
        raise DexParseError(
            f"Invalid DEX endian tag: expected 0x{ENDIAN_CONSTANT:08x}, got 0x{endian_tag:08x}"
        )

    # Header size validation
    if header_size != DEX_HEADER_SIZE:
        raise DexParseError(
            f"Invalid DEX header size: expected {DEX_HEADER_SIZE}, got {header_size}"
        )

    # File size validation
    actual_len = len(data)
    if actual_len > MAX_DEX_SIZE_BYTES:
        raise DexParseError(
            f"DEX size ({actual_len} bytes) exceeds safety limit ({MAX_DEX_SIZE_BYTES} bytes)"
        )
    if file_size > actual_len:
        raise DexParseError(
            f"Truncated DEX file: header declares file_size={file_size}, actual size={actual_len}"
        )

    # Count safety validation
    if string_ids_size > MAX_STRINGS_COUNT:
        raise DexParseError(
            f"String count ({string_ids_size}) exceeds safety limit ({MAX_STRINGS_COUNT})"
        )
    if class_defs_size > MAX_CLASSES_COUNT:
        raise DexParseError(
            f"Class count ({class_defs_size}) exceeds safety limit ({MAX_CLASSES_COUNT})"
        )

    return DexHeader(
        magic=magic,
        version=version_str,
        checksum=checksum,
        signature=signature,
        file_size=file_size,
        header_size=header_size,
        endian_tag=endian_tag,
        link_size=link_size,
        link_off=link_off,
        map_off=map_off,
        string_ids_size=string_ids_size,
        string_ids_off=string_ids_off,
        type_ids_size=type_ids_size,
        type_ids_off=type_ids_off,
        proto_ids_size=proto_ids_size,
        proto_ids_off=proto_ids_off,
        field_ids_size=field_ids_size,
        field_ids_off=field_ids_off,
        method_ids_size=method_ids_size,
        method_ids_off=method_ids_off,
        class_defs_size=class_defs_size,
        class_defs_off=class_defs_off,
        data_size=data_size,
        data_off=data_off,
    )


def mutf8_utf16_length(text: str) -> int:
    """Return the number of UTF-16 code units represented by `text` in DEX format."""
    return len(text.encode("utf-16-le", errors="surrogatepass")) // 2


def encode_mutf8(text: str) -> bytes:
    """
    Encode a Python string to Android DEX Modified UTF-8 (MUTF-8).

    Encodes U+0000 as 0xC0 0x80 (never 0x00) and encodes supplementary characters
    (U+10000 and above) as paired 3-byte UTF-16 surrogate sequences (CESU-8 style).
    """
    utf16_le = text.encode("utf-16-le", errors="surrogatepass")
    out = bytearray()
    for (unit,) in struct.iter_unpack("<H", utf16_le):
        if unit == 0x0000:
            out.append(0xC0)
            out.append(0x80)
        elif unit <= 0x007F:
            out.append(unit)
        elif unit <= 0x07FF:
            out.append(0xC0 | (unit >> 6))
            out.append(0x80 | (unit & 0x3F))
        else:
            out.append(0xE0 | (unit >> 12))
            out.append(0x80 | ((unit >> 6) & 0x3F))
            out.append(0x80 | (unit & 0x3F))
    return bytes(out)


def decode_mutf8(raw_bytes: bytes, *, errors: str = "strict") -> str:
    """
    Decode Android DEX Modified UTF-8 (MUTF-8) bytes into a Python string.

    Args:
        raw_bytes: Raw payload bytes from a DEX `string_data_item` (without trailing 0x00).
        errors: 'strict' (raise DexParseError on malformed bytes), 'replace', or 'surrogatepass'.
    """
    if errors not in ("strict", "replace", "surrogatepass"):
        raise ValueError(
            f"Unsupported MUTF-8 error handler '{errors}'; expected 'strict', 'replace', or 'surrogatepass'."
        )

    code_units: list[int] = []
    i = 0
    n = len(raw_bytes)

    def _handle_invalid(msg: str, advance: int = 1) -> int:
        if errors == "strict":
            raise DexParseError(msg)
        code_units.append(0xFFFD)
        return i + advance

    while i < n:
        b0 = raw_bytes[i]
        if b0 == 0x00:
            i = _handle_invalid(
                f"Unexpected unescaped NUL byte at offset {i} in MUTF-8 payload."
            )
        elif b0 < 0x80:
            code_units.append(b0)
            i += 1
        elif (b0 & 0xE0) == 0xC0:
            if i + 1 >= n:
                i = _handle_invalid(f"Truncated 2-byte MUTF-8 sequence at offset {i}.")
                continue
            b1 = raw_bytes[i + 1]
            if (b1 & 0xC0) != 0x80:
                i = _handle_invalid(
                    f"Invalid continuation byte in 2-byte MUTF-8 sequence at offset {i}."
                )
                continue
            unit = ((b0 & 0x1F) << 6) | (b1 & 0x3F)
            if unit != 0 and unit < 0x80:
                i = _handle_invalid(
                    f"Overlong 2-byte MUTF-8 sequence at offset {i}.",
                    advance=2,
                )
                continue
            code_units.append(unit)
            i += 2
        elif (b0 & 0xF0) == 0xE0:
            if i + 2 >= n:
                i = _handle_invalid(f"Truncated 3-byte MUTF-8 sequence at offset {i}.")
                continue
            b1 = raw_bytes[i + 1]
            b2 = raw_bytes[i + 2]
            if (b1 & 0xC0) != 0x80 or (b2 & 0xC0) != 0x80:
                i = _handle_invalid(
                    f"Invalid continuation byte in 3-byte MUTF-8 sequence at offset {i}."
                )
                continue
            unit = ((b0 & 0x0F) << 12) | ((b1 & 0x3F) << 6) | (b2 & 0x3F)
            if unit < 0x0800:
                i = _handle_invalid(
                    f"Overlong 3-byte MUTF-8 sequence at offset {i}.",
                    advance=3,
                )
                continue
            code_units.append(unit)
            i += 3
        else:
            i = _handle_invalid(
                f"Unsupported or invalid MUTF-8 lead byte 0x{b0:02X} at offset {i}."
            )

    if not code_units:
        return ""

    utf16_bytes = struct.pack(f"<{len(code_units)}H", *code_units)
    try:
        return utf16_bytes.decode("utf-16-le", errors=errors)
    except UnicodeDecodeError as exc:
        raise DexParseError(
            f"Malformed UTF-16 surrogate pair in MUTF-8 stream: {exc}"
        ) from exc


def extract_dex_raw_strings(data: bytes, header: DexHeader) -> list[bytes]:
    """
    Extract raw Modified UTF-8 byte payloads from the DEX string identifier table.
    Preserves exact byte sequences (without lossy decoding) and enforces bounds limits.
    """
    count = header.string_ids_size
    table_off = header.string_ids_off
    data_len = len(data)

    # Validate string_ids table bounds
    table_bytes_needed = count * 4
    if table_off + table_bytes_needed > data_len:
        raise DexParseError(
            f"string_ids table out of bounds: offset {table_off} + {table_bytes_needed} bytes > file size {data_len}"
        )

    raw_strings: list[bytes] = []

    for i in range(count):
        entry_pos = table_off + i * 4
        (str_data_off,) = struct.unpack_from("<I", data, entry_pos)

        if str_data_off >= data_len:
            raise DexParseError(
                f"string_data offset out of bounds: string[{i}] points to {str_data_off} (file size {data_len})"
            )

        # Read ULEB128 decoded character length
        _utf16_size, str_start = read_uleb128(data, str_data_off)

        # Locate terminating null byte
        null_idx = data.find(b"\x00", str_start)
        if null_idx == -1:
            raise DexParseError(
                f"Unterminated string data item at string[{i}] starting at offset {str_start}"
            )

        str_bytes_len = null_idx - str_start
        if str_bytes_len > MAX_STRING_LENGTH_BYTES:
            raise DexParseError(
                f"String at index {i} exceeds max string length ({str_bytes_len} > {MAX_STRING_LENGTH_BYTES})"
            )

        raw_strings.append(data[str_start:null_idx])

    return raw_strings


def extract_dex_strings(data: bytes, header: DexHeader) -> list[str]:
    """
    Extract all string constants from the DEX string identifier table.
    Decodes Dalvik Modified UTF-8 while enforcing offset bounds and null-termination limits.
    """
    return [
        decode_mutf8(raw_bytes, errors="replace")
        for raw_bytes in extract_dex_raw_strings(data, header)
    ]


def extract_class_descriptors(
    data: bytes, header: DexHeader, strings: list[str]
) -> list[str]:
    """
    Extract class definition type descriptors from the DEX class_defs table.
    Traverses: class_defs[i].class_idx -> type_ids[class_idx] -> descriptor_idx -> strings[descriptor_idx].
    """
    data_len = len(data)

    # 1. Parse type_ids table to map type_id -> string_id
    type_count = header.type_ids_size
    type_off = header.type_ids_off
    type_bytes_needed = type_count * 4

    if type_off + type_bytes_needed > data_len:
        raise DexParseError(
            f"type_ids table out of bounds: offset {type_off} + {type_bytes_needed} bytes > file size {data_len}"
        )

    type_descriptors: list[int] = []
    for i in range(type_count):
        entry_pos = type_off + i * 4
        (descriptor_idx,) = struct.unpack_from("<I", data, entry_pos)
        if descriptor_idx >= len(strings):
            raise DexParseError(
                f"type_id[{i}] references invalid string index {descriptor_idx} (strings count {len(strings)})"
            )
        type_descriptors.append(descriptor_idx)

    # 2. Parse class_defs table
    class_count = header.class_defs_size
    class_off = header.class_defs_off
    # Each class_def_item is 8 uint32 fields = 32 bytes
    class_bytes_needed = class_count * 32

    if class_off + class_bytes_needed > data_len:
        raise DexParseError(
            f"class_defs table out of bounds: offset {class_off} + {class_bytes_needed} bytes > file size {data_len}"
        )

    class_descriptors: list[str] = []

    for i in range(class_count):
        item_pos = class_off + i * 32
        # class_idx is the first uint32 field
        (class_idx,) = struct.unpack_from("<I", data, item_pos)

        if class_idx >= len(type_descriptors):
            raise DexParseError(
                f"class_def[{i}] references invalid type_idx {class_idx} (type count {len(type_descriptors)})"
            )

        descriptor_str_idx = type_descriptors[class_idx]
        descriptor = strings[descriptor_str_idx]
        class_descriptors.append(descriptor)

    return class_descriptors


def inspect_dex_bytes(data: bytes, source_name: str = "classes.dex") -> DexFileInfo:
    """
    Parse and validate a complete DEX byte stream.
    Extracts header, string constants, and class definitions.
    """
    header = parse_dex_header(data)
    strings = extract_dex_strings(data, header)
    classes = extract_class_descriptors(data, header, strings)

    return DexFileInfo(
        name=source_name,
        header=header,
        classes_count=len(classes),
        strings_count=len(strings),
        class_descriptors=classes,
        strings=strings,
    )


def inspect_apk_dex(apk_path: Path) -> ApkDexSummary:
    """
    Inspect all DEX files within an APK archive.
    Discovers `classes.dex`, `classes2.dex`, ..., `classesN.dex` and aggregates
    unique class descriptors and string constants across all multidex files.
    """
    resolved_path = apk_path.resolve()
    if not resolved_path.is_file():
        raise FileNotFoundError(f"APK file not found: '{resolved_path}'")

    if not zipfile.is_zipfile(resolved_path):
        raise DexParseError(
            f"File '{resolved_path.name}' is not a valid ZIP/APK archive."
        )

    dex_file_infos: list[DexFileInfo] = []
    errors: list[str] = []

    with zipfile.ZipFile(resolved_path, "r") as zf:
        try:
            validate_zip_limits(zf)
        except ArchiveLimitError as e:
            raise DexParseError(str(e)) from e
        namelist = zf.namelist()
        # Find all DEX entries (classes.dex, classes2.dex, etc.)
        dex_names = sorted(
            [n for n in namelist if n.startswith("classes") and n.endswith(".dex")],
            key=lambda x: (len(x), x),  # Natural order: classes.dex, classes2.dex, ...
        )

        if not dex_names:
            raise DexParseError(
                f"APK archive '{resolved_path.name}' contains no DEX files."
            )

        for name in dex_names:
            try:
                dex_bytes = read_zip_entry_bounded(
                    zf, name, max_bytes=MAX_DEX_ENTRY_BYTES
                )
                info = inspect_dex_bytes(dex_bytes, source_name=name)
                dex_file_infos.append(info)
            except (DexError, ArchiveLimitError, zipfile.BadZipFile, OSError) as e:
                errors.append(f"Failed to inspect '{name}': {e}")

    # Aggregate classes and strings maintaining deterministic order
    seen_classes: set[str] = set()
    unique_classes: list[str] = []
    for info in dex_file_infos:
        for c in info.class_descriptors:
            if c not in seen_classes:
                seen_classes.add(c)
                unique_classes.append(c)

    seen_strings: set[str] = set()
    unique_strings: list[str] = []
    for info in dex_file_infos:
        for s in info.strings:
            if s not in seen_strings:
                seen_strings.add(s)
                unique_strings.append(s)

    total_classes = sum(info.classes_count for info in dex_file_infos)
    total_strings = sum(info.strings_count for info in dex_file_infos)

    return ApkDexSummary(
        dex_files_count=len(dex_file_infos),
        dex_names=[info.name for info in dex_file_infos],
        total_classes_count=total_classes,
        total_strings_count=total_strings,
        unique_class_descriptors=unique_classes,
        unique_strings=unique_strings,
        dex_files=dex_file_infos,
        errors=errors,
    )


def inspect_apk_dex_raw_strings(apk_path: Path) -> list[bytes]:
    """
    Extract exact unique raw Modified UTF-8 string payloads across all DEX files in an APK.
    Raises DexParseError if no DEX files exist or any DEX file fails bounds parsing.
    """
    resolved_path = apk_path.resolve()
    if not resolved_path.is_file():
        raise FileNotFoundError(f"APK file not found: '{resolved_path}'")
    if not zipfile.is_zipfile(resolved_path):
        raise DexParseError(
            f"File '{resolved_path.name}' is not a valid ZIP/APK archive."
        )

    seen_raw: set[bytes] = set()
    unique_raw: list[bytes] = []
    with zipfile.ZipFile(resolved_path, "r") as zf:
        try:
            validate_zip_limits(zf)
        except ArchiveLimitError as e:
            raise DexParseError(str(e)) from e
        dex_names = sorted(
            [
                n
                for n in zf.namelist()
                if n.startswith("classes") and n.endswith(".dex")
            ],
            key=lambda x: (len(x), x),
        )
        if not dex_names:
            raise DexParseError(
                f"APK archive '{resolved_path.name}' contains no DEX files."
            )
        for name in dex_names:
            try:
                dex_bytes = read_zip_entry_bounded(
                    zf, name, max_bytes=MAX_DEX_ENTRY_BYTES
                )
            except ArchiveLimitError as e:
                raise DexParseError(str(e)) from e
            header = parse_dex_header(dex_bytes)
            for item in extract_dex_raw_strings(dex_bytes, header):
                if item not in seen_raw:
                    seen_raw.add(item)
                    unique_raw.append(item)
    return unique_raw


def _build_dalvik_op_widths() -> tuple[int, ...]:
    """Build standard DEX 035-040 Dalvik opcode width lookup table (in 16-bit code units)."""
    widths = [1] * 256
    for op in (
        0x02,
        0x05,
        0x08,
        0x13,
        0x15,
        0x16,
        0x19,
        0x1A,
        0x1C,
        0x1F,
        0x20,
        0x22,
        0x23,
        0x29,
        *range(0x2D, 0x3E),
        *range(0x44, 0x6E),
        *range(0x90, 0xB0),
        *range(0xD0, 0xE3),
        0xFE,
        0xFF,
    ):
        widths[op] = 2
    for op in (
        0x03,
        0x06,
        0x09,
        0x14,
        0x17,
        0x1B,
        0x24,
        0x25,
        0x26,
        0x2A,
        0x2B,
        0x2C,
        *range(0x6E, 0x73),
        *range(0x74, 0x79),
        0xFC,
        0xFD,
    ):
        widths[op] = 3
    for op in (0xFA, 0xFB):
        widths[op] = 4
    widths[0x18] = 5
    return tuple(widths)


_DALVIK_OP_WIDTHS: tuple[int, ...] = _build_dalvik_op_widths()


def inspect_dex_vault_evidence(
    data: bytes,
    source_name: str,
    target_vault_descriptors: set[str],
) -> tuple[bool, int, int, set[bytes], bool, int, set[bytes]]:
    """
    Inspect a single DEX file's class_defs, method_ids, and code_item bytecode instructions
    for Vault presence, invoke-static Vault calls, const-string literals, AES-GCM refs,
    and non-structural string_ids entries.
    """
    header = parse_dex_header(data)
    raw_strings = extract_dex_raw_strings(data, header)
    strings = [decode_mutf8(r, errors="replace") for r in raw_strings]
    has_aes_gcm = b"AES/GCM/NoPadding" in raw_strings

    data_len = len(data)
    structural_indices: set[int] = set()
    type_off = header.type_ids_off
    if type_off + header.type_ids_size * 4 > data_len:
        raise DexParseError("type_ids table out of bounds")
    type_descs: list[str] = []
    for i in range(header.type_ids_size):
        (s_idx,) = struct.unpack_from("<I", data, type_off + i * 4)
        if s_idx >= len(strings):
            raise DexParseError(f"Invalid type_id string index {s_idx}")
        structural_indices.add(s_idx)
        type_descs.append(strings[s_idx])

    p_off = header.proto_ids_off
    if header.proto_ids_size > 0 and p_off + header.proto_ids_size * 12 <= data_len:
        for i in range(header.proto_ids_size):
            (shorty_idx,) = struct.unpack_from("<I", data, p_off + i * 12)
            structural_indices.add(shorty_idx)

    f_off = header.field_ids_off
    if header.field_ids_size > 0 and f_off + header.field_ids_size * 8 <= data_len:
        for i in range(header.field_ids_size):
            _, _, f_name_idx = struct.unpack_from("<HHI", data, f_off + i * 8)
            structural_indices.add(f_name_idx)

    # Scan method_ids for methods belonging to any target Vault descriptor
    vault_method_ids: set[int] = set()
    m_off = header.method_ids_off
    if m_off + header.method_ids_size * 8 > data_len:
        raise DexParseError("method_ids table out of bounds")
    for m_idx in range(header.method_ids_size):
        cls_idx, _proto_idx, name_idx = struct.unpack_from(
            "<HHI", data, m_off + m_idx * 8
        )
        structural_indices.add(name_idx)
        if (
            cls_idx < len(type_descs)
            and type_descs[cls_idx] in target_vault_descriptors
        ):
            vault_method_ids.add(m_idx)

    # Scan class_defs for Vault descriptor presence + code_item bytecode instructions
    vault_class_present = False
    vault_invoke_count = 0
    const_string_raw: set[bytes] = set()
    scanned_code_items = 0

    c_off = header.class_defs_off
    if c_off + header.class_defs_size * 32 > data_len:
        raise DexParseError("class_defs table out of bounds")

    for i in range(header.class_defs_size):
        fields = struct.unpack_from("<IIIIIIII", data, c_off + i * 32)
        cls_idx = fields[0]
        source_file_idx = fields[4]
        class_data_off = fields[6]
        if source_file_idx != 0xFFFFFFFF and source_file_idx < len(raw_strings):
            structural_indices.add(source_file_idx)
        if (
            cls_idx < len(type_descs)
            and type_descs[cls_idx] in target_vault_descriptors
        ):
            vault_class_present = True

        if class_data_off == 0 or class_data_off >= data_len:
            continue

        pos = class_data_off
        static_fields_sz, pos = read_uleb128(data, pos)
        inst_fields_sz, pos = read_uleb128(data, pos)
        direct_methods_sz, pos = read_uleb128(data, pos)
        virtual_methods_sz, pos = read_uleb128(data, pos)

        for _ in range(static_fields_sz + inst_fields_sz):
            _, pos = read_uleb128(data, pos)
            _, pos = read_uleb128(data, pos)

        for _ in range(direct_methods_sz + virtual_methods_sz):
            _, pos = read_uleb128(data, pos)
            _, pos = read_uleb128(data, pos)
            code_off, pos = read_uleb128(data, pos)
            if code_off == 0:
                continue
            if code_off + 16 > data_len:
                raise DexParseError(f"code_item at {code_off} truncated")
            _regs, _ins, _outs, _tries, _dbg, insns_size = struct.unpack_from(
                "<HHHHII", data, code_off
            )
            insns_start = code_off + 16
            insns_end = insns_start + insns_size * 2
            if insns_end > data_len:
                raise DexParseError(f"code_item insns at {insns_start} out of bounds")
            scanned_code_items += 1
            units = struct.unpack_from(f"<{insns_size}H", data, insns_start)
            u_pos = 0
            while u_pos < insns_size:
                u0 = units[u_pos]
                if u0 == 0x0100 and u_pos + 1 < insns_size:
                    step = units[u_pos + 1] * 2 + 4
                elif u0 == 0x0200 and u_pos + 1 < insns_size:
                    step = units[u_pos + 1] * 4 + 2
                elif u0 == 0x0300 and u_pos + 3 < insns_size:
                    elem_w = units[u_pos + 1]
                    elem_cnt = units[u_pos + 2] | (units[u_pos + 3] << 16)
                    step = ((elem_cnt * elem_w + 1) // 2) + 4
                else:
                    op = u0 & 0xFF
                    if op == 0x1A and u_pos + 1 < insns_size:
                        str_idx = units[u_pos + 1]
                        if str_idx < len(raw_strings):
                            const_string_raw.add(raw_strings[str_idx])
                    elif op == 0x1B and u_pos + 2 < insns_size:
                        str_idx = units[u_pos + 1] | (units[u_pos + 2] << 16)
                        if str_idx < len(raw_strings):
                            const_string_raw.add(raw_strings[str_idx])
                    elif op in (0x71, 0x77) and u_pos + 1 < insns_size:
                        method_idx = units[u_pos + 1]
                        if method_idx in vault_method_ids:
                            vault_invoke_count += 1
                    step = _DALVIK_OP_WIDTHS[op]
                u_pos += max(1, step)

    non_structural_raw = {
        raw_strings[idx]
        for idx in range(len(raw_strings))
        if idx not in structural_indices
    }

    return (
        vault_class_present,
        len(vault_method_ids),
        vault_invoke_count,
        const_string_raw,
        has_aes_gcm,
        scanned_code_items,
        non_structural_raw,
    )


def inspect_apk_dex_vault_evidence(
    apk_path: Path,
    target_vault_descriptors: set[str] | None = None,
) -> DexVaultEvidence:
    """Inspect all DEX files inside an APK for Vault descriptors, invocations, and const-string payloads."""
    resolved_path = apk_path.resolve()
    if not resolved_path.is_file():
        raise FileNotFoundError(f"APK file not found: '{resolved_path}'")
    if not zipfile.is_zipfile(resolved_path):
        raise DexParseError(
            f"File '{resolved_path.name}' is not a valid ZIP/APK archive."
        )

    descriptors = set(target_vault_descriptors or ())
    vault_dex_files: list[str] = []
    total_method_ids = 0
    total_invokes = 0
    const_raw_union: set[bytes] = set()
    non_structural_union: set[bytes] = set()
    has_aes_gcm_any = False
    total_code_items = 0

    with zipfile.ZipFile(resolved_path, "r") as zf:
        try:
            validate_zip_limits(zf)
        except ArchiveLimitError as e:
            raise DexParseError(str(e)) from e
        dex_names = sorted(
            [
                n
                for n in zf.namelist()
                if n.startswith("classes") and n.endswith(".dex")
            ],
            key=lambda x: (len(x), x),
        )
        if not dex_names:
            raise DexParseError(
                f"APK archive '{resolved_path.name}' contains no DEX files."
            )
        for name in dex_names:
            try:
                dex_bytes = read_zip_entry_bounded(
                    zf, name, max_bytes=MAX_DEX_ENTRY_BYTES
                )
            except ArchiveLimitError as e:
                raise DexParseError(str(e)) from e
            (
                v_present,
                m_cnt,
                inv_cnt,
                c_raw,
                aes_ref,
                code_cnt,
                ns_raw,
            ) = inspect_dex_vault_evidence(dex_bytes, name, descriptors)
            if v_present:
                vault_dex_files.append(name)
            total_method_ids += m_cnt
            total_invokes += inv_cnt
            const_raw_union.update(c_raw)
            non_structural_union.update(ns_raw)
            if aes_ref:
                has_aes_gcm_any = True
            total_code_items += code_cnt

    return DexVaultEvidence(
        dex_files_count=len(dex_names),
        vault_dex_files=vault_dex_files,
        vault_method_ids_count=total_method_ids,
        vault_invoke_static_count=total_invokes,
        const_string_raw_bytes=sorted(const_raw_union),
        has_aes_gcm_cipher_ref=has_aes_gcm_any,
        scanned_code_items_count=total_code_items,
        non_structural_raw_bytes=sorted(non_structural_union),
    )


def class_to_descriptor(class_name: str) -> str:
    """
    Convert a Java dot-separated class name to a DEX type descriptor.
    Example: 'com.example.Foo' -> 'Lcom/example/Foo;'
    """
    clean = class_name.strip()
    if clean.startswith("L") and clean.endswith(";"):
        return clean
    return "L" + clean.replace(".", "/") + ";"


def descriptor_to_class(descriptor: str) -> str:
    """
    Convert a DEX type descriptor to a Java dot-separated class name.
    Example: 'Lcom/example/Foo;' -> 'com.example.Foo'
    """
    clean = descriptor.strip()
    if clean.startswith("L") and clean.endswith(";"):
        clean = clean[1:-1]
    return clean.replace("/", ".")


def create_synthetic_dex(
    classes: list[str],
    strings: list[str] | None = None,
    version: str = "035\0",
) -> bytes:
    """
    Construct a valid, binary-compliant synthetic DEX file in memory.
    Used exclusively for isolated unit testing of DEX parsers and verification engines
    without requiring the Android SDK.
    """
    # 1. Collect all unique strings
    all_strings: list[str] = []
    seen: set[str] = set()

    for c in classes:
        desc = class_to_descriptor(c)
        if desc not in seen:
            seen.add(desc)
            all_strings.append(desc)

    if strings:
        for s in strings:
            if s not in seen:
                seen.add(s)
                all_strings.append(s)

    all_strings.sort()
    string_map = {s: i for i, s in enumerate(all_strings)}

    # 2. Type IDs correspond directly to class descriptors
    type_descriptors = [string_map[class_to_descriptor(c)] for c in classes]

    # 3. Build string data items
    string_data_bytes = bytearray()
    string_offsets: list[int] = []

    # Placeholder offset until header and tables are laid out
    for s in all_strings:
        encoded_str = encode_mutf8(s)
        item = encode_uleb128(mutf8_utf16_length(s)) + encoded_str + b"\x00"
        string_offsets.append(len(string_data_bytes))
        string_data_bytes.extend(item)

    # 4. Layout sections:
    #   Header: 112 bytes
    #   string_ids: len(all_strings) * 4 bytes
    #   type_ids: len(type_descriptors) * 4 bytes
    #   class_defs: len(classes) * 32 bytes
    #   string_data: string_data_bytes
    header_size = DEX_HEADER_SIZE
    string_ids_off = header_size
    string_ids_size = len(all_strings)

    type_ids_off = string_ids_off + string_ids_size * 4
    type_ids_size = len(type_descriptors)

    class_defs_off = type_ids_off + type_ids_size * 4
    class_defs_size = len(classes)

    string_data_base_off = class_defs_off + class_defs_size * 32
    file_size = string_data_base_off + len(string_data_bytes)

    # 5. Pack tables
    string_ids_bin = bytearray()
    for off in string_offsets:
        string_ids_bin.extend(struct.pack("<I", string_data_base_off + off))

    type_ids_bin = bytearray()
    for desc_idx in type_descriptors:
        type_ids_bin.extend(struct.pack("<I", desc_idx))

    class_defs_bin = bytearray()
    for i in range(len(classes)):
        # class_idx is i
        item_bytes = struct.pack(
            "<IIIIIIII",
            i,  # class_idx
            0x0001,  # access_flags (ACC_PUBLIC)
            0xFFFFFFFF,  # superclass_idx (NO_INDEX)
            0,  # interfaces_off
            0xFFFFFFFF,  # source_file_idx
            0,  # annotations_off
            0,  # class_data_off
            0,  # static_values_off
        )
        class_defs_bin.extend(item_bytes)

    # 6. Build Header
    checksum = 0x12345678  # Dummy valid Adler32
    signature = b"\x00" * 20  # Dummy SHA-1
    endian_tag = ENDIAN_CONSTANT

    header_fmt = "<8sI20s" + "I" * 20
    header_bytes = struct.pack(
        header_fmt,
        DEX_MAGIC + version.encode("ascii")[:4],
        checksum,
        signature,
        file_size,
        header_size,
        endian_tag,
        0,
        0,  # link_size, link_off
        0,  # map_off
        string_ids_size,
        string_ids_off,
        type_ids_size,
        type_ids_off,
        0,
        0,  # proto_ids
        0,
        0,  # field_ids
        0,
        0,  # method_ids
        class_defs_size,
        class_defs_off,
        len(string_data_bytes),  # data_size
        string_data_base_off,  # data_off
    )

    out = bytearray()
    out.extend(header_bytes)
    out.extend(string_ids_bin)
    out.extend(type_ids_bin)
    out.extend(class_defs_bin)
    out.extend(string_data_bytes)

    return bytes(out)


ACC_NATIVE = 0x0100


@dataclass(frozen=True)
class DexNativeMethod:
    """Detailed `ACC_NATIVE` method entry extracted from a DEX file."""

    class_name: str
    method_name: str
    descriptor: str
    access_flags: int


def _parse_dex_proto_descriptors(
    data: bytes, header: DexHeader, type_descs: list[str]
) -> list[str]:
    """Decode `proto_ids` into JVM method descriptors such as `(ILjava/lang/String;)I`."""
    data_len = len(data)
    p_off = header.proto_ids_off
    if p_off + header.proto_ids_size * 12 > data_len:
        raise DexParseError("proto_ids table out of bounds")

    protos: list[str] = []
    for i in range(header.proto_ids_size):
        _shorty_idx, ret_type_idx, params_off = struct.unpack_from(
            "<III", data, p_off + i * 12
        )
        if ret_type_idx >= len(type_descs):
            raise DexParseError(f"Invalid proto return_type_idx {ret_type_idx}")
        ret_desc = type_descs[ret_type_idx]
        param_descs: list[str] = []
        if params_off != 0:
            if params_off + 4 > data_len:
                raise DexParseError(f"Invalid proto parameters_off {params_off}")
            (param_count,) = struct.unpack_from("<I", data, params_off)
            if params_off + 4 + param_count * 2 > data_len:
                raise DexParseError("proto type_list out of bounds")
            for j in range(param_count):
                (t_idx,) = struct.unpack_from("<H", data, params_off + 4 + j * 2)
                if t_idx >= len(type_descs):
                    raise DexParseError(f"Invalid proto param type_idx {t_idx}")
                param_descs.append(type_descs[t_idx])
        protos.append(f"({''.join(param_descs)}){ret_desc}")
    return protos


def extract_dex_native_method_details(data: bytes) -> list[DexNativeMethod]:
    """
    Extract detailed `DexNativeMethod` records (`class_name`, `method_name`, JVM `descriptor`,
    `access_flags`) for every `ACC_NATIVE` (0x0100) method in a DEX file.
    """
    header = parse_dex_header(data)
    strings = extract_dex_strings(data, header)
    data_len = len(data)

    type_off = header.type_ids_off
    if type_off + header.type_ids_size * 4 > data_len:
        raise DexParseError("type_ids table out of bounds")
    type_descs: list[str] = []
    for i in range(header.type_ids_size):
        (s_idx,) = struct.unpack_from("<I", data, type_off + i * 4)
        if s_idx >= len(strings):
            raise DexParseError(f"Invalid type_id string index {s_idx}")
        type_descs.append(strings[s_idx])

    proto_descs = _parse_dex_proto_descriptors(data, header, type_descs)

    m_off = header.method_ids_off
    if m_off + header.method_ids_size * 8 > data_len:
        raise DexParseError("method_ids table out of bounds")
    method_meta: list[tuple[str, str]] = []
    for m_idx in range(header.method_ids_size):
        _cls_idx, proto_idx, name_idx = struct.unpack_from(
            "<HHI", data, m_off + m_idx * 8
        )
        if name_idx >= len(strings):
            raise DexParseError(f"Invalid method_id name index {name_idx}")
        if proto_idx >= len(proto_descs):
            raise DexParseError(f"Invalid method_id proto index {proto_idx}")
        method_meta.append((strings[name_idx], proto_descs[proto_idx]))

    c_off = header.class_defs_off
    if c_off + header.class_defs_size * 32 > data_len:
        raise DexParseError("class_defs table out of bounds")

    native_methods: list[DexNativeMethod] = []
    for i in range(header.class_defs_size):
        fields = struct.unpack_from("<IIIIIIII", data, c_off + i * 32)
        cls_idx = fields[0]
        class_data_off = fields[6]
        if (
            class_data_off == 0
            or class_data_off >= data_len
            or cls_idx >= len(type_descs)
        ):
            continue
        cls_name = descriptor_to_class(type_descs[cls_idx])
        pos = class_data_off
        static_fields_sz, pos = read_uleb128(data, pos)
        inst_fields_sz, pos = read_uleb128(data, pos)
        direct_methods_sz, pos = read_uleb128(data, pos)
        virtual_methods_sz, pos = read_uleb128(data, pos)

        for _ in range(static_fields_sz + inst_fields_sz):
            _, pos = read_uleb128(data, pos)
            _, pos = read_uleb128(data, pos)

        for method_count in (direct_methods_sz, virtual_methods_sz):
            method_idx = 0
            for _ in range(method_count):
                diff, pos = read_uleb128(data, pos)
                access_flags, pos = read_uleb128(data, pos)
                _code_off, pos = read_uleb128(data, pos)
                method_idx += diff
                if (access_flags & ACC_NATIVE) != 0 and method_idx < len(method_meta):
                    m_name, m_desc = method_meta[method_idx]
                    native_methods.append(
                        DexNativeMethod(
                            class_name=cls_name,
                            method_name=m_name,
                            descriptor=m_desc,
                            access_flags=access_flags,
                        )
                    )

    return native_methods


def extract_dex_native_methods(data: bytes) -> list[tuple[str, str]]:
    """
    Extract `(class_name, method_name)` pairs for every `ACC_NATIVE` (0x0100)
    encoded method in a DEX file's `class_defs` / `class_data_item` tables.
    """
    return [
        (m.class_name, m.method_name) for m in extract_dex_native_method_details(data)
    ]


def extract_apk_native_method_details(apk_path: Path) -> list[DexNativeMethod]:
    """Extract all detailed `DexNativeMethod` declarations across `classes*.dex`."""
    resolved = apk_path.resolve()
    if not resolved.is_file():
        raise DexParseError(f"APK file not found: '{resolved}'.")
    results: list[DexNativeMethod] = []
    with zipfile.ZipFile(resolved, "r") as zf:
        try:
            validate_zip_limits(zf)
        except ArchiveLimitError as e:
            raise DexParseError(str(e)) from e
        dex_names = sorted(
            n
            for n in zf.namelist()
            if re.fullmatch(r"(?:[^/]+/dex/)?classes\d*\.dex", n)
        )
        for dex_name in dex_names:
            try:
                dex_bytes = read_zip_entry_bounded(
                    zf, dex_name, max_bytes=MAX_DEX_ENTRY_BYTES
                )
            except ArchiveLimitError as e:
                raise DexParseError(str(e)) from e
            results.extend(extract_dex_native_method_details(dex_bytes))
    return results


def extract_apk_native_methods(apk_path: Path) -> list[tuple[str, str]]:
    """Extract all `(class_name, method_name)` `ACC_NATIVE` declarations across `classes*.dex`."""
    return [
        (m.class_name, m.method_name)
        for m in extract_apk_native_method_details(apk_path)
    ]
