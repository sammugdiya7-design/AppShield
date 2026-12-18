"""Bounded ZIP/APK/AAB/DEX archive reading and safe extraction helpers."""

from __future__ import annotations

import zipfile
from pathlib import Path

MAX_ZIP_ENTRIES = 20_000
MAX_DEX_ENTRY_BYTES = 128 * 1024 * 1024
MAX_METADATA_ENTRY_BYTES = 16 * 1024 * 1024
MAX_SO_ENTRY_BYTES = 256 * 1024 * 1024
MAX_ARCHIVE_UNCOMPRESSED_BYTES = 1024 * 1024 * 1024
MAX_COMPRESSION_RATIO = 200
_CHUNK_SIZE = 65536


class ArchiveLimitError(ValueError):
    """Raised when a ZIP/APK/AAB archive violates safety or resource limits."""


def validate_zip_limits(
    zf: zipfile.ZipFile,
    *,
    max_entries: int = MAX_ZIP_ENTRIES,
    max_total_bytes: int = MAX_ARCHIVE_UNCOMPRESSED_BYTES,
) -> None:
    """Validate entry count and declared total uncompressed size of a ZIP archive."""
    infos = zf.infolist()
    if len(infos) > max_entries:
        raise ArchiveLimitError(
            f"Archive entry count ({len(infos)}) exceeds safety limit ({max_entries})."
        )
    total_size = 0
    for info in infos:
        if info.file_size < 0:
            raise ArchiveLimitError(
                f"Archive entry '{info.filename}' has negative declared size."
            )
        total_size += info.file_size
        if total_size > max_total_bytes:
            raise ArchiveLimitError(
                f"Archive total declared uncompressed size ({total_size} bytes) "
                f"exceeds safety limit ({max_total_bytes} bytes)."
            )


def read_zip_entry_bounded(
    zf: zipfile.ZipFile,
    info_or_name: zipfile.ZipInfo | str,
    *,
    max_bytes: int = MAX_DEX_ENTRY_BYTES,
    max_ratio: int = MAX_COMPRESSION_RATIO,
) -> bytes:
    """
    Read a single ZIP entry with hard streaming byte limits and compression-ratio checks.

    Streaming in fixed chunks protects against spoofed `ZipInfo.file_size` headers.
    """
    info = (
        info_or_name
        if isinstance(info_or_name, zipfile.ZipInfo)
        else zf.getinfo(info_or_name)
    )
    if info.file_size > max_bytes:
        raise ArchiveLimitError(
            f"Archive entry '{info.filename}' declared size ({info.file_size} bytes) "
            f"exceeds safety limit ({max_bytes} bytes)."
        )
    if (
        info.compress_size > 0
        and info.file_size > 1024 * 1024
        and (info.file_size / info.compress_size) > max_ratio
    ):
        raise ArchiveLimitError(
            f"Archive entry '{info.filename}' compression ratio "
            f"({info.file_size / info.compress_size:.1f}x) exceeds safety limit ({max_ratio}x)."
        )

    chunks: list[bytes] = []
    total_read = 0
    with zf.open(info, "r") as stream:
        while True:
            chunk = stream.read(_CHUNK_SIZE)
            if not chunk:
                break
            total_read += len(chunk)
            if total_read > max_bytes:
                raise ArchiveLimitError(
                    f"Archive entry '{info.filename}' actual uncompressed stream "
                    f"exceeds safety limit ({max_bytes} bytes)."
                )
            if (
                info.compress_size > 0
                and total_read > 1024 * 1024
                and (total_read / info.compress_size) > max_ratio
            ):
                raise ArchiveLimitError(
                    f"Archive entry '{info.filename}' actual compression ratio "
                    f"exceeds safety limit ({max_ratio}x)."
                )
            chunks.append(chunk)
    return b"".join(chunks)


def safe_extract_zip(
    zf: zipfile.ZipFile,
    dest_dir: Path,
    *,
    max_entries: int = MAX_ZIP_ENTRIES,
    max_total_bytes: int = MAX_ARCHIVE_UNCOMPRESSED_BYTES,
    max_entry_bytes: int = MAX_SO_ENTRY_BYTES,
) -> list[Path]:
    """Safely extract ZIP entries into `dest_dir` with zip-slip and size bounds."""
    validate_zip_limits(zf, max_entries=max_entries, max_total_bytes=max_total_bytes)
    resolved_dest = dest_dir.resolve()
    extracted: list[Path] = []
    cumulative_bytes = 0
    for info in zf.infolist():
        if info.is_dir():
            continue
        target = (resolved_dest / info.filename).resolve()
        if not target.is_relative_to(resolved_dest):
            raise ArchiveLimitError(
                f"Zip-slip path traversal detected in archive entry: '{info.filename}'"
            )
        data = read_zip_entry_bounded(zf, info, max_bytes=max_entry_bytes)
        cumulative_bytes += len(data)
        if cumulative_bytes > max_total_bytes:
            raise ArchiveLimitError(
                f"Extracted archive bytes ({cumulative_bytes}) exceed safety limit ({max_total_bytes})."
            )
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        extracted.append(target)
    return extracted
