"""
AppShield System I4 — Android App Bundle (AAB) Structural & Bytecode Inspector.

Inspects `.aab` archives in pure Python without executing bundled code:
- Validates `BundleConfig.pb` and `base/manifest/AndroidManifest.xml`.
- Discovers `base` and any dynamic-feature modules.
- Aggregates Dalvik DEX inspection across `<module>/dex/classes*.dex` using
  `appshield.dex` primitives so `CHK-SYM-01`, `CHK-STR-01`, `CHK-CMP-01`, and
  `CHK-VLT-01` apply cleanly to AAB artifacts.
- Discovers native `.so` libraries per ABI (`<module>/lib/<abi>/*.so`), assets,
  resources (`resources.pb`), and JAR/v1 `META-INF/` signature metadata.
"""

from __future__ import annotations

import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from appshield.archive_safety import (
    MAX_DEX_ENTRY_BYTES,
    ArchiveLimitError,
    read_zip_entry_bounded,
    validate_zip_limits,
)
from appshield.dex import (
    ApkDexSummary,
    DexError,
    DexFileInfo,
    DexVaultEvidence,
    extract_dex_raw_strings,
    inspect_dex_bytes,
    inspect_dex_vault_evidence,
    parse_dex_header,
)


class AabError(Exception):
    """Raised when an Android App Bundle is malformed or cannot be inspected."""


@dataclass(frozen=True)
class AabModuleInfo:
    """Structural summary of a single module inside an `.aab` archive."""

    name: str
    has_manifest: bool
    has_resources_pb: bool
    dex_files: tuple[str, ...]
    native_abis: tuple[str, ...]
    native_libs: tuple[str, ...]
    assets: tuple[str, ...]


@dataclass
class AabInspectSummary:
    """Complete structural inspection summary for an Android App Bundle."""

    aab_path: Path
    has_bundle_config: bool
    has_base_module: bool
    modules: dict[str, AabModuleInfo] = field(default_factory=dict)
    feature_modules: tuple[str, ...] = ()
    dex_files_count: int = 0
    native_abis: tuple[str, ...] = ()
    native_libs_by_abi: dict[str, list[str]] = field(default_factory=dict)
    assets: tuple[str, ...] = ()
    signature_entries: tuple[str, ...] = ()
    is_signed: bool = False
    bundle_metadata_entries: tuple[str, ...] = ()


def inspect_aab(aab_path: Path) -> AabInspectSummary:
    """Inspect an `.aab` archive and return an `AabInspectSummary`."""
    resolved = aab_path.resolve()
    if not resolved.is_file():
        raise AabError(f"AAB file does not exist: '{resolved}'")

    try:
        zf_ctx = zipfile.ZipFile(resolved, "r")
    except zipfile.BadZipFile as exc:
        raise AabError(f"Corrupted AAB archive '{resolved}': {exc}") from exc

    with zf_ctx as zf:
        try:
            validate_zip_limits(zf)
        except ArchiveLimitError as exc:
            raise AabError(str(exc)) from exc
        names = sorted(zf.namelist())
        name_set = set(names)
        has_bundle_config = "BundleConfig.pb" in name_set

        module_buckets: dict[str, dict[str, Any]] = {}
        sig_entries: list[str] = []
        meta_entries: list[str] = []
        all_assets: list[str] = []
        libs_by_abi: dict[str, list[str]] = {}
        total_dex = 0

        for entry in names:
            if entry.endswith("/"):
                continue
            if entry.startswith("META-INF/"):
                if entry.upper().endswith(
                    (".SF", ".RSA", ".DSA", ".EC", "MANIFEST.MF")
                ):
                    sig_entries.append(entry)
                continue
            if entry.startswith("BUNDLE-METADATA/"):
                meta_entries.append(entry)
                continue
            parts = entry.split("/")
            if len(parts) < 2:
                continue
            mod_name = parts[0]
            bucket = module_buckets.setdefault(
                mod_name,
                {
                    "has_manifest": False,
                    "has_resources_pb": False,
                    "dex_files": [],
                    "abis": set(),
                    "libs": [],
                    "assets": [],
                },
            )
            sub_path = "/".join(parts[1:])
            if sub_path == "manifest/AndroidManifest.xml":
                bucket["has_manifest"] = True
            elif sub_path == "resources.pb":
                bucket["has_resources_pb"] = True
            elif (
                len(parts) == 3
                and parts[1] == "dex"
                and parts[2].startswith("classes")
                and parts[2].endswith(".dex")
            ):
                bucket["dex_files"].append(entry)
                total_dex += 1
            elif len(parts) >= 4 and parts[1] == "lib" and parts[3].endswith(".so"):
                abi = parts[2]
                bucket["abis"].add(abi)
                bucket["libs"].append(entry)
                libs_by_abi.setdefault(abi, []).append(entry)
            elif len(parts) >= 3 and parts[1] == "assets":
                bucket["assets"].append(entry)
                all_assets.append(entry)

    modules: dict[str, AabModuleInfo] = {}
    for mod_name, b in sorted(module_buckets.items()):
        modules[mod_name] = AabModuleInfo(
            name=mod_name,
            has_manifest=bool(b["has_manifest"]),
            has_resources_pb=bool(b["has_resources_pb"]),
            dex_files=tuple(sorted(b["dex_files"])),
            native_abis=tuple(sorted(b["abis"])),
            native_libs=tuple(sorted(b["libs"])),
            assets=tuple(sorted(b["assets"])),
        )

    has_base = "base" in modules and modules["base"].has_manifest
    feature_mods = tuple(sorted(m for m in modules if m != "base"))
    has_sig_cert = any(s.upper().endswith((".RSA", ".DSA", ".EC")) for s in sig_entries)
    has_sf = any(s.upper().endswith(".SF") for s in sig_entries)

    return AabInspectSummary(
        aab_path=resolved,
        has_bundle_config=has_bundle_config,
        has_base_module=has_base,
        modules=modules,
        feature_modules=feature_mods,
        dex_files_count=total_dex,
        native_abis=tuple(sorted(libs_by_abi.keys())),
        native_libs_by_abi={k: sorted(v) for k, v in sorted(libs_by_abi.items())},
        assets=tuple(sorted(all_assets)),
        signature_entries=tuple(sorted(sig_entries)),
        is_signed=has_sig_cert and has_sf,
        bundle_metadata_entries=tuple(sorted(meta_entries)),
    )


def inspect_aab_dex(aab_path: Path) -> ApkDexSummary:
    """Extract and inspect all `*/dex/classes*.dex` files inside an `.aab`."""
    resolved = aab_path.resolve()
    try:
        zf_ctx = zipfile.ZipFile(resolved, "r")
    except zipfile.BadZipFile as exc:
        raise DexError(f"Corrupted AAB archive '{resolved}': {exc}") from exc

    dex_infos: list[DexFileInfo] = []
    all_classes: set[str] = set()
    all_strings: set[str] = set()
    descriptors_by_dex: dict[str, list[str]] = {}

    with zf_ctx as zf:
        try:
            validate_zip_limits(zf)
        except ArchiveLimitError as exc:
            raise DexError(str(exc)) from exc
        dex_entries = sorted(
            n
            for n in zf.namelist()
            if "/" in n
            and n.split("/")[1:2] == ["dex"]
            and n.rsplit("/", 1)[-1].startswith("classes")
            and n.endswith(".dex")
        )
        if not dex_entries:
            raise DexError(
                f"AAB contains no module dex/classes*.dex files: '{resolved}'"
            )

        for entry in dex_entries:
            try:
                raw = read_zip_entry_bounded(zf, entry, max_bytes=MAX_DEX_ENTRY_BYTES)
            except ArchiveLimitError as exc:
                raise DexError(str(exc)) from exc
            info = inspect_dex_bytes(raw, source_name=entry)
            dex_infos.append(info)
            all_classes.update(info.class_descriptors)
            all_strings.update(info.strings)
            descriptors_by_dex[entry] = list(info.class_descriptors)

    return ApkDexSummary(
        dex_files_count=len(dex_infos),
        dex_names=dex_entries,
        total_classes_count=sum(len(d.class_descriptors) for d in dex_infos),
        total_strings_count=sum(len(d.strings) for d in dex_infos),
        unique_class_descriptors=sorted(all_classes),
        unique_strings=sorted(all_strings),
        dex_files=dex_infos,
    )


def inspect_aab_dex_raw_strings(aab_path: Path) -> list[bytes]:
    """Return all raw MUTF-8 DEX string bytes across all AAB modules."""
    raw_all: list[bytes] = []
    with zipfile.ZipFile(aab_path.resolve(), "r") as zf:
        try:
            validate_zip_limits(zf)
        except ArchiveLimitError as exc:
            raise DexError(str(exc)) from exc
        dex_entries = sorted(
            n
            for n in zf.namelist()
            if "/" in n
            and n.split("/")[1:2] == ["dex"]
            and n.rsplit("/", 1)[-1].startswith("classes")
            and n.endswith(".dex")
        )
        for entry in dex_entries:
            try:
                data = read_zip_entry_bounded(zf, entry, max_bytes=MAX_DEX_ENTRY_BYTES)
            except ArchiveLimitError as exc:
                raise DexError(str(exc)) from exc
            header = parse_dex_header(data)
            raw_all.extend(extract_dex_raw_strings(data, header))
    return raw_all


def inspect_aab_dex_vault_evidence(
    aab_path: Path,
    *,
    target_vault_descriptors: set[str] | None = None,
) -> DexVaultEvidence:
    """Aggregate System B Vault evidence across all `*/dex/classes*.dex` in an `.aab`."""
    descriptors = set(target_vault_descriptors or ())
    vault_dex_files: list[str] = []
    total_method_ids = 0
    invoke_total = 0
    has_aes_gcm = False
    const_raw: set[bytes] = set()
    non_struct_raw: set[bytes] = set()
    total_code_items = 0

    with zipfile.ZipFile(aab_path.resolve(), "r") as zf:
        try:
            validate_zip_limits(zf)
        except ArchiveLimitError as exc:
            raise DexError(str(exc)) from exc
        dex_entries = sorted(
            n
            for n in zf.namelist()
            if "/" in n
            and n.split("/")[1:2] == ["dex"]
            and n.rsplit("/", 1)[-1].startswith("classes")
            and n.endswith(".dex")
        )
        for entry in dex_entries:
            try:
                data = read_zip_entry_bounded(zf, entry, max_bytes=MAX_DEX_ENTRY_BYTES)
            except ArchiveLimitError as exc:
                raise DexError(str(exc)) from exc
            (
                v_present,
                m_cnt,
                inv_cnt,
                c_raw,
                has_gcm,
                code_cnt,
                ns_raw,
            ) = inspect_dex_vault_evidence(
                data,
                source_name=entry,
                target_vault_descriptors=descriptors,
            )
            if v_present:
                vault_dex_files.append(entry)
            total_method_ids += m_cnt
            invoke_total += inv_cnt
            const_raw.update(c_raw)
            has_aes_gcm = has_aes_gcm or has_gcm
            total_code_items += code_cnt
            non_struct_raw.update(ns_raw)

    return DexVaultEvidence(
        dex_files_count=len(dex_entries),
        vault_dex_files=vault_dex_files,
        vault_method_ids_count=total_method_ids,
        vault_invoke_static_count=invoke_total,
        const_string_raw_bytes=sorted(const_raw),
        has_aes_gcm_cipher_ref=has_aes_gcm,
        scanned_code_items_count=total_code_items,
        non_structural_raw_bytes=sorted(non_struct_raw),
    )
