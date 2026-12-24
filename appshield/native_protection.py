"""
AppShield Native Symbol Visibility & Export Control (System C3).

Provides staged Gradle/CMake/ndk-build compiler and linker flag injection,
JNI symbol discovery and `--version-script` generation, private unstripped
native symbol retention (`--native-symbols-out`), and build ledger telemetry.
"""

from __future__ import annotations

import hashlib
import json
import re
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from appshield.config import (
    AppShieldError,
    NativeProtectionConfig,
    OverwriteError,
)
from appshield.elf import STB_GLOBAL, STB_WEAK, ElfParseError, inspect_elf_file
from appshield.native_discovery import NativeProjectDiscoveryReport

_JAVA_PACKAGE_RE = re.compile(
    r"^\s*package\s+([A-Za-z_][A-Za-z0-9_.]*)\s*;?", re.MULTILINE
)
_JAVA_CLASS_RE = re.compile(
    r"\b(?:class|interface|enum|object)\s+([A-Za-z_$][A-Za-z0-9_$]*)"
)
_JAVA_NATIVE_RE = re.compile(
    r"\bnative\s+(?:synchronized\s+)?(?:final\s+)?[\w<>\[\].?,\s]+\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\("
)
_KOTLIN_EXTERNAL_RE = re.compile(
    r"\bexternal\s+(?:suspend\s+)?fun\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\("
)

_CRT_IGNORED_SYMBOLS: frozenset[str] = frozenset(
    {
        "_init",
        "_fini",
        "__bss_start",
        "__bss_start__",
        "__bss_end__",
        "_edata",
        "_end",
        "__end__",
        "__dso_handle",
        "__TMC_END__",
        "_GLOBAL_OFFSET_TABLE_",
        "__FRAME_END__",
    }
)


class NativeProtectionError(AppShieldError):
    """Base error for System C3 native symbol protection and symbol artifact failures."""


@dataclass(frozen=True)
class SourceJniMethod:
    """Java/Kotlin `native` method discovered in source code."""

    class_name: str
    method_name: str
    jni_symbol: str


@dataclass(frozen=True)
class NativeProtectionPlan:
    """Staged System C3 build configuration, version script, and Gradle init-script."""

    staging_dir: Path
    work_dir: Path
    init_script_path: Path
    ledger_path: Path
    version_script_path: Path | None
    included_modules: tuple[str, ...]
    excluded_modules: tuple[str, ...]
    uncovered_modules: tuple[str, ...]
    abis_expected: tuple[str, ...]
    c_flags: tuple[str, ...]
    cxx_flags: tuple[str, ...]
    linker_flags: tuple[str, ...]
    expected_jni_symbols: tuple[str, ...]
    prebuilt_libraries_count: int


@dataclass(frozen=True)
class NativeProtectionLedger:
    """Post-build telemetry and retained private unstripped native symbol metadata."""

    protection_applied: bool
    included_modules: tuple[str, ...] = ()
    excluded_modules: tuple[str, ...] = ()
    uncovered_modules: tuple[str, ...] = ()
    abis_expected: tuple[str, ...] = ()
    c_flags: tuple[str, ...] = ()
    cxx_flags: tuple[str, ...] = ()
    linker_flags: tuple[str, ...] = ()
    expected_jni_symbols: tuple[str, ...] = ()
    allowed_exports: tuple[str, ...] = ()
    version_script_used: str | None = None
    unstripped_internal_symbols: dict[str, tuple[str, ...]] = field(
        default_factory=dict
    )
    retained_symbol_files: tuple[str, ...] = ()
    retained_manifest_path: str | None = None
    unstripped_hashes: dict[str, str] = field(default_factory=dict)
    prebuilt_libraries_count: int = 0


def jni_mangle_part(text: str) -> str:
    """Mangle a Java package/class/method segment according to the JNI spec."""
    out: list[str] = []
    for ch in text:
        if ch == "_":
            out.append("_1")
        elif ch == ";":
            out.append("_2")
        elif ch == "[":
            out.append("_3")
        elif ch in (".", "/"):
            out.append("_")
        elif ch.isascii() and (ch.isalnum() or ch == "$"):
            if ch == "$":
                out.append("_00024")
            else:
                out.append(ch)
        else:
            out.append(f"_0{ord(ch):04x}")
    return "".join(out)


def compute_jni_symbol_name(class_name: str, method_name: str) -> str:
    """Compute the canonical un-overloaded JNI `Java_<cls>_<method>` export name."""
    return f"Java_{jni_mangle_part(class_name)}_{jni_mangle_part(method_name)}"


def extract_source_native_methods(
    discovery: NativeProjectDiscoveryReport,
) -> tuple[SourceJniMethod, ...]:
    """Scan included native modules' Java/Kotlin sources for `native`/`external fun` declarations."""
    found: list[SourceJniMethod] = []
    seen: set[str] = set()
    included_set = set(discovery.included_modules)

    for mod in discovery.modules:
        if mod.module_path not in included_set:
            continue
        src_root = mod.module_dir / "src" / "main"
        if not src_root.is_dir():
            continue
        for src_file in sorted(src_root.rglob("*"), key=lambda p: str(p)):
            if not src_file.is_file() or src_file.suffix not in (".java", ".kt"):
                continue
            text = src_file.read_text(encoding="utf-8", errors="replace")
            pkg_m = _JAVA_PACKAGE_RE.search(text)
            pkg = pkg_m.group(1) if pkg_m else ""
            cls_m = _JAVA_CLASS_RE.search(text)
            cls_simple = cls_m.group(1) if cls_m else src_file.stem
            fqcn = f"{pkg}.{cls_simple}" if pkg else cls_simple

            pattern = (
                _JAVA_NATIVE_RE if src_file.suffix == ".java" else _KOTLIN_EXTERNAL_RE
            )
            for m in pattern.finditer(text):
                method_name = m.group(1)
                jni_sym = compute_jni_symbol_name(fqcn, method_name)
                if jni_sym not in seen:
                    seen.add(jni_sym)
                    found.append(
                        SourceJniMethod(
                            class_name=fqcn,
                            method_name=method_name,
                            jni_symbol=jni_sym,
                        )
                    )
    return tuple(found)


def _generate_version_script(
    cfg: NativeProtectionConfig,
    work_dir: Path,
    jni_methods: tuple[SourceJniMethod, ...],
    include_runtime_defense: bool = False,
) -> Path | None:
    """Generate or stage the GNU/LLD `--version-script` inside `work_dir`."""
    if not cfg.use_version_script:
        return None

    dest = (work_dir / "appshield_exports.map").resolve()
    if cfg.version_script_path is not None:
        src = cfg.version_script_path.resolve()
        if not src.is_file():
            raise NativeProtectionError(
                f"Configured native version script not found: '{src}'."
            )
        dest.write_text(src.read_text(encoding="utf-8"), encoding="utf-8")
        return dest

    globals_list: list[str] = []
    if cfg.preserve_jni_exports:
        # Use glob patterns so NDK `ld.lld -Wl,--no-undefined-version` allows
        # optional JNI_OnUnload or RegisterNatives-bound native methods.
        globals_list.extend(["JNI_OnLoad*", "JNI_OnUnload*"])
        if jni_methods:
            for jm in jni_methods:
                globals_list.append(f"{jm.jni_symbol}*")
        else:
            globals_list.append("Java_*")

    for sym in cfg.allowed_exports:
        if sym not in globals_list:
            globals_list.append(sym)
    if include_runtime_defense and "Java_com_appshield_runtime_*" not in globals_list:
        globals_list.append("Java_com_appshield_runtime_*")

    lines = ["{"]
    if globals_list:
        lines.append("  global:")
        for sym in globals_list:
            lines.append(f"    {sym};")
    lines.extend(["  local:", "    *;", "};", ""])
    dest.write_text("\n".join(lines), encoding="utf-8")
    return dest


def prepare_native_protection_plan(
    *,
    staging_dir: Path,
    cfg: NativeProtectionConfig,
    discovery: NativeProjectDiscoveryReport,
    jni_keep_rules_path: Path | None = None,
    runtime_defense_cpp_path: Path | None = None,
) -> NativeProtectionPlan:
    """
    Build the staged System C3 native compiler/linker flag plan, version script,
    and Gradle init-script targeting ONLY policy-included native modules.
    """
    work_dir = (staging_dir / ".appshield_native").resolve()
    work_dir.mkdir(parents=True, exist_ok=True)

    jni_methods = extract_source_native_methods(discovery)
    vscript_path = _generate_version_script(
        cfg,
        work_dir,
        jni_methods,
        include_runtime_defense=runtime_defense_cpp_path is not None,
    )

    c_flags: list[str] = []
    cxx_flags: list[str] = []
    if cfg.hide_symbols:
        c_flags.append("-fvisibility=hidden")
        cxx_flags.extend(["-fvisibility=hidden", "-fvisibility-inlines-hidden"])
    if cfg.prefix_map:
        prefix_flag = (
            f"-ffile-prefix-map={staging_dir.resolve().as_posix()}=/appshield_src"
        )
        c_flags.append(prefix_flag)
        cxx_flags.append(prefix_flag)

    linker_flags: list[str] = []
    if cfg.exclude_libs:
        linker_flags.append("-Wl,--exclude-libs,ALL")
    if cfg.enforce_16k_alignment:
        linker_flags.extend(
            ["-Wl,-z,max-page-size=16384", "-Wl,-z,common-page-size=16384"]
        )
    if vscript_path is not None:
        linker_flags.append(f"-Wl,--version-script={vscript_path.as_posix()}")

    ledger_path = (work_dir / "appshield_native_ledger.json").resolve()
    cmake_include_path = (work_dir / "appshield_native.cmake").resolve()
    init_script_path = (work_dir / "appshield_native_init.gradle").resolve()

    cmake_lines = [
        "# Auto-generated by AppShield System C3 (Native Symbol Visibility & Export Control)",
    ]
    if cfg.hide_symbols:
        cmake_lines.append(
            'add_compile_options("$<$<COMPILE_LANGUAGE:C>:-fvisibility=hidden>")'
        )
        cmake_lines.append(
            'add_compile_options("$<$<COMPILE_LANGUAGE:CXX>:-fvisibility=hidden;-fvisibility-inlines-hidden>")'
        )
    if cfg.prefix_map:
        src_map_arg = (
            f"-ffile-prefix-map={staging_dir.resolve().as_posix()}=/appshield_src"
        )
        cmake_lines.append(f'add_compile_options("{src_map_arg}")')
    if cfg.exclude_libs:
        cmake_lines.append('add_link_options("-Wl,--exclude-libs,ALL")')
    if cfg.enforce_16k_alignment:
        cmake_lines.append('add_link_options("-Wl,-z,max-page-size=16384")')
        cmake_lines.append('add_link_options("-Wl,-z,common-page-size=16384")')
    if vscript_path is not None:
        cmake_lines.append(
            f'configure_file("{vscript_path.as_posix()}" "${{CMAKE_BINARY_DIR}}/appshield_exports.map" COPYONLY)'
        )
        cmake_lines.append(
            'add_link_options("-Wl,--version-script=appshield_exports.map")'
        )
    if runtime_defense_cpp_path is not None:
        cmake_lines.append(
            f'add_library(appshield_rtd SHARED "{runtime_defense_cpp_path.resolve().as_posix()}")'
        )
        cmake_lines.append("target_link_libraries(appshield_rtd log)")
    cmake_include_path.write_text("\n".join(cmake_lines) + "\n", encoding="utf-8")

    included_json = json.dumps(list(discovery.included_modules))
    linker_flags_str = " ".join(linker_flags)
    jni_keep_json = json.dumps(
        jni_keep_rules_path.resolve().as_posix()
        if jni_keep_rules_path is not None
        else ""
    )

    init_groovy = f"""// Auto-generated by AppShield System C3/C4 (Native Symbol & JNI Protection)
def appShieldIncludedModules = {included_json} as Set
def appShieldCmakeInclude = {json.dumps(cmake_include_path.as_posix())}
def appShieldCFlags = {json.dumps(c_flags)}
def appShieldCxxFlags = {json.dumps(cxx_flags)}
def appShieldLinkerFlagsStr = {json.dumps(linker_flags_str)}
def appShieldJniKeepPath = {jni_keep_json}

def applyAppShieldNativeDsl = {{ androidExt ->
    if (appShieldJniKeepPath) {{
        try {{
            def relBt = androidExt?.buildTypes?.findByName("release")
            if (relBt != null) {{
                relBt.proguardFile(new File(appShieldJniKeepPath))
            }}
        }} catch (Exception ignored) {{}}
    }}
    def extNative = androidExt?.defaultConfig?.externalNativeBuild
    if (extNative == null) {{
        return
    }}
    try {{
        def cmakeOpt = extNative.cmake
        if (cmakeOpt != null && androidExt.externalNativeBuild?.cmake?.path != null) {{
            cmakeOpt.arguments("-DCMAKE_PROJECT_INCLUDE=" + appShieldCmakeInclude)
        }}
    }} catch (Exception ignored) {{}}
    try {{
        def nbOpt = extNative.ndkBuild
        if (nbOpt != null && androidExt.externalNativeBuild?.ndkBuild?.path != null) {{
            appShieldCFlags.each {{ f -> nbOpt.cFlags(f) }}
            appShieldCxxFlags.each {{ f -> nbOpt.cppFlags(f) }}
            if (appShieldLinkerFlagsStr) {{
                nbOpt.arguments("LOCAL_LDFLAGS+=" + appShieldLinkerFlagsStr)
            }}
        }}
    }} catch (Exception ignored) {{}}
}}

gradle.beforeProject {{ proj ->
    proj.plugins.withId("com.android.application") {{
        def androidComponents = proj.extensions.findByName("androidComponents")
        if (androidComponents != null) {{
            androidComponents.finalizeDsl {{ androidExt ->
                if (appShieldIncludedModules.contains(proj.path)) {{
                    applyAppShieldNativeDsl(androidExt)
                }}
            }}
        }}
    }}
    proj.plugins.withId("com.android.library") {{
        def androidComponents = proj.extensions.findByName("androidComponents")
        if (androidComponents != null) {{
            androidComponents.finalizeDsl {{ androidExt ->
                if (appShieldIncludedModules.contains(proj.path)) {{
                    applyAppShieldNativeDsl(androidExt)
                }}
            }}
        }}
    }}
}}
"""
    init_script_path.write_text(init_groovy, encoding="utf-8")

    abis_expected = tuple(cfg.abis) if cfg.abis else discovery.abis_discovered
    expected_jni = tuple(jm.jni_symbol for jm in jni_methods)

    initial_ledger = {
        "protection_applied": True,
        "included_modules": list(discovery.included_modules),
        "excluded_modules": list(discovery.excluded_modules),
        "uncovered_modules": list(discovery.uncovered_modules),
        "abis_expected": list(abis_expected),
        "c_flags": c_flags,
        "cxx_flags": cxx_flags,
        "linker_flags": linker_flags,
        "expected_jni_symbols": list(expected_jni),
        "allowed_exports": list(cfg.allowed_exports),
        "version_script_used": str(vscript_path) if vscript_path else None,
        "prebuilt_libraries_count": len(discovery.prebuilt_libraries),
    }
    ledger_path.write_text(json.dumps(initial_ledger, indent=2), encoding="utf-8")

    return NativeProtectionPlan(
        staging_dir=staging_dir,
        work_dir=work_dir,
        init_script_path=init_script_path,
        ledger_path=ledger_path,
        version_script_path=vscript_path,
        included_modules=discovery.included_modules,
        excluded_modules=discovery.excluded_modules,
        uncovered_modules=discovery.uncovered_modules,
        abis_expected=abis_expected,
        c_flags=tuple(c_flags),
        cxx_flags=tuple(cxx_flags),
        linker_flags=tuple(linker_flags),
        expected_jni_symbols=expected_jni,
        prebuilt_libraries_count=len(discovery.prebuilt_libraries),
    )


def _is_internal_symtab_candidate(sym_name: str) -> bool:
    """Filter out CRT, compiler runtime, local mapping, and JNI symbols."""
    if not sym_name or sym_name in _CRT_IGNORED_SYMBOLS:
        return False
    return not sym_name.startswith(
        ("$", ".L", "__cxa_", "__aeabi_", "__emutls_", "Java_", "JNI_")
    )


def validate_native_symbols_out_path(
    native_symbols_out: Path,
    *,
    output_dir: Path,
    staging_dir: Path | None = None,
    allow_overwrite: bool = False,
) -> Path:
    """
    Validate `--native-symbols-out` against path traversal, accidental leakage
    into distributable APK output directories, and overwrite safeguards.
    """
    resolved = native_symbols_out.resolve()
    out_resolved = output_dir.resolve()
    if resolved == out_resolved or resolved.is_relative_to(out_resolved):
        raise NativeProtectionError(
            f"Unsafe '--native-symbols-out' location '{resolved}': private native "
            f"symbols must never be written inside distributable output directory '{out_resolved}'."
        )
    if staging_dir is not None:
        st_resolved = staging_dir.resolve()
        if resolved == st_resolved or resolved.is_relative_to(st_resolved):
            raise NativeProtectionError(
                f"Unsafe '--native-symbols-out' location '{resolved}': cannot point inside ephemeral staging directory."
            )
    if (
        resolved.exists()
        and not allow_overwrite
        and (resolved.is_file() or any(resolved.iterdir()))
    ):
        raise OverwriteError(
            f"Destination native symbols path already exists: '{resolved}'. "
            "Use '--overwrite' to permit overwriting private native symbols."
        )
    return resolved


def collect_and_retain_native_symbols(
    *,
    plan: NativeProtectionPlan,
    cfg: NativeProtectionConfig,
    build_variant: str,
    output_dir: Path,
    native_symbols_out: Path | None = None,
    allow_overwrite: bool = False,
) -> NativeProtectionLedger:
    """
    Locate unstripped `.so` files from Gradle intermediates, extract internal
    `.symtab` symbols for C3 comparison, and optionally retain private unstripped
    symbol artifacts safely outside `output_dir`.
    """
    unstripped_files: list[tuple[str, Path]] = []
    seen_keys: set[tuple[str, str]] = set()
    variant_lower = build_variant.lower()

    for mod_path in plan.included_modules:
        mod_rel = mod_path.strip(":").replace(":", "/")
        mod_dir = plan.staging_dir / mod_rel if mod_rel else plan.staging_dir
        merged_base = (
            mod_dir / "build" / "intermediates" / "merged_native_libs" / variant_lower
        )
        candidate_lib_dirs: list[Path] = []
        legacy_lib = merged_base / "out" / "lib"
        if legacy_lib.is_dir():
            candidate_lib_dirs.append(legacy_lib)
        if merged_base.is_dir():
            # AGP 8.5+ nests task outputs under merge<Variant>NativeLibs/out/lib
            for sub in sorted(merged_base.iterdir(), key=lambda p: p.name):
                nested_lib = sub / "out" / "lib"
                if (
                    sub.is_dir()
                    and nested_lib.is_dir()
                    and nested_lib not in candidate_lib_dirs
                ):
                    candidate_lib_dirs.append(nested_lib)
        for merged_dir in candidate_lib_dirs:
            for abi_dir in sorted(merged_dir.iterdir(), key=lambda p: p.name):
                if not abi_dir.is_dir():
                    continue
                for so_file in sorted(abi_dir.glob("*.so"), key=lambda p: p.name):
                    key = (abi_dir.name, so_file.name)
                    if key not in seen_keys:
                        seen_keys.add(key)
                        unstripped_files.append((abi_dir.name, so_file))

    internal_symbols: dict[str, tuple[str, ...]] = {}
    unstripped_hashes: dict[str, str] = {}
    manifest_entries: list[dict[str, Any]] = []

    for abi, so_path in unstripped_files:
        key_str = f"{abi}/{so_path.name}"
        raw = so_path.read_bytes()
        unstripped_hashes[key_str] = hashlib.sha256(raw).hexdigest()
        try:
            elf_info = inspect_elf_file(so_path)
            syms = sorted(
                {
                    s.name
                    for s in elf_info.symtab_symbols
                    if s.shndx != 0
                    and s.bind in (STB_GLOBAL, STB_WEAK, 0)
                    and _is_internal_symtab_candidate(s.name)
                }
            )
            internal_symbols[key_str] = tuple(syms)
            manifest_entries.append(
                {
                    "abi": abi,
                    "library": so_path.name,
                    "unstripped_sha256": unstripped_hashes[key_str],
                    "has_symtab": elf_info.has_symtab,
                    "has_debug_sections": elf_info.has_debug_sections,
                    "symtab_count": len(elf_info.symtab_symbols),
                }
            )
        except ElfParseError:
            internal_symbols[key_str] = ()

    retained_files: list[str] = []
    manifest_dest: str | None = None
    if native_symbols_out is not None and unstripped_files:
        safe_dest = validate_native_symbols_out_path(
            native_symbols_out,
            output_dir=output_dir,
            staging_dir=plan.staging_dir,
            allow_overwrite=allow_overwrite,
        )
        safe_dest.mkdir(parents=True, exist_ok=True)
        for abi, so_path in unstripped_files:
            abi_out = safe_dest / abi
            abi_out.mkdir(parents=True, exist_ok=True)
            target_so = abi_out / so_path.name
            shutil.copy2(so_path, target_so)
            retained_files.append(str(target_so))
        manifest_path = safe_dest / "native_symbols_manifest.json"
        manifest_path.write_text(
            json.dumps(
                {
                    "included_modules": list(plan.included_modules),
                    "abis": sorted({abi for abi, _ in unstripped_files}),
                    "libraries": manifest_entries,
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        manifest_dest = str(manifest_path)

    ledger = NativeProtectionLedger(
        protection_applied=True,
        included_modules=plan.included_modules,
        excluded_modules=plan.excluded_modules,
        uncovered_modules=plan.uncovered_modules,
        abis_expected=plan.abis_expected,
        c_flags=plan.c_flags,
        cxx_flags=plan.cxx_flags,
        linker_flags=plan.linker_flags,
        expected_jni_symbols=plan.expected_jni_symbols,
        allowed_exports=tuple(cfg.allowed_exports),
        version_script_used=(
            str(plan.version_script_path) if plan.version_script_path else None
        ),
        unstripped_internal_symbols=internal_symbols,
        retained_symbol_files=tuple(retained_files),
        retained_manifest_path=manifest_dest,
        unstripped_hashes=unstripped_hashes,
        prebuilt_libraries_count=plan.prebuilt_libraries_count,
    )
    plan.ledger_path.write_text(
        json.dumps(
            {
                "protection_applied": ledger.protection_applied,
                "included_modules": list(ledger.included_modules),
                "excluded_modules": list(ledger.excluded_modules),
                "uncovered_modules": list(ledger.uncovered_modules),
                "abis_expected": list(ledger.abis_expected),
                "c_flags": list(ledger.c_flags),
                "cxx_flags": list(ledger.cxx_flags),
                "linker_flags": list(ledger.linker_flags),
                "expected_jni_symbols": list(ledger.expected_jni_symbols),
                "allowed_exports": list(ledger.allowed_exports),
                "version_script_used": ledger.version_script_used,
                "unstripped_internal_symbols": {
                    k: list(v) for k, v in ledger.unstripped_internal_symbols.items()
                },
                "retained_symbol_files": list(ledger.retained_symbol_files),
                "retained_manifest_path": ledger.retained_manifest_path,
                "unstripped_hashes": ledger.unstripped_hashes,
                "prebuilt_libraries_count": ledger.prebuilt_libraries_count,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    return ledger
