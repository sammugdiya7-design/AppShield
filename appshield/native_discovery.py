"""
AppShield Native Project & Library Discovery (System C1).

Reuses the multi-module Gradle ownership graph from `appshield.data_protection`
and performs conservative offline discovery of:
  - AGP `externalNativeBuild` (`CMakeLists.txt` / `Android.mk`)
  - `abiFilters` and `splits.abi` declarations
  - CMake targets, `add_subdirectory`, `target_sources`, `target_link_libraries`,
    `find_library`, and unresolved expressions (`${...}`, `file(GLOB ...)`, `if(...)`)
  - `ndk-build` (`Android.mk` / `Application.mk`) variables and unresolved expressions
  - Module `jniLibs/<abi>/*.so` and packaged APK/AAR `.so` artifacts (with ELF/ABI checks)

C1 performs discovery and read-only inspection only; it never transforms or compiles
native binaries and never claims native source protection.
"""

from __future__ import annotations

import re
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from appshield.config import (
    SUPPORTED_ANDROID_ABIS,
    DataProtectionConfig,
    NativeProtectionConfig,
)
from appshield.data_protection import (
    ModuleInfo,
    MultiModuleDiscoveryResult,
    _strip_comments,
    discover_android_modules,
)
from appshield.elf import (
    ElfInspectionResult,
    ElfParseError,
    check_packaged_abi_match,
    inspect_elf_bytes,
)

NATIVE_SOURCE_EXTENSIONS: frozenset[str] = frozenset(
    {".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".s", ".S", ".asm"}
)

_EXT_NATIVE_CMAKE_PATH_RE = re.compile(
    r"""cmake\s*\{[^}]*?\bpath\s*(?:=\s*(?:file\s*\()?|\s+file\s*\(\s*|\s+)["']([^"']+)["']""",
    re.DOTALL,
)
_EXT_NATIVE_NDKBUILD_PATH_RE = re.compile(
    r"""ndkBuild\s*\{[^}]*?\bpath\s*(?:=\s*(?:file\s*\()?|\s+file\s*\(\s*|\s+)["']([^"']+)["']""",
    re.DOTALL,
)
_ABI_FILTERS_BLOCK_RE = re.compile(
    r"""abiFilters(?:\s*\+=\s*(?:listOf|setOf)?\s*\(|\s+)(.*?)(?:\)|\n|$)""",
    re.DOTALL,
)
_SPLITS_ABI_INCLUDE_RE = re.compile(
    r"""splits\s*\{[^}]*?\babi\s*\{[^}]*?\binclude\s*\(?\s*([^\n})]+)""",
    re.DOTALL,
)
_QUOTED_STR_RE = re.compile(r"""["']([^"']+)["']""")

_CMAKE_CALL_RE = re.compile(
    r"""\b(add_library|add_subdirectory|target_sources|target_link_libraries|find_library|set)\s*\(([^)]*)\)""",
    re.DOTALL | re.IGNORECASE,
)
_CMAKE_SIMPLE_VAR_RE = re.compile(r"""^\$\{([A-Za-z0-9_.-]+)\}$""")
_CMAKE_ANY_SIMPLE_VAR_RE = re.compile(r"""\$\{([A-Za-z0-9_.-]+)\}""")
_CMAKE_VAR_OR_GENEX_RE = re.compile(r"""\$\{[^}]+\}|\$ENV\{[^}]+\}|\$<[^>]+>""")
_CMAKE_DYNAMIC_CONSTRUCT_RE = re.compile(
    r"""\b(file\s*\(\s*GLOB(?:_RECURSE)?|if\s*\(|elseif\s*\(|foreach\s*\(|aux_source_directory\s*\()""",
    re.IGNORECASE,
)

_MAKE_VAR_RE = re.compile(
    r"""^\s*(LOCAL_MODULE|LOCAL_SRC_FILES|APP_ABI|LOCAL_CFLAGS|LOCAL_CPPFLAGS|LOCAL_LDFLAGS|LOCAL_LDLIBS)\s*[:+?]?=\s*(.*)$"""
)
_MAKE_UNRESOLVED_RE = re.compile(r"""\$\([^)]+\)|\$\{[^}]+\}""")
_MAKE_CONDITIONAL_RE = re.compile(r"""^\s*(?:ifeq|ifneq|ifdef|ifndef)\b""")


@dataclass(frozen=True)
class CMakeDiscoveryResult:
    """Conservative static summary of a CMakeLists.txt hierarchy."""

    cmake_file: Path
    shared_targets: tuple[str, ...] = ()
    subdirectories: tuple[Path, ...] = ()
    source_files: tuple[Path, ...] = ()
    linked_libraries: tuple[str, ...] = ()
    found_libraries: tuple[str, ...] = ()
    unresolved_expressions: tuple[str, ...] = ()

    @property
    def has_unresolved(self) -> bool:
        """Whether any variable, GLOB, or conditional construct could not be statically resolved."""
        return bool(self.unresolved_expressions)


@dataclass(frozen=True)
class NdkBuildDiscoveryResult:
    """Conservative static summary of an Android.mk / Application.mk setup."""

    android_mk: Path
    application_mk: Path | None = None
    local_modules: tuple[str, ...] = ()
    local_src_files: tuple[Path, ...] = ()
    app_abis: tuple[str, ...] = ()
    local_cflags: tuple[str, ...] = ()
    local_ldflags: tuple[str, ...] = ()
    unresolved_expressions: tuple[str, ...] = ()

    @property
    def has_unresolved(self) -> bool:
        """Whether any Make variable or conditional could not be statically resolved."""
        return bool(self.unresolved_expressions)


@dataclass(frozen=True)
class PrebuiltNativeLibrary:
    """Discovered prebuilt `.so` library (from module `jniLibs` or packaged APK/AAR)."""

    name: str
    abi: str
    origin: Literal["module_jnilibs", "packaged_artifact"]
    module_path: str | None
    location: str
    elf_info: ElfInspectionResult | None = None
    abi_matches: bool | None = None
    abi_match_detail: str = ""
    parse_error: str | None = None
    third_party_or_prebuilt: bool = True
    source_level_protected: bool = False


@dataclass(frozen=True)
class NativeModuleDiscovery:
    """Native build/source/prebuilt discovery summary for a single Gradle module."""

    module_path: str
    module_dir: Path
    module_type: str
    policy_selected: bool
    excluded_by_policy: bool
    linked_to_app: bool
    build_systems: tuple[str, ...] = ()
    abi_filters: tuple[str, ...] = ()
    split_abis: tuple[str, ...] = ()
    cmake: tuple[CMakeDiscoveryResult, ...] = ()
    ndk_build: tuple[NdkBuildDiscoveryResult, ...] = ()
    native_sources: tuple[Path, ...] = ()
    prebuilt_libraries: tuple[PrebuiltNativeLibrary, ...] = ()
    unresolved_configuration: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()

    @property
    def has_native_code(self) -> bool:
        """Whether this module declares CMake/ndk-build, native sources, or prebuilt `.so`s."""
        return bool(
            self.build_systems
            or self.cmake
            or self.ndk_build
            or self.native_sources
            or self.prebuilt_libraries
        )


@dataclass(frozen=True)
class NativeProjectDiscoveryReport:
    """Project-wide System C1 native discovery and ownership coverage report."""

    root_dir: Path
    gradle_discovery: MultiModuleDiscoveryResult
    modules: tuple[NativeModuleDiscovery, ...]
    included_modules: tuple[str, ...]
    excluded_modules: tuple[str, ...]
    uncovered_modules: tuple[str, ...]
    native_sources: tuple[Path, ...]
    prebuilt_libraries: tuple[PrebuiltNativeLibrary, ...]
    packaged_libraries: tuple[PrebuiltNativeLibrary, ...]
    abis_discovered: tuple[str, ...]
    coverage_status: Literal["complete", "partial", "none"]
    discovery_warnings: tuple[str, ...] = ()
    unresolved_configuration: tuple[str, ...] = ()
    status_note: str = (
        "System C1 native discovery & static inspection only; native symbols and "
        "binaries have NOT been transformed or protected."
    )

    def to_summary_dict(self) -> dict[str, object]:
        """Serialize safe summary telemetry for diagnostics and verification reports."""
        return {
            "root_dir": str(self.root_dir),
            "included_modules": list(self.included_modules),
            "excluded_modules": list(self.excluded_modules),
            "uncovered_modules": list(self.uncovered_modules),
            "native_sources_count": len(self.native_sources),
            "prebuilt_libraries_count": len(self.prebuilt_libraries),
            "packaged_libraries_count": len(self.packaged_libraries),
            "abis_discovered": list(self.abis_discovered),
            "coverage_status": self.coverage_status,
            "discovery_warnings": list(self.discovery_warnings),
            "unresolved_configuration": list(self.unresolved_configuration),
            "status_note": self.status_note,
        }


def _strip_hash_comments(text: str) -> str:
    """Strip `#` line comments for CMake/Makefile files."""
    lines: list[str] = []
    for line in text.splitlines():
        if "#" in line:
            line = line.split("#", 1)[0]
        lines.append(line)
    return "\n".join(lines)


def _split_cmake_tokens(arg_text: str) -> list[str]:
    """Tokenize simple whitespace/quoted CMake argument lists conservatively."""
    tokens: list[str] = []
    for match in re.finditer(r'"([^"]*)"|([^\s]+)', arg_text):
        tok = match.group(1) if match.group(1) is not None else match.group(2)
        if tok:
            tokens.append(tok.strip())
    return tokens


def _join_makefile_continuations(text: str) -> list[str]:
    """Join backslash-continued Makefile lines while stripping `#` comments."""
    joined: list[str] = []
    buf = ""
    for raw in text.splitlines():
        no_comment = raw.split("#", 1)[0]
        stripped_right = no_comment.rstrip()
        if stripped_right.endswith("\\"):
            buf += stripped_right[:-1] + " "
        else:
            buf += no_comment
            if buf.strip():
                joined.append(buf.strip())
            buf = ""
    if buf.strip():
        joined.append(buf.strip())
    return joined


def _expand_cmake_token(
    tok: str,
    cmake_vars: dict[str, list[str]],
) -> list[str] | None:
    """
    Deterministically expand a simple `${var}` token using prior `set(...)` or
    `find_library(...)` bindings. Returns `None` if any variable, `$ENV{...}`,
    or generator expression cannot be resolved safely.
    """
    if not _CMAKE_VAR_OR_GENEX_RE.search(tok):
        return [tok]
    exact = _CMAKE_SIMPLE_VAR_RE.match(tok)
    if exact:
        bound = cmake_vars.get(exact.group(1))
        return list(bound) if bound else None
    if "$ENV{" in tok or "$<" in tok:
        return None
    parts: list[str] = []
    pos = 0
    for m in _CMAKE_ANY_SIMPLE_VAR_RE.finditer(tok):
        parts.append(tok[pos : m.start()])
        bound = cmake_vars.get(m.group(1))
        if not bound or len(bound) != 1:
            return None
        parts.append(bound[0])
        pos = m.end()
    parts.append(tok[pos:])
    expanded = "".join(parts)
    if _CMAKE_VAR_OR_GENEX_RE.search(expanded):
        return None
    return [expanded]


def parse_cmake_project(
    cmake_file: Path,
    *,
    project_root: Path | None = None,
    _visited: set[Path] | None = None,
) -> CMakeDiscoveryResult:
    """
    Conservatively parse a `CMakeLists.txt` (and bounded `add_subdirectory`
    targets) without executing CMake or silently hiding unresolved variables.
    """
    resolved = cmake_file.resolve()
    visited = _visited if _visited is not None else set()
    if resolved in visited:
        return CMakeDiscoveryResult(cmake_file=resolved)
    visited.add(resolved)

    if not resolved.is_file():
        return CMakeDiscoveryResult(
            cmake_file=resolved,
            unresolved_expressions=(f"Missing CMakeLists.txt at '{resolved}'.",),
        )

    raw_text = resolved.read_text(encoding="utf-8", errors="replace")
    clean_text = _strip_hash_comments(raw_text)
    base_dir = resolved.parent
    boundary_root = (project_root or base_dir).resolve()

    shared_targets: list[str] = []
    subdirs: list[Path] = []
    sources: list[Path] = []
    linked_libs: list[str] = []
    found_libs: list[str] = []
    unresolved: list[str] = []
    cmake_vars: dict[str, list[str]] = {}

    for dyn_match in _CMAKE_DYNAMIC_CONSTRUCT_RE.finditer(clean_text):
        snippet = dyn_match.group(1).strip()
        unresolved.append(
            f"{resolved.name}: dynamic CMake construct '{snippet}' requires CMake evaluation."
        )

    for call_match in _CMAKE_CALL_RE.finditer(clean_text):
        cmd = call_match.group(1).lower()
        tokens = _split_cmake_tokens(call_match.group(2))
        if not tokens:
            continue

        if cmd == "add_library":
            target_name = tokens[0]
            if _CMAKE_VAR_OR_GENEX_RE.search(target_name):
                unresolved.append(
                    f"{resolved.name}: unresolved add_library target '{target_name}'."
                )
            elif len(tokens) >= 2 and tokens[1].upper() == "SHARED":
                if target_name not in shared_targets:
                    shared_targets.append(target_name)
            elif len(tokens) >= 2 and tokens[1].upper() not in (
                "STATIC",
                "OBJECT",
                "INTERFACE",
                "MODULE",
                "IMPORTED",
                "ALIAS",
            ):
                # Default library type in CMake when unspecified can still matter if BUILD_SHARED_LIBS
                unresolved.append(
                    f"{resolved.name}: add_library('{target_name}') omits explicit SHARED/STATIC keyword."
                )

            for tok in tokens[1:]:
                if tok.upper() in (
                    "SHARED",
                    "STATIC",
                    "OBJECT",
                    "MODULE",
                    "EXCLUDE_FROM_ALL",
                ):
                    continue
                expanded = _expand_cmake_token(tok, cmake_vars)
                if expanded is None:
                    unresolved.append(
                        f"{resolved.name}: unresolved add_library source/arg '{tok}'."
                    )
                    continue
                for exp_tok in expanded:
                    if Path(exp_tok).suffix in NATIVE_SOURCE_EXTENSIONS:
                        cand = (base_dir / exp_tok).resolve()
                        if cand not in sources:
                            sources.append(cand)

        elif cmd == "target_sources":
            for tok in tokens[1:]:
                if tok.upper() in ("PRIVATE", "PUBLIC", "INTERFACE"):
                    continue
                expanded = _expand_cmake_token(tok, cmake_vars)
                if expanded is None:
                    unresolved.append(
                        f"{resolved.name}: unresolved target_sources entry '{tok}'."
                    )
                    continue
                for exp_tok in expanded:
                    if Path(exp_tok).suffix in NATIVE_SOURCE_EXTENSIONS:
                        cand = (base_dir / exp_tok).resolve()
                        if cand not in sources:
                            sources.append(cand)

        elif cmd == "target_link_libraries":
            for tok in tokens[1:]:
                if tok.upper() in ("PRIVATE", "PUBLIC", "INTERFACE"):
                    continue
                expanded = _expand_cmake_token(tok, cmake_vars)
                if expanded is None:
                    unresolved.append(
                        f"{resolved.name}: unresolved target_link_libraries entry '{tok}'."
                    )
                    continue
                for exp_tok in expanded:
                    if exp_tok not in linked_libs:
                        linked_libs.append(exp_tok)

        elif cmd == "find_library":
            lib_arg = tokens[1] if len(tokens) >= 2 else tokens[0]
            if _CMAKE_VAR_OR_GENEX_RE.search(lib_arg):
                unresolved.append(
                    f"{resolved.name}: unresolved find_library argument '{lib_arg}'."
                )
            else:
                if lib_arg not in found_libs:
                    found_libs.append(lib_arg)
                if (
                    len(tokens) >= 2
                    and not _CMAKE_VAR_OR_GENEX_RE.search(tokens[0])
                    and tokens[1].upper()
                    not in ("NAMES", "PATHS", "HINTS", "REQUIRED", "NO_DEFAULT_PATH")
                ):
                    cmake_vars[tokens[0]] = [lib_arg]

        elif cmd == "set":
            var_name = tokens[0]
            val_tokens = tokens[1:]
            if (
                not _CMAKE_VAR_OR_GENEX_RE.search(var_name)
                and not var_name.startswith("ENV{")
                and "CACHE" not in [v.upper() for v in val_tokens]
                and "PARENT_SCOPE" not in [v.upper() for v in val_tokens]
                and val_tokens
            ):
                resolved_vals: list[str] = []
                all_ok = True
                for vt in val_tokens:
                    exp = _expand_cmake_token(vt, cmake_vars)
                    if exp is None:
                        all_ok = False
                        break
                    resolved_vals.extend(exp)
                if all_ok and resolved_vals:
                    cmake_vars[var_name] = resolved_vals

        elif cmd == "add_subdirectory":
            sub_tok = tokens[0]
            if _CMAKE_VAR_OR_GENEX_RE.search(sub_tok):
                unresolved.append(
                    f"{resolved.name}: unresolved add_subdirectory path '{sub_tok}'."
                )
                continue
            sub_dir = (base_dir / sub_tok).resolve()
            if not sub_dir.is_relative_to(boundary_root):
                unresolved.append(
                    f"{resolved.name}: add_subdirectory '{sub_tok}' escapes project root."
                )
                continue
            if sub_dir not in subdirs:
                subdirs.append(sub_dir)
            sub_cmake = sub_dir / "CMakeLists.txt"
            if sub_cmake.is_file():
                sub_res = parse_cmake_project(
                    sub_cmake, project_root=boundary_root, _visited=visited
                )
                for item in sub_res.shared_targets:
                    if item not in shared_targets:
                        shared_targets.append(item)
                for item_p in sub_res.subdirectories:
                    if item_p not in subdirs:
                        subdirs.append(item_p)
                for src_p in sub_res.source_files:
                    if src_p not in sources:
                        sources.append(src_p)
                for link_l in sub_res.linked_libraries:
                    if link_l not in linked_libs:
                        linked_libs.append(link_l)
                for f_lib in sub_res.found_libraries:
                    if f_lib not in found_libs:
                        found_libs.append(f_lib)
                unresolved.extend(sub_res.unresolved_expressions)
            else:
                unresolved.append(
                    f"{resolved.name}: missing child CMakeLists.txt in '{sub_tok}'."
                )

    return CMakeDiscoveryResult(
        cmake_file=resolved,
        shared_targets=tuple(shared_targets),
        subdirectories=tuple(subdirs),
        source_files=tuple(sources),
        linked_libraries=tuple(linked_libs),
        found_libraries=tuple(found_libs),
        unresolved_expressions=tuple(dict.fromkeys(unresolved)),
    )


def parse_ndk_build_project(
    android_mk: Path,
    application_mk: Path | None = None,
) -> NdkBuildDiscoveryResult:
    """Conservatively parse `Android.mk` and optional `Application.mk`."""
    resolved_mk = android_mk.resolve()
    if not resolved_mk.is_file():
        return NdkBuildDiscoveryResult(
            android_mk=resolved_mk,
            unresolved_expressions=(f"Missing Android.mk at '{resolved_mk}'.",),
        )

    app_mk = (
        application_mk.resolve()
        if application_mk
        else (resolved_mk.parent / "Application.mk")
    )
    has_app_mk = app_mk.is_file()

    local_modules: list[str] = []
    local_srcs: list[Path] = []
    app_abis: list[str] = []
    cflags: list[str] = []
    ldflags: list[str] = []
    unresolved: list[str] = []

    files_to_read: list[Path] = [resolved_mk]
    if has_app_mk:
        files_to_read.append(app_mk)

    for mk_path in files_to_read:
        raw = mk_path.read_text(encoding="utf-8", errors="replace")
        for line in _join_makefile_continuations(raw):
            if _MAKE_CONDITIONAL_RE.match(line):
                unresolved.append(
                    f"{mk_path.name}: conditional directive '{line.split()[0]}' requires Make evaluation."
                )
                continue
            m = _MAKE_VAR_RE.match(line)
            if not m:
                continue
            var_name = m.group(1)
            val = m.group(2).strip()
            tokens = val.split()
            for tok in tokens:
                if _MAKE_UNRESOLVED_RE.search(tok):
                    unresolved.append(
                        f"{mk_path.name}: unresolved {var_name} expression '{tok}'."
                    )
                    continue
                if var_name == "LOCAL_MODULE":
                    if tok not in local_modules:
                        local_modules.append(tok)
                elif var_name == "LOCAL_SRC_FILES":
                    src_path = (resolved_mk.parent / tok).resolve()
                    if src_path not in local_srcs:
                        local_srcs.append(src_path)
                elif var_name == "APP_ABI":
                    if tok == "all":
                        for abi in SUPPORTED_ANDROID_ABIS:
                            if abi not in app_abis:
                                app_abis.append(abi)
                    elif tok not in app_abis:
                        app_abis.append(tok)
                elif var_name in ("LOCAL_CFLAGS", "LOCAL_CPPFLAGS"):
                    if tok not in cflags:
                        cflags.append(tok)
                elif (
                    var_name in ("LOCAL_LDFLAGS", "LOCAL_LDLIBS") and tok not in ldflags
                ):
                    ldflags.append(tok)

    return NdkBuildDiscoveryResult(
        android_mk=resolved_mk,
        application_mk=app_mk if has_app_mk else None,
        local_modules=tuple(local_modules),
        local_src_files=tuple(local_srcs),
        app_abis=tuple(app_abis),
        local_cflags=tuple(cflags),
        local_ldflags=tuple(ldflags),
        unresolved_expressions=tuple(dict.fromkeys(unresolved)),
    )


def _extract_gradle_native_metadata(
    module: ModuleInfo,
) -> tuple[list[Path], list[Path], list[str], list[str], list[str]]:
    """Extract CMake paths, ndkBuild paths, abiFilters, split ABIs, and warnings from a build script."""
    if module.build_file is None or not module.build_file.is_file():
        return [], [], [], [], []
    text = _strip_comments(
        module.build_file.read_text(encoding="utf-8", errors="replace")
    )
    cmake_paths: list[Path] = []
    ndkbuild_paths: list[Path] = []
    abi_filters: list[str] = []
    split_abis: list[str] = []
    warnings: list[str] = []

    for m in _EXT_NATIVE_CMAKE_PATH_RE.finditer(text):
        cand = (module.module_dir / m.group(1)).resolve()
        if cand not in cmake_paths:
            cmake_paths.append(cand)
    for m in _EXT_NATIVE_NDKBUILD_PATH_RE.finditer(text):
        cand = (module.module_dir / m.group(1)).resolve()
        if cand not in ndkbuild_paths:
            ndkbuild_paths.append(cand)

    for m in _ABI_FILTERS_BLOCK_RE.finditer(text):
        for q in _QUOTED_STR_RE.findall(m.group(1)):
            if q not in abi_filters:
                abi_filters.append(q)

    for m in _SPLITS_ABI_INCLUDE_RE.finditer(text):
        for q in _QUOTED_STR_RE.findall(m.group(1)):
            if q not in split_abis:
                split_abis.append(q)

    if "externalNativeBuild" in text and not cmake_paths and not ndkbuild_paths:
        warnings.append(
            f"Module '{module.module_path}' declares externalNativeBuild without a statically matched CMake/ndkBuild path."
        )

    return cmake_paths, ndkbuild_paths, abi_filters, split_abis, warnings


def _discover_module_jnilibs(
    module: ModuleInfo,
    *,
    abi_allowlist: set[str] | None = None,
) -> list[PrebuiltNativeLibrary]:
    """Discover prebuilt `.so` libraries under `src/*/jniLibs/<abi>/*.so`."""
    results: list[PrebuiltNativeLibrary] = []
    src_dir = module.module_dir / "src"
    if not src_dir.is_dir():
        return results

    for source_set in sorted(src_dir.iterdir(), key=lambda p: p.name):
        jnilibs_dir = source_set / "jniLibs"
        if not jnilibs_dir.is_dir():
            continue
        for abi_dir in sorted(jnilibs_dir.iterdir(), key=lambda p: p.name):
            if not abi_dir.is_dir():
                continue
            abi = abi_dir.name
            if abi_allowlist and abi not in abi_allowlist:
                continue
            for so_file in sorted(abi_dir.glob("*.so"), key=lambda p: p.name):
                if not so_file.is_file():
                    continue
                raw = so_file.read_bytes()
                try:
                    elf_info = inspect_elf_bytes(raw, source_name=str(so_file))
                    abi_ok, abi_detail = check_packaged_abi_match(elf_info, abi)
                    results.append(
                        PrebuiltNativeLibrary(
                            name=so_file.name,
                            abi=abi,
                            origin="module_jnilibs",
                            module_path=module.module_path,
                            location=str(so_file),
                            elf_info=elf_info,
                            abi_matches=abi_ok,
                            abi_match_detail=abi_detail,
                        )
                    )
                except ElfParseError as exc:
                    results.append(
                        PrebuiltNativeLibrary(
                            name=so_file.name,
                            abi=abi,
                            origin="module_jnilibs",
                            module_path=module.module_path,
                            location=str(so_file),
                            parse_error=str(exc),
                        )
                    )
    return results


def inspect_packaged_native_libraries(
    artifact_path: Path,
    *,
    abi_allowlist: set[str] | None = None,
) -> list[PrebuiltNativeLibrary]:
    """
    Inspect packaged `.so` entries inside an APK (`lib/<abi>/*.so`) or AAR
    (`jni/<abi>/*.so`) archive using the defensive ELF parser without execution.
    """
    resolved = artifact_path.resolve()
    if not resolved.is_file():
        raise FileNotFoundError(
            f"Artifact not found for native inspection: '{resolved}'."
        )

    libs: list[PrebuiltNativeLibrary] = []
    with zipfile.ZipFile(resolved, "r") as zf:
        for entry_name in sorted(zf.namelist()):
            if not entry_name.endswith(".so"):
                continue
            parts = entry_name.split("/")
            if len(parts) == 3 and parts[0] in ("lib", "jni"):
                abi = parts[1]
                lib_name = parts[2]
            elif len(parts) == 4 and parts[1] == "lib":
                # Android App Bundle (.aab): <module>/lib/<abi>/<lib>.so
                abi = parts[2]
                lib_name = parts[3]
            else:
                continue
            if abi_allowlist and abi not in abi_allowlist:
                continue
            raw = zf.read(entry_name)
            try:
                elf_info = inspect_elf_bytes(
                    raw, source_name=f"{resolved.name}!/{entry_name}"
                )
                abi_ok, abi_detail = check_packaged_abi_match(elf_info, abi)
                libs.append(
                    PrebuiltNativeLibrary(
                        name=lib_name,
                        abi=abi,
                        origin="packaged_artifact",
                        module_path=None,
                        location=f"{resolved}!/{entry_name}",
                        elf_info=elf_info,
                        abi_matches=abi_ok,
                        abi_match_detail=abi_detail,
                    )
                )
            except ElfParseError as exc:
                libs.append(
                    PrebuiltNativeLibrary(
                        name=lib_name,
                        abi=abi,
                        origin="packaged_artifact",
                        module_path=None,
                        location=f"{resolved}!/{entry_name}",
                        parse_error=str(exc),
                    )
                )
    return libs


def _is_native_module_selected(
    module_path: str,
    native_cfg: NativeProtectionConfig,
) -> bool:
    """Apply explicit module inclusion/exclusion rules (`exclude_modules` always wins)."""
    if module_path in native_cfg.exclude_modules:
        return False
    if native_cfg.include_modules:
        return module_path in native_cfg.include_modules
    return True


def discover_native_project(
    project_dir: Path,
    *,
    native_config: NativeProtectionConfig | None = None,
    packaged_artifacts: list[Path] | None = None,
) -> NativeProjectDiscoveryReport:
    """
    Perform conservative offline System C1 native discovery across an Android
    Gradle project, reusing `discover_android_modules` for graph & ownership.
    """
    resolved_root = project_dir.resolve()
    cfg = native_config or NativeProtectionConfig()
    abi_allowlist = set(cfg.abis) if cfg.abis else None

    # Reuse existing System B Gradle module graph without triggering System B policy skips
    dp_proxy = DataProtectionConfig(
        enabled=True,
        include_modules=list(cfg.include_modules),
        exclude_modules=list(cfg.exclude_modules),
    )
    gradle_discovery = discover_android_modules(resolved_root, config=dp_proxy)

    module_results: list[NativeModuleDiscovery] = []
    included_modules: list[str] = []
    excluded_modules: list[str] = []
    uncovered_modules: list[str] = []
    all_sources: list[Path] = []
    all_prebuilt: list[PrebuiltNativeLibrary] = []
    all_abis: set[str] = set()
    warnings: list[str] = []
    unresolved_all: list[str] = []

    for mod in gradle_discovery.modules:
        excluded = mod.module_path in cfg.exclude_modules
        selected = _is_native_module_selected(mod.module_path, cfg)

        cmake_paths, ndkbuild_paths, abi_filters, split_abis, grad_warns = (
            _extract_gradle_native_metadata(mod)
        )
        build_systems: list[str] = []
        cmake_results: list[CMakeDiscoveryResult] = []
        ndk_results: list[NdkBuildDiscoveryResult] = []
        mod_sources: list[Path] = []
        mod_unresolved: list[str] = []
        mod_warnings: list[str] = list(grad_warns)

        if cmake_paths:
            build_systems.append("cmake")
            for cm_path in cmake_paths:
                cm_res = parse_cmake_project(cm_path, project_root=resolved_root)
                cmake_results.append(cm_res)
                for src in cm_res.source_files:
                    if src not in mod_sources:
                        mod_sources.append(src)
                mod_unresolved.extend(cm_res.unresolved_expressions)

        if ndkbuild_paths:
            build_systems.append("ndk-build")
            for mk_path in ndkbuild_paths:
                mk_res = parse_ndk_build_project(mk_path)
                ndk_results.append(mk_res)
                for src in mk_res.local_src_files:
                    if src not in mod_sources:
                        mod_sources.append(src)
                for abi in mk_res.app_abis:
                    if abi_allowlist is None or abi in abi_allowlist:
                        all_abis.add(abi)
                mod_unresolved.extend(mk_res.unresolved_expressions)

        jnilibs = (
            _discover_module_jnilibs(mod, abi_allowlist=abi_allowlist)
            if cfg.include_prebuilt_libs
            else []
        )
        if jnilibs:
            build_systems.append("prebuilt_jnilibs")
            for p_lib in jnilibs:
                all_abis.add(p_lib.abi)
                if p_lib.parse_error:
                    mod_warnings.append(
                        f"Failed to parse prebuilt ELF '{p_lib.name}' ({p_lib.abi}): {p_lib.parse_error}"
                    )
                elif p_lib.abi_matches is False:
                    mod_warnings.append(p_lib.abi_match_detail)

        for a in abi_filters + split_abis:
            if abi_allowlist is None or a in abi_allowlist:
                all_abis.add(a)

        # Fallback scan for native sources under src/main/cpp|jni if unreferenced
        for cand_sub in ("cpp", "jni"):
            cand_dir = mod.module_dir / "src" / "main" / cand_sub
            if cand_dir.is_dir():
                for f in sorted(cand_dir.rglob("*"), key=lambda p: str(p)):
                    if f.is_file() and f.suffix in NATIVE_SOURCE_EXTENSIONS:
                        rf = f.resolve()
                        if rf not in mod_sources:
                            mod_sources.append(rf)

        mod_res = NativeModuleDiscovery(
            module_path=mod.module_path,
            module_dir=mod.module_dir,
            module_type=mod.module_type,
            policy_selected=selected,
            excluded_by_policy=excluded,
            linked_to_app=mod.linked_to_app,
            build_systems=tuple(build_systems),
            abi_filters=tuple(abi_filters),
            split_abis=tuple(split_abis),
            cmake=tuple(cmake_results),
            ndk_build=tuple(ndk_results),
            native_sources=tuple(mod_sources),
            prebuilt_libraries=tuple(jnilibs),
            unresolved_configuration=tuple(dict.fromkeys(mod_unresolved)),
            warnings=tuple(mod_warnings),
        )
        module_results.append(mod_res)

        if not mod_res.has_native_code:
            continue

        if excluded or not selected:
            excluded_modules.append(mod.module_path)
            uncovered_modules.append(mod.module_path)
            warnings.append(
                f"Native module '{mod.module_path}' excluded by policy; reported as uncovered."
            )
        elif not mod.linked_to_app and mod.module_type != "android_app":
            uncovered_modules.append(mod.module_path)
            warnings.append(
                f"Native module '{mod.module_path}' is not linked to application module; reported as uncovered."
            )
        else:
            included_modules.append(mod.module_path)

        for src in mod_sources:
            if src not in all_sources:
                all_sources.append(src)
        all_prebuilt.extend(jnilibs)
        warnings.extend(mod_warnings)
        unresolved_all.extend(mod_unresolved)

    packaged_libs: list[PrebuiltNativeLibrary] = []
    for art in packaged_artifacts or []:
        if cfg.include_prebuilt_libs:
            found_pkg = inspect_packaged_native_libraries(
                art, abi_allowlist=abi_allowlist
            )
            packaged_libs.extend(found_pkg)
            for p_lib in found_pkg:
                all_abis.add(p_lib.abi)
                if p_lib.parse_error:
                    warnings.append(
                        f"Packaged ELF parse error in '{p_lib.location}': {p_lib.parse_error}"
                    )
                elif p_lib.abi_matches is False:
                    warnings.append(p_lib.abi_match_detail)

    native_modules = [m for m in module_results if m.has_native_code]
    if not native_modules and not packaged_libs:
        coverage: Literal["complete", "partial", "none"] = "none"
    elif not included_modules:
        coverage = "none"
    elif (
        uncovered_modules
        or unresolved_all
        or any(m.prebuilt_libraries for m in native_modules)
        or packaged_libs
    ):
        coverage = "partial"
    else:
        coverage = "complete"

    return NativeProjectDiscoveryReport(
        root_dir=resolved_root,
        gradle_discovery=gradle_discovery,
        modules=tuple(module_results),
        included_modules=tuple(included_modules),
        excluded_modules=tuple(excluded_modules),
        uncovered_modules=tuple(uncovered_modules),
        native_sources=tuple(all_sources),
        prebuilt_libraries=tuple(all_prebuilt),
        packaged_libraries=tuple(packaged_libs),
        abis_discovered=tuple(sorted(all_abis)),
        coverage_status=coverage,
        discovery_warnings=tuple(dict.fromkeys(warnings)),
        unresolved_configuration=tuple(dict.fromkeys(unresolved_all)),
    )
