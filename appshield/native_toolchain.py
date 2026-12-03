"""
AppShield Native Toolchain Discovery (System C1).

Read-only offline inspection of Android SDK, side-by-side NDK installations,
NDK Clang/LLD, LLVM binutils (`llvm-readelf`, `llvm-objdump`, `llvm-nm`,
`llvm-strip`), SDK CMake, Ninja, and `ndk-build`. Never downloads tools or
mutates the host environment.
"""

from __future__ import annotations

import os
import platform
import re
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

RECOMMENDED_NDK_CANDIDATE_LABEL = "NDK r30 LTS (candidate)"
RECOMMENDED_NDK_CANDIDATE_REVISION = "30.0.16248370"

NativeToolStatus = Literal[
    "FOUND",
    "MISSING",
    "INVALID",
    "NOT_REQUIRED",
    "UNSUPPORTED",
]

_SEMVER_RE = re.compile(r"^\d+(?:\.\d+)+(?:[-+._A-Za-z0-9]*)?$")


@dataclass(frozen=True)
class NdkInstallation:
    """Metadata for a discovered side-by-side Android NDK directory."""

    revision_dir: str
    path: Path
    source_properties_revision: str | None
    status: Literal["FOUND", "INVALID"]
    host_prebuilt_dir: Path | None
    detail: str = ""


@dataclass(frozen=True)
class NativeToolStatusEntry:
    """Independent availability and validation record for one native tool."""

    tool_id: str
    name: str
    status: NativeToolStatus
    required: bool = False
    path: str | None = None
    version: str | None = None
    detail: str = ""


@dataclass(frozen=True)
class NativeToolchainReport:
    """Structured offline inventory of host Android native build/inspection tools."""

    sdk_root: Path | None
    sdk_status: NativeToolStatus
    ndk_installations: tuple[NdkInstallation, ...]
    active_ndk: NdkInstallation | None
    cmake_dirs: tuple[Path, ...]
    tools: tuple[NativeToolStatusEntry, ...]
    ndk_candidate_label: str = RECOMMENDED_NDK_CANDIDATE_LABEL
    ndk_candidate_revision: str = RECOMMENDED_NDK_CANDIDATE_REVISION
    native_compilation_requested: bool = False
    notes: tuple[str, ...] = field(default_factory=tuple)

    def tool_map(self) -> dict[str, NativeToolStatusEntry]:
        """Return tool entries indexed by `tool_id`."""
        return {t.tool_id: t for t in self.tools}


def _host_prebuilt_candidates(
    system_name: str | None = None,
    machine_name: str | None = None,
) -> tuple[str, ...]:
    """Return expected NDK LLVM prebuilt host tags for the active OS/architecture."""
    sys_low = (system_name or platform.system()).lower()
    mach_low = (machine_name or platform.machine()).lower()
    if sys_low.startswith("win"):
        return ("windows-x86_64", "windows")
    if sys_low == "darwin":
        if "arm" in mach_low or "aarch64" in mach_low:
            return ("darwin-arm64", "darwin-x86_64")
        return ("darwin-x86_64", "darwin-arm64")
    if sys_low == "linux":
        if "aarch64" in mach_low or "arm64" in mach_low:
            return ("linux-aarch64", "linux-x86_64")
        return ("linux-x86_64",)
    return ()


def _is_executable_file(path: Path, *, is_windows: bool | None = None) -> bool:
    """Verify an actual non-empty file exists and is executable on the current host."""
    if not path.is_file():
        return False
    try:
        if path.stat().st_size == 0:
            return False
    except OSError:
        return False
    win = os.name == "nt" if is_windows is None else is_windows
    if win:
        return path.suffix.lower() in {".exe", ".bat", ".cmd", ".com"}
    return os.access(path, os.X_OK)


def _find_candidate_executable(
    directory: Path,
    base_names: tuple[str, ...],
    *,
    is_windows: bool | None = None,
) -> tuple[Path | None, Path | None]:
    """
    Locate an executable inside `directory`.
    Returns `(valid_executable, invalid_non_executable_candidate)`.
    """
    win = os.name == "nt" if is_windows is None else is_windows
    invalid_candidate: Path | None = None
    for base in base_names:
        suffixes = (".exe", ".cmd", ".bat", "") if win else ("",)
        for suf in suffixes:
            cand = directory / f"{base}{suf}"
            if cand.is_file():
                if _is_executable_file(cand, is_windows=win):
                    return cand, None
                if invalid_candidate is None:
                    invalid_candidate = cand
    return None, invalid_candidate


def _parse_ndk_source_properties(prop_path: Path) -> tuple[str | None, str]:
    """Read and validate `Pkg.Revision` from NDK `source.properties`."""
    if not prop_path.is_file():
        return None, "Missing NDK 'source.properties' metadata file."
    try:
        text = prop_path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return None, f"Failed to read 'source.properties': {exc}"

    rev: str | None = None
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        if key.strip() == "Pkg.Revision":
            rev = val.strip()
            break

    if not rev:
        return None, "NDK 'source.properties' does not declare 'Pkg.Revision'."
    if not _SEMVER_RE.match(rev):
        return (
            None,
            f"NDK 'source.properties' contains invalid 'Pkg.Revision': '{rev}'.",
        )
    return rev, ""


def _parse_version_tuple(version_str: str) -> tuple[int, ...]:
    """Extract numeric version prefix for deterministic sorting."""
    nums = [int(part) for part in re.findall(r"\d+", version_str)]
    return tuple(nums) if nums else (0,)


def _inspect_side_by_side_ndks(
    sdk_root: Path,
    host_tags: tuple[str, ...],
) -> tuple[NdkInstallation, ...]:
    """Inspect all side-by-side NDK subdirectories under `<sdk_root>/ndk/<rev>`."""
    ndk_parent = sdk_root / "ndk"
    if not ndk_parent.is_dir():
        return ()

    installs: list[NdkInstallation] = []
    for child in sorted(ndk_parent.iterdir(), key=lambda p: p.name):
        if not child.is_dir() or child.name.startswith("."):
            continue
        rev, err = _parse_ndk_source_properties(child / "source.properties")
        prebuilt_root = child / "toolchains" / "llvm" / "prebuilt"
        host_dir: Path | None = None
        if prebuilt_root.is_dir():
            for tag in host_tags:
                cand = prebuilt_root / tag
                if cand.is_dir():
                    host_dir = cand
                    break

        if rev is None:
            installs.append(
                NdkInstallation(
                    revision_dir=child.name,
                    path=child,
                    source_properties_revision=None,
                    status="INVALID",
                    host_prebuilt_dir=host_dir,
                    detail=err,
                )
            )
            continue

        if host_tags and host_dir is None:
            installs.append(
                NdkInstallation(
                    revision_dir=child.name,
                    path=child,
                    source_properties_revision=rev,
                    status="INVALID",
                    host_prebuilt_dir=None,
                    detail=(
                        f"Missing LLVM host prebuilt directory under '{prebuilt_root}' "
                        f"for host tag(s): {', '.join(host_tags)}."
                    ),
                )
            )
            continue

        installs.append(
            NdkInstallation(
                revision_dir=child.name,
                path=child,
                source_properties_revision=rev,
                status="FOUND",
                host_prebuilt_dir=host_dir,
                detail=f"NDK {rev}",
            )
        )

    installs.sort(
        key=lambda item: (
            item.status == "FOUND",
            _parse_version_tuple(item.source_properties_revision or item.revision_dir),
            item.revision_dir,
        ),
        reverse=True,
    )
    return tuple(installs)


def _discover_sdk_cmake_dirs(sdk_root: Path | None) -> tuple[Path, ...]:
    """Discover side-by-side CMake installations under `<sdk_root>/cmake/<ver>`."""
    if sdk_root is None:
        return ()
    cmake_root = sdk_root / "cmake"
    if not cmake_root.is_dir():
        return ()
    dirs = [
        child
        for child in cmake_root.iterdir()
        if child.is_dir() and not child.name.startswith(".")
    ]
    dirs.sort(key=lambda p: _parse_version_tuple(p.name), reverse=True)
    return tuple(dirs)


def _resolve_sdk_root(
    sdk_dir: Path | None,
) -> tuple[Path | None, NativeToolStatus, str]:
    """Resolve and validate the Android SDK root from argument or environment."""
    if sdk_dir is not None:
        resolved = sdk_dir.expanduser()
        if resolved.is_dir():
            return resolved, "FOUND", f"Android SDK directory '{resolved}'"
        if resolved.exists():
            return None, "INVALID", f"Android SDK path is not a directory: '{resolved}'"
        return None, "MISSING", f"Android SDK directory does not exist: '{resolved}'"

    env_val = os.environ.get("ANDROID_HOME") or os.environ.get("ANDROID_SDK_ROOT")
    if not env_val:
        return (
            None,
            "MISSING",
            "ANDROID_HOME / ANDROID_SDK_ROOT not set.",
        )
    cand = Path(env_val).expanduser()
    if cand.is_dir():
        return cand, "FOUND", f"Android SDK directory '{cand}'"
    if cand.exists():
        return None, "INVALID", f"ANDROID_HOME points to non-directory: '{cand}'"
    return (
        None,
        "MISSING",
        f"ANDROID_HOME points to missing directory: '{cand}'",
    )


def discover_native_toolchain(
    *,
    sdk_dir: Path | None = None,
    native_compilation_requested: bool = False,
    requested_build_system: Literal["all", "cmake", "ndk_build"] = "all",
    system_name: str | None = None,
    machine_name: str | None = None,
    allow_path_fallback: bool = True,
) -> NativeToolchainReport:
    """
    Inspect host Android NDK, Clang, LLD, LLVM binutils, CMake, Ninja, and ndk-build
    without modifying host state or issuing network calls.
    """
    host_tags = _host_prebuilt_candidates(
        system_name=system_name, machine_name=machine_name
    )
    is_win = (
        (system_name or platform.system()).lower().startswith("win")
        if system_name is not None
        else os.name == "nt"
    )
    resolved_sdk, sdk_status, sdk_detail = _resolve_sdk_root(sdk_dir)

    tools: list[NativeToolStatusEntry] = [
        NativeToolStatusEntry(
            tool_id="android_sdk",
            name="Android SDK Root",
            status=sdk_status,
            required=native_compilation_requested,
            path=str(resolved_sdk) if resolved_sdk else None,
            detail=sdk_detail,
        )
    ]

    if not host_tags:
        unsupported_note = (
            f"Unsupported host platform '{system_name or platform.system()}' "
            f"('{machine_name or platform.machine()}') for NDK prebuilt toolchains."
        )
        for tid, tname in (
            ("ndk", "Android NDK (side-by-side)"),
            ("ndk_clang", "NDK Clang"),
            ("ndk_linker", "NDK Linker (ld.lld)"),
            ("llvm_readelf", "llvm-readelf"),
            ("llvm_objdump", "llvm-objdump"),
            ("llvm_nm", "llvm-nm"),
            ("llvm_strip", "llvm-strip"),
            ("cmake", "SDK CMake"),
            ("ninja", "Ninja"),
            ("ndk_build", "ndk-build"),
        ):
            tools.append(
                NativeToolStatusEntry(
                    tool_id=tid,
                    name=tname,
                    status="UNSUPPORTED",
                    required=native_compilation_requested,
                    detail=unsupported_note,
                )
            )
        return NativeToolchainReport(
            sdk_root=resolved_sdk,
            sdk_status=sdk_status,
            ndk_installations=(),
            active_ndk=None,
            cmake_dirs=(),
            tools=tuple(tools),
            native_compilation_requested=native_compilation_requested,
            notes=(unsupported_note,),
        )

    ndk_installs: tuple[NdkInstallation, ...] = ()
    active_ndk: NdkInstallation | None = None
    if resolved_sdk is not None:
        ndk_installs = _inspect_side_by_side_ndks(resolved_sdk, host_tags)
        active_ndk = next((n for n in ndk_installs if n.status == "FOUND"), None)

    if active_ndk is not None:
        tools.append(
            NativeToolStatusEntry(
                tool_id="ndk",
                name="Android NDK (side-by-side)",
                status="FOUND",
                required=native_compilation_requested,
                path=str(active_ndk.path),
                version=active_ndk.source_properties_revision,
                detail=(
                    f"Active NDK {active_ndk.source_properties_revision} "
                    f"({len(ndk_installs)} NDK directory/directories inspected)"
                ),
            )
        )
    elif ndk_installs:
        first_bad = ndk_installs[0]
        tools.append(
            NativeToolStatusEntry(
                tool_id="ndk",
                name="Android NDK (side-by-side)",
                status="INVALID",
                required=native_compilation_requested,
                path=str(first_bad.path),
                detail=first_bad.detail or "Invalid side-by-side NDK installation.",
            )
        )
    else:
        tools.append(
            NativeToolStatusEntry(
                tool_id="ndk",
                name="Android NDK (side-by-side)",
                status="MISSING",
                required=native_compilation_requested,
                detail=(
                    f"No NDK installed under '<SDK>/ndk/<revision>'. "
                    f"Current future LTS candidate: {RECOMMENDED_NDK_CANDIDATE_LABEL} "
                    f"({RECOMMENDED_NDK_CANDIDATE_REVISION}); C2 must verify AGP/Gradle compatibility first."
                ),
            )
        )

    llvm_bin_dir = (
        active_ndk.host_prebuilt_dir / "bin"
        if active_ndk is not None and active_ndk.host_prebuilt_dir is not None
        else None
    )

    ndk_bin_specs: tuple[tuple[str, str, tuple[str, ...]], ...] = (
        ("ndk_clang", "NDK Clang", ("clang", "clang++")),
        ("ndk_linker", "NDK Linker (ld.lld)", ("ld.lld", "lld")),
        ("llvm_readelf", "llvm-readelf", ("llvm-readelf",)),
        ("llvm_objdump", "llvm-objdump", ("llvm-objdump",)),
        ("llvm_nm", "llvm-nm", ("llvm-nm",)),
        ("llvm_strip", "llvm-strip", ("llvm-strip",)),
    )

    for tid, tname, exe_names in ndk_bin_specs:
        if llvm_bin_dir is None or not llvm_bin_dir.is_dir():
            tools.append(
                NativeToolStatusEntry(
                    tool_id=tid,
                    name=tname,
                    status="MISSING" if active_ndk is None else "INVALID",
                    required=native_compilation_requested,
                    detail=(
                        "Requires an installed Android NDK LLVM prebuilt toolchain."
                        if active_ndk is None
                        else f"Missing LLVM bin directory '{llvm_bin_dir}'."
                    ),
                )
            )
            continue

        exe_path, invalid_path = _find_candidate_executable(
            llvm_bin_dir, exe_names, is_windows=is_win
        )
        if exe_path is not None:
            tools.append(
                NativeToolStatusEntry(
                    tool_id=tid,
                    name=tname,
                    status="FOUND",
                    required=native_compilation_requested,
                    path=str(exe_path),
                    version=active_ndk.source_properties_revision
                    if active_ndk
                    else None,
                    detail=f"Executable verified at '{exe_path}'",
                )
            )
        elif invalid_path is not None:
            tools.append(
                NativeToolStatusEntry(
                    tool_id=tid,
                    name=tname,
                    status="INVALID",
                    required=native_compilation_requested,
                    path=str(invalid_path),
                    detail=f"Found non-executable file '{invalid_path}'.",
                )
            )
        else:
            tools.append(
                NativeToolStatusEntry(
                    tool_id=tid,
                    name=tname,
                    status="MISSING",
                    required=native_compilation_requested,
                    detail=f"Missing '{exe_names[0]}' in '{llvm_bin_dir}'.",
                )
            )

    # CMake & Ninja discovery (SDK side-by-side first, optional PATH fallback)
    cmake_dirs = _discover_sdk_cmake_dirs(resolved_sdk)
    cmake_required = native_compilation_requested and requested_build_system in (
        "all",
        "cmake",
    )
    cmake_exe: Path | None = None
    cmake_invalid: Path | None = None
    cmake_ver: str | None = None
    for cdir in cmake_dirs:
        cand, bad = _find_candidate_executable(
            cdir / "bin", ("cmake",), is_windows=is_win
        )
        if cand is not None:
            cmake_exe = cand
            cmake_ver = cdir.name
            break
        if bad is not None and cmake_invalid is None:
            cmake_invalid = bad

    if cmake_exe is None and allow_path_fallback:
        path_cmake = shutil.which("cmake")
        if path_cmake:
            cand_p = Path(path_cmake)
            if _is_executable_file(cand_p, is_windows=is_win):
                cmake_exe = cand_p
                cmake_ver = "PATH"

    if requested_build_system == "ndk_build" and cmake_exe is None:
        tools.append(
            NativeToolStatusEntry(
                tool_id="cmake",
                name="SDK CMake",
                status="NOT_REQUIRED",
                required=False,
                detail="Not required when build system is restricted to ndk-build.",
            )
        )
    elif cmake_exe is not None:
        tools.append(
            NativeToolStatusEntry(
                tool_id="cmake",
                name="SDK CMake",
                status="FOUND",
                required=cmake_required,
                path=str(cmake_exe),
                version=cmake_ver,
                detail=f"Executable verified at '{cmake_exe}'",
            )
        )
    elif cmake_invalid is not None:
        tools.append(
            NativeToolStatusEntry(
                tool_id="cmake",
                name="SDK CMake",
                status="INVALID",
                required=cmake_required,
                path=str(cmake_invalid),
                detail=f"Found non-executable CMake file '{cmake_invalid}'.",
            )
        )
    else:
        tools.append(
            NativeToolStatusEntry(
                tool_id="cmake",
                name="SDK CMake",
                status="MISSING",
                required=cmake_required,
                detail="Not found under '<SDK>/cmake/<version>/bin' or PATH.",
            )
        )

    ninja_exe: Path | None = None
    ninja_invalid: Path | None = None
    for cdir in cmake_dirs:
        cand, bad = _find_candidate_executable(
            cdir / "bin", ("ninja",), is_windows=is_win
        )
        if cand is not None:
            ninja_exe = cand
            break
        if bad is not None and ninja_invalid is None:
            ninja_invalid = bad
    if ninja_exe is None and allow_path_fallback:
        path_ninja = shutil.which("ninja")
        if path_ninja:
            cand_n = Path(path_ninja)
            if _is_executable_file(cand_n, is_windows=is_win):
                ninja_exe = cand_n

    if requested_build_system == "ndk_build" and ninja_exe is None:
        tools.append(
            NativeToolStatusEntry(
                tool_id="ninja",
                name="Ninja",
                status="NOT_REQUIRED",
                required=False,
                detail="Not required when build system is restricted to ndk-build.",
            )
        )
    elif ninja_exe is not None:
        tools.append(
            NativeToolStatusEntry(
                tool_id="ninja",
                name="Ninja",
                status="FOUND",
                required=cmake_required,
                path=str(ninja_exe),
                detail=f"Executable verified at '{ninja_exe}'",
            )
        )
    elif ninja_invalid is not None:
        tools.append(
            NativeToolStatusEntry(
                tool_id="ninja",
                name="Ninja",
                status="INVALID",
                required=cmake_required,
                path=str(ninja_invalid),
                detail=f"Found non-executable Ninja file '{ninja_invalid}'.",
            )
        )
    else:
        tools.append(
            NativeToolStatusEntry(
                tool_id="ninja",
                name="Ninja",
                status="MISSING",
                required=cmake_required,
                detail="Not found under '<SDK>/cmake/<version>/bin' or PATH.",
            )
        )

    # ndk-build discovery
    ndk_build_required = native_compilation_requested and requested_build_system in (
        "all",
        "ndk_build",
    )
    ndk_build_exe: Path | None = None
    ndk_build_bad: Path | None = None
    if active_ndk is not None:
        ndk_build_exe, ndk_build_bad = _find_candidate_executable(
            active_ndk.path,
            ("ndk-build",),
            is_windows=is_win,
        )
    if ndk_build_exe is None and allow_path_fallback:
        path_nb = shutil.which("ndk-build")
        if path_nb:
            cand_nb = Path(path_nb)
            if _is_executable_file(cand_nb, is_windows=is_win):
                ndk_build_exe = cand_nb

    if requested_build_system == "cmake" and ndk_build_exe is None:
        tools.append(
            NativeToolStatusEntry(
                tool_id="ndk_build",
                name="ndk-build",
                status="NOT_REQUIRED",
                required=False,
                detail="Not required when build system is restricted to CMake.",
            )
        )
    elif ndk_build_exe is not None:
        tools.append(
            NativeToolStatusEntry(
                tool_id="ndk_build",
                name="ndk-build",
                status="FOUND",
                required=ndk_build_required,
                path=str(ndk_build_exe),
                version=active_ndk.source_properties_revision if active_ndk else None,
                detail=f"Executable verified at '{ndk_build_exe}'",
            )
        )
    elif ndk_build_bad is not None:
        tools.append(
            NativeToolStatusEntry(
                tool_id="ndk_build",
                name="ndk-build",
                status="INVALID",
                required=ndk_build_required,
                path=str(ndk_build_bad),
                detail=f"Found non-executable ndk-build file '{ndk_build_bad}'.",
            )
        )
    else:
        tools.append(
            NativeToolStatusEntry(
                tool_id="ndk_build",
                name="ndk-build",
                status="MISSING",
                required=ndk_build_required,
                detail="Not found in active NDK directory or PATH.",
            )
        )

    notes = [
        (
            f"Native toolchain discovery is informational offline; current future NDK LTS "
            f"candidate is {RECOMMENDED_NDK_CANDIDATE_LABEL} ({RECOMMENDED_NDK_CANDIDATE_REVISION}), "
            "pending C2 AGP/Gradle compatibility verification."
        )
    ]
    if not native_compilation_requested:
        notes.append(
            "Native compilation is disabled/not requested; missing NDK/CMake/LLVM tools do not block existing Java/R8/System B workflows."
        )

    return NativeToolchainReport(
        sdk_root=resolved_sdk,
        sdk_status=sdk_status,
        ndk_installations=ndk_installs,
        active_ndk=active_ndk,
        cmake_dirs=cmake_dirs,
        tools=tuple(tools),
        native_compilation_requested=native_compilation_requested,
        notes=tuple(notes),
    )
