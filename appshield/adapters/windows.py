"""
AppShield FR-031 — Windows .NET Application Pipeline Adapter.

Implements project/solution discovery, prerequisite checks, isolated staging,
source immutability verification, overwrite safeguards, release build
orchestration (`dotnet build -c Release`), dependency/runtimeconfig/resource
preservation, PE32/PE32+ metadata inspection, optional Authenticode signing
and verification, and structured verification reporting.

Honest capability boundary:
- Orchestrates .NET release builds with deterministic/Release MSBuild settings,
  PE/CLR inspection, and Authenticode signature verification.
- Does NOT claim IL obfuscation (Obfuscar) or native PE symbol stripping.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from appshield.adapters.base import (
    PlatformAdapter,
    PrerequisiteCheck,
    ProjectInspection,
    ProtectionResult,
)
from appshield.config import AppShieldConfig, OverwriteError
from appshield.gradle import build_safe_env
from appshield.pe_inspector import (
    find_signtool,
    inspect_pe_file,
    verify_authenticode_signature,
)
from appshield.sandbox import SandboxManager


@dataclass(frozen=True)
class WindowsProjectInfo:
    """Discovered .NET/MSBuild project metadata."""

    project_dir: Path
    sln_files: tuple[Path, ...]
    csproj_files: tuple[Path, ...]
    target_frameworks: tuple[str, ...]
    output_types: tuple[str, ...]
    assembly_names: tuple[str, ...]


def discover_windows_project(project_dir: Path) -> WindowsProjectInfo:
    resolved = project_dir.resolve()
    sln_files = tuple(sorted(resolved.glob("*.sln")))
    csproj_files = tuple(
        sorted(
            p
            for p in resolved.rglob("*.csproj")
            if "bin" not in p.parts and "obj" not in p.parts
        )
    )
    tfms: list[str] = []
    out_types: list[str] = []
    asm_names: list[str] = []
    for csproj in csproj_files:
        txt = csproj.read_text(encoding="utf-8", errors="replace")
        for m in re.findall(r"<TargetFrameworks?>([^<]+)</TargetFrameworks?>", txt):
            tfms.extend(x.strip() for x in m.split(";") if x.strip())
        for m in re.findall(r"<OutputType>([^<]+)</OutputType>", txt):
            out_types.append(m.strip())
        asm = re.findall(r"<AssemblyName>([^<]+)</AssemblyName>", txt)
        if asm:
            asm_names.append(asm[0].strip())
        else:
            asm_names.append(csproj.stem)

    return WindowsProjectInfo(
        project_dir=resolved,
        sln_files=sln_files,
        csproj_files=csproj_files,
        target_frameworks=tuple(dict.fromkeys(tfms)),
        output_types=tuple(dict.fromkeys(out_types)),
        assembly_names=tuple(dict.fromkeys(asm_names)),
    )


class WindowsPipelineAdapter(PlatformAdapter):
    """FR-031 Windows .NET / MSBuild build, PE inspection, and signing adapter."""

    @property
    def platform_name(self) -> str:
        return "windows"

    def validate_project(self, project_path: Path) -> ProjectInspection:
        resolved = project_path.resolve()
        errors: list[str] = []
        warnings: list[str] = []
        if not resolved.exists() or not resolved.is_dir():
            return ProjectInspection(
                is_supported=False,
                platform="windows",
                project_type="unknown",
                module_name=None,
                build_file=None,
                rules_file=None,
                minify_enabled=False,
                shrink_resources=False,
                agp_version=None,
                compile_sdk=None,
                target_sdk=None,
                errors=[
                    f"Windows project path must be an existing directory: '{resolved}'"
                ],
            )

        info = discover_windows_project(resolved)
        if not info.csproj_files:
            errors.append(
                f"No .csproj file found under '{resolved}'. Arbitrary precompiled binaries are unsupported."
            )
        if not info.target_frameworks:
            warnings.append(
                "No <TargetFramework> declared in discovered .csproj file(s)."
            )

        build_file = (
            info.sln_files[0]
            if info.sln_files
            else (info.csproj_files[0] if info.csproj_files else None)
        )
        return ProjectInspection(
            is_supported=len(errors) == 0,
            platform="windows",
            project_type="dotnet_solution" if info.sln_files else "dotnet_msbuild",
            module_name=info.assembly_names[0] if info.assembly_names else None,
            build_file=build_file,
            rules_file=None,
            minify_enabled=True,
            shrink_resources=False,
            agp_version=None,
            compile_sdk=None,
            target_sdk=None,
            errors=errors,
            warnings=warnings,
        )

    def check_prerequisites(
        self, project_path: Path | None = None
    ) -> list[PrerequisiteCheck]:
        checks: list[PrerequisiteCheck] = []
        dotnet_bin = shutil.which("dotnet")
        dotnet_ver: str | None = None
        if dotnet_bin:
            proc = subprocess.run(
                [dotnet_bin, "--version"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            if proc.returncode == 0:
                dotnet_ver = proc.stdout.strip()
        checks.append(
            PrerequisiteCheck(
                tool_name=".NET SDK (dotnet)",
                is_available=dotnet_bin is not None,
                detected_version=dotnet_ver,
                target_version="8.0+",
                required=True,
                remediation_hint="Install .NET SDK 8.0+ and ensure 'dotnet' is on PATH.",
                path=dotnet_bin,
            )
        )

        msbuild_bin = shutil.which("msbuild")
        checks.append(
            PrerequisiteCheck(
                tool_name="MSBuild",
                is_available=msbuild_bin is not None,
                detected_version="Installed" if msbuild_bin else None,
                target_version="17.0+ (optional when dotnet SDK is present)",
                required=False,
                remediation_hint="Install Visual Studio Build Tools if standalone MSBuild is required.",
                path=msbuild_bin,
            )
        )

        signtool = find_signtool()
        checks.append(
            PrerequisiteCheck(
                tool_name="Windows SDK signtool.exe",
                is_available=signtool is not None,
                detected_version="Installed" if signtool else None,
                target_version="Windows 10/11 SDK",
                required=False,
                remediation_hint="Install Windows 10/11 SDK for Authenticode signing/verification.",
                path=str(signtool) if signtool else None,
            )
        )
        return checks

    def stage_rules(
        self,
        staging_dir: Path,
        custom_rules: str | None = None,
        custom_rules_file: Path | None = None,
    ) -> Path:
        props_path = staging_dir / "Directory.Build.props"
        if props_path.exists():
            return props_path
        props_path.write_text(
            """<Project>
  <PropertyGroup Condition="'$(Configuration)' == 'Release'">
    <Optimize>true</Optimize>
    <Deterministic>true</Deterministic>
    <DebugType>portable</DebugType>
  </PropertyGroup>
</Project>
""",
            encoding="utf-8",
        )
        return props_path

    def stage_and_protect(
        self,
        config: AppShieldConfig,
        runner: Any = None,
        allow_production_signing: bool = False,
    ) -> ProtectionResult:
        logs: list[str] = []
        inspection = self.validate_project(config.input.project_dir)
        if not inspection.is_supported:
            return ProtectionResult(
                success=False,
                protected_artifact_path=None,
                logs=["Windows project validation failed."],
                error_message="; ".join(inspection.errors),
            )

        variant = (config.android.build_variant or "release").strip()
        if variant.lower() == "debug":
            return ProtectionResult(
                success=False,
                protected_artifact_path=None,
                logs=[
                    "Rejected Debug build configuration for Windows release protection."
                ],
                error_message="Debug configuration is not permitted; use Release.",
            )
        build_cfg = "Release" if variant.lower() == "release" else variant

        output_dir = config.output.dir.resolve()
        export_root = output_dir / "windows_release"
        report_path = output_dir / "windows_verification_report.json"
        if not config.output.overwrite_existing and (
            export_root.exists() or report_path.exists()
        ):
            raise OverwriteError(
                f"Destination Windows output already exists under '{output_dir}'. "
                "Use '--overwrite' or set 'output.overwrite_existing: true'."
            )

        if (
            config.android.signing.enabled
            and config.android.signing.is_production
            and not allow_production_signing
        ):
            return ProtectionResult(
                success=False,
                protected_artifact_path=None,
                logs=[
                    "Production Authenticode signing blocked without --allow-production-signing."
                ],
                error_message="Production signing requires explicit authorization.",
            )

        dotnet_bin = shutil.which("dotnet")
        if dotnet_bin is None:
            return ProtectionResult(
                success=False,
                protected_artifact_path=None,
                logs=[".NET SDK (dotnet) not found on PATH."],
                error_message="Missing required .NET SDK ('dotnet') for Windows build.",
            )

        output_dir.mkdir(parents=True, exist_ok=True)

        with SandboxManager(
            source_dir=config.input.project_dir,
            verify_source_immutability=config.input.verify_source_immutability,
            exclude_patterns=config.input.exclude_patterns,
        ) as sandbox:
            staging_dir = sandbox.staging_dir
            self.stage_rules(staging_dir)
            logs.append(f"Staged Windows project in isolated sandbox: '{staging_dir}'.")

            info = discover_windows_project(staging_dir)
            target_file = (
                str(info.sln_files[0]) if info.sln_files else str(info.csproj_files[0])
            )
            cmd = [dotnet_bin, "build", target_file, "-c", build_cfg]
            proc = subprocess.run(
                cmd,
                cwd=str(staging_dir),
                env=build_safe_env(),
                capture_output=True,
                text=True,
                timeout=300,
                check=False,
            )
            if proc.returncode != 0:
                return ProtectionResult(
                    success=False,
                    protected_artifact_path=None,
                    logs=logs + [proc.stdout[-1500:], proc.stderr[-1500:]],
                    error_message=f"dotnet build failed with exit code {proc.returncode}.",
                )
            logs.append(f"Release build succeeded (dotnet build -c {build_cfg}).")

            pe_files = sorted(
                p
                for p in staging_dir.rglob("*")
                if p.is_file()
                and p.suffix.lower() in (".exe", ".dll")
                and "bin" in p.parts
                and build_cfg in p.parts
            )
            if not pe_files:
                return ProtectionResult(
                    success=False,
                    protected_artifact_path=None,
                    logs=logs,
                    error_message=f"No {build_cfg} PE (.exe/.dll) artifacts found after dotnet build.",
                )

            primary_pe = next(
                (p for p in pe_files if p.suffix.lower() == ".exe"), pe_files[0]
            )
            if export_root.exists():
                shutil.rmtree(export_root)
            export_root.mkdir(parents=True, exist_ok=True)

            # Preserve all runtime files (assemblies, runtimeconfig.json, deps.json, content json)
            for item in primary_pe.parent.iterdir():
                if item.is_file() and item.suffix.lower() in (
                    ".exe",
                    ".dll",
                    ".json",
                    ".pdb",
                ):
                    shutil.copy2(item, export_root / item.name)

            primary_dest = export_root / primary_pe.name

            # Optional development/test Authenticode signing via signtool.exe
            signing_mode = "unsigned"
            if config.android.signing.enabled and config.android.signing.keystore_path:
                signtool = find_signtool()
                pfx_path = config.android.signing.keystore_path.resolve()
                pw_env = config.android.signing.keystore_password_env
                pfx_pw = os.environ.get(pw_env, "") if pw_env else ""
                if signtool is None or not pfx_path.is_file() or not pfx_pw:
                    return ProtectionResult(
                        success=False,
                        protected_artifact_path=None,
                        logs=logs,
                        error_message="Authenticode signing enabled, but signtool.exe, PFX file, or password env var is missing.",
                    )
                s_proc = subprocess.run(
                    [
                        str(signtool),
                        "sign",
                        "/fd",
                        "SHA256",
                        "/f",
                        str(pfx_path),
                        "/p",
                        pfx_pw,
                        str(primary_dest),
                    ],
                    capture_output=True,
                    text=True,
                    timeout=30,
                    check=False,
                )
                if s_proc.returncode != 0:
                    return ProtectionResult(
                        success=False,
                        protected_artifact_path=None,
                        logs=logs + [s_proc.stderr[-500:]],
                        error_message=f"signtool sign failed with exit code {s_proc.returncode}.",
                    )
                signing_mode = (
                    "production_signed"
                    if config.android.signing.is_production
                    else "development_self_signed"
                )
                logs.append(
                    f"Authenticode signed '{primary_dest.name}' ({signing_mode})."
                )

            exported_artifacts: list[dict[str, Any]] = []
            for dest_pe in sorted(export_root.iterdir()):
                if dest_pe.is_file() and dest_pe.suffix.lower() in (".exe", ".dll"):
                    pe_meta = inspect_pe_file(dest_pe)
                    auth_sig = verify_authenticode_signature(dest_pe)
                    exported_artifacts.append(
                        {
                            "pe_metadata": pe_meta.to_dict(),
                            "authenticode": auth_sig,
                        }
                    )

            if config.input.verify_source_immutability:
                sandbox.verify_source_integrity()
                logs.append("Verified original Windows source tree immutability.")

            report_payload = {
                "platform": "windows",
                "project_name": config.project_name,
                "build_configuration": build_cfg,
                "signing_mode": signing_mode,
                "transformations_applied": [
                    "MSBuild Release optimization (Optimize=true)",
                    "Deterministic PE metadata (Deterministic=true)",
                    "Portable debug symbol generation (DebugType=portable)",
                    f"Authenticode signing ({signing_mode})",
                ],
                "unimplemented_original_requirements": [
                    "Bundled IL obfuscation (Obfuscar)",
                    "Native PE symbol stripping",
                ],
                "artifacts_count": len(exported_artifacts),
                "artifacts": exported_artifacts,
                "source_immutability_verified": config.input.verify_source_immutability,
            }
            report_path.write_text(
                json.dumps(report_payload, indent=2), encoding="utf-8"
            )

            return ProtectionResult(
                success=True,
                protected_artifact_path=primary_dest,
                logs=logs,
                audit_report_path=report_path,
                metadata=report_payload,
                protection_tier="WINDOWS_RELEASE_VERIFIED",
            )
