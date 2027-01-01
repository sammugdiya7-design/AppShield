"""
AppShield FR-031 — Windows .NET Application Pipeline Adapter.

Implements project discovery, prerequisite checks, isolated staging, source
immutability verification, release build orchestration (`dotnet build -c Release`),
PE32/PE32+ metadata inspection, Authenticode verification, and structured
verification reporting.

Honest capability boundary:
- Orchestrates .NET release builds with deterministic/Release MSBuild settings,
  PE/CLR inspection, and Authenticode signature verification.
- Does NOT claim IL obfuscation unless an external IL obfuscator is explicitly
  configured and executed.
"""

from __future__ import annotations

import json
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
from appshield.config import AppShieldConfig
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

        build_file = info.csproj_files[0] if info.csproj_files else None
        return ProjectInspection(
            is_supported=len(errors) == 0,
            platform="windows",
            project_type="dotnet_msbuild",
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

        dotnet_bin = shutil.which("dotnet")
        if dotnet_bin is None:
            return ProtectionResult(
                success=False,
                protected_artifact_path=None,
                logs=[".NET SDK (dotnet) not found on PATH."],
                error_message="Missing required .NET SDK ('dotnet') for Windows build.",
            )

        output_dir = config.output.dir.resolve()
        output_dir.mkdir(parents=True, exist_ok=True)

        with SandboxManager(
            source_dir=config.input.project_dir,
            verify_source_immutability=config.input.verify_source_immutability,
            exclude_patterns=config.input.exclude_patterns,
        ) as sandbox:
            staging_dir = sandbox.staging_dir
            self.stage_rules(staging_dir)
            logs.append(f"Staged Windows project in isolated sandbox: '{staging_dir}'.")

            cmd = [dotnet_bin, "build", "-c", "Release"]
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
            logs.append("Release build succeeded (dotnet build -c Release).")

            # Discover compiled PE artifacts (.exe / .dll) under bin/Release
            pe_files = sorted(
                p
                for p in staging_dir.rglob("*")
                if p.is_file()
                and p.suffix.lower() in (".exe", ".dll")
                and "bin" in p.parts
                and "Release" in p.parts
            )
            if not pe_files:
                return ProtectionResult(
                    success=False,
                    protected_artifact_path=None,
                    logs=logs,
                    error_message="No Release PE (.exe/.dll) artifacts found after dotnet build.",
                )

            primary_pe = next(
                (p for p in pe_files if p.suffix.lower() == ".exe"), pe_files[0]
            )
            exported_artifacts: list[dict[str, Any]] = []
            export_root = output_dir / "windows_release"
            export_root.mkdir(parents=True, exist_ok=True)
            primary_dest: Path | None = None

            for src_pe in pe_files:
                dest_pe = export_root / src_pe.name
                shutil.copy2(src_pe, dest_pe)
                if src_pe == primary_pe:
                    primary_dest = dest_pe
                    for sidecar in src_pe.parent.glob("*.json"):
                        if sidecar.name.endswith((".runtimeconfig.json", ".deps.json")):
                            shutil.copy2(sidecar, export_root / sidecar.name)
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
                "capability_boundary": (
                    "Windows adapter validates .NET/MSBuild release builds, PE32/PE32+ metadata, "
                    "SHA-256 identity, and Authenticode signatures. IL obfuscation is not bundled."
                ),
                "artifacts_count": len(exported_artifacts),
                "artifacts": exported_artifacts,
                "source_immutability_verified": config.input.verify_source_immutability,
            }
            report_path = output_dir / "windows_verification_report.json"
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
