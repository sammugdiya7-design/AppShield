"""
AppShield FR-030 — iOS Xcode / Swift Application Pipeline Adapter.

Implements Xcode project/workspace discovery, Swift/Objective-C recognition,
scheme and configuration validation, isolated staging, source immutability
verification, release build orchestration (`xcodebuild`), Mach-O inspection,
dSYM handling, and simulator/signing diagnostics.

Honest capability boundary:
- Simulator builds and `xcrun simctl` execution validate compilation and
  runtime behavior on iOS Simulator. They do NOT replace physical-device
  validation or Apple Distribution provisioning/signing.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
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
from appshield.macho_inspector import (
    inspect_codesign_and_entitlements,
    inspect_macho_file,
)
from appshield.sandbox import SandboxManager


@dataclass(frozen=True)
class IosProjectInfo:
    """Discovered Xcode / Swift project metadata."""

    project_dir: Path
    workspaces: tuple[Path, ...]
    xcodeproj_dirs: tuple[Path, ...]
    swift_packages: tuple[Path, ...]
    swift_files_count: int
    objc_files_count: int
    schemes: tuple[str, ...]


def discover_ios_project(project_dir: Path) -> IosProjectInfo:
    resolved = project_dir.resolve()
    workspaces = tuple(sorted(p for p in resolved.glob("*.xcworkspace") if p.is_dir()))
    xcodeprojs = tuple(sorted(p for p in resolved.glob("*.xcodeproj") if p.is_dir()))
    swift_pkgs = tuple(sorted(resolved.glob("Package.swift")))
    swift_count = sum(1 for _ in resolved.rglob("*.swift"))
    objc_count = sum(1 for _ in resolved.rglob("*.m")) + sum(
        1 for _ in resolved.rglob("*.mm")
    )
    schemes: list[str] = []
    for proj in xcodeprojs:
        for s in sorted(proj.glob("xcshareddata/xcschemes/*.xcscheme")):
            schemes.append(s.stem)
        if not schemes:
            schemes.append(proj.stem)

    return IosProjectInfo(
        project_dir=resolved,
        workspaces=workspaces,
        xcodeproj_dirs=xcodeprojs,
        swift_packages=swift_pkgs,
        swift_files_count=swift_count,
        objc_files_count=objc_count,
        schemes=tuple(dict.fromkeys(schemes)),
    )


class IosPipelineAdapter(PlatformAdapter):
    """FR-030 iOS Xcode / Swift build, Mach-O inspection, and verification adapter."""

    @property
    def platform_name(self) -> str:
        return "ios"

    def validate_project(self, project_path: Path) -> ProjectInspection:
        resolved = project_path.resolve()
        errors: list[str] = []
        warnings: list[str] = []
        if not resolved.exists() or not resolved.is_dir():
            return ProjectInspection(
                is_supported=False,
                platform="ios",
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
                    f"iOS project path must be an existing directory: '{resolved}'"
                ],
            )

        info = discover_ios_project(resolved)
        if not info.xcodeproj_dirs and not info.workspaces and not info.swift_packages:
            errors.append(
                f"No .xcodeproj, .xcworkspace, or Package.swift found under '{resolved}'."
            )
        if info.swift_files_count == 0 and info.objc_files_count == 0:
            warnings.append(
                "No Swift (.swift) or Objective-C (.m/.mm) source files found."
            )

        build_file = (
            info.workspaces[0]
            if info.workspaces
            else (
                info.xcodeproj_dirs[0]
                if info.xcodeproj_dirs
                else (info.swift_packages[0] if info.swift_packages else None)
            )
        )
        proj_type = (
            "xcode_workspace"
            if info.workspaces
            else ("xcode_project" if info.xcodeproj_dirs else "swift_package")
        )
        return ProjectInspection(
            is_supported=len(errors) == 0,
            platform="ios",
            project_type=proj_type,
            module_name=info.schemes[0] if info.schemes else None,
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
        is_mac = sys.platform == "darwin"
        checks: list[PrerequisiteCheck] = []
        for tool, target, req, hint in (
            (
                "xcodebuild",
                "Xcode 15+",
                is_mac,
                "Install Xcode and run xcode-select --install on macOS.",
            ),
            (
                "xcrun",
                "Xcode CLI",
                is_mac,
                "Install Xcode Command Line Tools on macOS.",
            ),
            (
                "swift",
                "Swift 5.9+",
                is_mac,
                "Install Xcode / Swift toolchain on macOS.",
            ),
            (
                "codesign",
                "Apple codesign",
                is_mac,
                "macOS codesign tool for bundle signature inspection.",
            ),
            (
                "dsymutil",
                "Apple dsymutil",
                is_mac,
                "macOS dsymutil for dSYM verification.",
            ),
        ):
            found = shutil.which(tool) if is_mac else None
            checks.append(
                PrerequisiteCheck(
                    tool_name=tool,
                    is_available=found is not None,
                    detected_version="Installed" if found else None,
                    target_version=target,
                    required=req,
                    remediation_hint=hint
                    if is_mac
                    else f"{tool} requires a macOS host.",
                    path=found,
                )
            )
        return checks

    def stage_rules(
        self,
        staging_dir: Path,
        custom_rules: str | None = None,
        custom_rules_file: Path | None = None,
    ) -> Path:
        xcconfig = staging_dir / "AppShieldHardening.xcconfig"
        if xcconfig.exists():
            return xcconfig
        xcconfig.write_text(
            "DEPLOYMENT_POSTPROCESSING = YES\n"
            "STRIP_INSTALLED_PRODUCT = YES\n"
            "DEBUG_INFORMATION_FORMAT = dwarf-with-dsym\n"
            "ENABLE_BITCODE = NO\n",
            encoding="utf-8",
        )
        return xcconfig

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
                logs=["iOS project validation failed."],
                error_message="; ".join(inspection.errors),
            )

        variant = (config.android.build_variant or "release").strip()
        if variant.lower() == "debug":
            return ProtectionResult(
                success=False,
                protected_artifact_path=None,
                logs=["Rejected Debug build configuration for iOS release protection."],
                error_message="Debug configuration is not permitted; use Release.",
            )

        if sys.platform != "darwin":
            return ProtectionResult(
                success=False,
                protected_artifact_path=None,
                logs=["iOS Xcode builds require a macOS host (sys.platform='darwin')."],
                error_message="xcodebuild is unavailable on non-macOS hosts.",
            )

        xcodebuild = shutil.which("xcodebuild")
        if not xcodebuild:
            return ProtectionResult(
                success=False,
                protected_artifact_path=None,
                logs=["xcodebuild not found on PATH."],
                error_message="Missing required Xcode ('xcodebuild') on macOS.",
            )

        output_dir = config.output.dir.resolve()
        report_path = output_dir / "ios_verification_report.json"
        if not config.output.overwrite_existing and (
            report_path.exists() or any(output_dir.glob("*.app"))
        ):
            raise OverwriteError(
                f"Destination iOS output already exists under '{output_dir}'. "
                "Set output.overwrite_existing=true to replace it."
            )
        output_dir.mkdir(parents=True, exist_ok=True)

        with SandboxManager(
            source_dir=config.input.project_dir,
            verify_source_immutability=config.input.verify_source_immutability,
            exclude_patterns=config.input.exclude_patterns,
        ) as sandbox:
            staging_dir = sandbox.staging_dir
            xcconfig = self.stage_rules(staging_dir)
            logs.append(f"Staged iOS project in isolated sandbox: '{staging_dir}'.")

            info = discover_ios_project(staging_dir)
            scheme = info.schemes[0] if info.schemes else config.project_name
            derived = staging_dir / ".appshield_derived"
            cmd = [xcodebuild]
            has_explicit_scheme = any(
                any(p.glob("xcshareddata/xcschemes/*.xcscheme"))
                for p in info.xcodeproj_dirs
            )
            if info.workspaces:
                cmd.extend(
                    [
                        "-workspace",
                        str(info.workspaces[0]),
                        "-scheme",
                        scheme,
                        "-derivedDataPath",
                        str(derived),
                    ]
                )
            elif info.xcodeproj_dirs:
                cmd.extend(["-project", str(info.xcodeproj_dirs[0])])
                if has_explicit_scheme:
                    cmd.extend(["-scheme", scheme, "-derivedDataPath", str(derived)])
                else:
                    cmd.extend(
                        [
                            "-target",
                            scheme,
                            f"CONFIGURATION_BUILD_DIR={derived}",
                            f"DWARF_DSYM_FOLDER_PATH={derived}",
                        ]
                    )
            cmd.extend(
                [
                    "-configuration",
                    "Release",
                    "-sdk",
                    "iphonesimulator",
                    "-xcconfig",
                    str(xcconfig),
                    "CODE_SIGN_IDENTITY=",
                    "CODE_SIGNING_REQUIRED=NO",
                    "CODE_SIGNING_ALLOWED=NO",
                    "build",
                ]
            )
            proc = subprocess.run(
                cmd,
                cwd=str(staging_dir),
                env=build_safe_env(),
                capture_output=True,
                text=True,
                timeout=600,
                check=False,
            )
            if proc.returncode != 0:
                return ProtectionResult(
                    success=False,
                    protected_artifact_path=None,
                    logs=logs + [proc.stdout[-1500:], proc.stderr[-1500:]],
                    error_message=f"xcodebuild failed with exit code {proc.returncode}.",
                )
            logs.append(f"Release iphonesimulator build succeeded (scheme={scheme}).")

            apps = sorted(derived.rglob("*.app"))
            if not apps:
                return ProtectionResult(
                    success=False,
                    protected_artifact_path=None,
                    logs=logs,
                    error_message="No .app bundle produced under DerivedData.",
                )

            app_bundle = apps[0]
            dest_app = output_dir / app_bundle.name
            if dest_app.exists():
                shutil.rmtree(dest_app)
            shutil.copytree(app_bundle, dest_app)

            exe_cand = dest_app / app_bundle.stem
            macho_meta = inspect_macho_file(exe_cand) if exe_cand.is_file() else None
            codesign_info = inspect_codesign_and_entitlements(dest_app)
            dsyms = sorted(derived.rglob("*.dSYM"))
            resource_files = sorted(
                p.name
                for p in dest_app.iterdir()
                if p.is_file() and p.suffix.lower() in {".json", ".plist", ".strings"}
            )

            if config.input.verify_source_immutability:
                sandbox.verify_source_integrity()
                logs.append("Verified original iOS source tree immutability.")

            report_payload = {
                "platform": "ios",
                "project_name": config.project_name,
                "scheme": scheme,
                "sdk": "iphonesimulator",
                "distribution_signed": False,
                "physical_device_verified": False,
                "macho_metadata": macho_meta.to_dict() if macho_meta else None,
                "codesign": codesign_info,
                "dsym_count": len(dsyms),
                "resource_bundle_files": resource_files,
                "transformations_applied": [
                    "xcconfig_release_hardening",
                    "strip_installed_product",
                    "dwarf_with_dsym",
                ],
                "unimplemented_original_requirements": [
                    "Apple Distribution / ad-hoc provisioning signing (Simulator unsigned build only)",
                    "Physical iOS device execution (Simulator only)",
                    "Swift symbol obfuscation / Mach-O binary rewriting (build-configuration hardening only)",
                ],
                "source_immutability_verified": config.input.verify_source_immutability,
            }
            report_path.write_text(
                json.dumps(report_payload, indent=2), encoding="utf-8"
            )
            return ProtectionResult(
                success=True,
                protected_artifact_path=dest_app,
                logs=logs,
                audit_report_path=report_path,
                metadata=report_payload,
                protection_tier="IOS_SIMULATOR_VERIFIED",
            )
