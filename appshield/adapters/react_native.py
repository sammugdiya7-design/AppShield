"""
AppShield React Native Android Adapter (System AA).

Provides project discovery, prerequisite validation, isolated staging, and
Android host protection orchestration for React Native Android projects while
preserving autolinking, JS/Hermes bundling, lockfiles, and native modules.
"""

from __future__ import annotations

import dataclasses
import re
import shutil
from pathlib import Path
from typing import Any

from appshield.adapters.android import (
    AndroidPipelineAdapter,
    extract_release_block,
)
from appshield.adapters.base import (
    PlatformAdapter,
    PrerequisiteCheck,
    ProjectInspection,
    ProtectionResult,
)
from appshield.config import (
    DEFAULT_STAGING_EXCLUDE_PATTERNS,
    AppShieldConfig,
)
from appshield.doctor import check_command_version
from appshield.framework_discovery import (
    FrameworkDiscoveryResult,
    discover_framework_project,
)
from appshield.gradle import GradleRunner
from appshield.sandbox import SandboxError, SandboxManager, SourceImmutabilityError


class ReactNativeAndroidAdapter(PlatformAdapter):
    """Platform adapter for React Native projects targeting Android."""

    def __init__(
        self,
        android_adapter: AndroidPipelineAdapter | None = None,
    ) -> None:
        self._android = android_adapter or AndroidPipelineAdapter()

    @property
    def platform_name(self) -> str:
        """Return 'android' (React Native Android host target)."""
        return "android"

    def discover(self, project_path: Path) -> FrameworkDiscoveryResult:
        """Run React Native framework discovery without mutating `project_path`."""
        return discover_framework_project(project_path)

    def validate_project(self, project_path: Path) -> ProjectInspection:
        """Validate a React Native Android project and its release build configuration."""
        discovery = self.discover(project_path)
        if discovery.framework != "react_native":
            return ProjectInspection(
                is_supported=False,
                platform="android",
                project_type="unsupported_framework",
                module_name=None,
                build_file=None,
                rules_file=None,
                minify_enabled=False,
                shrink_resources=False,
                agp_version=None,
                compile_sdk=None,
                target_sdk=None,
                errors=discovery.errors
                or [
                    f"Directory '{project_path}' is not a valid React Native Android project."
                ],
                warnings=discovery.warnings,
            )

        errors = list(discovery.errors)
        warnings = list(discovery.warnings)
        android_dir = discovery.android_dir
        build_file: Path | None = None
        rules_file: Path | None = None
        minify_enabled = False
        shrink_resources = False
        compile_sdk: int | None = None
        target_sdk: int | None = None

        if android_dir is not None and android_dir.is_dir():
            app_dir = android_dir / "app"
            for candidate in (
                app_dir / "build.gradle.kts",
                app_dir / "build.gradle",
            ):
                if candidate.is_file():
                    build_file = candidate
                    break

            if build_file is None:
                errors.append(
                    "Missing React Native Android app build script ('android/app/build.gradle' or 'android/app/build.gradle.kts')."
                )
            else:
                content = build_file.read_text(encoding="utf-8", errors="replace")
                m_comp = re.search(r"\bcompileSdk(?:Version)?\s*=?\s*(\d+)", content)
                if m_comp:
                    compile_sdk = int(m_comp.group(1))
                m_tgt = re.search(r"\btargetSdk(?:Version)?\s*=?\s*(\d+)", content)
                if m_tgt:
                    target_sdk = int(m_tgt.group(1))

                rn_proguard_var = re.search(
                    r"\benableProguardInReleaseBuilds\s*=\s*(true|false)\b",
                    content,
                )
                release_block = extract_release_block(content)
                if release_block is None:
                    errors.append(
                        f"No 'release' buildType block found in '{build_file}'."
                    )
                else:
                    explicit_true = bool(
                        re.search(
                            r"\b(?:minifyEnabled\s+true|isMinifyEnabled\s*=\s*true)\b",
                            release_block,
                        )
                    )
                    uses_rn_var = bool(
                        re.search(
                            r"\b(?:minifyEnabled\s+enableProguardInReleaseBuilds|isMinifyEnabled\s*=\s*enableProguardInReleaseBuilds)\b",
                            release_block,
                        )
                    )
                    if explicit_true or (
                        uses_rn_var
                        and rn_proguard_var is not None
                        and rn_proguard_var.group(1).lower() == "true"
                    ):
                        minify_enabled = True
                    else:
                        errors.append(
                            "React Native release buildType does not enable R8/ProGuard minification "
                            "(set 'enableProguardInReleaseBuilds = true' or 'minifyEnabled true')."
                        )

                    if re.search(
                        r"\b(?:shrinkResources\s+true|isShrinkResources\s*=\s*true)\b",
                        release_block,
                    ):
                        shrink_resources = True

                    pro_matches = re.findall(r"['\"]([^'\"]+\.pro)['\"]", release_block)
                    for pro_name in pro_matches:
                        cand = app_dir / pro_name
                        if cand.is_file():
                            rules_file = cand
                            break
                    if not pro_matches:
                        warnings.append(
                            "No ProGuard/R8 rules file explicitly referenced in android/app/build.gradle*."
                        )

        return ProjectInspection(
            is_supported=len(errors) == 0,
            platform="android",
            project_type="react_native_android",
            module_name="app" if build_file is not None else None,
            build_file=build_file,
            rules_file=rules_file,
            minify_enabled=minify_enabled,
            shrink_resources=shrink_resources,
            agp_version=discovery.agp_version,
            compile_sdk=compile_sdk,
            target_sdk=target_sdk,
            errors=errors,
            warnings=warnings,
        )

    def check_prerequisites(
        self, project_path: Path | None = None
    ) -> list[PrerequisiteCheck]:
        """Inspect Node.js, npm/package manager, and underlying Android prerequisites."""
        checks: list[PrerequisiteCheck] = []

        node_path = shutil.which("node")
        checks.append(
            PrerequisiteCheck(
                tool_name="Node.js (node)",
                is_available=node_path is not None,
                detected_version=(
                    check_command_version(["node", "--version"]) if node_path else None
                ),
                target_version="Node.js 18+",
                required=True,
                remediation_hint=(
                    ""
                    if node_path
                    else "Install Node.js 18+ and ensure 'node' is on PATH."
                ),
                path=node_path,
            )
        )

        npm_path = shutil.which("npm")
        checks.append(
            PrerequisiteCheck(
                tool_name="npm (npm)",
                is_available=npm_path is not None,
                detected_version=(
                    check_command_version(["npm", "--version"]) if npm_path else None
                ),
                target_version="npm 9+",
                required=True,
                remediation_hint=(
                    "" if npm_path else "Install npm and ensure 'npm' is on PATH."
                ),
                path=npm_path,
            )
        )

        android_target = (
            project_path / "android"
            if project_path is not None and (project_path / "android").is_dir()
            else project_path
        )
        checks.extend(self._android.check_prerequisites(android_target))
        return checks

    def stage_rules(
        self,
        staging_dir: Path,
        custom_rules: str | None = None,
        custom_rules_file: Path | None = None,
    ) -> Path:
        """Stage Android host ProGuard/R8 rules inside the React Native `android/` subdir."""
        android_staging = (
            staging_dir / "android"
            if (staging_dir / "android").is_dir()
            else staging_dir
        )
        return self._android.stage_rules(
            android_staging,
            custom_rules=custom_rules,
            custom_rules_file=custom_rules_file,
        )

    def stage_and_protect(
        self,
        config: AppShieldConfig,
        allow_production_signing: bool = False,
        runner: GradleRunner | None = None,
        allow_simulated: bool = False,
        mapping_out: Path | None = None,
        native_symbols_out: Path | None = None,
    ) -> ProtectionResult:
        """
        Stage the React Native project into an isolated workspace and delegate
        Android host protection to `AndroidPipelineAdapter`.

        Preserves `package.json`, lockfiles, `node_modules/` (if present),
        autolinking, JS/Hermes bundling, and native modules without modifying the
        original project tree, and attaches explicit capability-boundary metadata.
        """
        inspection = self.validate_project(config.input.project_dir)
        discovery = self.discover(config.input.project_dir)
        if not inspection.is_supported or discovery.android_dir is None:
            return ProtectionResult(
                success=False,
                protected_artifact_path=None,
                logs=["React Native project validation failed."],
                error_message=f"Cannot protect React Native project: {'; '.join(inspection.errors)}",
                metadata={
                    "validation_errors": inspection.errors,
                    "framework_context": discovery.to_dict(),
                },
            )

        raw_excludes = list(
            config.input.exclude_patterns or DEFAULT_STAGING_EXCLUDE_PATTERNS
        )
        # Preserve npm package 'build/' directories inside node_modules/ (e.g. CLI binaries)
        # while still excluding Android Gradle build outputs.
        staging_excludes: list[str] = []
        for pat in raw_excludes:
            if pat in ("build/**", "**/build/**"):
                for scoped in ("android/build/**", "android/**/build/**"):
                    if scoped not in staging_excludes:
                        staging_excludes.append(scoped)
            elif pat not in staging_excludes:
                staging_excludes.append(pat)
        sandbox = SandboxManager(
            source_dir=config.input.project_dir,
            exclude_patterns=staging_excludes,
            immutability_exclude_patterns=config.input.immutability_exclude_patterns,
        )

        try:
            with sandbox:
                staging_root = sandbox.staging_dir
                if staging_root is None:
                    raise SandboxError("Staging workspace was not initialized.")
                staged_android = staging_root / "android"
                if not staged_android.is_dir():
                    return ProtectionResult(
                        success=False,
                        protected_artifact_path=None,
                        logs=[
                            "Staged React Native project is missing 'android/' directory."
                        ],
                        error_message="Staged React Native project missing 'android/' directory.",
                    )

                staged_input = dataclasses.replace(
                    config.input, project_dir=staged_android
                )
                staged_cfg = dataclasses.replace(config, input=staged_input)

                active_runner = runner or GradleRunner(
                    project_dir=staged_android,
                    offline=config.android.offline,
                    timeout_seconds=600.0,
                )
                result = self._android.stage_and_protect(
                    staged_cfg,
                    allow_production_signing=allow_production_signing,
                    runner=active_runner,
                    allow_simulated=allow_simulated,
                    mapping_out=mapping_out,
                    native_symbols_out=native_symbols_out,
                    already_staged=True,
                    active_sandbox=sandbox,
                )
        except SourceImmutabilityError as exc:
            return ProtectionResult(
                success=False,
                protected_artifact_path=None,
                logs=[f"React Native source immutability check failed: {exc}"],
                error_message=str(exc),
                metadata={
                    "error_type": "SourceImmutabilityError",
                    "framework_context": discovery.to_dict(),
                },
            )
        except SandboxError as exc:
            return ProtectionResult(
                success=False,
                protected_artifact_path=None,
                logs=[f"React Native staging failed: {exc}"],
                error_message=str(exc),
                metadata={
                    "error_type": "SandboxError",
                    "framework_context": discovery.to_dict(),
                },
            )

        merged_meta: dict[str, Any] = dict(result.metadata)
        merged_meta["framework_context"] = discovery.to_dict()
        merged_meta["framework_logic_protected"] = False
        merged_meta["android_host_protected"] = bool(result.success)
        return dataclasses.replace(result, metadata=merged_meta)
