"""
AppShield Flutter Android Adapter (System Z).

Provides project discovery, prerequisite validation, isolated staging, and
Android host protection orchestration for Flutter Android projects while
preserving Flutter configuration, plugins, lockfiles, and Dart assets.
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


class FlutterAndroidAdapter(PlatformAdapter):
    """Platform adapter for Flutter projects targeting Android."""

    def __init__(
        self,
        android_adapter: AndroidPipelineAdapter | None = None,
    ) -> None:
        self._android = android_adapter or AndroidPipelineAdapter()

    @property
    def platform_name(self) -> str:
        """Return 'android' (Flutter Android host target)."""
        return "android"

    def discover(self, project_path: Path) -> FrameworkDiscoveryResult:
        """Run Flutter framework discovery without mutating `project_path`."""
        return discover_framework_project(project_path)

    def validate_project(self, project_path: Path) -> ProjectInspection:
        """Validate a Flutter Android project and its Android host build config."""
        discovery = self.discover(project_path)
        if discovery.framework != "flutter":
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
                    f"Directory '{project_path}' is not a valid Flutter Android project."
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
                    "Missing Flutter Android app build script ('android/app/build.gradle' or 'android/app/build.gradle.kts')."
                )
            else:
                content = build_file.read_text(encoding="utf-8", errors="replace")
                m_comp = re.search(r"\bcompileSdk(?:Version)?\s*=?\s*(\d+)", content)
                if m_comp:
                    compile_sdk = int(m_comp.group(1))
                m_tgt = re.search(r"\btargetSdk(?:Version)?\s*=?\s*(\d+)", content)
                if m_tgt:
                    target_sdk = int(m_tgt.group(1))

                release_block = extract_release_block(content)
                if release_block is None:
                    errors.append(
                        f"No 'release' buildType block found in '{build_file}'."
                    )
                else:
                    if re.search(
                        r"\b(?:minifyEnabled\s+false|isMinifyEnabled\s*=\s*false)\b",
                        release_block,
                    ):
                        errors.append(
                            "Flutter release build explicitly disables R8 minification "
                            "('minifyEnabled false' / 'isMinifyEnabled = false')."
                        )
                    else:
                        # Flutter Gradle plugin enables R8 minification in release mode by default.
                        minify_enabled = True

                    if not re.search(
                        r"\b(?:shrinkResources\s+false|isShrinkResources\s*=\s*false)\b",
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
                            "No custom ProGuard/R8 rules file explicitly referenced in android/app/build.gradle*; "
                            "Flutter Gradle plugin default rules apply."
                        )

        return ProjectInspection(
            is_supported=len(errors) == 0,
            platform="android",
            project_type="flutter_android",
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
        """Inspect Flutter SDK, Dart SDK, and underlying Android prerequisites."""
        checks: list[PrerequisiteCheck] = []

        flutter_path = shutil.which("flutter")
        if flutter_path:
            raw_ver = check_command_version(["flutter", "--version"]) or "Installed"
            checks.append(
                PrerequisiteCheck(
                    tool_name="Flutter SDK (flutter)",
                    is_available=True,
                    detected_version=raw_ver,
                    target_version="Flutter 3.x+",
                    required=True,
                    remediation_hint="",
                    path=flutter_path,
                )
            )
        else:
            checks.append(
                PrerequisiteCheck(
                    tool_name="Flutter SDK (flutter)",
                    is_available=False,
                    detected_version=None,
                    target_version="Flutter 3.x+",
                    required=True,
                    remediation_hint="Install Flutter SDK and ensure 'flutter' is on PATH.",
                )
            )

        dart_path = shutil.which("dart")
        checks.append(
            PrerequisiteCheck(
                tool_name="Dart SDK (dart)",
                is_available=dart_path is not None,
                detected_version=(
                    check_command_version(["dart", "--version"]) if dart_path else None
                ),
                target_version="Dart 3.x+",
                required=False,
                remediation_hint=(
                    "" if dart_path else "Ensure Flutter's bundled Dart SDK is on PATH."
                ),
                path=dart_path,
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
        """Stage Android host ProGuard/R8 rules inside the Flutter `android/` subdir."""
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
        Stage the full Flutter project into an isolated workspace and delegate
        Android host protection to `AndroidPipelineAdapter`.

        Preserves the original Flutter source tree (including `pubspec.yaml`,
        `pubspec.lock`, `lib/`, assets, and `android/`), verifies immutability,
        and attaches explicit Flutter capability-boundary metadata so Dart AOT
        code is never misrepresented as protected by Java/Kotlin R8/Vault.
        """
        inspection = self.validate_project(config.input.project_dir)
        discovery = self.discover(config.input.project_dir)
        if not inspection.is_supported or discovery.android_dir is None:
            return ProtectionResult(
                success=False,
                protected_artifact_path=None,
                logs=["Flutter project validation failed."],
                error_message=f"Cannot protect Flutter project: {'; '.join(inspection.errors)}",
                metadata={
                    "validation_errors": inspection.errors,
                    "framework_context": discovery.to_dict(),
                },
            )

        staging_excludes = list(
            dict.fromkeys(
                list(config.input.exclude_patterns or DEFAULT_STAGING_EXCLUDE_PATTERNS)
                + ["**/node_modules/**", "node_modules/**"]
            )
        )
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
                            "Staged Flutter project is missing 'android/' directory."
                        ],
                        error_message="Staged Flutter project missing 'android/' directory.",
                    )

                # Populate ephemeral android/local.properties in staging so Flutter's
                # settings.gradle(.kts) can locate flutter.sdk and sdk.dir without
                # depending on excluded host-specific local.properties.
                import os

                lp_lines: list[str] = []
                orig_lp = config.input.project_dir / "android" / "local.properties"
                if orig_lp.is_file():
                    lp_lines.extend(
                        orig_lp.read_text(
                            encoding="utf-8", errors="ignore"
                        ).splitlines()
                    )
                if not any(line.startswith("flutter.sdk=") for line in lp_lines):
                    flutter_bin = shutil.which("flutter")
                    flutter_root = (
                        str(Path(flutter_bin).resolve().parent.parent)
                        if flutter_bin
                        else os.environ.get("FLUTTER_ROOT", "")
                    )
                    if flutter_root:
                        lp_lines.append(
                            "flutter.sdk=" + flutter_root.replace("\\", "/")
                        )
                if not any(line.startswith("sdk.dir=") for line in lp_lines):
                    sdk_dir = os.environ.get("ANDROID_HOME") or os.environ.get(
                        "ANDROID_SDK_ROOT", ""
                    )
                    if sdk_dir:
                        lp_lines.append("sdk.dir=" + sdk_dir.replace("\\", "/"))
                if lp_lines:
                    (staged_android / "local.properties").write_text(
                        "\n".join(lp_lines) + "\n", encoding="utf-8"
                    )

                inner_excludes = [
                    pat
                    for pat in (
                        config.input.exclude_patterns
                        or DEFAULT_STAGING_EXCLUDE_PATTERNS
                    )
                    if pat != "local.properties"
                ]
                staged_input = dataclasses.replace(
                    config.input,
                    project_dir=staged_android,
                    exclude_patterns=inner_excludes,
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
                logs=[f"Flutter source immutability check failed: {exc}"],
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
                logs=[f"Flutter staging failed: {exc}"],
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
