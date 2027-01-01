"""
AppShield Command Line Interface (CLI).
Implements the 4 foundational commands: info, doctor, protect, and verify.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any

import appshield
from appshield.adapters.android import AndroidPipelineAdapter
from appshield.config import (
    AppShieldError,
    ConfigError,
    ConfigNotFoundError,
    ConfigValidationError,
    DataProtectionConfig,
    OverwriteError,
    VerificationConfig,
    load_config,
    validate_output_destination,
)
from appshield.dex import DexError
from appshield.doctor import (
    get_offline_dependency_cache_reports,
    run_doctor_checks,
)
from appshield.gradle import GradleError
from appshield.mapping import MappingParseError
from appshield.signing import SigningError
from appshield.verify import (
    VerificationEngine,
    evaluate_verification_policy,
    export_report_json,
    format_report_terminal,
)


def build_parser() -> argparse.ArgumentParser:
    """Construct the command line argument parser."""
    parser = argparse.ArgumentParser(
        prog="appshield",
        description="AppShield: Local, cross-platform application code-protection CLI.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"AppShield {appshield.__version__}",
    )

    subparsers = parser.add_subparsers(dest="command", help="Available subcommands")

    # 1. info
    subparsers.add_parser(
        "info",
        help="Display AppShield version, architecture, and supported capabilities.",
    )

    # 2. doctor
    doctor_parser = subparsers.add_parser(
        "doctor",
        help="Check local environment and tool prerequisites.",
    )
    doctor_parser.add_argument(
        "--project-dir",
        type=Path,
        default=None,
        help="Path to Android project to inspect for gradlew wrapper.",
    )
    doctor_parser.add_argument(
        "-c",
        "--config",
        type=Path,
        default=None,
        help="Optional configuration file for configuration-aware prerequisite checks.",
    )

    # 3. protect
    protect_parser = subparsers.add_parser(
        "protect",
        help="Validate configuration and stage a protection pipeline.",
    )
    protect_parser.add_argument(
        "-c",
        "--config",
        type=Path,
        required=True,
        help="Path to appshield.yaml or appshield.json configuration file.",
    )
    protect_parser.add_argument(
        "--project-dir",
        type=Path,
        default=None,
        help="Override input project directory path.",
    )
    protect_parser.add_argument(
        "--output-dir",
        type=Path,
        default=None,
        help="Override destination output directory.",
    )
    protect_parser.add_argument(
        "--platform",
        choices=["android", "ios", "windows"],
        default=None,
        help="Override target platform.",
    )
    protect_parser.add_argument(
        "--overwrite",
        action="store_true",
        default=False,
        help="Authorize overwriting existing destination files.",
    )
    protect_parser.add_argument(
        "--allow-production-signing",
        action="store_true",
        default=False,
        help="Explicitly authorize using a production signing keystore.",
    )
    protect_parser.add_argument(
        "--allow-network-dependencies",
        action="store_true",
        default=False,
        help="Explicitly authorize network dependency resolution during this build (overrides default offline mode). Use for initial dependency warm-up in staging.",
    )
    protect_parser.add_argument(
        "--mapping-out",
        type=Path,
        default=None,
        help="Path to securely retain the generated R8 mapping.txt file.",
    )
    protect_parser.add_argument(
        "--native-symbols-out",
        type=Path,
        default=None,
        help="Private directory path outside dist/ to retain unstripped native .so symbols.",
    )
    protect_parser.add_argument(
        "--profile",
        choices=["standard", "enhanced", "maximum"],
        default=None,
        help="FR-021 protection profile overriding baseline settings (standard|enhanced|maximum).",
    )
    protect_parser.add_argument(
        "--format",
        dest="artifact_format",
        choices=["apk", "aab"],
        default=None,
        help="Target Android release artifact format ('apk' or 'aab').",
    )
    protect_parser.add_argument(
        "--bundletool",
        type=Path,
        default=None,
        help="Optional path to standalone bundletool-all-<ver>.jar for AAB validation/APKS generation.",
    )
    protect_parser.add_argument(
        "--evidence-signing-key",
        type=Path,
        default=None,
        help="Optional ECDSA P-256 private key file to cryptographically sign the exported .evidence.json bundle.",
    )

    # 4. verify
    verify_parser = subparsers.add_parser(
        "verify",
        help="Inspect hardened artifact and run objective verification checks.",
    )
    verify_parser.add_argument(
        "artifact",
        type=Path,
        help="Path to the application binary / APK artifact to verify.",
    )
    verify_parser.add_argument(
        "-c",
        "--config",
        type=Path,
        default=None,
        help="Optional path to configuration file.",
    )
    verify_parser.add_argument(
        "-m",
        "--mapping-file",
        type=Path,
        default=None,
        help="Path to R8 mapping.txt file associated with the artifact.",
    )
    verify_parser.add_argument(
        "-e",
        "--evidence",
        type=Path,
        default=None,
        help="Path to portable .evidence.json bundle associated with the APK.",
    )
    verify_parser.add_argument(
        "--evidence-public-key",
        type=Path,
        default=None,
        help="Optional ECDSA P-256 public key file to authenticate portable evidence provenance.",
    )
    verify_parser.add_argument(
        "-o",
        "--output",
        type=Path,
        default=None,
        help="Path to export audit report JSON.",
    )
    verify_parser.add_argument(
        "--overwrite",
        action="store_true",
        default=False,
        help="Authorize overwriting existing destination files.",
    )
    verify_parser.add_argument(
        "--strict",
        action="store_true",
        default=False,
        help="Require trusted authenticated evidence and full mandatory check completion (exit 1 otherwise).",
    )

    # 5. license (System E developer-side offline ECDSA P-256 workflow)
    lic_parser = subparsers.add_parser(
        "license",
        help="Generate ECDSA keys, sign, or verify System E offline licenses.",
    )
    lic_sub = lic_parser.add_subparsers(dest="license_command", help="License actions")

    lic_keygen = lic_sub.add_parser("keygen", help="Generate ECDSA P-256 keypair.")
    lic_keygen.add_argument("--private-out", type=Path, required=True)
    lic_keygen.add_argument("--public-out", type=Path, required=True)
    lic_keygen.add_argument("--overwrite", action="store_true", default=False)

    lic_sign = lic_sub.add_parser("sign", help="Sign a System E license payload.")
    lic_sign.add_argument("--private-key", type=Path, required=True)
    lic_sign.add_argument("--public-key", type=Path, default=None)
    lic_sign.add_argument("--package-name", type=str, required=True)
    lic_sign.add_argument("--cert-sha256", type=str, required=True)
    lic_sign.add_argument("--out", type=Path, required=True)
    lic_sign.add_argument("--license-id", type=str, default=None)
    lic_sign.add_argument("--valid-days", type=int, default=365)
    lic_sign.add_argument("--expires-at", type=str, default=None)
    lic_sign.add_argument(
        "--features", type=str, default="runtime_defense,native_protection"
    )
    lic_sign.add_argument("--development-mode", action="store_true", default=False)
    lic_sign.add_argument("--overwrite", action="store_true", default=False)

    lic_ver = lic_sub.add_parser("verify", help="Verify a System E signed license.")
    lic_ver.add_argument("--license", type=Path, required=True)
    lic_ver.add_argument("--public-key", type=Path, required=True)
    lic_ver.add_argument("--package-name", type=str, default=None)
    lic_ver.add_argument("--cert-sha256", type=str, default=None)

    lic_insp = lic_sub.add_parser(
        "inspect", help="Inspect license lifecycle status and remaining validity."
    )
    lic_insp.add_argument("--license", type=Path, required=True)
    lic_insp.add_argument("--public-key", type=Path, required=True)
    lic_insp.add_argument("--registry", type=Path, default=None)
    lic_insp.add_argument("--package-name", type=str, default=None)
    lic_insp.add_argument("--cert-sha256", type=str, default=None)

    # 7. keys (System V secure key lifecycle management)
    keys_parser = subparsers.add_parser(
        "keys",
        help="Manage public trust-anchor registries, key rotation, and revocation.",
    )
    keys_sub = keys_parser.add_subparsers(
        dest="keys_command", help="Key lifecycle actions"
    )

    keys_reg = keys_sub.add_parser(
        "register", help="Register a public key in registry."
    )
    keys_reg.add_argument("--registry", type=Path, required=True)
    keys_reg.add_argument("--public-key", type=Path, required=True)
    keys_reg.add_argument(
        "--role",
        choices=[
            "license_signing",
            "evidence_signing",
            "apk_upload_signing",
            "server_auth_signing",
        ],
        required=True,
    )
    keys_reg.add_argument("--owner", type=str, required=True)

    keys_rot = keys_sub.add_parser("rotate", help="Rotate an active ECDSA keypair.")
    keys_rot.add_argument("--registry", type=Path, required=True)
    keys_rot.add_argument("--old-key-id", type=str, required=True)
    keys_rot.add_argument("--new-private-out", type=Path, required=True)
    keys_rot.add_argument("--new-public-out", type=Path, required=True)
    keys_rot.add_argument("--owner", type=str, default=None)
    keys_rot.add_argument("--overwrite", action="store_true", default=False)

    keys_rev = keys_sub.add_parser("revoke", help="Revoke a managed key.")
    keys_rev.add_argument("--registry", type=Path, required=True)
    keys_rev.add_argument("--key-id", type=str, required=True)
    keys_rev.add_argument("--reason", type=str, default="unspecified")

    keys_list = keys_sub.add_parser("list", help="List managed keys in a registry.")
    keys_list.add_argument("--registry", type=Path, required=True)

    keys_sub.add_parser(
        "assess-hardware",
        help="Assess hardware-backed keystore feasibility on this host.",
    )

    # 6. evidence (System O portable verification evidence signing & inspection)
    ev_parser = subparsers.add_parser(
        "evidence",
        help="Sign or verify portable .evidence.json verification bundles.",
    )
    ev_sub = ev_parser.add_subparsers(
        dest="evidence_command", help="Evidence bundle actions"
    )

    ev_sign = ev_sub.add_parser(
        "sign",
        help="Sign a portable .evidence.json bundle with an ECDSA P-256 private key.",
    )
    ev_sign.add_argument("--evidence", type=Path, required=True)
    ev_sign.add_argument("--private-key", type=Path, required=True)
    ev_sign.add_argument("--out", type=Path, default=None)
    ev_sign.add_argument("--overwrite", action="store_true", default=False)

    ev_ver = ev_sub.add_parser(
        "verify", help="Verify a portable .evidence.json bundle against an artifact."
    )
    ev_ver.add_argument("--evidence", type=Path, required=True)
    ev_ver.add_argument("--artifact", type=Path, required=True)
    ev_ver.add_argument("--public-key", type=Path, default=None)

    return parser


def cmd_info() -> int:
    """Handle `appshield info` command."""
    print("=================================================================")
    print(f"AppShield CLI - Version {appshield.__version__}")
    print("Simple, Local, Cross-Platform Application Code-Protection")
    print("=================================================================")
    print("Architecture:")
    print("  - Execution Model     : 100% Local, Offline Orchestrator (Air-Gapped)")
    print("  - Remote Telemetry    : Disabled by design (Zero remote network calls)")
    print("  - Input Handling      : Read-only input guarantee (Source immutability)")
    print(
        "  - Build Isolation     : Ephemeral sandboxing with sensitive file exclusions"
    )
    print(
        "  - Verification Policy : Objective empirical evidence only (No composite scores)"
    )
    print()
    print("Platform Support:")
    print("  - Android (v1 MVP)    : Supported - Android Gradle Projects (AGP + R8)")
    print(
        "                          Note: Arbitrary precompiled APK input is unsupported."
    )
    print("  - iOS (v2)            : Planned (Phase 5) - Xcode CLI & symbol stripping")
    print(
        "  - Windows (v2)        : Planned (Phase 6) - .NET Obfuscar & PE symbol stripping"
    )
    print()
    print("Configuration Formats:")
    print("  - YAML (.yaml, .yml)  : Supported")
    print("  - JSON (.json)        : Supported")
    print("=================================================================")
    return 0


def cmd_doctor(project_dir: Path | None = None, config: Any = None) -> int:
    """Handle `appshield doctor` command."""
    from appshield.doctor import (
        evaluate_toolchain_compatibility,
        get_framework_toolchain_reports,
    )
    from appshield.framework_discovery import discover_framework_project

    print("AppShield Doctor: Checking local toolchain prerequisites...")
    print("-----------------------------------------------------------------")
    discovery = (
        discover_framework_project(project_dir) if project_dir is not None else None
    )
    android_project_dir = (
        discovery.android_dir
        if discovery is not None and discovery.android_dir is not None
        else project_dir
    )
    reports = run_doctor_checks(android_project_dir, config=config)
    if project_dir is not None:
        reports.extend(get_framework_toolchain_reports(project_dir))

    all_required_ok = True
    for item in reports:
        tag = (
            "[OK]"
            if item.is_available
            else ("[MISSING]" if item.required else "[OPTIONAL]")
        )
        req_str = " (Required)" if item.required else " (Optional)"
        print(f"{tag:<10} {item.name}{req_str}")
        if item.is_available:
            ver_text = f"         Version/Path: {item.version or item.path}"
            print(ver_text)
            if item.target_version:
                print(f"         Target Vers : {item.target_version}")
        else:
            if item.target_version:
                print(f"         Target Vers : {item.target_version}")
            if item.required:
                all_required_ok = False
            print(f"         Remediation : {item.remediation_hint}")

    cache_reports = get_offline_dependency_cache_reports()
    print("-----------------------------------------------------------------")
    print("Offline Gradle Dependency Cache Status (read-only local inspection):")
    missing_cache = False
    for cache_item in cache_reports:
        cache_tag = "[OK]" if cache_item.is_available else "[NOT CACHED]"
        print(f"{cache_tag:<12} {cache_item.name}")
        if cache_item.is_available:
            print(f"             Status: {cache_item.version}")
        else:
            missing_cache = True
            if cache_item.target_version:
                print(f"             Target: {cache_item.target_version}")
            print(f"             Hint  : {cache_item.remediation_hint}")
    if missing_cache:
        print(
            "  Note : Host toolchain prerequisites are evaluated separately from the local Gradle dependency cache."
        )
        print(
            "         On a fresh environment without cached AGP/R8 artifacts, pass '--allow-network-dependencies'"
        )
        print("         on your first 'appshield protect' run.")
    print(
        "  Info : No local build history cache is stored; build validation runs live during 'appshield protect'."
    )
    from appshield.doctor import get_native_toolchain_reports

    native_reports = get_native_toolchain_reports()
    print("-----------------------------------------------------------------")
    print("Native Toolchain Discovery Status (System C1 - Optional Offline Audit):")
    for n_item in native_reports:
        n_tag = "[FOUND]" if n_item.is_available else "[OPTIONAL]"
        print(f"{n_tag:<11} {n_item.name}")
        if n_item.is_available and (n_item.version or n_item.path):
            print(f"            Version/Path: {n_item.version or n_item.path}")
        elif n_item.remediation_hint:
            print(f"            Detail: {n_item.remediation_hint}")

    from appshield.bundletool import (
        BUNDLETOOL_PINNED_VERSION,
        bundletool_missing_remediation,
        find_bundletool,
    )
    from appshield.signing import find_jarsigner

    jarsigner_path = find_jarsigner()
    bt_info = find_bundletool()
    print("-----------------------------------------------------------------")
    print("App Bundle (AAB) Toolchain Status (Systems I & J - Optional):")
    js_tag = "[FOUND]" if jarsigner_path else "[OPTIONAL]"
    print(f"{js_tag:<11} jarsigner (AAB signing)")
    if jarsigner_path:
        print(f"            Path: {jarsigner_path}")
    bt_tag = "[FOUND]" if bt_info else "[OPTIONAL]"
    print(f"{bt_tag:<11} bundletool (target {BUNDLETOOL_PINNED_VERSION})")
    if bt_info:
        print(
            f"            Version/Path: {bt_info.version or BUNDLETOOL_PINNED_VERSION} ({bt_info.path})"
        )
    else:
        print(f"            Detail: {bundletool_missing_remediation()}")

    if discovery is not None:
        print("-----------------------------------------------------------------")
        print(f"Detected Framework: {discovery.framework}")
        if discovery.capability_matrix is not None:
            print(f"  Scope : {discovery.capability_matrix.boundary_statement}")
        for diag in discovery.diagnostics:
            print(f"  Note  : {diag}")
        for err in discovery.errors:
            print(f"  Error : {err}")
        compat = evaluate_toolchain_compatibility(
            agp_version=discovery.agp_version,
            gradle_version=discovery.gradle_version,
            kotlin_version=discovery.kotlin_version,
            framework=discovery.framework,
        )
        print(
            f"Toolchain Matrix  : {compat.status} "
            f"(AGP={compat.agp_version or 'unknown'}, Gradle={compat.gradle_version or 'unknown'}, "
            f"Kotlin={compat.kotlin_version or 'unknown'})"
        )
        for note in compat.notes:
            print(f"  Compat: {note}")
        for tip in compat.setup_guidance[:3]:
            print(f"  Guide : {tip}")

    from appshield.doctor import get_android_keystore_doctor_report

    ks_doc = get_android_keystore_doctor_report(config=config)
    print("-----------------------------------------------------------------")
    print("Android Keystore Status (FR-022 Opt-In Device Key Protection):")
    print(f"  Config Status                 : {ks_doc['config_status']}")
    print(
        f"  Local Observed Security Level : {ks_doc['local_observed_security_level']}"
    )
    print(f"  Runtime Verification Status   : {ks_doc['runtime_verification_status']}")
    print(
        f"  Hardware Attestation Verified : {ks_doc['hardware_attestation_verified']}"
    )
    print(
        f"  Policy                        : preferred={ks_doc['preferred_security_level']}, "
        f"fallback={ks_doc['fallback_policy']}"
    )
    for hint in ks_doc.get("recovery_instructions", [])[:2]:
        print(f"  Recovery/Note                 : {hint}")

    print("-----------------------------------------------------------------")
    if all_required_ok:
        print("Status: All required prerequisites are met.")
        return 0
    else:
        print(
            "Status: Missing required dependencies. Please see remediation hints above."
        )
        return 1


def cmd_protect(
    config_path: Path,
    project_dir: Path | None = None,
    output_dir: Path | None = None,
    platform: Path | None = None,
    overwrite: bool = False,
    allow_production_signing: bool = False,
    allow_network_dependencies: bool = False,
    mapping_out: Path | None = None,
    native_symbols_out: Path | None = None,
    profile: str | None = None,
    artifact_format: str | None = None,
    bundletool_path: Path | None = None,
    evidence_signing_key: Path | None = None,
) -> int:
    """Handle `appshield protect` command."""
    print("AppShield Protect: Validating configuration and prerequisites...")

    try:
        config = load_config(config_path)
    except ConfigNotFoundError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1
    except ConfigValidationError as e:
        print(f"Configuration Validation Error: {e}", file=sys.stderr)
        return 1
    except ConfigError as e:
        print(f"Configuration Error: {e}", file=sys.stderr)
        return 1

    # Apply CLI overrides if specified
    if project_dir:
        config.input.project_dir = project_dir.resolve()
    if output_dir:
        config.output.dir = output_dir.resolve()
    if platform:
        config.platform = str(platform)
    if overwrite:
        config.output.overwrite_existing = True
    if profile:
        from appshield.config import apply_protection_profile

        try:
            apply_protection_profile(config, profile)
        except ConfigValidationError as e:
            print(f"Configuration Validation Error: {e}", file=sys.stderr)
            return 1
        print(f"  - Profile      : {config.profile} (CLI override)")
    elif config.profile:
        print(f"  - Profile      : {config.profile}")
    if allow_network_dependencies:
        config.android.offline = False
        print(
            "  [NOTICE] Network dependency access explicitly authorized by developer (--allow-network-dependencies).\n"
            "           Gradle will resolve dependencies during this full protection build in the staging sandbox."
        )
    if artifact_format:
        config.android.artifact_format = artifact_format
        if artifact_format == "aab" and config.android.gradle_task == "assembleRelease":
            config.android.gradle_task = "bundleRelease"
        elif artifact_format == "apk" and config.android.gradle_task == "bundleRelease":
            config.android.gradle_task = "assembleRelease"
    if bundletool_path is not None:
        config.android.bundletool_path = bundletool_path.resolve()

    print(f"  - Project Name : {config.project_name}")
    print(f"  - Platform     : {config.platform}")
    print(f"  - Input Dir    : {config.input.project_dir}")
    print(f"  - Output Dir   : {config.output.dir}")

    # Validate target platform
    if config.platform not in ("android", "windows", "ios"):
        print(
            f"Error: Platform '{config.platform}' is not supported.",
            file=sys.stderr,
        )
        return 1

    # Validate that input project directory exists
    if not config.input.project_dir.exists():
        print(
            f"Error: Input project directory does not exist: '{config.input.project_dir}'",
            file=sys.stderr,
        )
        return 1

    if not config.input.project_dir.is_dir():
        print(
            f"Error: Input project path is not a directory: '{config.input.project_dir}'.",
            file=sys.stderr,
        )
        return 1

    if config.platform in ("windows", "ios"):
        from appshield.adapters.ios import IosPipelineAdapter
        from appshield.adapters.windows import WindowsPipelineAdapter

        plat_adapter = (
            WindowsPipelineAdapter()
            if config.platform == "windows"
            else IosPipelineAdapter()
        )
        try:
            result = plat_adapter.stage_and_protect(
                config=config,
                allow_production_signing=allow_production_signing,
            )
        except (AppShieldError, OSError) as e:
            print(f"Operational Error ({type(e).__name__}): {e}", file=sys.stderr)
            return 1
        for log_msg in result.logs:
            print(f"  [PIPELINE] {log_msg}")
        print("-----------------------------------------------------------------")
        if not result.success:
            print("Verification Status: REJECTED")
            print(
                f"Protection FAILED: {result.error_message or 'Platform pipeline failed'}",
                file=sys.stderr,
            )
            return 1
        print(f"Protection SUCCEEDED: '{result.protected_artifact_path}'")
        print(f"  - Platform       : {config.platform}")
        print(f"  - Protection Tier: {result.protection_tier}")
        if result.audit_report_path:
            print(f"Audit Report: '{result.audit_report_path}'")
        return 0

    # Validate output destination and check overwrite guard
    artifact_ext = "aab" if config.android.artifact_format == "aab" else "apk"
    expected_artifact_name = (
        f"{config.project_name}-{config.android.build_variant}-protected.{artifact_ext}"
    )
    try:
        target_output = validate_output_destination(
            config.output.dir,
            expected_artifact_name,
            allow_overwrite=config.output.overwrite_existing,
        )
        print(f"  - Target File  : {target_output}")
        if mapping_out is not None:
            mapping_out_resolved = mapping_out.resolve()
            if mapping_out_resolved.exists() and not config.output.overwrite_existing:
                raise OverwriteError(
                    f"Destination mapping file already exists: '{mapping_out_resolved}'. "
                    "AppShield will not overwrite existing mapping files without authorization. "
                    "Use '--overwrite' or set 'output.overwrite_existing: true' to permit overwriting."
                )
            print(f"  - Mapping Out  : {mapping_out_resolved}")
        if native_symbols_out is not None:
            sym_out_resolved = native_symbols_out.resolve()
            out_dir_resolved = config.output.dir.resolve()
            if sym_out_resolved == out_dir_resolved or sym_out_resolved.is_relative_to(
                out_dir_resolved
            ):
                print(
                    f"Configuration Error: '--native-symbols-out' ('{sym_out_resolved}') "
                    f"must not be inside distributable output directory '{out_dir_resolved}'.",
                    file=sys.stderr,
                )
                return 1
            if (
                sym_out_resolved.exists()
                and not config.output.overwrite_existing
                and (sym_out_resolved.is_file() or any(sym_out_resolved.iterdir()))
            ):
                raise OverwriteError(
                    f"Destination native symbols path already exists: '{sym_out_resolved}'. "
                    "AppShield will not overwrite existing private symbol artifacts without authorization. "
                    "Use '--overwrite' or set 'output.overwrite_existing: true'."
                )
            print(f"  - Native Syms  : {sym_out_resolved}")
        for report_name in ("audit_report.json", "audit_report.md"):
            rep_path = (config.output.dir / report_name).resolve()
            if rep_path.exists() and not config.output.overwrite_existing:
                raise OverwriteError(
                    f"Destination report file already exists: '{rep_path}'. "
                    "AppShield will not overwrite existing report files without authorization. "
                    "Use '--overwrite' or set 'output.overwrite_existing: true' to permit overwriting."
                )
    except OverwriteError as e:
        print(f"Overwrite Protection Error: {e}", file=sys.stderr)
        return 1

    ev_signing_priv_b64: str | None = None
    if evidence_signing_key is not None:
        from appshield.licensing import LicensingError, normalize_private_key_b64

        if not evidence_signing_key.is_file():
            print(
                f"Evidence Signing Key Error: Private key not found: '{evidence_signing_key}'",
                file=sys.stderr,
            )
            return 1
        try:
            ev_signing_priv_b64 = normalize_private_key_b64(
                evidence_signing_key.read_text(encoding="utf-8")
            )
        except (OSError, LicensingError) as exc:
            print(f"Evidence Signing Key Error: {exc}", file=sys.stderr)
            return 1

    # Check prerequisites via doctor checks
    doctor_res = cmd_doctor(config.input.project_dir, config=config)
    print("-----------------------------------------------------------------")
    if doctor_res != 0:
        print(
            "PREFLIGHT VALIDATION: FAILED (Missing environment prerequisites).",
            file=sys.stderr,
        )
        return doctor_res

    print("PREFLIGHT VALIDATION: SUCCESSFUL.")
    print("Starting Android Gradle + R8 protection workflow...")
    print("-----------------------------------------------------------------")

    from appshield.adapters.flutter import FlutterAndroidAdapter
    from appshield.adapters.react_native import ReactNativeAndroidAdapter
    from appshield.framework_discovery import discover_framework_project

    fw_disc = discover_framework_project(config.input.project_dir)
    adapter: AndroidPipelineAdapter | FlutterAndroidAdapter | ReactNativeAndroidAdapter
    if fw_disc.framework == "flutter":
        print(
            "  - Framework    : flutter (Android host protection; Dart AOT out of scope)"
        )
        adapter = FlutterAndroidAdapter()
    elif fw_disc.framework == "react_native":
        print(
            "  - Framework    : react_native (Android host protection; JS/Hermes out of scope)"
        )
        adapter = ReactNativeAndroidAdapter()
    else:
        adapter = AndroidPipelineAdapter()
    try:
        result = adapter.stage_and_protect(
            config=config,
            mapping_out=mapping_out,
            native_symbols_out=native_symbols_out,
            allow_production_signing=allow_production_signing,
        )
    except OverwriteError as e:
        print(f"Overwrite Protection Error: {e}", file=sys.stderr)
        return 1
    except (
        AppShieldError,
        GradleError,
        SigningError,
        DexError,
        MappingParseError,
        OSError,
    ) as e:
        print(f"Operational Error ({type(e).__name__}): {e}", file=sys.stderr)
        return 1

    for log_msg in result.logs:
        print(f"  [PIPELINE] {log_msg}")

    if result.verification_report is not None:
        print()
        print(format_report_terminal(result.verification_report))

    print("-----------------------------------------------------------------")
    if not result.success:
        err_msg = result.error_message or "Protection pipeline failed"
        print("Verification Status: REJECTED")
        print(f"Protection FAILED: {err_msg}", file=sys.stderr)
        return 1

    if result.protected_artifact_path is None:
        print(
            "Verification Status: UNVERIFIED (Unverified artifact was NOT exported as protected)"
        )
        print(
            "Protection completed WITHOUT exporting protected APK "
            "(command exited 0 per 'verification.fail_on_check_failure: false' on non-mandatory check failure)."
        )
        if result.audit_report_path:
            print(f"Audit Report: '{result.audit_report_path}'")
        return 0

    if result.verification_report is not None:
        print(f"Verification Status: {result.verification_report.verification_status}")
    else:
        print("Verification Status: PROTECTED")
    print(f"Protection SUCCEEDED: '{result.protected_artifact_path}'")
    if result.verification_report is not None:
        print(
            f"  - Build Succeeded            : {'YES' if result.verification_report.build_succeeded else 'NO'}"
        )
        print(
            f"  - Symbol Obfuscation (R8)    : {'YES' if result.verification_report.is_symbol_verified else 'NO'}"
        )
        print(
            f"  - Vault Protection (System B): {result.verification_report.vault_verification_status}"
        )
        print(
            f"  - Native Protection (Sys C)  : {result.verification_report.native_verification_status}"
        )
        print(
            f"  - JNI Protection (Sys C4)    : {result.verification_report.jni_verification_status}"
        )
        print(
            f"  - 16 KB Page-Size (Sys C5)   : {result.verification_report.page_size_16k_status}"
        )
        print(
            f"  - Native Integrity (Sys C6)  : {result.verification_report.native_integrity_status}"
        )
        print(
            f"  - Runtime Defense (Sys D)    : {result.verification_report.runtime_defense_status}"
        )
        print(
            f"  - Licensing (Sys E)          : {result.verification_report.licensing_status}"
        )
        print(
            f"  - Protection Tier            : {result.verification_report.protection_tier}"
        )
        print(
            f"  - Code-Protection Verified   : {'YES' if result.verification_report.is_verified_protected else 'NO'}"
        )
        print(
            f"  - Android Installation Ready : {result.verification_report.installation_readiness_status}"
        )
    if result.audit_report_path:
        print(f"Audit Report: '{result.audit_report_path}'")
    if ev_signing_priv_b64 is not None:
        ev_sidecar = (
            result.protected_artifact_path.parent
            / f"{result.protected_artifact_path.stem}.evidence.json"
        )
        if ev_sidecar.is_file():
            from appshield.evidence_bundle import (
                EvidenceBundleError,
                export_portable_evidence_bundle,
                sign_portable_evidence_bundle,
            )
            from appshield.licensing import LicensingError, strict_json_loads

            try:
                raw_bundle = strict_json_loads(ev_sidecar.read_text(encoding="utf-8"))
                signed_bundle = sign_portable_evidence_bundle(
                    raw_bundle, ev_signing_priv_b64
                )
                export_portable_evidence_bundle(
                    signed_bundle, ev_sidecar, allow_overwrite=True
                )
                print(f"Signed Evidence Bundle: '{ev_sidecar}'")
            except (OSError, LicensingError, EvidenceBundleError) as exc:
                print(
                    f"Evidence Signing Error: Failed to sign '{ev_sidecar}': {exc}",
                    file=sys.stderr,
                )
                return 1
    return 0


def cmd_verify(
    artifact_path: Path,
    config_path: Path | None = None,
    mapping_file: Path | None = None,
    output_path: Path | None = None,
    overwrite: bool = False,
    evidence_file: Path | None = None,
    evidence_public_key: Path | None = None,
    strict: bool = False,
) -> int:
    """Handle `appshield verify` command."""
    print("AppShield Verify: Inspecting artifact and running objective checks...")
    print(f"Target Artifact: {artifact_path}")

    resolved_artifact = artifact_path.resolve()
    if not resolved_artifact.exists():
        print(
            f"Operational Error: Target artifact not found: '{resolved_artifact}'",
            file=sys.stderr,
        )
        return 1

    if not resolved_artifact.is_file():
        print(
            f"Operational Error: Target path is not a file: '{resolved_artifact}'",
            file=sys.stderr,
        )
        return 1

    try:
        with open(resolved_artifact, "rb") as af:
            af.read(1)
    except OSError as e:
        print(
            f"Operational Error (ArtifactUnreadable): Cannot read target artifact '{resolved_artifact}': {e}",
            file=sys.stderr,
        )
        return 1

    resolved_mapping: Path | None = None
    if mapping_file is not None:
        resolved_mapping = mapping_file.resolve()
        if not resolved_mapping.exists():
            print(
                f"Operational Error: Mapping file not found: '{resolved_mapping}'",
                file=sys.stderr,
            )
            return 1
        if not resolved_mapping.is_file():
            print(
                f"Operational Error: Mapping path is not a file: '{resolved_mapping}'",
                file=sys.stderr,
            )
            return 1
        try:
            with open(resolved_mapping, "rb") as mf:
                mf.read(1)
        except OSError as e:
            print(
                f"Operational Error (MappingFileUnreadable): Cannot read R8 mapping file '{resolved_mapping}': {e}",
                file=sys.stderr,
            )
            return 1

    project_name = "AppShieldProject"
    signing_config = None
    verification_config: VerificationConfig | None = None
    data_protection_config: DataProtectionConfig | None = None
    native_protection_config = None
    runtime_defense_config = None
    licensing_config = None
    android_keystore_config = None
    expected_package_name = None
    if config_path is not None:
        try:
            cfg = load_config(config_path)
            project_name = cfg.project_name
            verification_config = cfg.verification
            data_protection_config = cfg.data_protection
            native_protection_config = cfg.native_protection
            runtime_defense_config = cfg.runtime_defense
            licensing_config = cfg.licensing
            android_keystore_config = cfg.android_keystore
            expected_package_name = cfg.licensing.expected_package_name
            if cfg.platform == "android" and cfg.android:
                signing_config = cfg.android.signing
        except ConfigError as e:
            print(f"Configuration Error: {e}", file=sys.stderr)
            return 1

    resolved_evidence_path: Path | None = None
    if evidence_file is not None:
        resolved_evidence_path = evidence_file.resolve()
    else:
        sidecar = resolved_artifact.parent / f"{resolved_artifact.stem}.evidence.json"
        if sidecar.is_file():
            resolved_evidence_path = sidecar

    evidence_data: dict[str, Any] | None = None
    if resolved_evidence_path is not None:
        from appshield.evidence_bundle import (
            EvidenceBundleError,
            load_and_validate_evidence_bundle,
        )

        ev_pub_b64: str | None = None
        if evidence_public_key is not None:
            if not evidence_public_key.is_file():
                print(
                    f"Evidence Bundle Error: Public key not found: '{evidence_public_key}'",
                    file=sys.stderr,
                )
                return 1
            ev_pub_b64 = evidence_public_key.read_text(encoding="utf-8")

        try:
            evidence_data = load_and_validate_evidence_bundle(
                resolved_evidence_path,
                resolved_artifact,
                public_key_b64=ev_pub_b64,
            )
            prov = evidence_data.get("_evidence_provenance", "UNVERIFIED_SIDECAR")
            print(
                f"Portable Evidence: '{resolved_evidence_path}' "
                f"(APK SHA-256 matched; provenance={prov})"
            )
        except EvidenceBundleError as e:
            print(f"Evidence Bundle Error: {e}", file=sys.stderr)
            return 1

    ev_vault_applied = False
    ev_vault_ledger = None
    ev_target_hashes: list[str] | None = None
    ev_expected_classes: list[str] | None = None
    ev_expected_entries: list[str] | None = None
    ev_build_id: str | None = None
    ev_native_manifest = None
    ev_native_ledger = None
    ev_jni_discovery = None
    if evidence_data is not None:
        ev_build_id = evidence_data.get("build_id")
        ev_expected_classes = evidence_data.get("expected_fixture_classes") or None
        ev_expected_entries = evidence_data.get("expected_entry_points") or None
        v_ev = evidence_data.get("vault_evidence") or {}
        ev_vault_applied = bool(v_ev.get("vault_applied", False))
        ev_target_hashes = v_ev.get("target_mutf8_sha256") or None
        if ev_vault_applied:
            from appshield.vault_engine import VaultTransformLedger

            ev_vault_ledger = VaultTransformLedger(
                vault_applied=True,
                vault_class=str(v_ev.get("vault_class") or ""),
                vault_descriptor="",
                entries_count=int(v_ev.get("entries_count") or 0),
                transformed_calls_count=int(v_ev.get("transformed_calls_count") or 0),
                classes_visited_count=0,
                classes_transformed_count=0,
                platform_skipped_count=0,
                third_party_skipped_count=0,
                generated_skipped_count=0,
                unclassified_skipped_count=0,
                unsupported_count=0,
                counts_by_category={},
            )
        raw_nat_manifest = evidence_data.get("native_integrity_manifest")
        if isinstance(raw_nat_manifest, dict):
            import json as _json

            from appshield.native_integrity import parse_native_integrity_manifest

            ev_native_manifest = parse_native_integrity_manifest(
                _json.dumps(raw_nat_manifest)
            )
        raw_nat_ev = evidence_data.get("native_protection_evidence")
        if isinstance(raw_nat_ev, dict):
            from appshield.evidence_bundle import deserialize_native_ledger

            ev_native_ledger = deserialize_native_ledger(raw_nat_ev)
        raw_jni_ev = evidence_data.get("jni_discovery_evidence")
        if isinstance(raw_jni_ev, dict):
            from appshield.evidence_bundle import deserialize_jni_discovery

            ev_jni_discovery = deserialize_jni_discovery(raw_jni_ev)

    ev_is_real_build = (
        bool(evidence_data.get("is_real_build", False))
        if evidence_data is not None
        else False
    )
    ev_provenance = (
        str(evidence_data.get("_evidence_provenance", "UNVERIFIED_SIDECAR"))
        if evidence_data is not None
        else "MISSING"
    )

    engine = VerificationEngine(project_name=project_name)
    try:
        report = engine.run_all_checks(
            apk_path=resolved_artifact,
            mapping_file=resolved_mapping,
            signing_config=signing_config,
            build_result=None,
            is_real_build=ev_is_real_build,
            evidence_provenance=ev_provenance,
            expected_fixture_classes=ev_expected_classes,
            expected_entry_points=ev_expected_entries,
            build_id=ev_build_id,
            verification_config=verification_config,
            data_protection_config=data_protection_config,
            vault_applied=ev_vault_applied,
            vault_ledger=ev_vault_ledger,
            protected_target_hashes=ev_target_hashes,
            native_protection_config=native_protection_config,
            native_ledger=ev_native_ledger,
            jni_discovery=ev_jni_discovery,
            native_integrity_manifest=ev_native_manifest,
            runtime_defense_config=runtime_defense_config,
            licensing_config=licensing_config,
            expected_package_name=expected_package_name,
            android_keystore_config=android_keystore_config,
        )
    except (
        AppShieldError,
        GradleError,
        SigningError,
        DexError,
        MappingParseError,
        OSError,
    ) as e:
        print(f"Operational Error ({type(e).__name__}): {e}", file=sys.stderr)
        return 1

    print()
    print(format_report_terminal(report))

    if output_path is not None:
        try:
            exported = export_report_json(
                report, output_path, allow_overwrite=overwrite
            )
            print(f"\nAudit report exported to: '{exported}'")
        except OverwriteError as e:
            print(f"Overwrite Protection Error: {e}", file=sys.stderr)
            return 1
        except OSError as e:
            print(
                f"Operational Error (ReportExportFailed): Failed to write audit report '{output_path}': {e}",
                file=sys.stderr,
            )
            return 1

    policy = evaluate_verification_policy(
        report,
        verification_config,
        require_build_check=False,
        strict=strict,
    )

    print()
    print(f"Static checks: {policy.static_checks_status}")
    print(f"Evidence authenticity: {policy.evidence_authenticity}")
    print(
        f"Protected release verified: {'YES' if policy.protected_release_verified else 'NO'}"
    )
    print(f"Runtime execution: {policy.runtime_execution_status.replace('_', ' ')}")
    print(f"Result: {policy.result_label}")

    if policy.status_label == "PROTECTED":
        print(f"Verification Status: {report.verification_status}")
        print(
            f"  - Symbol Obfuscation (R8)    : {'YES' if report.is_symbol_verified else 'NO'}"
        )
        print(f"  - Vault Protection (System B): {report.vault_verification_status}")
        print(f"  - Protection Tier            : {report.protection_tier}")
        print("Verified Protected Release: YES")
    elif policy.status_label == "STATIC_PASSED":
        print(f"Verification Status: STATIC CHECKS PASSED — {policy.message}")
        print(f"  - Vault Protection (System B): {report.vault_verification_status}")
    elif policy.status_label == "UNVERIFIED":
        print(f"Verification Status: UNVERIFIED — {policy.message}")
    else:
        print(f"Verification Status: REJECTED — {policy.message}")
        print(f"  - Vault Protection (System B): {report.vault_verification_status}")

    print(f"Android Installation Ready: {report.installation_readiness_status}")
    return policy.command_exit_code


def cmd_license(parsed_args: argparse.Namespace) -> int:
    """Handle `appshield license` subcommands offline."""
    from appshield.licensing import (
        LicensingError,
        generate_ecdsa_keypair,
        normalize_public_key_b64,
        sign_license,
        verify_signed_license_text,
    )

    sub = getattr(parsed_args, "license_command", None)
    if not sub:
        print("Usage: appshield license {keygen,sign,verify}", file=sys.stderr)
        return 2
    try:
        if sub == "keygen":
            priv, pub, key_id = generate_ecdsa_keypair(
                parsed_args.private_out,
                parsed_args.public_out,
                overwrite=parsed_args.overwrite,
            )
            print(f"Generated ECDSA P-256 keypair (key_id={key_id}):")
            print(f"  Private key (keep offline): {priv}")
            print(f"  Public key  (embed in APK): {pub}")
            return 0
        if sub == "sign":
            if parsed_args.out.exists() and not parsed_args.overwrite:
                print(
                    f"Overwrite Protection Error: '{parsed_args.out}' exists (pass --overwrite).",
                    file=sys.stderr,
                )
                return 1
            features = tuple(
                f.strip() for f in parsed_args.features.split(",") if f.strip()
            )
            env = sign_license(
                private_key_path=parsed_args.private_key,
                public_key_path=parsed_args.public_key,
                package_name=parsed_args.package_name,
                expected_cert_sha256=parsed_args.cert_sha256,
                enabled_features=features,
                license_id=parsed_args.license_id,
                valid_days=parsed_args.valid_days,
                expires_at=parsed_args.expires_at,
                development_mode=parsed_args.development_mode,
            )
            parsed_args.out.parent.mkdir(parents=True, exist_ok=True)
            parsed_args.out.write_text(env.to_json(indent=2), encoding="utf-8")
            print(
                f"Signed license '{env.claims.license_id}' (key_id={env.key_id}, "
                f"expires={env.claims.expires_at}) -> '{parsed_args.out}'"
            )
            return 0
        if sub == "verify":
            raw_lic = parsed_args.license.read_text(encoding="utf-8")
            pub_b64 = normalize_public_key_b64(
                parsed_args.public_key.read_text(encoding="utf-8")
            )
            status, claims, reasons = verify_signed_license_text(
                raw_lic,
                public_key_b64=pub_b64,
                expected_package_name=parsed_args.package_name,
                expected_cert_sha256=parsed_args.cert_sha256,
            )
            print(f"License Status: {status}")
            if claims is not None:
                print(f"  License ID  : {claims.license_id}")
                print(f"  Package     : {claims.package_name}")
                print(f"  Expires At  : {claims.expires_at}")
                print(f"  Features    : {', '.join(claims.enabled_features)}")
            for reason in reasons:
                print(f"  Note        : {reason}")
            return 0 if status in ("VALID", "DEVELOPMENT_VALID") else 1
        if sub == "inspect":
            from appshield.key_lifecycle import load_key_registry
            from appshield.licensing import inspect_license_status

            raw_lic = parsed_args.license.read_text(encoding="utf-8")
            pub_b64 = normalize_public_key_b64(
                parsed_args.public_key.read_text(encoding="utf-8")
            )
            revoked_ids: set[str] | None = None
            if parsed_args.registry is not None:
                revoked_ids = load_key_registry(parsed_args.registry).revoked_key_ids()
            info = inspect_license_status(
                raw_lic,
                public_key_b64=pub_b64,
                expected_package_name=parsed_args.package_name,
                expected_cert_sha256=parsed_args.cert_sha256,
                revoked_key_ids=revoked_ids,
            )
            print(f"License Status  : {info['status']}")
            print(f"  License ID    : {info['license_id']}")
            print(f"  Package       : {info['package_name']}")
            print(f"  Expires At    : {info['expires_at']}")
            print(f"  Days Remaining: {info['days_remaining']}")
            print(f"  Near Expiry   : {info['near_expiry']}")
            print(f"  Dev Mode      : {info['development_mode']}")
            for reason in info["reasons"]:
                print(f"  Note          : {reason}")
            return 0 if info["status"] in ("VALID", "DEVELOPMENT_VALID") else 1
    except (LicensingError, OSError) as exc:
        print(f"Licensing Error: {exc}", file=sys.stderr)
        return 1
    return 2


def cmd_evidence(parsed_args: argparse.Namespace) -> int:
    """Handle `appshield evidence` subcommands offline."""
    from appshield.evidence_bundle import (
        EvidenceBundleError,
        export_portable_evidence_bundle,
        load_and_validate_evidence_bundle,
        sign_portable_evidence_bundle,
    )
    from appshield.licensing import (
        LicensingError,
        normalize_private_key_b64,
        strict_json_loads,
    )

    sub = getattr(parsed_args, "evidence_command", None)
    if not sub:
        print("Usage: appshield evidence {sign,verify}", file=sys.stderr)
        return 2
    try:
        if sub == "sign":
            if not parsed_args.evidence.is_file():
                print(
                    f"Evidence Bundle Error: File not found: '{parsed_args.evidence}'",
                    file=sys.stderr,
                )
                return 1
            if not parsed_args.private_key.is_file():
                print(
                    f"Evidence Signing Error: Private key not found: '{parsed_args.private_key}'",
                    file=sys.stderr,
                )
                return 1
            dest = (
                parsed_args.out if parsed_args.out is not None else parsed_args.evidence
            )
            if dest.exists() and not parsed_args.overwrite:
                print(
                    f"Overwrite Protection Error: '{dest}' exists (pass --overwrite).",
                    file=sys.stderr,
                )
                return 1
            raw_bundle = strict_json_loads(
                parsed_args.evidence.read_text(encoding="utf-8")
            )
            priv_b64 = normalize_private_key_b64(
                parsed_args.private_key.read_text(encoding="utf-8")
            )
            signed = sign_portable_evidence_bundle(raw_bundle, priv_b64)
            export_portable_evidence_bundle(
                signed, dest, allow_overwrite=parsed_args.overwrite
            )
            print(f"Signed portable evidence bundle written to: '{dest}'")
            return 0
        if sub == "verify":
            if not parsed_args.artifact.is_file():
                print(
                    f"Evidence Bundle Error: Artifact not found: '{parsed_args.artifact}'",
                    file=sys.stderr,
                )
                return 1
            pub_b64: str | None = None
            if parsed_args.public_key is not None:
                if not parsed_args.public_key.is_file():
                    print(
                        f"Evidence Bundle Error: Public key not found: '{parsed_args.public_key}'",
                        file=sys.stderr,
                    )
                    return 1
                pub_b64 = parsed_args.public_key.read_text(encoding="utf-8")
            bundle = load_and_validate_evidence_bundle(
                parsed_args.evidence,
                parsed_args.artifact,
                public_key_b64=pub_b64,
            )
            prov = bundle.get("_evidence_provenance", "UNVERIFIED_SIDECAR")
            print(
                f"Evidence Bundle Verified: '{parsed_args.evidence}' "
                f"(artifact SHA-256 matched; provenance={prov})"
            )
            return 0
    except (EvidenceBundleError, LicensingError, OSError) as exc:
        print(f"Evidence Error: {exc}", file=sys.stderr)
        return 1
    return 2


def cmd_keys(parsed_args: argparse.Namespace) -> int:
    """Handle `appshield keys` lifecycle subcommands."""
    from appshield.key_lifecycle import (
        KeyLifecycleError,
        KeyRegistry,
        assess_android_keystore_readiness,
        assess_hardware_backed_keystore,
        load_key_registry,
        register_public_key,
        revoke_key,
        rotate_ecdsa_keypair,
        save_key_registry,
    )
    from appshield.licensing import LicensingError

    sub = getattr(parsed_args, "keys_command", None)
    if not sub:
        print(
            "Usage: appshield keys {register,rotate,revoke,list,assess-hardware}",
            file=sys.stderr,
        )
        return 2
    try:
        if sub == "assess-hardware":
            info = assess_hardware_backed_keystore()
            ks_info = assess_android_keystore_readiness()
            print(f"Host Platform             : {info.host_platform}")
            print(
                f"Host Hardware Keystore    : {'SUPPORTED' if info.host_hardware_keystore_supported else 'NOT IMPLEMENTED'}"
            )
            print(
                f"Android TEE / StrongBox   : {info.android_tee_strongbox_applicable}"
            )
            print(f"Host KMS / HSM            : {info.host_kms_hsm_required}")
            print(f"Summary                   : {info.summary}")
            print(f"Android Keystore Status   : {ks_info['status']}")
            print(
                f"Hardware Attestation      : {'VERIFIED' if ks_info['android_keystore_attestation_verified'] else 'UNVERIFIED (requires live device attestation)'}"
            )
            return 0
        if sub == "register":
            reg = (
                load_key_registry(parsed_args.registry)
                if parsed_args.registry.exists()
                else KeyRegistry()
            )
            meta = register_public_key(
                reg,
                public_key_path=parsed_args.public_key,
                role=parsed_args.role,
                owner=parsed_args.owner,
            )
            save_key_registry(reg, parsed_args.registry)
            print(
                f"Registered key '{meta.key_id}' (role={meta.role}, owner={meta.owner})"
            )
            return 0
        if sub == "rotate":
            reg = load_key_registry(parsed_args.registry)
            new_meta, priv_p, pub_p = rotate_ecdsa_keypair(
                reg,
                old_key_id=parsed_args.old_key_id,
                new_private_out=parsed_args.new_private_out,
                new_public_out=parsed_args.new_public_out,
                owner=parsed_args.owner,
                overwrite=parsed_args.overwrite,
            )
            save_key_registry(reg, parsed_args.registry)
            print(
                f"Rotated '{parsed_args.old_key_id}' -> '{new_meta.key_id}' "
                f"(priv='{priv_p}', pub='{pub_p}')"
            )
            return 0
        if sub == "revoke":
            reg = load_key_registry(parsed_args.registry)
            meta = revoke_key(reg, key_id=parsed_args.key_id, reason=parsed_args.reason)
            save_key_registry(reg, parsed_args.registry)
            print(f"Revoked key '{meta.key_id}' (reason={meta.revocation_reason})")
            return 0
        if sub == "list":
            reg = load_key_registry(parsed_args.registry)
            for meta in reg.keys.values():
                print(
                    f"{meta.key_id}  role={meta.role}  status={meta.status}  owner={meta.owner}"
                )
            return 0
    except (KeyLifecycleError, LicensingError, OSError) as exc:
        print(f"Key Lifecycle Error: {exc}", file=sys.stderr)
        return 1
    return 2


def main(args: list[str] | None = None) -> int:
    """CLI entrypoint."""
    parser = build_parser()
    parsed_args = parser.parse_args(args)

    if not parsed_args.command:
        parser.print_help()
        return 0

    if parsed_args.command == "info":
        return cmd_info()
    elif parsed_args.command == "doctor":
        doc_cfg = None
        doc_proj = parsed_args.project_dir
        if parsed_args.config is not None:
            try:
                doc_cfg = load_config(parsed_args.config)
                if doc_proj is None:
                    doc_proj = doc_cfg.input.project_dir
            except ConfigError as exc:
                print(f"Configuration Error: {exc}", file=sys.stderr)
                return 1
        return cmd_doctor(doc_proj, config=doc_cfg)
    elif parsed_args.command == "protect":
        return cmd_protect(
            config_path=parsed_args.config,
            project_dir=parsed_args.project_dir,
            output_dir=parsed_args.output_dir,
            platform=parsed_args.platform,
            overwrite=parsed_args.overwrite,
            allow_production_signing=parsed_args.allow_production_signing,
            allow_network_dependencies=parsed_args.allow_network_dependencies,
            mapping_out=parsed_args.mapping_out,
            native_symbols_out=parsed_args.native_symbols_out,
            profile=parsed_args.profile,
            artifact_format=parsed_args.artifact_format,
            bundletool_path=parsed_args.bundletool,
            evidence_signing_key=parsed_args.evidence_signing_key,
        )
    elif parsed_args.command == "verify":
        return cmd_verify(
            artifact_path=parsed_args.artifact,
            config_path=parsed_args.config,
            mapping_file=parsed_args.mapping_file,
            output_path=parsed_args.output,
            overwrite=parsed_args.overwrite,
            evidence_file=parsed_args.evidence,
            evidence_public_key=parsed_args.evidence_public_key,
            strict=parsed_args.strict,
        )
    elif parsed_args.command == "license":
        return cmd_license(parsed_args)
    elif parsed_args.command == "evidence":
        return cmd_evidence(parsed_args)
    elif parsed_args.command == "keys":
        return cmd_keys(parsed_args)

    return 0


if __name__ == "__main__":
    sys.exit(main())
