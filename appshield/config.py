"""
AppShield Configuration Loader and Validator.
Handles YAML/JSON configuration files, validation against the Phase 2 schema,
safe output path checks, and overwrite protection.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

try:
    import yaml

    HAVE_YAML = True
except ImportError:  # pragma: no cover
    HAVE_YAML = False


# Default sensitive and build cache patterns excluded when copying to staging workspace
DEFAULT_STAGING_EXCLUDE_PATTERNS: list[str] = [
    ".git/**",
    ".git",
    "build/**",
    "**/build/**",
    ".gradle/**",
    "**/*.jks",
    "**/*.keystore",
    "local.properties",
    "**/*.env*",
    "**/google-services.json",
    ".appshield_staging/**",
    ".appshield_staging",
]
DEFAULT_EXCLUDE_PATTERNS = DEFAULT_STAGING_EXCLUDE_PATTERNS

# Default paths deliberately excluded from source-immutability SHA-256 verification.
#
# Deliberately excluded paths and reasons:
# 1. '.git/**', '.git': VCS internal repository data containing dynamic files (e.g. index.lock,
#    loose objects, ref updates, fetch/pack logs) that may fluctuate during background Git
#    operations or IDE version control integrations. These are VCS internals, not application source.
# 2. '.appshield_staging/**', '.appshield_staging': Ephemeral staging workspace directories
#    managed by AppShield itself if configured within the project directory.
# 3. '.appshield_cache/**', '.appshield_cache': Ephemeral cache files managed by AppShield.
#
# CRITICAL SECURITY INVARIANT:
# Sensitive files (*.jks, *.keystore, local.properties, *.env*, google-services.json) are NEVER
# excluded from source-immutability verification. They must remain bit-for-bit identical in the
# original source project throughout all operations.
DEFAULT_IMMUTABILITY_EXCLUDE_PATTERNS: list[str] = [
    ".git/**",
    ".git",
    ".appshield_staging/**",
    ".appshield_staging",
    ".appshield_cache/**",
    ".appshield_cache",
]

PROJECT_NAME_REGEX = re.compile(r"^[a-zA-Z0-9_-]+$")
ENV_VAR_REGEX = re.compile(r"^[A-Z_][A-Z0-9_]*$")
GRADLE_TASK_TOKEN_REGEX = re.compile(r"^[a-zA-Z0-9:_.-]+$")

CANONICAL_VERIFICATION_CHECKS: tuple[str, ...] = (
    "build_execution",
    "apk_structure",
    "symbol_renaming_ratio",
    "signature_integrity",
    "package_alignment",
    "string_pool_inspection",
    "structural_decompilation_info",
)

OPTIONAL_VERIFICATION_CHECKS: tuple[str, ...] = (
    "vault_verification",
    "native_verification",
    "jni_verification",
    "native_16k_compliance",
    "native_integrity",
    "runtime_defense",
    "licensing",
    "authenticity",
    "android_keystore",
)

CHECK_KEY_TO_ID: dict[str, str] = {
    "build_execution": "CHK-BLD-01",
    "apk_structure": "CHK-APK-01",
    "symbol_renaming_ratio": "CHK-SYM-01",
    "signature_integrity": "CHK-SIG-01",
    "package_alignment": "CHK-ALN-01",
    "string_pool_inspection": "CHK-STR-01",
    "structural_decompilation_info": "CHK-CMP-01",
    "vault_verification": "CHK-VLT-01",
    "native_verification": "CHK-NAT-01",
    "jni_verification": "CHK-JNI-01",
    "native_16k_compliance": "CHK-NAT-16K",
    "native_integrity": "CHK-NAT-INT",
    "runtime_defense": "CHK-RTD-01",
    "licensing": "CHK-LIC-01",
    "authenticity": "CHK-AUTH-01",
    "android_keystore": "CHK-KS-01",
}

SUPPORTED_SELECTION_MODES: tuple[str, ...] = ("explicit", "all_app_classes")
SUPPORTED_CONCAT_MODES: tuple[str, ...] = ("desugar", "exclude", "fail")
SUPPORTED_NATIVE_MODES: tuple[str, ...] = ("discover", "inspect", "compile", "protect")
SUPPORTED_RUNTIME_DEFENSE_MODES: tuple[str, ...] = ("monitor", "enforce")
SUPPORTED_LICENSING_MODES: tuple[str, ...] = ("enforce", "monitor", "development")
SUPPORTED_KEYSTORE_SECURITY_LEVELS: tuple[str, ...] = ("strongbox", "tee", "software")
SUPPORTED_KEYSTORE_FALLBACK_POLICIES: tuple[str, ...] = (
    "fail_closed",
    "tee_only",
    "allow_software",
)
NATIVE_EXPORT_SYMBOL_REGEX = re.compile(r"^[A-Za-z_][A-Za-z0-9_*?]*$")
SUPPORTED_ANDROID_ABIS: tuple[str, ...] = (
    "arm64-v8a",
    "armeabi-v7a",
    "x86_64",
    "x86",
)
DEFAULT_MAX_STRING_LENGTH_BYTES: int = 16_384
MAX_DEX_MUTF8_STRING_BYTES: int = 65_535
DATA_PROTECTION_TARGET_IDENTIFIER_REGEX = re.compile(
    r"^[a-zA-Z_$][a-zA-Z0-9_$.*#<>-]*$"
)
VAULT_PACKAGE_REGEX = re.compile(
    r"^[a-zA-Z_][a-zA-Z0-9_]*(?:\.[a-zA-Z_][a-zA-Z0-9_]*)+$"
)
FORBIDDEN_VAULT_PACKAGE_PREFIXES: tuple[str, ...] = (
    "android.",
    "androidx.",
    "java.",
    "javax.",
    "kotlin.",
    "kotlinx.",
    "dalvik.",
    "sun.",
    "com.android.",
)

MANDATORY_ACCEPTANCE_CHECK_IDS: frozenset[str] = frozenset(
    {
        "CHK-BLD-01",
        "CHK-APK-01",
        "CHK-SYM-01",
        "CHK-ALN-01",
    }
)


class AppShieldError(Exception):
    """Base exception for all AppShield errors."""


class ConfigError(AppShieldError):
    """Raised when configuration cannot be loaded or parsed."""


class ConfigNotFoundError(ConfigError):
    """Raised when the specified configuration file does not exist."""


class ConfigValidationError(ConfigError):
    """Raised when configuration values fail schema or safety validation."""


class OverwriteError(AppShieldError):
    """Raised when an output artifact would overwrite an existing file without authorization."""


@dataclass
class InputConfig:
    project_dir: Path
    verify_source_immutability: bool = True
    exclude_patterns: list[str] = field(
        default_factory=lambda: list(DEFAULT_EXCLUDE_PATTERNS)
    )
    immutability_exclude_patterns: list[str] = field(
        default_factory=lambda: list(DEFAULT_IMMUTABILITY_EXCLUDE_PATTERNS)
    )


@dataclass
class OutputConfig:
    dir: Path = field(default_factory=lambda: Path("./dist/protected"))
    overwrite_existing: bool = False


@dataclass
class SigningConfig:
    enabled: bool = False
    is_production: bool = False
    keystore_path: Path | None = None
    key_alias: str | None = None
    keystore_password_env: str | None = None
    key_password_env: str | None = None
    play_app_signing_cert_sha256: str | None = None


@dataclass
class AndroidConfig:
    project_type: str = "gradle"
    build_variant: str = "release"
    gradle_task: str = "assembleRelease"
    artifact_format: str = "apk"
    bundletool_path: Path | None = None
    r8_rules_file: Path | None = None
    offline: bool = True
    signing: SigningConfig = field(default_factory=SigningConfig)


@dataclass
class VerificationConfig:
    """
    Post-protection verification policy configuration.

    `fail_on_check_failure` governs command exit behavior ONLY for non-mandatory
    check failures (such as heuristic `string_pool_inspection`) once all applicable
    mandatory checks pass. Mandatory security checks (`build_execution`,
    `apk_structure`, `symbol_renaming_ratio`, `package_alignment`, plus
    `signature_integrity` when signing is enabled) cannot be bypassed by setting
    `fail_on_check_failure: false`, and an unverified APK is never exported as a
    protected release.
    """

    enabled: bool = True
    fail_on_check_failure: bool = True
    checks: list[str] = field(
        default_factory=lambda: list(CANONICAL_VERIFICATION_CHECKS)
    )


MODULE_PATH_REGEX = re.compile(r"^:?[a-zA-Z0-9_.-]+(?::[a-zA-Z0-9_.-]+)*$")
ALLOWED_DATA_PROTECTION_KEYS: frozenset[str] = frozenset(
    {
        "enabled",
        "selection_mode",
        "include_packages",
        "include_classes",
        "exclude_packages",
        "exclude_classes",
        "exclude_patterns",
        "explicit_targets",
        "include_modules",
        "exclude_modules",
        "include_third_party_packages",
        "max_string_length_bytes",
        "fail_on_unsupported",
        "fail_on_partial_coverage",
        "concat_mode",
        "vault_package",
        "emit_diagnostics",
        "redact_diagnostics",
        "vault_assets",
        "asset_include_patterns",
        "asset_exclude_patterns",
    }
)

PROTECTION_PROFILES: tuple[str, ...] = ("standard", "enhanced", "maximum")


@dataclass
class DataProtectionConfig:
    """
    System B data and string protection policy configuration.

    Disabled by default (`enabled: false`) so baseline R8 protection workflows remain
    unaffected unless explicitly enabled. When enabled, configures pre-R8 AES-256-GCM
    string Vault instrumentation, compatibility exclusions, and CHK-VLT-01 auditing.
    """

    enabled: bool = False
    selection_mode: str = "explicit"
    include_packages: list[str] = field(default_factory=list)
    include_classes: list[str] = field(default_factory=list)
    exclude_packages: list[str] = field(default_factory=list)
    exclude_classes: list[str] = field(default_factory=list)
    exclude_patterns: list[str] = field(default_factory=list)
    explicit_targets: list[str] = field(default_factory=list)
    include_modules: list[str] = field(default_factory=list)
    exclude_modules: list[str] = field(default_factory=list)
    include_third_party_packages: list[str] = field(default_factory=list)
    max_string_length_bytes: int = DEFAULT_MAX_STRING_LENGTH_BYTES
    fail_on_unsupported: bool = False
    fail_on_partial_coverage: bool = False
    concat_mode: str = "desugar"
    vault_package: str = ""
    emit_diagnostics: bool = True
    redact_diagnostics: bool = True
    vault_assets: bool = False
    asset_include_patterns: list[str] = field(
        default_factory=lambda: ["*.json", "*.txt", "*.bin"]
    )
    asset_exclude_patterns: list[str] = field(default_factory=lambda: ["appshield_*"])


def validate_data_protection_invariants(dp_cfg: DataProtectionConfig) -> list[str]:
    """Return invariant violation messages for a constructed `DataProtectionConfig`."""
    errors: list[str] = []
    if dp_cfg.selection_mode not in SUPPORTED_SELECTION_MODES:
        errors.append(f"Unsupported selection_mode '{dp_cfg.selection_mode}'.")
    if dp_cfg.selection_mode == "all_app_classes" and (
        dp_cfg.include_packages or dp_cfg.include_classes or dp_cfg.explicit_targets
    ):
        errors.append(
            "selection_mode 'all_app_classes' conflicts with non-empty "
            "'include_packages', 'include_classes', or 'explicit_targets'."
        )
    if dp_cfg.concat_mode not in SUPPORTED_CONCAT_MODES:
        errors.append(f"Unsupported concat_mode '{dp_cfg.concat_mode}'.")
    if (
        isinstance(dp_cfg.max_string_length_bytes, bool)
        or not isinstance(dp_cfg.max_string_length_bytes, int)
        or dp_cfg.max_string_length_bytes < 1
        or dp_cfg.max_string_length_bytes > MAX_DEX_MUTF8_STRING_BYTES
    ):
        errors.append(
            f"max_string_length_bytes ({dp_cfg.max_string_length_bytes}) out of bounds "
            f"[1..{MAX_DEX_MUTF8_STRING_BYTES}]."
        )
    if not dp_cfg.redact_diagnostics:
        errors.append("redact_diagnostics must remain true to prevent secret leakage.")
    if dp_cfg.vault_package:
        vp = dp_cfg.vault_package.strip()
        if not VAULT_PACKAGE_REGEX.match(vp) or vp.startswith(
            FORBIDDEN_VAULT_PACKAGE_PREFIXES
        ):
            errors.append(
                f"Invalid vault_package '{dp_cfg.vault_package}': must be a valid non-framework Java package."
            )
    return errors


def _validate_string_list_field(
    raw_value: Any,
    field_path: str,
    *,
    pattern: re.Pattern[str] | None = None,
    pattern_hint: str | None = None,
    reject_duplicates: bool = False,
) -> list[str]:
    """Validate an optional list of non-empty strings, deduplicated preserving order."""
    if raw_value is None:
        return []
    if not isinstance(raw_value, list) or not all(
        isinstance(item, str) for item in raw_value
    ):
        raise ConfigValidationError(f"'{field_path}' must be a list of strings.")

    validated: list[str] = []
    for item in raw_value:
        trimmed = item.strip()
        if not trimmed:
            raise ConfigValidationError(
                f"'{field_path}' cannot contain empty or whitespace-only entries."
            )
        if pattern is not None and not pattern.match(trimmed):
            hint = f" ({pattern_hint})" if pattern_hint else ""
            raise ConfigValidationError(
                f"Invalid entry '{trimmed}' in '{field_path}'{hint}."
            )
        if trimmed in validated:
            if reject_duplicates:
                raise ConfigValidationError(
                    f"Duplicate entry '{trimmed}' in '{field_path}'."
                )
        else:
            validated.append(trimmed)
    return validated


def validate_data_protection_config(raw_dp: Any) -> DataProtectionConfig:
    """Validate and parse the optional `data_protection` configuration section."""
    if raw_dp is None:
        return DataProtectionConfig()
    if not isinstance(raw_dp, dict):
        raise ConfigValidationError("'data_protection' section must be a dictionary.")

    unknown_keys = sorted(set(raw_dp.keys()) - ALLOWED_DATA_PROTECTION_KEYS)
    if unknown_keys:
        raise ConfigValidationError(
            f"Unknown key(s) in 'data_protection': {', '.join(unknown_keys)}. "
            f"Supported keys: {', '.join(sorted(ALLOWED_DATA_PROTECTION_KEYS))}."
        )

    bool_values: dict[str, bool] = {}
    for key, default in (
        ("enabled", False),
        ("fail_on_unsupported", False),
        ("fail_on_partial_coverage", False),
        ("emit_diagnostics", True),
        ("redact_diagnostics", True),
        ("vault_assets", False),
    ):
        raw_bool = raw_dp.get(key, default)
        if not isinstance(raw_bool, bool):
            raise ConfigValidationError(f"'data_protection.{key}' must be a boolean.")
        bool_values[key] = raw_bool

    if not bool_values["redact_diagnostics"]:
        raise ConfigValidationError(
            "'data_protection.redact_diagnostics' must remain true to prevent exposing "
            "plaintext target secrets in diagnostics."
        )

    raw_mode = raw_dp.get("selection_mode", "explicit")
    if not isinstance(raw_mode, str) or raw_mode not in SUPPORTED_SELECTION_MODES:
        supported = ", ".join(SUPPORTED_SELECTION_MODES)
        raise ConfigValidationError(
            f"Invalid 'data_protection.selection_mode': '{raw_mode}'. "
            f"Supported modes: {supported}."
        )

    raw_concat = raw_dp.get("concat_mode", "desugar")
    if not isinstance(raw_concat, str) or raw_concat not in SUPPORTED_CONCAT_MODES:
        supported_concat = ", ".join(SUPPORTED_CONCAT_MODES)
        raise ConfigValidationError(
            f"Invalid 'data_protection.concat_mode': '{raw_concat}'. "
            f"Supported modes: {supported_concat}."
        )

    raw_vault_pkg = raw_dp.get("vault_package", "")
    if not isinstance(raw_vault_pkg, str):
        raise ConfigValidationError("'data_protection.vault_package' must be a string.")
    vault_pkg = raw_vault_pkg.strip()
    if vault_pkg and (
        not VAULT_PACKAGE_REGEX.match(vault_pkg)
        or vault_pkg.startswith(FORBIDDEN_VAULT_PACKAGE_PREFIXES)
    ):
        raise ConfigValidationError(
            f"Invalid 'data_protection.vault_package': '{vault_pkg}'. "
            "Must be a valid multi-segment non-framework Java package (e.g. 'com.acme.shield')."
        )

    include_packages = _validate_string_list_field(
        raw_dp.get("include_packages"),
        "data_protection.include_packages",
        pattern=DATA_PROTECTION_TARGET_IDENTIFIER_REGEX,
        pattern_hint="use dot-separated package names (e.g. 'com.example.secrets')",
    )
    include_classes = _validate_string_list_field(
        raw_dp.get("include_classes"),
        "data_protection.include_classes",
        pattern=DATA_PROTECTION_TARGET_IDENTIFIER_REGEX,
        pattern_hint="use dot-separated class names (e.g. 'com.example.ApiConfig')",
    )
    exclude_packages = _validate_string_list_field(
        raw_dp.get("exclude_packages"),
        "data_protection.exclude_packages",
        pattern=DATA_PROTECTION_TARGET_IDENTIFIER_REGEX,
        pattern_hint="use dot-separated package names",
    )
    exclude_classes = _validate_string_list_field(
        raw_dp.get("exclude_classes"),
        "data_protection.exclude_classes",
        pattern=DATA_PROTECTION_TARGET_IDENTIFIER_REGEX,
        pattern_hint="use dot-separated class names",
    )
    explicit_targets = _validate_string_list_field(
        raw_dp.get("explicit_targets"),
        "data_protection.explicit_targets",
        pattern=DATA_PROTECTION_TARGET_IDENTIFIER_REGEX,
        pattern_hint="use class or class#symbol identifiers (e.g. 'com.example.ApiConfig#KEY')",
    )
    include_third_party_packages = _validate_string_list_field(
        raw_dp.get("include_third_party_packages"),
        "data_protection.include_third_party_packages",
        pattern=DATA_PROTECTION_TARGET_IDENTIFIER_REGEX,
        pattern_hint="use dot-separated external package names",
    )
    include_modules = _validate_string_list_field(
        raw_dp.get("include_modules"),
        "data_protection.include_modules",
        pattern=MODULE_PATH_REGEX,
        pattern_hint="use Gradle module paths such as ':app' or ':core'",
    )
    exclude_modules = _validate_string_list_field(
        raw_dp.get("exclude_modules"),
        "data_protection.exclude_modules",
        pattern=MODULE_PATH_REGEX,
        pattern_hint="use Gradle module paths such as ':feature'",
    )
    exclude_patterns = _validate_string_list_field(
        raw_dp.get("exclude_patterns"),
        "data_protection.exclude_patterns",
    )
    for regex_text in exclude_patterns:
        try:
            re.compile(regex_text)
        except re.error as exc:
            raise ConfigValidationError(
                f"Invalid regex in 'data_protection.exclude_patterns' ('{regex_text}'): {exc}"
            ) from exc

    raw_max_len = raw_dp.get("max_string_length_bytes", DEFAULT_MAX_STRING_LENGTH_BYTES)
    if isinstance(raw_max_len, bool) or not isinstance(raw_max_len, int):
        raise ConfigValidationError(
            "'data_protection.max_string_length_bytes' must be an integer."
        )
    if raw_max_len < 1 or raw_max_len > MAX_DEX_MUTF8_STRING_BYTES:
        raise ConfigValidationError(
            f"'data_protection.max_string_length_bytes' ({raw_max_len}) must be between "
            f"1 and {MAX_DEX_MUTF8_STRING_BYTES}."
        )

    if raw_mode == "all_app_classes" and (
        include_packages or include_classes or explicit_targets
    ):
        raise ConfigValidationError(
            "Configuration conflict: 'data_protection.selection_mode: all_app_classes' "
            "cannot be combined with non-empty 'include_packages', 'include_classes', or "
            "'explicit_targets'. Use 'selection_mode: explicit' to restrict targets by "
            "package/class/symbol, or clear include filters when protecting all app classes."
        )

    asset_include_patterns = _validate_string_list_field(
        raw_dp.get("asset_include_patterns"),
        "data_protection.asset_include_patterns",
    ) or ["*.json", "*.txt", "*.bin"]
    asset_exclude_patterns = _validate_string_list_field(
        raw_dp.get("asset_exclude_patterns"),
        "data_protection.asset_exclude_patterns",
    ) or ["appshield_*"]

    return DataProtectionConfig(
        enabled=bool_values["enabled"],
        selection_mode=raw_mode,
        include_packages=include_packages,
        include_classes=include_classes,
        exclude_packages=exclude_packages,
        exclude_classes=exclude_classes,
        exclude_patterns=exclude_patterns,
        explicit_targets=explicit_targets,
        include_modules=include_modules,
        exclude_modules=exclude_modules,
        include_third_party_packages=include_third_party_packages,
        max_string_length_bytes=raw_max_len,
        fail_on_unsupported=bool_values["fail_on_unsupported"],
        fail_on_partial_coverage=bool_values["fail_on_partial_coverage"],
        concat_mode=raw_concat,
        vault_package=vault_pkg,
        emit_diagnostics=bool_values["emit_diagnostics"],
        redact_diagnostics=bool_values["redact_diagnostics"],
        vault_assets=bool_values["vault_assets"],
        asset_include_patterns=asset_include_patterns,
        asset_exclude_patterns=asset_exclude_patterns,
    )


ALLOWED_NATIVE_PROTECTION_KEYS: frozenset[str] = frozenset(
    {
        "enabled",
        "mode",
        "include_modules",
        "exclude_modules",
        "abis",
        "include_prebuilt_libs",
        "fail_on_partial_coverage",
        "emit_diagnostics",
        "hide_symbols",
        "exclude_libs",
        "use_version_script",
        "version_script_path",
        "strip_debug_symbols",
        "prefix_map",
        "preserve_jni_exports",
        "allowed_exports",
        "disallow_unexpected_exports",
        "preserve_jni_r8_compatibility",
        "verify_jni_bindings",
        "fail_on_unsupported_jni",
        "enforce_16k_alignment",
        "verify_16k_compliance",
        "require_16k_runtime",
        "enable_native_integrity",
        "stage_runtime_integrity_verifier",
    }
)


@dataclass
class NativeProtectionConfig:
    """
    System C native discovery, ELF inspection, and symbol visibility configuration.

    Disabled by default (`enabled: false`). `discover` and `inspect` perform
    offline discovery and ELF checks; `compile` / `protect` applies C3 symbol
    visibility (`-fvisibility=hidden`, `--exclude-libs,ALL`, `--version-script`,
    `-ffile-prefix-map`) during staged Gradle release builds.
    """

    enabled: bool = False
    mode: str = "discover"
    include_modules: list[str] = field(default_factory=list)
    exclude_modules: list[str] = field(default_factory=list)
    abis: list[str] = field(default_factory=list)
    include_prebuilt_libs: bool = True
    fail_on_partial_coverage: bool = False
    emit_diagnostics: bool = True
    hide_symbols: bool = True
    exclude_libs: bool = True
    use_version_script: bool = True
    version_script_path: Path | None = None
    strip_debug_symbols: bool = True
    prefix_map: bool = True
    preserve_jni_exports: bool = True
    allowed_exports: list[str] = field(default_factory=list)
    disallow_unexpected_exports: bool = True
    preserve_jni_r8_compatibility: bool = True
    verify_jni_bindings: bool = True
    fail_on_unsupported_jni: bool = True
    enforce_16k_alignment: bool = False
    verify_16k_compliance: bool = True
    require_16k_runtime: bool = False
    enable_native_integrity: bool = True
    stage_runtime_integrity_verifier: bool = False


def validate_native_protection_invariants(
    np_cfg: NativeProtectionConfig,
) -> list[str]:
    """Return invariant violation messages for a constructed `NativeProtectionConfig`."""
    errors: list[str] = []
    if np_cfg.mode not in SUPPORTED_NATIVE_MODES:
        errors.append(f"Unsupported native_protection.mode '{np_cfg.mode}'.")
    invalid_abis = [a for a in np_cfg.abis if a not in SUPPORTED_ANDROID_ABIS]
    if invalid_abis:
        errors.append(
            f"Unsupported ABI(s) in native_protection.abis: {', '.join(invalid_abis)}."
        )
    if len(set(np_cfg.include_modules)) != len(np_cfg.include_modules):
        errors.append("Duplicate entries in native_protection.include_modules.")
    if len(set(np_cfg.exclude_modules)) != len(np_cfg.exclude_modules):
        errors.append("Duplicate entries in native_protection.exclude_modules.")
    if len(set(np_cfg.allowed_exports)) != len(np_cfg.allowed_exports):
        errors.append("Duplicate entries in native_protection.allowed_exports.")
    overlap = sorted(set(np_cfg.include_modules) & set(np_cfg.exclude_modules))
    if overlap:
        errors.append(
            "Contradory/contradictory module selection in native_protection: "
            f"{', '.join(overlap)} present in both include_modules and exclude_modules."
        )
    if (
        np_cfg.version_script_path is not None
        and not np_cfg.version_script_path.is_file()
    ):
        errors.append(
            f"Missing native_protection.version_script_path: '{np_cfg.version_script_path}'."
        )
    return errors


def validate_native_protection_config(
    raw_np: Any,
    *,
    base_dir: Path | None = None,
) -> NativeProtectionConfig:
    """Validate and parse the optional `native_protection` configuration section."""
    if raw_np is None:
        return NativeProtectionConfig()
    if not isinstance(raw_np, dict):
        raise ConfigValidationError("'native_protection' section must be a dictionary.")

    unknown_keys = sorted(set(raw_np.keys()) - ALLOWED_NATIVE_PROTECTION_KEYS)
    if unknown_keys:
        raise ConfigValidationError(
            f"Unknown key(s) in 'native_protection': {', '.join(unknown_keys)}. "
            f"Supported keys: {', '.join(sorted(ALLOWED_NATIVE_PROTECTION_KEYS))}."
        )

    bool_values: dict[str, bool] = {}
    for key, default in (
        ("enabled", False),
        ("include_prebuilt_libs", True),
        ("fail_on_partial_coverage", False),
        ("emit_diagnostics", True),
        ("hide_symbols", True),
        ("exclude_libs", True),
        ("use_version_script", True),
        ("strip_debug_symbols", True),
        ("prefix_map", True),
        ("preserve_jni_exports", True),
        ("disallow_unexpected_exports", True),
        ("preserve_jni_r8_compatibility", True),
        ("verify_jni_bindings", True),
        ("fail_on_unsupported_jni", True),
        ("enforce_16k_alignment", False),
        ("verify_16k_compliance", True),
        ("require_16k_runtime", False),
        ("enable_native_integrity", True),
        ("stage_runtime_integrity_verifier", False),
    ):
        raw_bool = raw_np.get(key, default)
        if not isinstance(raw_bool, bool):
            raise ConfigValidationError(f"'native_protection.{key}' must be a boolean.")
        bool_values[key] = raw_bool

    raw_mode = raw_np.get("mode", "discover")
    if not isinstance(raw_mode, str) or raw_mode not in SUPPORTED_NATIVE_MODES:
        supported = ", ".join(SUPPORTED_NATIVE_MODES)
        raise ConfigValidationError(
            f"Invalid 'native_protection.mode': '{raw_mode}'. "
            f"Supported modes: {supported}."
        )

    include_modules = _validate_string_list_field(
        raw_np.get("include_modules"),
        "native_protection.include_modules",
        pattern=MODULE_PATH_REGEX,
        pattern_hint="use Gradle module paths such as ':app' or ':native_core'",
        reject_duplicates=True,
    )
    exclude_modules = _validate_string_list_field(
        raw_np.get("exclude_modules"),
        "native_protection.exclude_modules",
        pattern=MODULE_PATH_REGEX,
        pattern_hint="use Gradle module paths such as ':feature'",
        reject_duplicates=True,
    )
    overlap = sorted(set(include_modules) & set(exclude_modules))
    if overlap:
        raise ConfigValidationError(
            "Configuration conflict in 'native_protection': module(s) "
            f"{', '.join(overlap)} appear in both 'include_modules' and 'exclude_modules'."
        )

    abis = _validate_string_list_field(
        raw_np.get("abis"),
        "native_protection.abis",
        reject_duplicates=True,
    )
    invalid_abis = [abi for abi in abis if abi not in SUPPORTED_ANDROID_ABIS]
    if invalid_abis:
        supported_abis = ", ".join(SUPPORTED_ANDROID_ABIS)
        raise ConfigValidationError(
            f"Invalid ABI(s) in 'native_protection.abis': {', '.join(invalid_abis)}. "
            f"Supported Android ABIs: {supported_abis}."
        )

    allowed_exports = _validate_string_list_field(
        raw_np.get("allowed_exports"),
        "native_protection.allowed_exports",
        pattern=NATIVE_EXPORT_SYMBOL_REGEX,
        pattern_hint="use valid C/JNI symbol names or wildcards (e.g. 'Java_*')",
        reject_duplicates=True,
    )

    raw_vscript = raw_np.get("version_script_path")
    vscript_path: Path | None = None
    if raw_vscript is not None:
        if not isinstance(raw_vscript, str) or not raw_vscript.strip():
            raise ConfigValidationError(
                "'native_protection.version_script_path' must be a non-empty file path string."
            )
        cand = Path(raw_vscript.strip())
        vscript_path = (
            (base_dir / cand).resolve()
            if (base_dir is not None and not cand.is_absolute())
            else cand.resolve()
        )
        if not vscript_path.is_file():
            raise ConfigValidationError(
                f"Missing 'native_protection.version_script_path': '{vscript_path}' does not exist or is not a file."
            )

    return NativeProtectionConfig(
        enabled=bool_values["enabled"],
        mode=raw_mode,
        include_modules=include_modules,
        exclude_modules=exclude_modules,
        abis=abis,
        include_prebuilt_libs=bool_values["include_prebuilt_libs"],
        fail_on_partial_coverage=bool_values["fail_on_partial_coverage"],
        emit_diagnostics=bool_values["emit_diagnostics"],
        hide_symbols=bool_values["hide_symbols"],
        exclude_libs=bool_values["exclude_libs"],
        use_version_script=bool_values["use_version_script"],
        version_script_path=vscript_path,
        strip_debug_symbols=bool_values["strip_debug_symbols"],
        prefix_map=bool_values["prefix_map"],
        preserve_jni_exports=bool_values["preserve_jni_exports"],
        allowed_exports=allowed_exports,
        disallow_unexpected_exports=bool_values["disallow_unexpected_exports"],
        preserve_jni_r8_compatibility=bool_values["preserve_jni_r8_compatibility"],
        verify_jni_bindings=bool_values["verify_jni_bindings"],
        fail_on_unsupported_jni=bool_values["fail_on_unsupported_jni"],
        enforce_16k_alignment=bool_values["enforce_16k_alignment"],
        verify_16k_compliance=bool_values["verify_16k_compliance"],
        require_16k_runtime=bool_values["require_16k_runtime"],
        enable_native_integrity=bool_values["enable_native_integrity"],
        stage_runtime_integrity_verifier=bool_values[
            "stage_runtime_integrity_verifier"
        ],
    )


ALLOWED_RUNTIME_DEFENSE_KEYS: frozenset[str] = frozenset(
    {
        "enabled",
        "mode",
        "verify_native_integrity",
        "detect_debugger",
        "detect_instrumentation",
        "detect_environment_tampering",
        "auto_init_provider",
        "fail_on_missing_trust_anchor",
        "allowed_unexpected_libraries",
        "expected_signing_cert_sha256",
    }
)


@dataclass
class RuntimeDefenseConfig:
    """
    System D Android Runtime Defense & Integrity Monitoring configuration.

    Disabled by default (`enabled: false`). When enabled in `monitor` or
    `enforce` mode, stages an HMAC-authenticated runtime manifest, native
    C++ (`libappshield_rtd.so`) + Java (`AppShieldRuntimeDefense`) runtime
    checks, and an optional startup `ContentProvider` (`auto_init_provider`).
    """

    enabled: bool = False
    mode: str = "monitor"
    verify_native_integrity: bool = True
    detect_debugger: bool = True
    detect_instrumentation: bool = True
    detect_environment_tampering: bool = True
    auto_init_provider: bool = True
    fail_on_missing_trust_anchor: bool = True
    allowed_unexpected_libraries: list[str] = field(default_factory=list)
    expected_signing_cert_sha256: str | None = None


def validate_runtime_defense_config(raw_rd: Any) -> RuntimeDefenseConfig:
    """Validate and parse the optional `runtime_defense` configuration section."""
    if raw_rd is None:
        return RuntimeDefenseConfig()
    if not isinstance(raw_rd, dict):
        raise ConfigValidationError("'runtime_defense' section must be a dictionary.")

    unknown_keys = sorted(set(raw_rd.keys()) - ALLOWED_RUNTIME_DEFENSE_KEYS)
    if unknown_keys:
        raise ConfigValidationError(
            f"Unknown key(s) in 'runtime_defense': {', '.join(unknown_keys)}. "
            f"Supported keys: {', '.join(sorted(ALLOWED_RUNTIME_DEFENSE_KEYS))}."
        )

    bool_values: dict[str, bool] = {}
    for key, default in (
        ("enabled", False),
        ("verify_native_integrity", True),
        ("detect_debugger", True),
        ("detect_instrumentation", True),
        ("detect_environment_tampering", True),
        ("auto_init_provider", True),
        ("fail_on_missing_trust_anchor", True),
    ):
        val = raw_rd.get(key, default)
        if not isinstance(val, bool):
            raise ConfigValidationError(f"'runtime_defense.{key}' must be a boolean.")
        bool_values[key] = val

    raw_mode = raw_rd.get("mode", "monitor")
    if not isinstance(raw_mode, str) or raw_mode not in SUPPORTED_RUNTIME_DEFENSE_MODES:
        supported = ", ".join(SUPPORTED_RUNTIME_DEFENSE_MODES)
        raise ConfigValidationError(
            f"Invalid 'runtime_defense.mode': '{raw_mode}'. Supported modes: {supported}."
        )

    allowed_libs = _validate_string_list_field(
        raw_rd.get("allowed_unexpected_libraries"),
        "runtime_defense.allowed_unexpected_libraries",
        reject_duplicates=True,
    )

    raw_cert = raw_rd.get("expected_signing_cert_sha256")
    cert_sha: str | None = None
    if raw_cert is not None:
        if not isinstance(raw_cert, str) or not re.fullmatch(
            r"[0-9a-fA-F]{64}", raw_cert.strip()
        ):
            raise ConfigValidationError(
                "'runtime_defense.expected_signing_cert_sha256' must be a 64-character hex SHA-256."
            )
        cert_sha = raw_cert.strip().lower()

    return RuntimeDefenseConfig(
        enabled=bool_values["enabled"],
        mode=raw_mode,
        verify_native_integrity=bool_values["verify_native_integrity"],
        detect_debugger=bool_values["detect_debugger"],
        detect_instrumentation=bool_values["detect_instrumentation"],
        detect_environment_tampering=bool_values["detect_environment_tampering"],
        auto_init_provider=bool_values["auto_init_provider"],
        fail_on_missing_trust_anchor=bool_values["fail_on_missing_trust_anchor"],
        allowed_unexpected_libraries=allowed_libs,
        expected_signing_cert_sha256=cert_sha,
    )


ALLOWED_SERVER_AUTH_KEYS: frozenset[str] = frozenset(
    {
        "enabled",
        "endpoint_url",
        "pin_sha256",
        "timeout_ms",
        "offline_grace_seconds",
        "fail_open",
        "play_integrity_enabled",
    }
)

ALLOWED_LICENSING_KEYS: frozenset[str] = frozenset(
    {
        "enabled",
        "mode",
        "license_path",
        "public_key_path",
        "require_license",
        "verify_package_name",
        "verify_signing_cert",
        "verify_native_manifest",
        "expected_package_name",
        "expected_signing_cert_sha256",
        "server_authorization",
    }
)


@dataclass
class ServerAuthorizationConfig:
    """
    System E optional server-side license authorization configuration.
    Disabled by default (`enabled: false`). No network calls occur during
    offline protection, and no hardcoded production endpoints or secrets exist.
    """

    enabled: bool = False
    endpoint_url: str | None = None
    pin_sha256: str | None = None
    timeout_ms: int = 3000
    offline_grace_seconds: int = 0
    fail_open: bool = False
    play_integrity_enabled: bool = False


@dataclass
class LicensingConfig:
    """
    System E Android Anti-Repackaging & Asymmetric License Verification config.
    Disabled by default (`enabled: false`). Only embeds the public verification
    key; private keys are never embedded in the APK.
    """

    enabled: bool = False
    mode: str = "enforce"
    license_path: Path | None = None
    public_key_path: Path | None = None
    require_license: bool = True
    verify_package_name: bool = True
    verify_signing_cert: bool = True
    verify_native_manifest: bool = True
    expected_package_name: str | None = None
    expected_signing_cert_sha256: str | None = None
    server_authorization: ServerAuthorizationConfig = field(
        default_factory=ServerAuthorizationConfig
    )


def validate_server_authorization_config(raw_sa: Any) -> ServerAuthorizationConfig:
    """Validate optional `licensing.server_authorization` configuration."""
    if raw_sa is None:
        return ServerAuthorizationConfig()
    if not isinstance(raw_sa, dict):
        raise ConfigValidationError(
            "'licensing.server_authorization' must be a dictionary."
        )
    unknown = sorted(set(raw_sa.keys()) - ALLOWED_SERVER_AUTH_KEYS)
    if unknown:
        raise ConfigValidationError(
            f"Unknown key(s) in 'licensing.server_authorization': {', '.join(unknown)}."
        )

    enabled = raw_sa.get("enabled", False)
    fail_open = raw_sa.get("fail_open", False)
    play_integrity = raw_sa.get("play_integrity_enabled", False)
    for name, val in (
        ("enabled", enabled),
        ("fail_open", fail_open),
        ("play_integrity_enabled", play_integrity),
    ):
        if not isinstance(val, bool):
            raise ConfigValidationError(
                f"'licensing.server_authorization.{name}' must be a boolean."
            )

    raw_url = raw_sa.get("endpoint_url")
    endpoint_url: str | None = None
    if raw_url is not None:
        if not isinstance(raw_url, str) or not raw_url.startswith(
            ("https://", "http://127.0.0.1")
        ):
            raise ConfigValidationError(
                "'licensing.server_authorization.endpoint_url' must be an https:// URL (or http://127.0.0.1 for local testing)."
            )
        endpoint_url = raw_url.strip()

    if enabled and not endpoint_url:
        raise ConfigValidationError(
            "'licensing.server_authorization.endpoint_url' is required when server_authorization.enabled is true."
        )

    raw_pin = raw_sa.get("pin_sha256")
    pin_sha256: str | None = None
    if raw_pin is not None:
        if not isinstance(raw_pin, str) or not re.fullmatch(
            r"[0-9a-fA-F]{64}", raw_pin.strip()
        ):
            raise ConfigValidationError(
                "'licensing.server_authorization.pin_sha256' must be a 64-char hex SHA-256."
            )
        pin_sha256 = raw_pin.strip().lower()

    timeout_ms = raw_sa.get("timeout_ms", 3000)
    if (
        isinstance(timeout_ms, bool)
        or not isinstance(timeout_ms, int)
        or not (100 <= timeout_ms <= 30000)
    ):
        raise ConfigValidationError(
            "'licensing.server_authorization.timeout_ms' must be an integer between 100 and 30000."
        )

    grace = raw_sa.get("offline_grace_seconds", 0)
    if isinstance(grace, bool) or not isinstance(grace, int) or grace < 0:
        raise ConfigValidationError(
            "'licensing.server_authorization.offline_grace_seconds' must be a non-negative integer."
        )

    return ServerAuthorizationConfig(
        enabled=enabled,
        endpoint_url=endpoint_url,
        pin_sha256=pin_sha256,
        timeout_ms=timeout_ms,
        offline_grace_seconds=grace,
        fail_open=fail_open,
        play_integrity_enabled=play_integrity,
    )


def validate_licensing_config(
    raw_lic: Any, *, base_dir: Path | None = None
) -> LicensingConfig:
    """Validate and parse the optional `licensing` System E configuration section."""
    if raw_lic is None:
        return LicensingConfig()
    if not isinstance(raw_lic, dict):
        raise ConfigValidationError("'licensing' section must be a dictionary.")

    unknown = sorted(set(raw_lic.keys()) - ALLOWED_LICENSING_KEYS)
    if unknown:
        raise ConfigValidationError(
            f"Unknown key(s) in 'licensing': {', '.join(unknown)}. "
            f"Supported keys: {', '.join(sorted(ALLOWED_LICENSING_KEYS))}."
        )

    bool_values: dict[str, bool] = {}
    for key, default in (
        ("enabled", False),
        ("require_license", True),
        ("verify_package_name", True),
        ("verify_signing_cert", True),
        ("verify_native_manifest", True),
    ):
        val = raw_lic.get(key, default)
        if not isinstance(val, bool):
            raise ConfigValidationError(f"'licensing.{key}' must be a boolean.")
        bool_values[key] = val

    raw_mode = raw_lic.get("mode", "enforce")
    if not isinstance(raw_mode, str) or raw_mode not in SUPPORTED_LICENSING_MODES:
        supported = ", ".join(SUPPORTED_LICENSING_MODES)
        raise ConfigValidationError(
            f"Invalid 'licensing.mode': '{raw_mode}'. Supported modes: {supported}."
        )

    def _resolve_opt_path(key: str) -> Path | None:
        raw_p = raw_lic.get(key)
        if raw_p is None:
            return None
        if not isinstance(raw_p, str) or not raw_p.strip():
            raise ConfigValidationError(
                f"'licensing.{key}' must be a non-empty path string."
            )
        cand = Path(raw_p.strip())
        return (
            (base_dir / cand).resolve()
            if (base_dir is not None and not cand.is_absolute())
            else cand.resolve()
        )

    license_path = _resolve_opt_path("license_path")
    public_key_path = _resolve_opt_path("public_key_path")

    if bool_values["enabled"] and public_key_path is None:
        raise ConfigValidationError(
            "'licensing.public_key_path' is required when 'licensing.enabled' is true."
        )

    raw_pkg = raw_lic.get("expected_package_name")
    expected_pkg: str | None = None
    if raw_pkg is not None:
        if not isinstance(raw_pkg, str) or not raw_pkg.strip():
            raise ConfigValidationError(
                "'licensing.expected_package_name' must be a non-empty string."
            )
        expected_pkg = raw_pkg.strip()

    raw_cert = raw_lic.get("expected_signing_cert_sha256")
    cert_sha: str | None = None
    if raw_cert is not None:
        if not isinstance(raw_cert, str) or not re.fullmatch(
            r"[0-9a-fA-F]{64}", raw_cert.strip()
        ):
            raise ConfigValidationError(
                "'licensing.expected_signing_cert_sha256' must be a 64-character hex SHA-256."
            )
        cert_sha = raw_cert.strip().lower()

    server_auth = validate_server_authorization_config(
        raw_lic.get("server_authorization")
    )

    return LicensingConfig(
        enabled=bool_values["enabled"],
        mode=raw_mode,
        license_path=license_path,
        public_key_path=public_key_path,
        require_license=bool_values["require_license"],
        verify_package_name=bool_values["verify_package_name"],
        verify_signing_cert=bool_values["verify_signing_cert"],
        verify_native_manifest=bool_values["verify_native_manifest"],
        expected_package_name=expected_pkg,
        expected_signing_cert_sha256=cert_sha,
        server_authorization=server_auth,
    )


def validate_verification_checks(raw_checks: Any) -> list[str]:
    """Validate configured verification check identifiers against the canonical registry."""
    if not isinstance(raw_checks, list) or not all(
        isinstance(c, str) for c in raw_checks
    ):
        raise ConfigValidationError(
            "'verification.checks' must be a list of check name strings."
        )

    validated: list[str] = []
    for check_name in raw_checks:
        if check_name not in CHECK_KEY_TO_ID:
            valid_list = ", ".join(CANONICAL_VERIFICATION_CHECKS)
            raise ConfigValidationError(
                f"Unknown verification check '{check_name}' in 'verification.checks'. "
                f"Supported checks: {valid_list}."
            )
        if check_name not in validated:
            validated.append(check_name)
    return validated


def validate_android_release_task(
    gradle_task: str,
    build_variant: str = "release",
    artifact_format: str = "apk",
) -> None:
    """
    Validate that the configured Android Gradle task and build variant represent
    a supported release APK or AAB build (rejecting invalid tasks and debug builds).
    """
    if artifact_format not in ("apk", "aab"):
        raise ConfigValidationError(
            f"Unsupported 'android.artifact_format' '{artifact_format}'. "
            "Supported values are 'apk' and 'aab'."
        )
    if not isinstance(build_variant, str) or not build_variant.strip():
        raise ConfigValidationError(
            "Invalid 'android.build_variant': must be a non-empty string (e.g., 'release')."
        )
    variant_lower = build_variant.strip().lower()
    if (
        variant_lower == "debug"
        or variant_lower.endswith("debug")
        or "androidtest" in variant_lower
        or "unittest" in variant_lower
        or "testfixtures" in variant_lower
    ):
        raise ConfigValidationError(
            f"Unsupported Android build_variant '{build_variant}': AppShield only protects "
            "release builds with R8 minification enabled, not debug or test variants."
        )

    if not isinstance(gradle_task, str) or not gradle_task.strip():
        example_task = (
            "bundleRelease" if artifact_format == "aab" else "assembleRelease"
        )
        raise ConfigValidationError(
            f"Invalid 'android.gradle_task': must be a non-empty Gradle task name (e.g., '{example_task}')."
        )

    task_trimmed = gradle_task.strip()
    if task_trimmed.startswith("-"):
        raise ConfigValidationError(
            f"Invalid 'android.gradle_task' '{gradle_task}': task names cannot start with '-'."
        )
    if not GRADLE_TASK_TOKEN_REGEX.match(task_trimmed):
        raise ConfigValidationError(
            f"Invalid 'android.gradle_task' '{gradle_task}': contains unsupported or unsafe characters."
        )

    task_leaf = task_trimmed.split(":")[-1]
    leaf_lower = task_leaf.lower()
    if not leaf_lower:
        raise ConfigValidationError(
            f"Invalid 'android.gradle_task' '{gradle_task}': missing Gradle task name after ':'."
        )
    if (
        "androidtest" in leaf_lower
        or "unittest" in leaf_lower
        or "testfixtures" in leaf_lower
    ):
        raise ConfigValidationError(
            f"Unsupported Android Gradle task '{gradle_task}': Android instrumentation/unit test tasks "
            "are not release protection builds. Configure a release task such as 'assembleRelease' or 'bundleRelease'."
        )
    if (
        leaf_lower.endswith("debug")
        or "assembledebug" in leaf_lower
        or "bundledebug" in leaf_lower
    ):
        raise ConfigValidationError(
            f"Unsupported Android Gradle task '{gradle_task}': debug builds are not supported for release "
            "protection. Configure a release task such as 'assembleRelease' or 'bundleRelease'."
        )

    if artifact_format == "apk":
        if (
            "bundle" in leaf_lower
            or ".aab" in task_trimmed.lower()
            or "aab" == leaf_lower
        ):
            raise ConfigValidationError(
                f"Unsupported Android Gradle task '{gradle_task}' for artifact_format='apk': "
                "Android App Bundles (.aab / 'bundle*' tasks) require 'android.artifact_format: aab' "
                "(or '--format aab')."
            )
        if not leaf_lower.startswith("assemble") or leaf_lower == "assemble":
            raise ConfigValidationError(
                f"Unsupported Android Gradle task '{gradle_task}': AppShield requires a release APK assembly task "
                "(for example, 'assembleRelease' or ':app:assembleRelease')."
            )
    else:
        if leaf_lower.startswith("assemble") or ".apk" in task_trimmed.lower():
            raise ConfigValidationError(
                f"Unsupported Android Gradle task '{gradle_task}' for artifact_format='aab': "
                "use a release bundle task such as 'bundleRelease' or ':app:bundleRelease'."
            )
        if not leaf_lower.startswith("bundle") or leaf_lower == "bundle":
            raise ConfigValidationError(
                f"Unsupported Android Gradle task '{gradle_task}': AppShield requires a release App Bundle task "
                "(for example, 'bundleRelease' or ':app:bundleRelease')."
            )


@dataclass
class AndroidKeystoreConfig:
    """
    Opt-in Android Keystore integration for device-generated application keys
    and local data protection (AES-256-GCM).

    Disabled by default (`enabled: false`). Device-generated Keystore keys
    protect data created on the device; they do NOT protect packaged build-time
    secrets without a suitable provisioning design.
    """

    enabled: bool = False
    key_alias_prefix: str = "appshield_device_key"
    preferred_security_level: str = "tee"
    fallback_policy: str = "fail_closed"
    require_user_authentication: bool = False
    invalidated_by_biometric_enrollment: bool = False
    allow_backup_of_encrypted_blobs: bool = False
    min_sdk_for_keystore: int = 23
    rotation_retain_previous_generations: int = 1


ALLOWED_ANDROID_KEYSTORE_KEYS: frozenset[str] = frozenset(
    {
        "enabled",
        "key_alias_prefix",
        "preferred_security_level",
        "fallback_policy",
        "require_user_authentication",
        "invalidated_by_biometric_enrollment",
        "allow_backup_of_encrypted_blobs",
        "min_sdk_for_keystore",
        "rotation_retain_previous_generations",
    }
)


def validate_android_keystore_config(raw_ks: Any) -> AndroidKeystoreConfig:
    """Validate and parse the optional `android_keystore` configuration section."""
    if raw_ks is None:
        return AndroidKeystoreConfig()
    if not isinstance(raw_ks, dict):
        raise ConfigValidationError("'android_keystore' section must be a dictionary.")

    unknown = sorted(set(raw_ks.keys()) - ALLOWED_ANDROID_KEYSTORE_KEYS)
    if unknown:
        raise ConfigValidationError(
            f"Unknown key(s) in 'android_keystore': {', '.join(unknown)}. "
            f"Supported keys: {', '.join(sorted(ALLOWED_ANDROID_KEYSTORE_KEYS))}."
        )

    bool_values: dict[str, bool] = {}
    for key, default in (
        ("enabled", False),
        ("require_user_authentication", False),
        ("invalidated_by_biometric_enrollment", False),
        ("allow_backup_of_encrypted_blobs", False),
    ):
        val = raw_ks.get(key, default)
        if not isinstance(val, bool):
            raise ConfigValidationError(f"'android_keystore.{key}' must be a boolean.")
        bool_values[key] = val

    raw_prefix = raw_ks.get("key_alias_prefix", "appshield_device_key")
    if (
        not isinstance(raw_prefix, str)
        or not raw_prefix.strip()
        or not re.fullmatch(r"[A-Za-z0-9._-]+", raw_prefix.strip())
    ):
        raise ConfigValidationError(
            "'android_keystore.key_alias_prefix' must be a non-empty identifier "
            "using only [A-Za-z0-9._-]."
        )
    key_alias_prefix = raw_prefix.strip()

    raw_level = raw_ks.get("preferred_security_level", "tee")
    if (
        not isinstance(raw_level, str)
        or raw_level not in SUPPORTED_KEYSTORE_SECURITY_LEVELS
    ):
        raise ConfigValidationError(
            f"Invalid 'android_keystore.preferred_security_level': {raw_level!r}. "
            f"Supported values: {', '.join(SUPPORTED_KEYSTORE_SECURITY_LEVELS)}."
        )

    raw_fallback = raw_ks.get("fallback_policy", "fail_closed")
    if (
        not isinstance(raw_fallback, str)
        or raw_fallback not in SUPPORTED_KEYSTORE_FALLBACK_POLICIES
    ):
        raise ConfigValidationError(
            f"Invalid 'android_keystore.fallback_policy': {raw_fallback!r}. "
            f"Supported values: {', '.join(SUPPORTED_KEYSTORE_FALLBACK_POLICIES)}."
        )

    min_sdk = raw_ks.get("min_sdk_for_keystore", 23)
    if isinstance(min_sdk, bool) or not isinstance(min_sdk, int) or min_sdk < 23:
        raise ConfigValidationError(
            "'android_keystore.min_sdk_for_keystore' must be an integer >= 23."
        )

    retain_gens = raw_ks.get("rotation_retain_previous_generations", 1)
    if (
        isinstance(retain_gens, bool)
        or not isinstance(retain_gens, int)
        or not (0 <= retain_gens <= 10)
    ):
        raise ConfigValidationError(
            "'android_keystore.rotation_retain_previous_generations' must be an integer between 0 and 10."
        )

    return AndroidKeystoreConfig(
        enabled=bool_values["enabled"],
        key_alias_prefix=key_alias_prefix,
        preferred_security_level=raw_level,
        fallback_policy=raw_fallback,
        require_user_authentication=bool_values["require_user_authentication"],
        invalidated_by_biometric_enrollment=bool_values[
            "invalidated_by_biometric_enrollment"
        ],
        allow_backup_of_encrypted_blobs=bool_values["allow_backup_of_encrypted_blobs"],
        min_sdk_for_keystore=min_sdk,
        rotation_retain_previous_generations=retain_gens,
    )


@dataclass
class AppShieldConfig:
    version: str
    project_name: str
    platform: str
    input: InputConfig
    output: OutputConfig
    android: AndroidConfig = field(default_factory=AndroidConfig)
    verification: VerificationConfig = field(default_factory=VerificationConfig)
    data_protection: DataProtectionConfig = field(default_factory=DataProtectionConfig)
    native_protection: NativeProtectionConfig = field(
        default_factory=NativeProtectionConfig
    )
    runtime_defense: RuntimeDefenseConfig = field(default_factory=RuntimeDefenseConfig)
    licensing: LicensingConfig = field(default_factory=LicensingConfig)
    android_keystore: AndroidKeystoreConfig = field(
        default_factory=AndroidKeystoreConfig
    )
    profile: str | None = None
    config_source: Path | None = None

    def to_dict(self) -> dict[str, Any]:
        """Convert configuration to a safe, serializable dictionary without exposing secrets."""
        return {
            "version": self.version,
            "project_name": self.project_name,
            "platform": self.platform,
            "input": {
                "project_dir": str(self.input.project_dir),
                "verify_source_immutability": self.input.verify_source_immutability,
                "exclude_patterns": self.input.exclude_patterns,
                "immutability_exclude_patterns": self.input.immutability_exclude_patterns,
            },
            "output": {
                "dir": str(self.output.dir),
                "overwrite_existing": self.output.overwrite_existing,
            },
            "android": {
                "project_type": self.android.project_type,
                "build_variant": self.android.build_variant,
                "gradle_task": self.android.gradle_task,
                "artifact_format": self.android.artifact_format,
                "bundletool_path": str(self.android.bundletool_path)
                if self.android.bundletool_path
                else None,
                "r8_rules_file": str(self.android.r8_rules_file)
                if self.android.r8_rules_file
                else None,
                "offline": self.android.offline,
                "signing": {
                    "enabled": self.android.signing.enabled,
                    "is_production": self.android.signing.is_production,
                    "keystore_path": str(self.android.signing.keystore_path)
                    if self.android.signing.keystore_path
                    else None,
                    "key_alias": self.android.signing.key_alias,
                    "keystore_password_env": self.android.signing.keystore_password_env,
                    "key_password_env": self.android.signing.key_password_env,
                    "play_app_signing_cert_sha256": self.android.signing.play_app_signing_cert_sha256,
                },
            },
            "verification": {
                "enabled": self.verification.enabled,
                "fail_on_check_failure": self.verification.fail_on_check_failure,
                "checks": self.verification.checks,
            },
            "data_protection": {
                "enabled": self.data_protection.enabled,
                "selection_mode": self.data_protection.selection_mode,
                "include_packages": self.data_protection.include_packages,
                "include_classes": self.data_protection.include_classes,
                "exclude_packages": self.data_protection.exclude_packages,
                "exclude_classes": self.data_protection.exclude_classes,
                "exclude_patterns": self.data_protection.exclude_patterns,
                "explicit_targets": self.data_protection.explicit_targets,
                "include_modules": self.data_protection.include_modules,
                "exclude_modules": self.data_protection.exclude_modules,
                "include_third_party_packages": self.data_protection.include_third_party_packages,
                "max_string_length_bytes": self.data_protection.max_string_length_bytes,
                "fail_on_unsupported": self.data_protection.fail_on_unsupported,
                "fail_on_partial_coverage": self.data_protection.fail_on_partial_coverage,
                "concat_mode": self.data_protection.concat_mode,
                "vault_package": self.data_protection.vault_package,
                "emit_diagnostics": self.data_protection.emit_diagnostics,
                "redact_diagnostics": self.data_protection.redact_diagnostics,
            },
            "native_protection": {
                "enabled": self.native_protection.enabled,
                "mode": self.native_protection.mode,
                "include_modules": self.native_protection.include_modules,
                "exclude_modules": self.native_protection.exclude_modules,
                "abis": self.native_protection.abis,
                "include_prebuilt_libs": self.native_protection.include_prebuilt_libs,
                "fail_on_partial_coverage": self.native_protection.fail_on_partial_coverage,
                "emit_diagnostics": self.native_protection.emit_diagnostics,
                "hide_symbols": self.native_protection.hide_symbols,
                "exclude_libs": self.native_protection.exclude_libs,
                "use_version_script": self.native_protection.use_version_script,
                "version_script_path": str(self.native_protection.version_script_path)
                if self.native_protection.version_script_path
                else None,
                "strip_debug_symbols": self.native_protection.strip_debug_symbols,
                "prefix_map": self.native_protection.prefix_map,
                "preserve_jni_exports": self.native_protection.preserve_jni_exports,
                "allowed_exports": self.native_protection.allowed_exports,
                "disallow_unexpected_exports": self.native_protection.disallow_unexpected_exports,
                "preserve_jni_r8_compatibility": self.native_protection.preserve_jni_r8_compatibility,
                "verify_jni_bindings": self.native_protection.verify_jni_bindings,
                "fail_on_unsupported_jni": self.native_protection.fail_on_unsupported_jni,
                "enforce_16k_alignment": self.native_protection.enforce_16k_alignment,
                "verify_16k_compliance": self.native_protection.verify_16k_compliance,
                "require_16k_runtime": self.native_protection.require_16k_runtime,
                "enable_native_integrity": self.native_protection.enable_native_integrity,
                "stage_runtime_integrity_verifier": self.native_protection.stage_runtime_integrity_verifier,
            },
            "runtime_defense": {
                "enabled": self.runtime_defense.enabled,
                "mode": self.runtime_defense.mode,
                "verify_native_integrity": self.runtime_defense.verify_native_integrity,
                "detect_debugger": self.runtime_defense.detect_debugger,
                "detect_instrumentation": self.runtime_defense.detect_instrumentation,
                "detect_environment_tampering": self.runtime_defense.detect_environment_tampering,
                "auto_init_provider": self.runtime_defense.auto_init_provider,
                "fail_on_missing_trust_anchor": self.runtime_defense.fail_on_missing_trust_anchor,
                "allowed_unexpected_libraries": self.runtime_defense.allowed_unexpected_libraries,
                "expected_signing_cert_sha256": self.runtime_defense.expected_signing_cert_sha256,
            },
            "licensing": {
                "enabled": self.licensing.enabled,
                "mode": self.licensing.mode,
                "license_path": str(self.licensing.license_path)
                if self.licensing.license_path
                else None,
                "public_key_path": str(self.licensing.public_key_path)
                if self.licensing.public_key_path
                else None,
                "require_license": self.licensing.require_license,
                "verify_package_name": self.licensing.verify_package_name,
                "verify_signing_cert": self.licensing.verify_signing_cert,
                "verify_native_manifest": self.licensing.verify_native_manifest,
                "expected_package_name": self.licensing.expected_package_name,
                "expected_signing_cert_sha256": self.licensing.expected_signing_cert_sha256,
                "server_authorization": {
                    "enabled": self.licensing.server_authorization.enabled,
                    "endpoint_url": self.licensing.server_authorization.endpoint_url,
                    "pin_sha256": self.licensing.server_authorization.pin_sha256,
                    "timeout_ms": self.licensing.server_authorization.timeout_ms,
                    "offline_grace_seconds": self.licensing.server_authorization.offline_grace_seconds,
                    "fail_open": self.licensing.server_authorization.fail_open,
                    "play_integrity_enabled": self.licensing.server_authorization.play_integrity_enabled,
                },
            },
            "android_keystore": {
                "enabled": self.android_keystore.enabled,
                "key_alias_prefix": self.android_keystore.key_alias_prefix,
                "preferred_security_level": self.android_keystore.preferred_security_level,
                "fallback_policy": self.android_keystore.fallback_policy,
                "require_user_authentication": self.android_keystore.require_user_authentication,
                "invalidated_by_biometric_enrollment": self.android_keystore.invalidated_by_biometric_enrollment,
                "allow_backup_of_encrypted_blobs": self.android_keystore.allow_backup_of_encrypted_blobs,
                "min_sdk_for_keystore": self.android_keystore.min_sdk_for_keystore,
                "rotation_retain_previous_generations": self.android_keystore.rotation_retain_previous_generations,
            },
        }


def _require_bool(
    mapping: dict[str, Any], key: str, default: bool, *, field_path: str
) -> bool:
    """Strictly extract a boolean field without coercing strings or integers."""
    if key not in mapping or mapping[key] is None:
        return default
    val = mapping[key]
    if not isinstance(val, bool):
        raise ConfigValidationError(
            f"Field '{field_path}' must be a boolean (true/false), got {type(val).__name__}: {val!r}."
        )
    return val


def load_config_file(config_path: Path | str) -> dict[str, Any]:
    """
    Read raw data from a YAML or JSON file.
    Does not modify the original file.
    """
    path = Path(config_path).resolve()
    if not path.is_file():
        raise ConfigNotFoundError(f"Configuration file not found: {path}")

    try:
        content = path.read_text(encoding="utf-8")
    except Exception as e:
        raise ConfigError(f"Failed to read configuration file '{path}': {e}") from e

    suffix = path.suffix.lower()
    if suffix in (".yaml", ".yml"):
        if not HAVE_YAML:  # pragma: no cover
            raise ConfigError(
                "PyYAML is required to parse YAML configuration files. Please install pyyaml."
            )
        try:
            data = yaml.safe_load(content)
        except Exception as e:
            raise ConfigError(f"Malformed YAML in '{path}': {e}") from e
    elif suffix == ".json":
        try:
            data = json.loads(content)
        except Exception as e:
            raise ConfigError(f"Malformed JSON in '{path}': {e}") from e
    else:
        # Attempt JSON first, then YAML if supported
        try:
            data = json.loads(content)
        except (json.JSONDecodeError, UnicodeDecodeError):
            if HAVE_YAML:
                try:
                    data = yaml.safe_load(content)
                except Exception as e:
                    raise ConfigError(
                        f"Unsupported or malformed configuration in '{path}': {e}"
                    ) from e
            else:  # pragma: no cover
                raise ConfigError(
                    f"Unsupported configuration file extension '{suffix}'. Use .json or .yaml."
                )

    if not isinstance(data, dict):
        raise ConfigValidationError(
            f"Configuration file '{path}' must define a top-level dictionary/object."
        )

    return data


def validate_and_parse_config(
    raw_data: dict[str, Any],
    base_dir: Path | None = None,
    source_path: Path | None = None,
) -> AppShieldConfig:
    """
    Validate raw dictionary data against the AppShield Phase 2 specification
    and produce a typed AppShieldConfig.
    """
    if base_dir is None:
        base_dir = source_path.parent if source_path else Path.cwd()

    # 1. Top-level required fields
    version = raw_data.get("version")
    if version != "1.0":
        raise ConfigValidationError(
            f"Invalid or unsupported configuration version: '{version}'. Expected '1.0'."
        )

    project_name = raw_data.get("project_name")
    if (
        not project_name
        or not isinstance(project_name, str)
        or not PROJECT_NAME_REGEX.match(project_name)
    ):
        raise ConfigValidationError(
            f"Invalid 'project_name': '{project_name}'. Must be alphanumeric with underscores or dashes."
        )

    platform = raw_data.get("platform")
    if platform not in ("android", "ios", "windows"):
        raise ConfigValidationError(
            f"Unsupported platform: '{platform}'. Supported platforms in specification: 'android', 'ios', 'windows'."
        )

    # 2. Input configuration
    raw_input = raw_data.get("input")
    if not isinstance(raw_input, dict):
        raise ConfigValidationError(
            "Missing required 'input' section in configuration."
        )

    # In Phase 2: project_dir is the primary input
    raw_project_dir = raw_input.get("project_dir") or raw_input.get("path")
    if not raw_project_dir or not isinstance(raw_project_dir, str):
        raise ConfigValidationError(
            "Missing or invalid 'input.project_dir' in configuration."
        )

    project_dir_path = (
        (base_dir / raw_project_dir).resolve()
        if not Path(raw_project_dir).is_absolute()
        else Path(raw_project_dir).resolve()
    )
    verify_immutability = _require_bool(
        raw_input,
        "verify_source_immutability",
        True,
        field_path="input.verify_source_immutability",
    )

    raw_excludes = raw_input.get("exclude_patterns")
    if raw_excludes is not None:
        if not isinstance(raw_excludes, list) or not all(
            isinstance(x, str) for x in raw_excludes
        ):
            raise ConfigValidationError(
                "'input.exclude_patterns' must be a list of string glob patterns."
            )
        exclude_patterns = list(raw_excludes)
    else:
        exclude_patterns = list(DEFAULT_EXCLUDE_PATTERNS)

    raw_immutability_excludes = raw_input.get("immutability_exclude_patterns")
    if raw_immutability_excludes is not None:
        if not isinstance(raw_immutability_excludes, list) or not all(
            isinstance(x, str) for x in raw_immutability_excludes
        ):
            raise ConfigValidationError(
                "'input.immutability_exclude_patterns' must be a list of string glob patterns."
            )
        immutability_exclude_patterns = list(raw_immutability_excludes)
    else:
        immutability_exclude_patterns = list(DEFAULT_IMMUTABILITY_EXCLUDE_PATTERNS)

    input_config = InputConfig(
        project_dir=project_dir_path,
        verify_source_immutability=verify_immutability,
        exclude_patterns=exclude_patterns,
        immutability_exclude_patterns=immutability_exclude_patterns,
    )

    # 3. Output configuration
    raw_output = raw_data.get("output", {})
    if not isinstance(raw_output, dict):
        raise ConfigValidationError("'output' section must be a dictionary.")

    raw_output_dir = raw_output.get("dir", "./dist/protected")
    if not isinstance(raw_output_dir, str) or not raw_output_dir.strip():
        raise ConfigValidationError("Invalid 'output.dir' in configuration.")

    output_dir_path = (
        (base_dir / raw_output_dir).resolve()
        if not Path(raw_output_dir).is_absolute()
        else Path(raw_output_dir).resolve()
    )
    overwrite_existing = _require_bool(
        raw_output,
        "overwrite_existing",
        False,
        field_path="output.overwrite_existing",
    )

    output_config = OutputConfig(
        dir=output_dir_path,
        overwrite_existing=overwrite_existing,
    )

    # 4. Android configuration (for platform == 'android')
    # Also allow optional android.signing / android.build_variant when platform == 'windows' or 'ios'
    android_config = AndroidConfig()
    if platform in ("windows", "ios") and isinstance(raw_data.get("android"), dict):
        raw_non_android = raw_data["android"]
        if isinstance(raw_non_android.get("build_variant"), str):
            android_config.build_variant = raw_non_android["build_variant"]
        raw_sig_na = raw_non_android.get("signing")
        if isinstance(raw_sig_na, dict):
            na_enabled = _require_bool(
                raw_sig_na,
                "enabled",
                False,
                field_path="android.signing.enabled",
            )
            na_prod = _require_bool(
                raw_sig_na,
                "is_production",
                False,
                field_path="android.signing.is_production",
            )
            na_ks_raw = raw_sig_na.get("keystore_path")
            na_ks = (
                (base_dir / na_ks_raw).resolve()
                if isinstance(na_ks_raw, str)
                and na_ks_raw.strip()
                and not Path(na_ks_raw).is_absolute()
                else (
                    Path(na_ks_raw).resolve()
                    if isinstance(na_ks_raw, str) and na_ks_raw.strip()
                    else None
                )
            )
            na_alias = raw_sig_na.get("key_alias")
            na_ks_pw_env = raw_sig_na.get("keystore_password_env")
            na_key_pw_env = raw_sig_na.get("key_password_env")
            android_config.signing = SigningConfig(
                enabled=na_enabled,
                is_production=na_prod,
                keystore_path=na_ks,
                key_alias=na_alias if isinstance(na_alias, str) else None,
                keystore_password_env=(
                    na_ks_pw_env if isinstance(na_ks_pw_env, str) else None
                ),
                key_password_env=(
                    na_key_pw_env if isinstance(na_key_pw_env, str) else None
                ),
            )
    if platform == "android":
        raw_android = raw_data.get("android", {})
        if not isinstance(raw_android, dict):
            raise ConfigValidationError(
                "'android' section must be a dictionary when platform is 'android'."
            )

        project_type = raw_android.get("project_type", "gradle")
        if project_type != "gradle":
            raise ConfigValidationError(
                f"Unsupported Android project_type: '{project_type}'. "
                "Only 'gradle' projects are supported in this MVP. "
                "Arbitrary precompiled APK-only input is unsupported."
            )

        artifact_format_raw = raw_android.get("artifact_format", "apk")
        if not isinstance(artifact_format_raw, str):
            raise ConfigValidationError(
                "'android.artifact_format' must be 'apk' or 'aab'."
            )
        artifact_format = artifact_format_raw.strip().lower()
        if artifact_format not in ("apk", "aab"):
            raise ConfigValidationError(
                f"Unsupported 'android.artifact_format': '{artifact_format_raw}'. "
                "Supported values are 'apk' and 'aab'."
            )

        build_variant = raw_android.get("build_variant", "release")
        if not isinstance(build_variant, str) or not build_variant.strip():
            raise ConfigValidationError(
                "'android.build_variant' must be a non-empty string."
            )
        default_task = (
            "bundleRelease" if artifact_format == "aab" else "assembleRelease"
        )
        gradle_task = raw_android.get("gradle_task", default_task)
        if not isinstance(gradle_task, str) or not gradle_task.strip():
            raise ConfigValidationError(
                "'android.gradle_task' must be a non-empty string."
            )
        validate_android_release_task(
            gradle_task, build_variant, artifact_format=artifact_format
        )

        raw_bundletool = raw_android.get("bundletool_path")
        bundletool_path = None
        if raw_bundletool:
            if not isinstance(raw_bundletool, str):
                raise ConfigValidationError(
                    "'android.bundletool_path' must be a string path."
                )
            bundletool_path = (
                (base_dir / raw_bundletool).resolve()
                if not Path(raw_bundletool).is_absolute()
                else Path(raw_bundletool).resolve()
            )

        raw_r8_rules = raw_android.get("r8_rules_file")
        r8_rules_path = None
        if raw_r8_rules:
            if not isinstance(raw_r8_rules, str):
                raise ConfigValidationError(
                    "'android.r8_rules_file' must be a string path."
                )
            r8_rules_path = (
                (base_dir / raw_r8_rules).resolve()
                if not Path(raw_r8_rules).is_absolute()
                else Path(raw_r8_rules).resolve()
            )

        # Signing sub-configuration
        raw_signing = raw_android.get("signing", {})
        if not isinstance(raw_signing, dict):
            raise ConfigValidationError("'android.signing' must be a dictionary.")

        signing_enabled = _require_bool(
            raw_signing,
            "enabled",
            False,
            field_path="android.signing.enabled",
        )
        is_production = _require_bool(
            raw_signing,
            "is_production",
            False,
            field_path="android.signing.is_production",
        )
        keystore_path = None
        if raw_signing.get("keystore_path") is not None:
            ks = raw_signing["keystore_path"]
            if not isinstance(ks, str) or not ks.strip():
                raise ConfigValidationError(
                    "'android.signing.keystore_path' must be a non-empty string path."
                )
            keystore_path = (
                (base_dir / ks).resolve()
                if not Path(ks).is_absolute()
                else Path(ks).resolve()
            )

        key_alias = raw_signing.get("key_alias")
        if key_alias is not None and not isinstance(key_alias, str):
            raise ConfigValidationError("'android.signing.key_alias' must be a string.")
        ks_pass_env = raw_signing.get("keystore_password_env")
        key_pass_env = raw_signing.get("key_password_env")

        # Validate that env var names do not look like plain passwords
        for env_field, env_val in [
            ("keystore_password_env", ks_pass_env),
            ("key_password_env", key_pass_env),
        ]:
            if env_val is not None and (
                not isinstance(env_val, str) or not ENV_VAR_REGEX.match(env_val.strip())
            ):
                raise ConfigValidationError(
                    f"Field 'android.signing.{env_field}' must specify the NAME of an environment variable "
                    f"(e.g., 'APPSHIELD_KEY_PASS'), not a plaintext password. Provided: '{env_val}'"
                )

        play_cert_raw = raw_signing.get("play_app_signing_cert_sha256")
        play_cert_sha256: str | None = None
        if play_cert_raw is not None:
            if not isinstance(play_cert_raw, str):
                raise ConfigValidationError(
                    "'android.signing.play_app_signing_cert_sha256' must be a hex SHA-256 string."
                )
            normalized_sha = play_cert_raw.strip().replace(":", "").lower()
            if len(normalized_sha) != 64 or not all(
                c in "0123456789abcdef" for c in normalized_sha
            ):
                raise ConfigValidationError(
                    "'android.signing.play_app_signing_cert_sha256' must be a valid 64-character hex SHA-256 fingerprint."
                )
            play_cert_sha256 = normalized_sha

        signing_config = SigningConfig(
            enabled=signing_enabled,
            is_production=is_production,
            keystore_path=keystore_path,
            key_alias=key_alias,
            keystore_password_env=ks_pass_env,
            key_password_env=key_pass_env,
            play_app_signing_cert_sha256=play_cert_sha256,
        )

        android_offline = _require_bool(
            raw_android,
            "offline",
            True,
            field_path="android.offline",
        )

        android_config = AndroidConfig(
            project_type=project_type,
            build_variant=build_variant,
            gradle_task=gradle_task,
            artifact_format=artifact_format,
            bundletool_path=bundletool_path,
            r8_rules_file=r8_rules_path,
            offline=android_offline,
            signing=signing_config,
        )

    # 5. Verification configuration
    raw_ver = raw_data.get("verification", {})
    if not isinstance(raw_ver, dict):
        raise ConfigValidationError("'verification' section must be a dictionary.")

    raw_enabled = raw_ver.get("enabled", True)
    if not isinstance(raw_enabled, bool):
        raise ConfigValidationError("'verification.enabled' must be a boolean.")
    ver_enabled = raw_enabled

    raw_fail_on = raw_ver.get("fail_on_check_failure", True)
    if not isinstance(raw_fail_on, bool):
        raise ConfigValidationError(
            "'verification.fail_on_check_failure' must be a boolean."
        )
    fail_on_failure = raw_fail_on

    raw_checks = raw_ver.get("checks")
    if raw_checks is not None:
        checks = validate_verification_checks(raw_checks)
    else:
        checks = list(CANONICAL_VERIFICATION_CHECKS)

    verification_config = VerificationConfig(
        enabled=ver_enabled,
        fail_on_check_failure=fail_on_failure,
        checks=checks,
    )

    # 6. System B Data Protection configuration (optional, disabled by default)
    data_protection_config = validate_data_protection_config(
        raw_data.get("data_protection")
    )

    # 7. System C Native Protection configuration (optional, disabled by default)
    native_protection_config = validate_native_protection_config(
        raw_data.get("native_protection"),
        base_dir=base_dir,
    )

    # 8. System D Runtime Defense configuration (optional, disabled by default)
    runtime_defense_config = validate_runtime_defense_config(
        raw_data.get("runtime_defense")
    )

    # 9. System E Licensing & Authenticity configuration (optional, disabled by default)
    licensing_config = validate_licensing_config(
        raw_data.get("licensing"),
        base_dir=base_dir,
    )

    # 10. Opt-in Android Keystore configuration (disabled by default)
    android_keystore_config = validate_android_keystore_config(
        raw_data.get("android_keystore")
    )

    raw_profile = raw_data.get("profile")
    cfg_obj = AppShieldConfig(
        version=version,
        project_name=project_name,
        platform=platform,
        input=input_config,
        output=output_config,
        android=android_config,
        verification=verification_config,
        data_protection=data_protection_config,
        native_protection=native_protection_config,
        runtime_defense=runtime_defense_config,
        licensing=licensing_config,
        android_keystore=android_keystore_config,
        config_source=source_path,
    )
    if raw_profile is not None:
        if not isinstance(raw_profile, str):
            raise ConfigValidationError("'profile' must be a string.")
        apply_protection_profile(cfg_obj, raw_profile)
    return cfg_obj


def apply_protection_profile(cfg: AppShieldConfig, profile: str) -> AppShieldConfig:
    """
    Apply a named FR-021 protection profile (`standard`, `enhanced`, `maximum`)
    to an already-validated `AppShieldConfig` without weakening explicit
    exclusions or fabricating missing cryptographic keys.
    """
    norm = profile.strip().lower()
    if norm not in PROTECTION_PROFILES:
        supported = ", ".join(PROTECTION_PROFILES)
        raise ConfigValidationError(
            f"Unsupported protection profile '{profile}'. Supported profiles: {supported}."
        )
    cfg.profile = norm
    cfg.verification.enabled = True

    if norm in ("enhanced", "maximum"):
        cfg.data_protection.enabled = True
        cfg.native_protection.enabled = True
        if cfg.native_protection.mode == "discover":
            cfg.native_protection.mode = "protect"
        cfg.native_protection.enable_native_integrity = True
        cfg.native_protection.verify_16k_compliance = True

    if norm == "maximum":
        cfg.data_protection.vault_assets = True
        cfg.runtime_defense.enabled = True
        cfg.runtime_defense.verify_native_integrity = True
        cfg.runtime_defense.detect_debugger = True
        cfg.runtime_defense.detect_instrumentation = True
        cfg.runtime_defense.detect_environment_tampering = True
        cfg.runtime_defense.auto_init_provider = True
        if cfg.licensing.public_key_path is not None:
            cfg.licensing.enabled = True

    return cfg


def load_config(config_path: Path | str) -> AppShieldConfig:
    """Convenience helper to load and parse a configuration file in one call."""
    path = Path(config_path).resolve()
    raw = load_config_file(path)
    return validate_and_parse_config(raw, base_dir=path.parent, source_path=path)


def validate_output_destination(
    output_dir: Path, artifact_name: str, allow_overwrite: bool = False
) -> Path:
    """
    Validate that the destination directory is safe and that the target artifact
    does not already exist unless overwrite is explicitly authorized.
    """
    target_path = (output_dir / artifact_name).resolve()

    if target_path.exists() and not allow_overwrite:
        raise OverwriteError(
            f"Destination file already exists: '{target_path}'. "
            "AppShield will not overwrite existing artifacts without authorization. "
            "Use '--overwrite' or set 'output.overwrite_existing: true' to permit overwriting."
        )

    return target_path
