"""Android project preflight, manifest, R8 keep-rule, and Gradle script helpers."""

from __future__ import annotations

import os
import re
from pathlib import Path

from appshield.config import SigningConfig

# Standard AppShield R8 hardening rules to inject into staging workspace
APPSHIELD_STANDARD_R8_RULES = """
# =================================================================
# AppShield Staged R8 Protection Rules
# Injected into staging workspace only; original rules preserved.
# =================================================================
-keepattributes SourceFile,LineNumberTable
-renamesourcefileattribute SourceFile
-repackageclasses ''
-allowaccessmodification
"""

# Test symbols from controlled fixture that MUST NOT be kept by custom rules
FORBIDDEN_TEST_KEEP_PATTERNS = [
    "IdentifiableSecretService",
    "PaymentSecurityValidator",
    "processUserTokenAndCalculateHash",
    "calculateInternalSecurityChecksum",
    "validateTransactionToken",
]


def contains_unobfuscated_keep_directive(text: str, pattern: str) -> bool:
    """
    Check whether rules text contains a -keep directive for pattern that preserves original names.
    Directives specifying 'allowobfuscation' are permitted because they retain symbols for reachability
    while explicitly instructing R8 to obfuscate/rename them.
    """
    for line in text.splitlines():
        line_clean = line.strip()
        if not line_clean or line_clean.startswith("#"):
            continue
        if (
            re.search(r"-keep\b", line_clean, re.IGNORECASE)
            and pattern in line_clean
            and "allowobfuscation" not in line_clean.lower()
        ):
            return True
    return False


def contains_dontobfuscate_directive(text: str) -> bool:
    """
    Detect whether ProGuard/R8 rules contain an active '-dontobfuscate' directive.
    Ignores comments beginning with '#'.
    """
    for raw_line in text.splitlines():
        line_no_comment = raw_line.split("#", 1)[0].strip()
        if not line_no_comment:
            continue
        if re.search(r"(?:^|\s)-dontobfuscate(?:\s|$)", line_no_comment, re.IGNORECASE):
            return True
    return False


def contains_dontshrink_directive(text: str) -> bool:
    """Detect whether ProGuard/R8 rules contain an active '-dontshrink' directive."""
    for raw_line in text.splitlines():
        line_no_comment = raw_line.split("#", 1)[0].strip()
        if not line_no_comment:
            continue
        if re.search(r"(?:^|\s)-dontshrink(?:\s|$)", line_no_comment, re.IGNORECASE):
            return True
    return False


def extract_manifest_entry_points(
    project_dir: Path,
    module_name: str | None = None,
    build_file: Path | None = None,
) -> list[str]:
    """
    Extract Android application entry-point class names belonging to the project
    package/namespace from its source AndroidManifest.xml (e.g., activities, services).
    Returns fully-qualified class names when namespace/package can be resolved.
    Uses comment-stripped regex parsing to stay deterministic and dependency-free.
    """
    resolved = project_dir.resolve()
    candidates: list[Path] = []
    if module_name and module_name != "root":
        candidates.append(
            resolved / module_name / "src" / "main" / "AndroidManifest.xml"
        )
    candidates.append(resolved / "app" / "src" / "main" / "AndroidManifest.xml")
    candidates.append(resolved / "src" / "main" / "AndroidManifest.xml")

    manifest_path: Path | None = None
    for cand in candidates:
        if cand.is_file():
            manifest_path = cand
            break

    if manifest_path is None:
        return []

    raw_xml = manifest_path.read_text(encoding="utf-8", errors="replace")
    clean_xml = re.sub(r"<!--.*?-->", "", raw_xml, flags=re.DOTALL)

    base_package: str | None = None
    pkg_match = re.search(r"\bpackage\s*=\s*['\"]([^'\"]+)['\"]", clean_xml)
    if pkg_match:
        base_package = pkg_match.group(1).strip()

    app_id: str | None = None
    if build_file is not None and build_file.is_file():
        build_txt = build_file.read_text(encoding="utf-8", errors="replace")
        if base_package is None:
            ns_match = re.search(r"\bnamespace\s*=?\s*['\"]([^'\"]+)['\"]", build_txt)
            if ns_match:
                base_package = ns_match.group(1).strip()
        app_id_match = re.search(
            r"\bapplicationId\s*=?\s*['\"]([^'\"]+)['\"]", build_txt
        )
        if app_id_match:
            app_id = app_id_match.group(1).strip()
        if base_package is None:
            base_package = app_id

    tag_pattern = re.compile(
        r"<(application|activity|service|receiver|provider)\b([^>]*)>",
        re.IGNORECASE | re.DOTALL,
    )
    name_attr_pattern = re.compile(r"\bandroid:name\s*=\s*['\"]([^'\"]+)['\"]")

    entry_points: list[str] = []
    for _tag, attrs in tag_pattern.findall(clean_xml):
        m_name = name_attr_pattern.search(attrs)
        if not m_name:
            continue
        comp_name = m_name.group(1).strip()
        if "${applicationId}" in comp_name and (app_id or base_package):
            comp_name = comp_name.replace(
                "${applicationId}", app_id or base_package or ""
            )
        if not comp_name or "${" in comp_name:
            continue

        resolved_cls: str | None = None
        if comp_name.startswith("."):
            if base_package:
                resolved_cls = f"{base_package}{comp_name}"
        elif "." not in comp_name:
            if base_package:
                resolved_cls = f"{base_package}.{comp_name}"
        else:
            # Include fully qualified components belonging to this app's package/namespace
            # or if no base_package was detected, include non-AndroidX/platform classes
            if base_package:
                if comp_name == base_package or comp_name.startswith(
                    f"{base_package}."
                ):
                    resolved_cls = comp_name
            elif not comp_name.startswith(("android.", "androidx.")):
                resolved_cls = comp_name

        if resolved_cls and resolved_cls not in entry_points:
            entry_points.append(resolved_cls)

    return entry_points


def validate_prebuild_signing_config(
    signing_config: SigningConfig, allow_production_signing: bool
) -> list[str]:
    """Validate signing configuration and environment variables prior to build execution."""
    if not signing_config.enabled:
        return []

    errors: list[str] = []
    if signing_config.is_production and not allow_production_signing:
        errors.append(
            "Automatic production signing is blocked. Pass '--allow-production-signing' "
            "to explicitly authorize signing with a production keystore."
        )

    if signing_config.keystore_path is None:
        errors.append(
            "Signing is enabled ('android.signing.enabled: true') but 'keystore_path' is missing."
        )
    elif not signing_config.keystore_path.is_file():
        errors.append(
            f"Signing keystore file does not exist: '{signing_config.keystore_path}'."
        )

    if not signing_config.key_alias:
        errors.append(
            "Signing is enabled ('android.signing.enabled: true') but 'key_alias' is missing."
        )

    if not signing_config.keystore_password_env:
        errors.append(
            "Signing is enabled ('android.signing.enabled: true') but 'keystore_password_env' is missing."
        )
    elif not os.environ.get(signing_config.keystore_password_env):
        errors.append(
            f"Signing keystore password environment variable '{signing_config.keystore_password_env}' is not set or empty."
        )

    if signing_config.key_password_env and not os.environ.get(
        signing_config.key_password_env
    ):
        errors.append(
            f"Signing key password environment variable '{signing_config.key_password_env}' is not set or empty."
        )

    return errors


def extract_block(text: str, block_name: str) -> str | None:
    """
    Extract the content of a named curly-brace block: `block_name { ... }`.
    Handles arbitrary nested curly braces.
    """
    pattern = re.compile(rf"\b{re.escape(block_name)}\s*\{{", re.MULTILINE)
    match = pattern.search(text)
    if not match:
        return None
    start_idx = match.end() - 1  # index of '{'
    depth = 0
    end_idx = start_idx
    for i in range(start_idx, len(text)):
        char = text[i]
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                end_idx = i
                break
    if depth == 0:
        return text[start_idx + 1 : end_idx]
    return None


def extract_release_block(text: str) -> str | None:
    """
    Extract the release buildType block from Gradle build script content.
    Supports standard Groovy and Kotlin DSL block variants:
      - release { ... }
      - getByName("release") { ... }
      - named("release") { ... }
    """
    # 1. Search inside buildTypes { ... } if present
    build_types_content = extract_block(text, "buildTypes")
    target_text = build_types_content if build_types_content is not None else text

    # Direct 'release { ... }'
    direct = extract_block(target_text, "release")
    if direct is not None:
        return direct

    # Kotlin DSL 'getByName("release") { ... }'
    pattern_get = re.compile(
        r'getByName\s*\(\s*["\']release["\']\s*\)\s*\{', re.MULTILINE
    )
    match = pattern_get.search(target_text)
    if match:
        start_idx = match.end() - 1
        depth = 0
        for i in range(start_idx, len(target_text)):
            if target_text[i] == "{":
                depth += 1
            elif target_text[i] == "}":
                depth -= 1
                if depth == 0:
                    return target_text[start_idx + 1 : i]

    # Kotlin DSL 'named("release") { ... }'
    pattern_named = re.compile(
        r'named\s*\(\s*["\']release["\']\s*\)\s*\{', re.MULTILINE
    )
    match = pattern_named.search(target_text)
    if match:
        start_idx = match.end() - 1
        depth = 0
        for i in range(start_idx, len(target_text)):
            if target_text[i] == "{":
                depth += 1
            elif target_text[i] == "}":
                depth -= 1
                if depth == 0:
                    return target_text[start_idx + 1 : i]

    return None


def is_application_build_script(content: str) -> bool:
    """
    Check if a Gradle build script applies the 'com.android.application' plugin.
    Distinguishes active plugin application from 'apply false' declarations in root build files.
    """
    # Check for Groovy 'apply plugin: "com.android.application"'
    if re.search(r"apply\s+plugin:\s*['\"]com\.android\.application['\"]", content):
        return True

    # Check plugins { ... } block
    plugins_content = extract_block(content, "plugins")
    if plugins_content:
        for line in plugins_content.splitlines():
            line_clean = line.strip()
            if (
                "com.android.application" in line_clean
                and "apply false" not in line_clean
                and "apply(false)" not in line_clean
            ):
                return True
    return False
