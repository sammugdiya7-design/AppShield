"""
AppShield System B — Phase B1: Data & String Protection Foundations.

Implements:
  - Multi-module Android/Gradle discovery and instrumentation coverage modelling.
  - Deterministic pre-R8 target classification (selection policy + safe exclusions).
  - Redacted, secret-safe structured diagnostics and reporting.
  - Source-level preflight target candidate extraction (analysis only).

NOTE: Phase B1 intentionally does NOT implement string encryption, runtime Vault code
generation, ASM bytecode instrumentation, Gradle init-script hooks, numeric constant
protection, native obfuscation, or runtime defenses.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Literal

from appshield.config import AppShieldError, DataProtectionConfig
from appshield.dex import MAX_STRING_LENGTH_BYTES, encode_mutf8

TargetClassificationCategory = Literal[
    "eligible",
    "explicitly_excluded",
    "reflection_sensitive",
    "annotation_sensitive",
    "kotlin_metadata_sensitive",
    "serialization_sensitive",
    "resource_related",
    "unsupported",
    "out_of_scope",
    "not_selected_by_policy",
]

DiagnosticSeverity = Literal["info", "warning", "error"]

STANDARD_OUT_OF_SCOPE_PREFIXES: tuple[str, ...] = (
    "android.",
    "androidx.",
    "java.",
    "javax.",
    "kotlin.",
    "kotlinx.",
    "dalvik.",
    "sun.",
    "com.android.",
    "org.jetbrains.",
    "org.intellij.",
)

UNSUPPORTED_BYTECODE_PATTERNS: dict[str, tuple[str, str, str]] = {
    "invokedynamic_makeConcatWithConstants": (
        "UNSUPPORTED_INDY_CONCAT",
        "Java 9+ invokedynamic makeConcatWithConstants recipe fragment cannot be protected in B1/pre-Vault template mode.",
        "Isolate the sensitive constant into an explicit field/helper before string concatenation.",
    ),
    "tableswitch": (
        "UNSUPPORTED_SWITCH_DISPATCH",
        "String or jump-table switch dispatch literal is tied to compiler control-flow tables.",
        "Move sensitive string comparison out of switch/case dispatch or exclude this class explicitly.",
    ),
    "lookupswitch": (
        "UNSUPPORTED_SWITCH_DISPATCH",
        "Lookup switch dispatch literal is tied to compiler hash/branch tables.",
        "Refactor switch branch to an explicit guarded lookup or exclude the class.",
    ),
    "string_switch_case": (
        "UNSUPPORTED_SWITCH_DISPATCH",
        "String switch case label must remain a compile-time constant for Java/DEX dispatch integrity.",
        "Replace switch(str) case label with explicit constant lookup or exclude this symbol.",
    ),
    "const_inlined_reference": (
        "UNSUPPORTED_INLINED_CONST",
        "Compile-time constant may already be inlined into external call sites before bytecode transform.",
        "Replace compile-time 'const val' / static final primitive-string inline with accessor or exclude target.",
    ),
    "unsupported_encoding": (
        "UNSUPPORTED_STRING_ENCODING",
        "Target string contains malformed surrogate or unsupported MUTF-8 encoding sequence.",
        "Normalize string literal encoding to valid Unicode or exclude this symbol.",
    ),
}

SERIALIZATION_ANNOTATIONS: tuple[str, ...] = (
    "SerializedName",
    "Json",
    "JsonProperty",
    "JsonClass",
    "SerialName",
    "ColumnInfo",
    "Query",
    "Path",
    "Field",
    "Header",
)

REFLECTION_APIS: tuple[str, ...] = (
    "Class.forName",
    "loadClass",
    "getDeclaredField",
    "getField",
    "getDeclaredMethod",
    "getMethod",
    "MethodHandles",
    "findStatic",
    "findVirtual",
)

SETTINGS_INCLUDE_CALL_RE = re.compile(r"\binclude\s*\((.*?)\)", re.DOTALL)
SETTINGS_INCLUDE_SIMPLE_RE = re.compile(r"""(?m)^\s*include\s+([^(\n]+)$""")
QUOTED_MODULE_RE = re.compile(r"""["'](:?[A-Za-z0-9_.:-]+)["']""")
PACKAGE_DECL_RE = re.compile(r"^\s*package\s+([a-zA-Z_][a-zA-Z0-9_.]*)")
TYPE_DECL_RE = re.compile(
    r"\b(?:class|interface|object|enum\s+class)\s+([A-Za-z_$][A-Za-z0-9_$]*)"
)
CONST_OR_FIELD_RE = re.compile(
    r"\b(?:val|var|String)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*[:=]"
)
METHOD_DECL_RE = re.compile(
    r"\b(?:fun\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\(|(?:public|private|protected|static|final|synchronized|\s)+[A-Za-z0-9_<>\[\].]+\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\()"
)
STRING_LITERAL_RE = re.compile(r'"((?:[^"\\]|\\.)*)"')
ANNOTATION_LINE_RE = re.compile(r"@([A-Za-z_][A-Za-z0-9_.]*)")
KOTLIN_TEMPLATE_RE = re.compile(r"(?<!\\)\$\{?[A-Za-z_]")


class DataProtectionError(AppShieldError):
    """Base exception for System B data protection configuration and analysis errors."""


class UnsupportedDataProtectionPatternError(DataProtectionError):
    """Raised when unsupported patterns or blockers trigger `fail_on_unsupported`."""


@dataclass(frozen=True)
class ModuleInfo:
    """Discovered Gradle module and its instrumentation/language capability model."""

    module_path: str
    module_dir: Path
    build_file: Path | None
    module_type: str
    languages: list[str]
    agp_plugin_applied: bool
    has_local_agp_version: bool
    uses_android_components: bool
    instrumentation_capable: bool
    policy_selected: bool
    declared_in_settings: bool
    source_file_count: int


@dataclass(frozen=True)
class MultiModuleDiscoveryResult:
    """Multi-module discovery and coverage analysis across a Gradle project."""

    root_dir: Path
    app_modules: list[str]
    library_modules: list[str]
    dynamic_feature_modules: list[str]
    other_jvm_modules: list[str]
    modules: list[ModuleInfo]
    agp_ownership_scope: str
    expected_instrumentation_scope: str
    coverage_status: Literal["complete", "partial", "none"]
    uncovered_modules: list[str] = field(default_factory=list)
    duplicate_vault_risk: bool = False
    duplicate_vault_risk_reason: str | None = None
    coverage_notes: list[str] = field(default_factory=list)

    def to_summary_dict(self) -> dict[str, Any]:
        """Serialize module discovery and coverage model cleanly for verification reports."""
        return {
            "app_modules": self.app_modules,
            "library_modules": self.library_modules,
            "dynamic_feature_modules": self.dynamic_feature_modules,
            "other_jvm_modules": self.other_jvm_modules,
            "agp_ownership_scope": self.agp_ownership_scope,
            "expected_instrumentation_scope": self.expected_instrumentation_scope,
            "coverage_status": self.coverage_status,
            "uncovered_modules": self.uncovered_modules,
            "duplicate_vault_risk": self.duplicate_vault_risk,
            "duplicate_vault_risk_reason": self.duplicate_vault_risk_reason,
            "coverage_notes": self.coverage_notes,
            "modules": [
                {
                    "module_path": m.module_path,
                    "module_type": m.module_type,
                    "languages": m.languages,
                    "agp_plugin_applied": m.agp_plugin_applied,
                    "has_local_agp_version": m.has_local_agp_version,
                    "instrumentation_capable": m.instrumentation_capable,
                    "policy_selected": m.policy_selected,
                    "source_file_count": m.source_file_count,
                }
                for m in self.modules
            ],
        }


@dataclass(frozen=True)
class TargetCandidate:
    """Pre-R8 string target candidate described by original symbol metadata."""

    class_name: str
    method_name: str = ""
    field_name: str = ""
    literal_value: str | None = None
    literal_byte_length: int | None = None
    module_name: str = ":app"
    source_file: str | None = None
    line_number: int | None = None
    is_annotation_value: bool = False
    annotation_name: str | None = None
    is_kotlin_metadata: bool = False
    is_reflection_target: bool = False
    reflection_api: str | None = None
    is_serialization_key: bool = False
    serialization_framework: str | None = None
    is_resource_related: bool = False
    bytecode_pattern: str | None = None
    is_out_of_scope_library: bool = False


@dataclass(frozen=True)
class ProtectionDiagnostic:
    """Structured redacted diagnostic entry that never reveals plaintext target secrets."""

    diagnostic_id: str
    reason_code: str
    category: str
    severity: DiagnosticSeverity
    module: str
    class_name: str
    symbol_name: str | None
    reason: str
    remediation: str
    affects_coverage: bool
    target_fingerprint: str | None = None
    byte_length: int | None = None


@dataclass(frozen=True)
class TargetClassification:
    """Deterministic classification result for a single pre-R8 string target candidate."""

    class_name: str
    module_name: str
    symbol_name: str | None
    category: TargetClassificationCategory
    reason_code: str
    reason: str
    remediation: str
    affects_coverage: bool
    is_unsupported: bool
    target_fingerprint: str | None
    byte_length: int | None


@dataclass(frozen=True)
class DataProtectionAnalysisReport:
    """Aggregate Phase B1 preflight analysis report (strictly redacted)."""

    enabled: bool
    selection_mode: str
    discovery: MultiModuleDiscoveryResult
    classifications: list[TargetClassification]
    diagnostics: list[ProtectionDiagnostic]
    counts_by_category: dict[str, int]
    eligible_targets_count: int
    excluded_targets_count: int
    unsupported_targets_count: int
    has_blocking_unsupported: bool
    summary_message: str

    def to_redacted_dict(self) -> dict[str, Any]:
        """Serialize analysis results into a safe dictionary without plaintext literals."""
        return {
            "enabled": self.enabled,
            "selection_mode": self.selection_mode,
            "discovery": self.discovery.to_summary_dict(),
            "counts_by_category": dict(self.counts_by_category),
            "eligible_targets_count": self.eligible_targets_count,
            "excluded_targets_count": self.excluded_targets_count,
            "unsupported_targets_count": self.unsupported_targets_count,
            "has_blocking_unsupported": self.has_blocking_unsupported,
            "summary_message": self.summary_message,
            "classifications": [asdict(c) for c in self.classifications],
            "diagnostics": [asdict(d) for d in self.diagnostics],
        }


def compute_target_fingerprint(candidate: TargetCandidate) -> str | None:
    """Compute a non-reversible SHA-256 fingerprint for a candidate without storing plaintext."""
    if candidate.literal_value is None:
        return None
    payload = (
        f"{candidate.module_name}|{candidate.class_name}|"
        f"{candidate.field_name or candidate.method_name}|{candidate.literal_value}"
    ).encode("utf-8", errors="surrogatepass")
    return hashlib.sha256(payload).hexdigest()[:12]


def compute_candidate_byte_length(candidate: TargetCandidate) -> int | None:
    """Return explicit MUTF-8 byte length or compute it from `literal_value`."""
    if candidate.literal_byte_length is not None:
        return candidate.literal_byte_length
    if candidate.literal_value is None:
        return None
    try:
        return len(encode_mutf8(candidate.literal_value))
    except (UnicodeError, ValueError):
        return len(candidate.literal_value.encode("utf-8", errors="replace"))


def redact_diagnostic_text(text: str, literals: list[str] | None = None) -> str:
    """Scrub any supplied target literal strings from diagnostic or error text."""
    if not text or not literals:
        return text
    sanitized = text
    for literal in sorted({lit for lit in literals if lit}, key=len, reverse=True):
        if literal in sanitized:
            sanitized = sanitized.replace(literal, "[REDACTED_TARGET_LITERAL]")
    return sanitized


def _normalize_module_path(module_name: str) -> str:
    clean = module_name.strip()
    if not clean:
        return clean
    return clean if clean.startswith(":") else f":{clean}"


def _format_symbol_name(candidate: TargetCandidate) -> str | None:
    if candidate.field_name:
        return candidate.field_name
    if candidate.method_name:
        return candidate.method_name
    return None


def _matches_package_rule(class_name: str, package_rule: str) -> bool:
    clean_rule = package_rule.strip().removesuffix(".*")
    return class_name == clean_rule or class_name.startswith(f"{clean_rule}.")


def _matches_explicit_target(candidate: TargetCandidate, targets: list[str]) -> bool:
    symbol = _format_symbol_name(candidate)
    full_ref = f"{candidate.class_name}#{symbol}" if symbol else candidate.class_name
    for rule in targets:
        clean = rule.strip()
        if "#" in clean:
            if full_ref == clean:
                return True
        elif clean.endswith(".*"):
            if _matches_package_rule(candidate.class_name, clean):
                return True
        elif candidate.class_name == clean:
            return True
    return False


def _strip_comments(source: str) -> str:
    """Remove // and /* */ comments while preserving newline count for line numbers."""
    out: list[str] = []
    i = 0
    n = len(source)
    in_string = False
    escape = False
    while i < n:
        ch = source[i]
        if in_string:
            out.append(ch)
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_string = False
            i += 1
        elif ch == '"':
            in_string = True
            out.append(ch)
            i += 1
        elif ch == "/" and i + 1 < n and source[i + 1] == "/":
            while i < n and source[i] != "\n":
                i += 1
        elif ch == "/" and i + 1 < n and source[i + 1] == "*":
            i += 2
            while i + 1 < n and not (source[i] == "*" and source[i + 1] == "/"):
                if source[i] == "\n":
                    out.append("\n")
                i += 1
            i += 2
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _find_settings_file(project_dir: Path) -> Path | None:
    for name in ("settings.gradle.kts", "settings.gradle"):
        candidate = project_dir / name
        if candidate.is_file():
            return candidate
    return None


def _parse_settings_modules(settings_path: Path | None) -> list[str]:
    if settings_path is None or not settings_path.is_file():
        return []
    raw_text = _strip_comments(
        settings_path.read_text(encoding="utf-8", errors="replace")
    )
    found: list[str] = []

    for match in SETTINGS_INCLUDE_CALL_RE.finditer(raw_text):
        for qm in QUOTED_MODULE_RE.finditer(match.group(1)):
            mod = _normalize_module_path(qm.group(1))
            if mod and mod not in found:
                found.append(mod)

    for match in SETTINGS_INCLUDE_SIMPLE_RE.finditer(raw_text):
        for qm in QUOTED_MODULE_RE.finditer(match.group(1)):
            mod = _normalize_module_path(qm.group(1))
            if mod and mod not in found:
                found.append(mod)

    return found


def _find_build_file(module_dir: Path) -> Path | None:
    for name in ("build.gradle.kts", "build.gradle"):
        candidate = module_dir / name
        if candidate.is_file():
            return candidate
    return None


def _detect_module_type(build_text: str) -> tuple[str, bool, bool, bool]:
    """Return `(module_type, agp_plugin_applied, has_local_agp_version, uses_android_components)`."""
    if re.search(
        r"""com\.android\.application|id\s*\(\s*["']com\.android\.application["']\s*\)""",
        build_text,
    ):
        mtype = "android_app"
        agp = True
    elif re.search(
        r"""com\.android\.dynamic-feature|id\s*\(\s*["']com\.android\.dynamic-feature["']\s*\)""",
        build_text,
    ):
        mtype = "android_dynamic_feature"
        agp = True
    elif re.search(
        r"""com\.android\.library|id\s*\(\s*["']com\.android\.library["']\s*\)""",
        build_text,
    ):
        mtype = "android_library"
        agp = True
    elif re.search(
        r"""org\.jetbrains\.kotlin\.jvm|kotlin\s*\(\s*["']jvm["']\s*\)""",
        build_text,
    ):
        mtype = "jvm_kotlin_library"
        agp = False
    elif re.search(r"""\b(?:java-library|java|application)\b""", build_text):
        mtype = "jvm_java_library"
        agp = False
    else:
        mtype = "unknown"
        agp = False

    has_local_agp_version = bool(
        re.search(
            r"""com\.android\.(?:application|library|dynamic-feature)[^;\n]*\bversion\b""",
            build_text,
        )
        or re.search(r"""com\.android\.tools\.build:gradle:""", build_text)
    )
    uses_android_components = "androidComponents" in build_text or bool(
        re.search(r"(?m)^\s*android\s*\{", build_text)
    )
    return mtype, agp, has_local_agp_version, uses_android_components


def _scan_module_languages(module_dir: Path, build_text: str) -> tuple[list[str], int]:
    """Detect Java and/or Kotlin source files and plugin declarations inside a module."""
    langs: set[str] = set()
    source_count = 0

    if re.search(r"kotlin|org\.jetbrains\.kotlin", build_text):
        langs.add("kotlin")

    src_root = module_dir / "src"
    if src_root.is_dir():
        for src_file in src_root.rglob("*"):
            if not src_file.is_file():
                continue
            rel_parts = {p.lower() for p in src_file.relative_to(src_root).parts}
            if rel_parts & {"test", "androidtest", "testfixtures"}:
                continue
            suffix = src_file.suffix.lower()
            if suffix == ".java":
                langs.add("java")
                source_count += 1
            elif suffix == ".kt":
                langs.add("kotlin")
                source_count += 1

    return sorted(langs), source_count


def _detect_root_agp_ownership(root_dir: Path) -> str:
    root_build = _find_build_file(root_dir)
    if root_build is None or not root_build.is_file():
        return "unknown"
    text = _strip_comments(root_build.read_text(encoding="utf-8", errors="replace"))
    if re.search(r"com\.android\.tools\.build:gradle", text):
        return "root_buildscript"
    if re.search(
        r"""com\.android\.(?:application|library|dynamic-feature)[^;\n]*\bversion\b""",
        text,
    ):
        return "root_plugins_dsl"
    if "buildscript" in text:
        return "root_buildscript"
    return "submodule_local"


def _is_module_policy_selected(module_path: str, config: DataProtectionConfig) -> bool:
    norm = _normalize_module_path(module_path)
    excluded = {_normalize_module_path(m) for m in config.exclude_modules}
    if norm in excluded:
        return False
    if config.include_modules:
        included = {_normalize_module_path(m) for m in config.include_modules}
        return norm in included
    return True


def discover_android_modules(
    project_dir: Path,
    config: DataProtectionConfig | None = None,
) -> MultiModuleDiscoveryResult:
    """
    Discover modules in an Android Gradle project and model multi-module
    instrumentation coverage, AGP ownership scope, and Vault duplication risk.
    """
    root_dir = project_dir.resolve()
    cfg = config or DataProtectionConfig()
    settings_path = _find_settings_file(root_dir)
    declared_modules = _parse_settings_modules(settings_path)
    declared_set = set(declared_modules)

    candidate_module_paths: list[str] = list(declared_modules)
    root_build = _find_build_file(root_dir)
    if not candidate_module_paths:
        # Fallback for single-module root projects or subdirectory Gradle layouts
        if root_build is not None:
            root_type, _, _, _ = _detect_module_type(
                _strip_comments(
                    root_build.read_text(encoding="utf-8", errors="replace")
                )
            )
            if root_type != "unknown":
                candidate_module_paths.append(":")
        for child in sorted(root_dir.iterdir()) if root_dir.is_dir() else []:
            if (
                child.is_dir()
                and not child.name.startswith(".")
                and child.name not in ("build", "gradle", "buildSrc")
                and _find_build_file(child) is not None
            ):
                mod_path = f":{child.name}"
                if mod_path not in candidate_module_paths:
                    candidate_module_paths.append(mod_path)

    modules: list[ModuleInfo] = []
    for mod_path in candidate_module_paths:
        if mod_path == ":":
            mod_dir = root_dir
        else:
            rel_parts = [p for p in mod_path.split(":") if p]
            mod_dir = root_dir.joinpath(*rel_parts)
        build_file = _find_build_file(mod_dir)
        build_text = (
            _strip_comments(build_file.read_text(encoding="utf-8", errors="replace"))
            if build_file is not None and build_file.is_file()
            else ""
        )
        mtype, agp_applied, has_local_ver, uses_components = _detect_module_type(
            build_text
        )
        languages, src_count = _scan_module_languages(mod_dir, build_text)
        capable = mtype in ("android_app", "android_library", "android_dynamic_feature")
        selected = _is_module_policy_selected(mod_path, cfg)
        modules.append(
            ModuleInfo(
                module_path=mod_path,
                module_dir=mod_dir,
                build_file=build_file,
                module_type=mtype,
                languages=languages,
                agp_plugin_applied=agp_applied,
                has_local_agp_version=has_local_ver,
                uses_android_components=uses_components,
                instrumentation_capable=capable,
                policy_selected=selected,
                declared_in_settings=mod_path in declared_set,
                source_file_count=src_count,
            )
        )

    app_modules = [m.module_path for m in modules if m.module_type == "android_app"]
    library_modules = [
        m.module_path for m in modules if m.module_type == "android_library"
    ]
    dynamic_feature_modules = [
        m.module_path for m in modules if m.module_type == "android_dynamic_feature"
    ]
    other_jvm_modules = [
        m.module_path
        for m in modules
        if m.module_type in ("jvm_kotlin_library", "jvm_java_library")
    ]

    agp_ownership_scope = _detect_root_agp_ownership(root_dir)
    if agp_ownership_scope == "unknown" and any(
        m.has_local_agp_version for m in modules if m.module_path != ":"
    ):
        agp_ownership_scope = "submodule_local"

    multi_target_modules = len(modules) > 1
    expected_scope = (
        "ALL"
        if (library_modules or other_jvm_modules or dynamic_feature_modules)
        else "PROJECT"
    )

    uncovered: list[str] = []
    coverage_notes: list[str] = []

    selected_apps = [
        m for m in modules if m.module_type == "android_app" and m.policy_selected
    ]

    if not selected_apps:
        coverage_status: Literal["complete", "partial", "none"] = "none"
        uncovered = [m.module_path for m in modules if m.source_file_count > 0]
        coverage_notes.append(
            "No active Android application module is selected for APK bytecode coverage."
        )
    else:
        for mod in modules:
            if mod.module_path in app_modules and mod.policy_selected:
                continue
            if mod.module_type == "android_dynamic_feature":
                uncovered.append(mod.module_path)
                coverage_notes.append(
                    f"Dynamic feature module '{mod.module_path}' builds separate feature DEX outside base :app InstrumentationScope.ALL."
                )
            elif not mod.policy_selected and mod.source_file_count > 0:
                uncovered.append(mod.module_path)
                coverage_notes.append(
                    f"Module '{mod.module_path}' ({mod.module_type}) is excluded or omitted by module selection policy."
                )
            elif mod.module_type == "unknown" and mod.source_file_count > 0:
                uncovered.append(mod.module_path)
                coverage_notes.append(
                    f"Module '{mod.module_path}' has unrecognised Gradle plugin configuration; coverage cannot be guaranteed."
                )

        if uncovered:
            coverage_status = "partial"
        else:
            coverage_status = "complete"
            if multi_target_modules and expected_scope == "ALL":
                coverage_notes.append(
                    "Multi-module dependencies can be covered via a single :app transform using InstrumentationScope.ALL with explicit allowlists."
                )

    duplicate_vault_risk = False
    duplicate_vault_risk_reason: str | None = None
    active_android_transforms = [
        m
        for m in modules
        if m.module_type in ("android_app", "android_dynamic_feature")
        and m.policy_selected
    ]
    if len(selected_apps) > 1:
        duplicate_vault_risk = True
        duplicate_vault_risk_reason = (
            f"Multiple Android application modules ({', '.join(m.module_path for m in selected_apps)}) "
            "require distinct per-module Vault class/package namespaces or isolated build passes."
        )
    elif dynamic_feature_modules and any(
        m.policy_selected for m in modules if m.module_type == "android_dynamic_feature"
    ):
        duplicate_vault_risk = True
        duplicate_vault_risk_reason = (
            "Base application plus dynamic feature modules risk duplicate generated Vault classes "
            "unless runtime Vault generation targets only the base module or namespaces per feature."
        )
    elif library_modules and agp_ownership_scope == "submodule_local":
        duplicate_vault_risk = True
        duplicate_vault_risk_reason = (
            "Submodules declare independent AGP plugins; library-level transforms instead of centralized "
            ":app InstrumentationScope.ALL risk duplicate Vault class collisions in checkReleaseDuplicateClasses."
        )
    elif len(active_android_transforms) == 1 and library_modules:
        coverage_notes.append(
            "Single centralized Vault emitted into the base application module avoids duplicate Vault classes across library modules."
        )

    return MultiModuleDiscoveryResult(
        root_dir=root_dir,
        app_modules=app_modules,
        library_modules=library_modules,
        dynamic_feature_modules=dynamic_feature_modules,
        other_jvm_modules=other_jvm_modules,
        modules=modules,
        agp_ownership_scope=agp_ownership_scope,
        expected_instrumentation_scope=expected_scope,
        coverage_status=coverage_status,
        uncovered_modules=uncovered,
        duplicate_vault_risk=duplicate_vault_risk,
        duplicate_vault_risk_reason=duplicate_vault_risk_reason,
        coverage_notes=coverage_notes,
    )


def classify_string_target(
    candidate: TargetCandidate,
    config: DataProtectionConfig,
    module_discovery: MultiModuleDiscoveryResult | None = None,
) -> TargetClassification:
    """
    Deterministically classify a pre-R8 string target candidate using explicit
    policy selection rules and safe compatibility exclusion rules.

    Never guesses secret sensitivity from identifier names or literal contents.
    """
    symbol_name = _format_symbol_name(candidate)
    target_ref = (
        f"{candidate.class_name}#{symbol_name}" if symbol_name else candidate.class_name
    )
    fingerprint = compute_target_fingerprint(candidate)
    byte_length = compute_candidate_byte_length(candidate)

    def _result(
        category: TargetClassificationCategory,
        reason_code: str,
        reason: str,
        remediation: str,
        *,
        affects_coverage: bool = False,
        is_unsupported: bool = False,
    ) -> TargetClassification:
        safe_reason = (
            redact_diagnostic_text(reason, [candidate.literal_value])
            if candidate.literal_value is not None
            else reason
        )
        safe_remediation = (
            redact_diagnostic_text(remediation, [candidate.literal_value])
            if candidate.literal_value is not None
            else remediation
        )
        return TargetClassification(
            class_name=candidate.class_name,
            module_name=candidate.module_name,
            symbol_name=symbol_name,
            category=category,
            reason_code=reason_code,
            reason=safe_reason,
            remediation=safe_remediation,
            affects_coverage=affects_coverage,
            is_unsupported=is_unsupported,
            target_fingerprint=fingerprint,
            byte_length=byte_length,
        )

    # 1. Explicit framework / out-of-scope library boundary
    if candidate.is_out_of_scope_library or candidate.class_name.startswith(
        STANDARD_OUT_OF_SCOPE_PREFIXES
    ):
        return _result(
            "out_of_scope",
            "FRAMEWORK_OR_LIBRARY_CLASS",
            f"Target class '{candidate.class_name}' belongs to framework or standard library code outside application protection scope.",
            "No action required; framework/runtime packages remain untransformed.",
        )

    norm_module = _normalize_module_path(candidate.module_name)
    excluded_modules = {_normalize_module_path(m) for m in config.exclude_modules}
    if norm_module in excluded_modules:
        return _result(
            "explicitly_excluded",
            "MODULE_EXCLUDED",
            f"Module '{norm_module}' is explicitly excluded by 'data_protection.exclude_modules'.",
            f"Remove '{norm_module}' from 'data_protection.exclude_modules' if coverage is required.",
            affects_coverage=True,
        )

    if config.include_modules:
        included_modules = {_normalize_module_path(m) for m in config.include_modules}
        if norm_module not in included_modules:
            return _result(
                "out_of_scope",
                "MODULE_NOT_INCLUDED",
                f"Module '{norm_module}' is outside configured 'data_protection.include_modules'.",
                f"Add '{norm_module}' to 'data_protection.include_modules' to bring this module into scope.",
                affects_coverage=True,
            )

    if module_discovery is not None:
        mod_map = {m.module_path: m for m in module_discovery.modules}
        mod_info = mod_map.get(norm_module)
        if mod_info is not None and not mod_info.policy_selected:
            return _result(
                "out_of_scope",
                "MODULE_OUT_OF_COVERAGE",
                f"Module '{norm_module}' is outside discovered active module scope.",
                "Verify multi-module include/exclude configuration for full coverage.",
                affects_coverage=True,
            )

    # 2. Explicit exclusions take precedence over policy selection
    if candidate.class_name in config.exclude_classes:
        return _result(
            "explicitly_excluded",
            "CLASS_EXCLUDED",
            f"Class '{candidate.class_name}' matched 'data_protection.exclude_classes'.",
            "Remove class from 'exclude_classes' if protection is intended.",
        )

    for excl_pkg in config.exclude_packages:
        if _matches_package_rule(candidate.class_name, excl_pkg):
            return _result(
                "explicitly_excluded",
                "PACKAGE_EXCLUDED",
                f"Target '{candidate.class_name}' matched 'data_protection.exclude_packages' rule '{excl_pkg}'.",
                "Adjust 'exclude_packages' if this package should be eligible.",
            )

    for regex_pat in config.exclude_patterns:
        if re.search(regex_pat, target_ref) or re.search(
            regex_pat, candidate.class_name
        ):
            return _result(
                "explicitly_excluded",
                "PATTERN_EXCLUDED",
                f"Target identifier '{target_ref}' matched exclusion regex '{regex_pat}'.",
                "Review 'data_protection.exclude_patterns' if this exclusion was unintended.",
            )

    # 3. Explicit selection policy (never guesses secret sensitivity)
    if config.selection_mode == "explicit":
        is_selected = (
            candidate.class_name in config.include_classes
            or any(
                _matches_package_rule(candidate.class_name, pkg)
                for pkg in config.include_packages
            )
            or _matches_explicit_target(candidate, config.explicit_targets)
        )
        if not is_selected:
            return _result(
                "not_selected_by_policy",
                "NOT_SELECTED_BY_EXPLICIT_POLICY",
                f"Target '{target_ref}' did not match configured 'include_packages', 'include_classes', or 'explicit_targets'.",
                "Configure explicit package, class, or symbol target rules to include this target.",
            )

    # 4. Safe compatibility exclusions for selected targets
    short_cls = candidate.class_name.rsplit(".", 1)[-1]
    if candidate.is_resource_related or short_cls == "R" or short_cls.startswith("R$"):
        return _result(
            "resource_related",
            "RESOURCE_IDENTIFIER",
            f"Target '{target_ref}' references Android R.* / XML resource metadata and must remain unchanged for resource lookup integrity.",
            "Keep Android resources and generated R classes excluded.",
        )

    if candidate.is_kotlin_metadata or candidate.annotation_name in (
        "kotlin.Metadata",
        "Metadata",
    ):
        return _result(
            "kotlin_metadata_sensitive",
            "KOTLIN_METADATA_SENSITIVE",
            f"Target '{target_ref}' belongs to Kotlin @Metadata / compiler reflection tables and must stay unencrypted.",
            "Preserve Kotlin @Metadata literals untouched or strip metadata safely via R8 configuration.",
        )

    if candidate.is_annotation_value:
        ann_desc = candidate.annotation_name or "annotation"
        return _result(
            "annotation_sensitive",
            "ANNOTATION_CONSTANT",
            f"Target '{target_ref}' is a compile-time '{ann_desc}' annotation argument required in constant pool format by JVM/ART.",
            "Annotation arguments cannot be rewritten to runtime calls; avoid storing secrets inside annotations.",
        )

    if candidate.is_reflection_target:
        api_desc = candidate.reflection_api or "reflection lookup"
        return _result(
            "reflection_sensitive",
            "REFLECTION_TARGET",
            f"Target '{target_ref}' is consumed by {api_desc}; mutating or encrypting class/member identifiers can break dynamic lookup.",
            "Keep reflective class/method/field names excluded or migrate lookup to non-reflective binding.",
        )

    if candidate.is_serialization_key:
        fw_desc = candidate.serialization_framework or "serialization"
        return _result(
            "serialization_sensitive",
            "SERIALIZATION_CONTRACT_KEY",
            f"Target '{target_ref}' represents a {fw_desc} field/wire key whose literal name must match serialized payloads.",
            "Exclude wire contract keys or store sensitive tokens outside serialization key names.",
        )

    # 5. Unsupported patterns and byte-length bounds
    if byte_length is not None and byte_length > min(
        config.max_string_length_bytes, MAX_STRING_LENGTH_BYTES
    ):
        limit = min(config.max_string_length_bytes, MAX_STRING_LENGTH_BYTES)
        return _result(
            "unsupported",
            "OVERSIZED_STRING",
            f"Target '{target_ref}' exceeds maximum supported string byte length ({byte_length} > {limit} MUTF-8 bytes).",
            f"Split the literal into smaller chunks or adjust 'max_string_length_bytes' (<= {MAX_STRING_LENGTH_BYTES}).",
            affects_coverage=True,
            is_unsupported=True,
        )

    if candidate.bytecode_pattern in UNSUPPORTED_BYTECODE_PATTERNS:
        code, reason, rem = UNSUPPORTED_BYTECODE_PATTERNS[candidate.bytecode_pattern]
        return _result(
            "unsupported",
            code,
            f"Target '{target_ref}' uses unsupported pattern '{candidate.bytecode_pattern}': {reason}",
            rem,
            affects_coverage=True,
            is_unsupported=True,
        )

    # 6. Eligible under configured B1 policy (note: encryption still NOT applied in B1)
    return _result(
        "eligible",
        "ELIGIBLE_BY_POLICY",
        f"Target '{target_ref}' satisfies Phase B1 selection policy and compatibility rules (queued for future B2 transform).",
        "No action needed; Phase B1 models eligibility only and does not apply encryption yet.",
    )


_JAVA_ESCAPE_RE = re.compile(r"""\\(u[0-9a-fA-F]{4}|[nrtbf"'\\$])""")
_JAVA_SIMPLE_ESCAPES: dict[str, str] = {
    "n": "\n",
    "r": "\r",
    "t": "\t",
    "b": "\b",
    "f": "\f",
    '"': '"',
    "'": "'",
    "\\": "\\",
    "$": "$",
}


def _decode_java_string_escapes(raw_inner: str) -> str:
    """Decode Java/Kotlin escape sequences cleanly without corrupting UTF-8 Unicode."""

    def _replace_escape(match: re.Match[str]) -> str:
        tok = match.group(1)
        if tok.startswith("u"):
            return chr(int(tok[1:], 16))
        return _JAVA_SIMPLE_ESCAPES.get(tok, match.group(0))

    return _JAVA_ESCAPE_RE.sub(_replace_escape, raw_inner)


def extract_source_string_candidates(
    project_dir: Path,
    discovery: MultiModuleDiscoveryResult | None = None,
) -> list[TargetCandidate]:
    """
    Extract string target candidates cleanly from Java/Kotlin source files across
    discovered modules without emitting or logging plaintext literals.
    """
    resolved_root = project_dir.resolve()
    mod_discovery = discovery or discover_android_modules(resolved_root)
    candidates: list[TargetCandidate] = []

    for module in mod_discovery.modules:
        src_root = module.module_dir / "src"
        if not src_root.is_dir():
            continue
        src_files = sorted(
            [
                p
                for p in src_root.rglob("*")
                if p.is_file() and p.suffix.lower() in (".java", ".kt")
            ]
        )
        for src_file in src_files:
            rel_parts = {p.lower() for p in src_file.relative_to(src_root).parts}
            if rel_parts & {"test", "androidtest", "testfixtures"}:
                continue

            raw_text = src_file.read_text(encoding="utf-8", errors="replace")
            stripped = _strip_comments(raw_text)
            lines = stripped.splitlines()

            current_pkg = ""
            current_class = src_file.stem
            current_method = ""
            active_ann_name: str | None = None
            ann_paren_depth = 0
            rel_path = str(src_file.relative_to(resolved_root))

            for idx, line in enumerate(lines, start=1):
                pkg_m = PACKAGE_DECL_RE.match(line)
                if pkg_m:
                    current_pkg = pkg_m.group(1)

                type_m = TYPE_DECL_RE.search(line)
                if type_m:
                    cls_simple = type_m.group(1)
                    current_class = (
                        f"{current_pkg}.{cls_simple}" if current_pkg else cls_simple
                    )

                meth_m = METHOD_DECL_RE.search(line)
                if meth_m:
                    current_method = meth_m.group(1) or meth_m.group(2) or ""

                field_m = CONST_OR_FIELD_RE.search(line)
                field_name = field_m.group(1) if field_m else ""

                ann_m = ANNOTATION_LINE_RE.search(line)
                if ann_m and "(" in line[ann_m.end() :]:
                    active_ann_name = ann_m.group(1)
                    ann_paren_depth = line[ann_m.start() :].count("(") - line[
                        ann_m.start() :
                    ].count(")")
                elif active_ann_name is not None:
                    ann_paren_depth += line.count("(") - line.count(")")

                line_ann_name = (ann_m.group(1) if ann_m else None) or active_ann_name

                literals = STRING_LITERAL_RE.findall(line)
                if literals:
                    ann_short = (
                        line_ann_name.rsplit(".", 1)[-1] if line_ann_name else None
                    )
                    is_kotlin_meta = ann_short == "Metadata"
                    is_serialization = ann_short in SERIALIZATION_ANNOTATIONS
                    is_annotation_val = bool(
                        line_ann_name is not None
                        and not is_kotlin_meta
                        and not is_serialization
                    )

                    matched_refl = next(
                        (api for api in REFLECTION_APIS if api in line), None
                    )
                    is_reflection = matched_refl is not None
                    is_resource = bool(re.search(r"\bR\.\w+\.", line))

                    bytecode_pattern: str | None = None
                    if "makeConcatWithConstants" in line:
                        bytecode_pattern = "invokedynamic_makeConcatWithConstants"
                    elif re.search(r"\bcase\s+\"", line):
                        bytecode_pattern = "string_switch_case"
                    elif re.search(r"\bconst\s+val\b", line):
                        bytecode_pattern = "kotlin_const_val"

                    for raw_inner in literals:
                        effective_pattern: str | None
                        if (
                            src_file.suffix.lower() == ".kt"
                            and KOTLIN_TEMPLATE_RE.search(raw_inner)
                        ):
                            effective_pattern = (
                                bytecode_pattern
                                or "invokedynamic_makeConcatWithConstants"
                            )
                        else:
                            effective_pattern = bytecode_pattern

                        literal_val = _decode_java_string_escapes(raw_inner)
                        candidates.append(
                            TargetCandidate(
                                class_name=current_class,
                                method_name="" if field_name else current_method,
                                field_name=field_name,
                                literal_value=literal_val,
                                module_name=module.module_path,
                                source_file=rel_path,
                                line_number=idx,
                                is_annotation_value=is_annotation_val,
                                annotation_name=line_ann_name,
                                is_kotlin_metadata=is_kotlin_meta,
                                is_reflection_target=is_reflection,
                                reflection_api=matched_refl,
                                is_serialization_key=is_serialization,
                                serialization_framework=ann_short
                                if is_serialization
                                else None,
                                is_resource_related=is_resource,
                                bytecode_pattern=effective_pattern,
                            )
                        )

                if ann_paren_depth <= 0:
                    active_ann_name = None
                    ann_paren_depth = 0

    return candidates


def analyze_project_string_targets(
    project_dir: Path,
    config: DataProtectionConfig,
    candidates: list[TargetCandidate] | None = None,
) -> DataProtectionAnalysisReport:
    """
    Execute Phase B1 preflight analysis for a Gradle Android project:
      - Discovers modules and models instrumentation coverage.
      - Extracts or evaluates pre-R8 target candidates deterministically.
      - Produces strictly redacted structured diagnostics (no secret leakage).
    """
    discovery = discover_android_modules(project_dir, config=config)
    effective_candidates = (
        candidates
        if candidates is not None
        else extract_source_string_candidates(project_dir, discovery=discovery)
    )

    classifications: list[TargetClassification] = []
    diagnostics: list[ProtectionDiagnostic] = []
    diag_counter = 1

    def _next_diag_id() -> str:
        nonlocal diag_counter
        ident = f"DP-{diag_counter:04d}"
        diag_counter += 1
        return ident

    # Emit module coverage & ownership architecture diagnostics
    if config.emit_diagnostics:
        if discovery.agp_ownership_scope == "submodule_local":
            diagnostics.append(
                ProtectionDiagnostic(
                    diagnostic_id=_next_diag_id(),
                    reason_code="SUBMODULE_AGP_CLASSLOADER",
                    category="coverage",
                    severity="warning",
                    module=":root",
                    class_name="*",
                    symbol_name=None,
                    reason=(
                        "AGP plugin version is declared locally in submodules rather than centralized at root; "
                        "future pre-R8 init-script injection must bind to AGP-owning project to prevent ClassLoader mismatches."
                    ),
                    remediation="Align future B2 transform registration with AGP-owning project or declare AGP at root.",
                    affects_coverage=True,
                )
            )
        if discovery.coverage_status in ("partial", "none"):
            diagnostics.append(
                ProtectionDiagnostic(
                    diagnostic_id=_next_diag_id(),
                    reason_code="PARTIAL_MODULE_COVERAGE"
                    if discovery.coverage_status == "partial"
                    else "NO_APP_MODULE_COVERAGE",
                    category="coverage",
                    severity="warning"
                    if discovery.coverage_status == "partial"
                    else "error",
                    module=", ".join(discovery.uncovered_modules) or ":root",
                    class_name="*",
                    symbol_name=None,
                    reason="; ".join(discovery.coverage_notes)
                    or "Project module instrumentation coverage is incomplete.",
                    remediation="Review 'include_modules'/'exclude_modules' and dynamic-feature splits.",
                    affects_coverage=True,
                )
            )
        if discovery.duplicate_vault_risk and discovery.duplicate_vault_risk_reason:
            diagnostics.append(
                ProtectionDiagnostic(
                    diagnostic_id=_next_diag_id(),
                    reason_code="DUPLICATE_VAULT_RISK",
                    category="coverage",
                    severity="warning",
                    module=", ".join(
                        discovery.app_modules + discovery.dynamic_feature_modules
                    )
                    or ":root",
                    class_name="*",
                    symbol_name=None,
                    reason=discovery.duplicate_vault_risk_reason,
                    remediation="Restrict Vault emission to centralized base :app transform or isolate namespaces per module.",
                    affects_coverage=True,
                )
            )

    counts_by_category: dict[str, int] = {}
    for cand in effective_candidates:
        result = classify_string_target(cand, config=config, module_discovery=discovery)
        classifications.append(result)
        counts_by_category[result.category] = (
            counts_by_category.get(result.category, 0) + 1
        )

        if config.emit_diagnostics and result.category != "not_selected_by_policy":
            severity: DiagnosticSeverity = (
                "error"
                if (result.is_unsupported and config.fail_on_unsupported)
                else (
                    "warning"
                    if result.is_unsupported or result.affects_coverage
                    else "info"
                )
            )
            diagnostics.append(
                ProtectionDiagnostic(
                    diagnostic_id=_next_diag_id(),
                    reason_code=result.reason_code,
                    category=result.category,
                    severity=severity,
                    module=result.module_name,
                    class_name=result.class_name,
                    symbol_name=result.symbol_name,
                    reason=result.reason,
                    remediation=result.remediation,
                    affects_coverage=result.affects_coverage,
                    target_fingerprint=result.target_fingerprint,
                    byte_length=result.byte_length,
                )
            )

    eligible_count = counts_by_category.get("eligible", 0)
    unsupported_count = counts_by_category.get("unsupported", 0)
    excluded_count = sum(
        count
        for cat, count in counts_by_category.items()
        if cat not in ("eligible", "unsupported", "not_selected_by_policy")
    )

    has_blocking_unsupported = bool(
        config.fail_on_unsupported and unsupported_count > 0
    )

    summary_message = (
        f"Phase B1 target classification (analysis-only; no encryption applied): "
        f"{eligible_count} eligible, {excluded_count} safely/policy excluded, "
        f"{unsupported_count} unsupported across {len(discovery.modules)} module(s) "
        f"(coverage={discovery.coverage_status})."
    )

    return DataProtectionAnalysisReport(
        enabled=config.enabled,
        selection_mode=config.selection_mode,
        discovery=discovery,
        classifications=classifications,
        diagnostics=diagnostics,
        counts_by_category=counts_by_category,
        eligible_targets_count=eligible_count,
        excluded_targets_count=excluded_count,
        unsupported_targets_count=unsupported_count,
        has_blocking_unsupported=has_blocking_unsupported,
        summary_message=summary_message,
    )
