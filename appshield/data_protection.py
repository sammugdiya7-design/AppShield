"""
AppShield System B — Data & String Protection Policy, Classification & Discovery Engine.

Implements:
  - Conservative multi-module Android/Gradle discovery (including Version Catalogs,
    projectDir remapping, and dependency linkage modeling).
  - Deterministic pre-R8 target classification & third-party/framework boundary rules.
  - Redacted, secret-safe structured diagnostics and reporting.
  - Lightweight source preflight candidate extraction (`source_heuristic=True`),
    explicitly distinct from authoritative JVM bytecode analysis via ASM.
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

CodeOwnershipCategory = Literal[
    "app_owned",
    "app_library",
    "app_jvm",
    "dynamic_feature",
    "external_maven_dependency",
    "android_platform",
    "generated",
    "unclassified",
]

DiagnosticSeverity = Literal["info", "warning", "error"]

MIN_SUPPORTED_CLASSFILE_MAJOR = 49  # Java 5
MAX_SUPPORTED_CLASSFILE_MAJOR = 65  # Java 21 (AGP 8.2 / JDK 17 baseline = 61)

ANDROID_PLATFORM_PREFIXES: tuple[str, ...] = (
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
    "org.json.",
    "org.xmlpull.",
    "org.w3c.",
    "org.xml.",
)

EXTERNAL_MAVEN_PREFIXES: tuple[str, ...] = (
    "com.google.",
    "com.squareup.",
    "okhttp3.",
    "okio.",
    "retrofit2.",
    "io.reactivex.",
    "io.ktor.",
    "org.apache.",
    "dagger.",
    "org.slf4j.",
    "ch.qos.",
    "com.fasterxml.",
    "org.bouncycastle.",
    "io.netty.",
    "io.grpc.",
    "org.junit.",
    "junit.",
    "org.mockito.",
)

# Preserved alias for callers inspecting standard non-app prefixes
STANDARD_OUT_OF_SCOPE_PREFIXES: tuple[str, ...] = ANDROID_PLATFORM_PREFIXES

GENERATED_SIMPLE_NAMES: frozenset[str] = frozenset(
    {"R", "BR", "BuildConfig", "DataBinderMapperImpl"}
)
GENERATED_SUFFIXES: tuple[str, ...] = (
    "_Factory",
    "_MembersInjector",
    "_Impl",
    "_LifecycleAdapter",
)
GENERATED_PREFIXES: tuple[str, ...] = ("Hilt_", "Dagger")

UNSUPPORTED_BYTECODE_PATTERNS: dict[str, tuple[str, str, str]] = {
    "invokedynamic_makeConcatWithConstants": (
        "UNSUPPORTED_INDY_CONCAT",
        "Java 9+ invokedynamic makeConcatWithConstants recipe could not be desugared under active concat_mode/recipe rules.",
        "Configure concat_mode='desugar' or isolate the constant outside dynamic concatenation.",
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
        "String switch case label relies on constant hash dispatch in source preflight.",
        "Refactor switch(str) case label or verify ASM constant transformation cleanly.",
    ),
    "const_inlined_reference": (
        "UNSUPPORTED_INLINED_CONST",
        "Compile-time constant may already be inlined into external call sites outside protection scope.",
        "Replace compile-time constant inline with explicit accessor or exclude target.",
    ),
    "unsupported_encoding": (
        "UNSUPPORTED_STRING_ENCODING",
        "Target string contains malformed surrogate or unsupported MUTF-8 encoding sequence.",
        "Normalize string literal encoding to valid Unicode or exclude this symbol.",
    ),
    "method_bytecode_overflow": (
        "METHOD_BYTECODE_OVERFLOW",
        "Method or class initializer exceeds safe JVM 64 KB bytecode limit after Vault injection.",
        "Split oversized initialization blocks or exclude non-sensitive literals in this class.",
    ),
    "constant_dynamic": (
        "UNSUPPORTED_CONSTANT_DYNAMIC",
        "JVM ConstantDynamic LDC entry is unsupported for automated string Vault replacement.",
        "Exclude ConstantDynamic target or refactor constant initialization.",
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

REFLECTION_CALL_RE = re.compile(
    r"(?:\bClass\s*\.\s*forName\s*\(|\.\s*(?:loadClass|getDeclaredField|getField|getDeclaredMethod|getMethod|findStatic|findVirtual)\s*\(|\bMethodHandles\b|\bServiceLoader\s*\.\s*load\s*\()"
)

SETTINGS_INCLUDE_CALL_RE = re.compile(r"\binclude\s*\((.*?)\)", re.DOTALL)
SETTINGS_INCLUDE_SIMPLE_RE = re.compile(r"""(?m)^\s*include\s+([^(\n]+)$""")
PROJECT_DIR_MAP_RE = re.compile(
    r"""project\s*\(\s*["'](:[A-Za-z0-9_.:-]+)["']\s*\)\s*\.\s*projectDir\s*=\s*(?:file|File)\s*\(\s*(?:rootDir\s*,\s*)?["']([^"']+)["']\s*\)"""
)
PROJECT_DEP_RE = re.compile(r"""\bproject\s*\(\s*["'](:[A-Za-z0-9_.:-]+)["']\s*\)""")
QUOTED_MODULE_RE = re.compile(r"""["'](:?[A-Za-z0-9_.:-]+)["']""")
PLUGIN_ALIAS_RE = re.compile(r"""\balias\s*\(\s*libs\.plugins\.([A-Za-z0-9_.]+)\s*\)""")
TOML_PLUGIN_TABLE_RE = re.compile(
    r"""^\s*([A-Za-z0-9_-]+)\s*=\s*\{[^}]*\bid\s*=\s*["']([^"']+)["']"""
)
TOML_PLUGIN_STR_RE = re.compile(
    r"""^\s*([A-Za-z0-9_-]+)\s*=\s*["']([^:"']+):[^"']*["']"""
)
NAMESPACE_RE = re.compile(r"""\bnamespace\s*(?:=|\s)\s*["']([^"']+)["']""")
APP_ID_RE = re.compile(r"""\bapplicationId\s*(?:=|\s)\s*["']([^"']+)["']""")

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
    linked_to_app: bool = True
    project_dependencies: list[str] = field(default_factory=list)
    declared_namespace: str | None = None
    source_packages: list[str] = field(default_factory=list)
    source_classes: list[str] = field(default_factory=list)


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
    app_packages: list[str] = field(default_factory=list)

    def to_summary_dict(self) -> dict[str, Any]:
        """Serialize module discovery and coverage model cleanly for verification reports."""
        excluded_mods = [m.module_path for m in self.modules if not m.policy_selected]
        included_mods = [
            m.module_path
            for m in self.modules
            if m.policy_selected and (m.module_type == "android_app" or m.linked_to_app)
        ]
        return {
            "app_modules": self.app_modules,
            "library_modules": self.library_modules,
            "dynamic_feature_modules": self.dynamic_feature_modules,
            "other_jvm_modules": self.other_jvm_modules,
            "included_modules": included_mods,
            "excluded_modules": excluded_mods,
            "agp_ownership_scope": self.agp_ownership_scope,
            "expected_instrumentation_scope": self.expected_instrumentation_scope,
            "coverage_status": self.coverage_status,
            "uncovered_modules": self.uncovered_modules,
            "duplicate_vault_risk": self.duplicate_vault_risk,
            "duplicate_vault_risk_reason": self.duplicate_vault_risk_reason,
            "coverage_notes": self.coverage_notes,
            "app_packages": self.app_packages,
            "modules": [
                {
                    "module_path": m.module_path,
                    "module_type": m.module_type,
                    "languages": m.languages,
                    "agp_plugin_applied": m.agp_plugin_applied,
                    "has_local_agp_version": m.has_local_agp_version,
                    "instrumentation_capable": m.instrumentation_capable,
                    "policy_selected": m.policy_selected,
                    "linked_to_app": m.linked_to_app,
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
    source_heuristic: bool = False
    classfile_major: int | None = None
    ownership: CodeOwnershipCategory | None = None
    from_external_dependency: bool = False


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
    ownership: CodeOwnershipCategory = "unclassified"


@dataclass(frozen=True)
class DataProtectionAnalysisReport:
    """Aggregate preflight analysis report (strictly redacted)."""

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
    has_blocking_partial_coverage: bool = False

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
            "has_blocking_partial_coverage": self.has_blocking_partial_coverage,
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


def _is_generated_class_name(class_name: str) -> bool:
    short_cls = class_name.rsplit(".", 1)[-1]
    base_cls = short_cls.split("$", 1)[0]
    if base_cls in GENERATED_SIMPLE_NAMES:
        return True
    if base_cls.startswith(GENERATED_PREFIXES):
        return True
    return base_cls.endswith(GENERATED_SUFFIXES)


def classify_code_ownership(
    class_name: str,
    *,
    app_packages: set[str] | None = None,
    module_type: str | None = None,
    from_external_dependency: bool = False,
) -> CodeOwnershipCategory:
    """Deterministically classify ownership of a JVM/Android class."""
    if class_name.startswith(ANDROID_PLATFORM_PREFIXES):
        return "android_platform"
    if _is_generated_class_name(class_name):
        return "generated"
    if class_name.startswith(EXTERNAL_MAVEN_PREFIXES):
        return "external_maven_dependency"

    if app_packages:
        if any(_matches_package_rule(class_name, pkg) for pkg in app_packages):
            if module_type == "android_dynamic_feature":
                return "dynamic_feature"
            if module_type == "android_library":
                return "app_library"
            if module_type in ("jvm_kotlin_library", "jvm_java_library"):
                return "app_jvm"
            return "app_owned"
        if from_external_dependency:
            return "external_maven_dependency"
        return "unclassified"

    if from_external_dependency:
        return "external_maven_dependency"
    if module_type == "android_dynamic_feature":
        return "dynamic_feature"
    if module_type == "android_library":
        return "app_library"
    if module_type in ("jvm_kotlin_library", "jvm_java_library"):
        return "app_jvm"
    if module_type == "android_app":
        return "app_owned"
    return "unclassified"


def _strip_comments(source: str) -> str:
    """Remove // and /* */ comments while preserving newline count for line numbers."""
    out: list[str] = []
    i = 0
    n = len(source)
    in_string = False
    in_triple = False
    escape = False
    while i < n:
        ch = source[i]
        if in_triple:
            if source[i : i + 3] == '"""':
                out.append('"""')
                in_triple = False
                i += 3
            else:
                out.append(ch)
                i += 1
        elif in_string:
            out.append(ch)
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_string = False
            i += 1
        elif source[i : i + 3] == '"""':
            in_triple = True
            out.append('"""')
            i += 3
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


def _mask_string_literals(line: str) -> str:
    """Replace contents of double-quoted literals cleanly so regex heuristics inspect code syntax only."""
    return STRING_LITERAL_RE.sub(lambda m: '"' + (" " * len(m.group(1))) + '"', line)


def _find_settings_file(project_dir: Path) -> Path | None:
    for name in ("settings.gradle.kts", "settings.gradle"):
        candidate = project_dir / name
        if candidate.is_file():
            return candidate
    return None


def _parse_settings_modules(
    settings_path: Path | None,
) -> tuple[list[str], dict[str, str]]:
    if settings_path is None or not settings_path.is_file():
        return [], {}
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

    dir_overrides: dict[str, str] = {}
    for match in PROJECT_DIR_MAP_RE.finditer(raw_text):
        mod = _normalize_module_path(match.group(1))
        rel_dir = match.group(2).strip()
        if mod and rel_dir:
            dir_overrides[mod] = rel_dir

    return found, dir_overrides


def _parse_version_catalog_plugins(project_dir: Path) -> dict[str, str]:
    """Parse `[plugins]` aliases from `gradle/*.versions.toml` into `accessor -> plugin_id`."""
    catalogs_dir = project_dir / "gradle"
    if not catalogs_dir.is_dir():
        return {}

    plugins_map: dict[str, str] = {}
    for toml_path in sorted(catalogs_dir.glob("*.versions.toml")):
        in_plugins = False
        for line in toml_path.read_text(
            encoding="utf-8", errors="replace"
        ).splitlines():
            clean = line.split("#", 1)[0].strip()
            if not clean:
                continue
            if clean.startswith("[") and clean.endswith("]"):
                in_plugins = clean[1:-1].strip().lower() == "plugins"
                continue
            if not in_plugins:
                continue
            m_tbl = TOML_PLUGIN_TABLE_RE.match(clean)
            if m_tbl:
                key_norm = m_tbl.group(1).replace("-", ".").replace("_", ".")
                plugins_map[key_norm] = m_tbl.group(2)
                continue
            m_str = TOML_PLUGIN_STR_RE.match(clean)
            if m_str:
                key_norm = m_str.group(1).replace("-", ".").replace("_", ".")
                plugins_map[key_norm] = m_str.group(2)
    return plugins_map


def _find_build_file(module_dir: Path) -> Path | None:
    for name in ("build.gradle.kts", "build.gradle"):
        candidate = module_dir / name
        if candidate.is_file():
            return candidate
    return None


def _resolve_applied_plugin_ids(
    build_text: str, catalog_plugins: dict[str, str]
) -> set[str]:
    """Extract literal and Version Catalog resolved Gradle plugin IDs from build text."""
    resolved: set[str] = set()
    for alias_m in PLUGIN_ALIAS_RE.finditer(build_text):
        accessor = alias_m.group(1).replace("-", ".").replace("_", ".")
        if accessor in catalog_plugins:
            resolved.add(catalog_plugins[accessor])

    for pid in (
        "com.android.application",
        "com.android.dynamic-feature",
        "com.android.library",
        "org.jetbrains.kotlin.android",
        "org.jetbrains.kotlin.jvm",
    ):
        if pid in build_text:
            resolved.add(pid)

    if re.search(
        r"""kotlin\s*\(\s*["']android["']\s*\)|apply\s+plugin:\s*["']kotlin-android["']""",
        build_text,
    ):
        resolved.add("org.jetbrains.kotlin.android")
    if re.search(
        r"""kotlin\s*\(\s*["']jvm["']\s*\)|apply\s+plugin:\s*["']kotlin["']""",
        build_text,
    ):
        resolved.add("org.jetbrains.kotlin.jvm")
    if re.search(
        r"""(?:id\s*\(?\s*["']java-library["']|apply\s+plugin:\s*["']java-library["'])""",
        build_text,
    ):
        resolved.add("java-library")
    if re.search(
        r"""(?:id\s*\(?\s*["']java["']|apply\s+plugin:\s*["']java["'])""",
        build_text,
    ):
        resolved.add("java")
    if re.search(
        r"""(?:id\s*\(?\s*["']application["']|apply\s+plugin:\s*["']application["'])""",
        build_text,
    ):
        resolved.add("application")

    return resolved


def _detect_module_type(
    build_text: str, catalog_plugins: dict[str, str] | None = None
) -> tuple[str, bool, bool, bool]:
    """Return `(module_type, agp_plugin_applied, has_local_agp_version, uses_android_components)`."""
    plugins = _resolve_applied_plugin_ids(build_text, catalog_plugins or {})

    if "com.android.application" in plugins:
        mtype = "android_app"
        agp = True
    elif "com.android.dynamic-feature" in plugins:
        mtype = "android_dynamic_feature"
        agp = True
    elif "com.android.library" in plugins:
        mtype = "android_library"
        agp = True
    elif "org.jetbrains.kotlin.jvm" in plugins:
        mtype = "jvm_kotlin_library"
        agp = False
    elif plugins & {"java-library", "java", "application"}:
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
        or (
            agp
            and re.search(r"""alias\s*\(\s*libs\.plugins\.[^)]+\)""", build_text)
            is not None
            and "apply false" not in build_text
        )
    )
    uses_android_components = "androidComponents" in build_text or bool(
        re.search(r"(?m)^\s*android\s*\{", build_text)
    )
    return mtype, agp, has_local_agp_version, uses_android_components


def _extract_module_namespace(build_text: str) -> str | None:
    ns_m = NAMESPACE_RE.search(build_text)
    if ns_m:
        return ns_m.group(1).strip()
    app_m = APP_ID_RE.search(build_text)
    if app_m:
        return app_m.group(1).strip()
    return None


def _parse_project_dependencies(build_text: str) -> list[str]:
    deps: list[str] = []
    for match in PROJECT_DEP_RE.finditer(build_text):
        dep = _normalize_module_path(match.group(1))
        if dep and dep not in deps:
            deps.append(dep)
    return deps


def _scan_module_sources(
    module_dir: Path, build_text: str, plugins: set[str] | None = None
) -> tuple[list[str], int, set[str], list[str]]:
    """Detect Java/Kotlin sources, file count, source packages, and top-level FQCNs."""
    langs: set[str] = set()
    pkgs: set[str] = set()
    classes: set[str] = set()
    source_count = 0

    if re.search(r"org\.jetbrains\.kotlin|kotlin\s*\(", build_text) or (
        plugins
        and bool({"org.jetbrains.kotlin.android", "org.jetbrains.kotlin.jvm"} & plugins)
    ):
        langs.add("kotlin")

    src_root = module_dir / "src"
    if src_root.is_dir():
        for src_file in sorted(src_root.rglob("*")):
            if not src_file.is_file():
                continue
            rel_parts = {p.lower() for p in src_file.relative_to(src_root).parts}
            if rel_parts & {"test", "androidtest", "testfixtures", "debug"}:
                continue
            suffix = src_file.suffix.lower()
            if suffix == ".java":
                langs.add("java")
                source_count += 1
            elif suffix == ".kt":
                langs.add("kotlin")
                source_count += 1
            else:
                continue

            raw_text = src_file.read_text(encoding="utf-8", errors="replace")
            pkg_name = ""
            for line in raw_text.splitlines()[:40]:
                pkg_m = PACKAGE_DECL_RE.match(line)
                if pkg_m:
                    pkg_name = pkg_m.group(1)
                    pkgs.add(pkg_name)
                    break

            stripped = _strip_comments(raw_text)
            found_type = False
            for type_m in TYPE_DECL_RE.finditer(stripped):
                t_name = type_m.group(1)
                fqcn = f"{pkg_name}.{t_name}" if pkg_name else t_name
                classes.add(fqcn)
                found_type = True
            if suffix == ".kt":
                kt_file_cls = f"{src_file.stem}Kt"
                kt_fqcn = f"{pkg_name}.{kt_file_cls}" if pkg_name else kt_file_cls
                classes.add(kt_fqcn)
            elif not found_type:
                stem_fqcn = f"{pkg_name}.{src_file.stem}" if pkg_name else src_file.stem
                classes.add(stem_fqcn)

    return sorted(langs), source_count, pkgs, sorted(classes)


def _scan_module_languages(
    module_dir: Path, build_text: str, plugins: set[str] | None = None
) -> tuple[list[str], int, set[str]]:
    """Detect Java/Kotlin sources, file count, and source packages (excluding tests/debug)."""
    langs, source_count, pkgs, _ = _scan_module_sources(
        module_dir, build_text, plugins=plugins
    )
    return langs, source_count, pkgs


def _detect_root_agp_ownership(
    root_dir: Path, catalog_plugins: dict[str, str] | None = None
) -> str:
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
    if catalog_plugins:
        for alias_m in PLUGIN_ALIAS_RE.finditer(text):
            accessor = alias_m.group(1).replace("-", ".").replace("_", ".")
            if catalog_plugins.get(accessor) in (
                "com.android.application",
                "com.android.library",
                "com.android.dynamic-feature",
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


def _compute_reachable_modules(
    app_modules: list[str], deps_by_module: dict[str, list[str]]
) -> set[str]:
    """Traverse `project(':...')` edges outward from selected Android application modules."""
    visited: set[str] = set()
    stack = list(app_modules)
    while stack:
        curr = stack.pop()
        if curr in visited:
            continue
        visited.add(curr)
        for nxt in deps_by_module.get(curr, []):
            if nxt not in visited:
                stack.append(nxt)
    return visited


def discover_android_modules(
    project_dir: Path,
    config: DataProtectionConfig | None = None,
) -> MultiModuleDiscoveryResult:
    """
    Discover modules in an Android Gradle project and model multi-module
    instrumentation coverage, AGP ownership scope, projectDir remappings,
    module linkage, and Vault duplication risk conservatively.
    """
    root_dir = project_dir.resolve()
    cfg = config or DataProtectionConfig()
    settings_path = _find_settings_file(root_dir)
    declared_modules, dir_overrides = _parse_settings_modules(settings_path)
    declared_set = set(declared_modules)
    catalog_plugins = _parse_version_catalog_plugins(root_dir)

    candidate_module_paths: list[str] = list(declared_modules)
    root_build = _find_build_file(root_dir)
    if not candidate_module_paths:
        if root_build is not None:
            root_type, _, _, _ = _detect_module_type(
                _strip_comments(
                    root_build.read_text(encoding="utf-8", errors="replace")
                ),
                catalog_plugins=catalog_plugins,
            )
            if root_type != "unknown":
                candidate_module_paths.append(":")
        for child in sorted(root_dir.iterdir()) if root_dir.is_dir() else []:
            if (
                child.is_dir()
                and not child.name.startswith(".")
                and child.name not in ("build", "gradle", "buildSrc", "build-logic")
                and _find_build_file(child) is not None
            ):
                mod_path = f":{child.name}"
                if mod_path not in candidate_module_paths:
                    candidate_module_paths.append(mod_path)

    raw_modules_meta: list[dict[str, Any]] = []
    deps_by_module: dict[str, list[str]] = {}
    discovered_packages: set[str] = set()

    for mod_path in candidate_module_paths:
        if mod_path in dir_overrides:
            mod_dir = (root_dir / dir_overrides[mod_path]).resolve()
        elif mod_path == ":":
            mod_dir = root_dir
        else:
            rel_parts = [p for p in mod_path.split(":") if p]
            mod_dir = root_dir.joinpath(*rel_parts)

        build_file = _find_build_file(mod_dir) if mod_dir.is_dir() else None
        build_text = (
            _strip_comments(build_file.read_text(encoding="utf-8", errors="replace"))
            if build_file is not None and build_file.is_file()
            else ""
        )
        plugins = _resolve_applied_plugin_ids(build_text, catalog_plugins)
        mtype, agp_applied, has_local_ver, uses_components = _detect_module_type(
            build_text, catalog_plugins=catalog_plugins
        )
        languages, src_count, src_pkgs, src_classes = _scan_module_sources(
            mod_dir, build_text, plugins=plugins
        )
        ns = _extract_module_namespace(build_text)
        mod_pkgs = set(src_pkgs)
        if ns:
            mod_pkgs.add(ns)

        proj_deps = _parse_project_dependencies(build_text)
        deps_by_module[mod_path] = proj_deps

        raw_modules_meta.append(
            {
                "module_path": mod_path,
                "mod_dir": mod_dir,
                "build_file": build_file,
                "module_type": mtype,
                "languages": languages,
                "agp_applied": agp_applied,
                "has_local_ver": has_local_ver,
                "uses_components": uses_components,
                "capable": mtype
                in ("android_app", "android_library", "android_dynamic_feature"),
                "selected": _is_module_policy_selected(mod_path, cfg),
                "declared": mod_path in declared_set,
                "src_count": src_count,
                "proj_deps": proj_deps,
                "namespace": ns,
                "source_packages": sorted(mod_pkgs),
                "source_classes": src_classes,
            }
        )

    app_modules = [
        m["module_path"] for m in raw_modules_meta if m["module_type"] == "android_app"
    ]
    selected_app_paths = [
        m["module_path"]
        for m in raw_modules_meta
        if m["module_type"] == "android_app" and m["selected"]
    ]
    reachable_modules = _compute_reachable_modules(selected_app_paths, deps_by_module)

    modules: list[ModuleInfo] = []
    for meta in raw_modules_meta:
        mod_path = meta["module_path"]
        is_app = meta["module_type"] == "android_app"
        linked = True if is_app else (mod_path in reachable_modules)
        # Collect app_packages strictly from active, policy-selected, reachable modules
        # so excluded or unlinked modules do not inject packages into app_packages.
        if (
            meta["selected"]
            and linked
            and meta["module_type"] not in ("unknown", "android_dynamic_feature")
        ):
            discovered_packages.update(meta["source_packages"])
        modules.append(
            ModuleInfo(
                module_path=mod_path,
                module_dir=meta["mod_dir"],
                build_file=meta["build_file"],
                module_type=meta["module_type"],
                languages=meta["languages"],
                agp_plugin_applied=meta["agp_applied"],
                has_local_agp_version=meta["has_local_ver"],
                uses_android_components=meta["uses_components"],
                instrumentation_capable=meta["capable"],
                policy_selected=meta["selected"],
                declared_in_settings=meta["declared"],
                source_file_count=meta["src_count"],
                linked_to_app=linked,
                project_dependencies=meta["proj_deps"],
                declared_namespace=meta["namespace"],
                source_packages=meta["source_packages"],
                source_classes=meta["source_classes"],
            )
        )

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

    agp_ownership_scope = _detect_root_agp_ownership(
        root_dir, catalog_plugins=catalog_plugins
    )
    if agp_ownership_scope in ("unknown", "submodule_local") and any(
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
        uncovered = [m.module_path for m in modules]
        coverage_notes.append(
            "No active Android application module was detected or selected for APK bytecode coverage."
        )
    else:
        for mod in modules:
            if mod.module_path in app_modules and mod.policy_selected:
                continue
            if not mod.module_dir.is_dir() or mod.build_file is None:
                uncovered.append(mod.module_path)
                coverage_notes.append(
                    f"Declared module '{mod.module_path}' directory or build script is missing at '{mod.module_dir}'; ownership cannot be verified."
                )
            elif mod.module_type == "android_dynamic_feature":
                uncovered.append(mod.module_path)
                coverage_notes.append(
                    f"Dynamic feature module '{mod.module_path}' builds separate feature DEX outside base :app ScopedArtifacts.ALL."
                )
            elif not mod.policy_selected:
                uncovered.append(mod.module_path)
                coverage_notes.append(
                    f"Module '{mod.module_path}' ({mod.module_type}) is excluded or omitted by module selection policy."
                )
            elif mod.module_type == "unknown":
                uncovered.append(mod.module_path)
                coverage_notes.append(
                    f"Module '{mod.module_path}' has unrecognised Gradle plugin configuration; coverage cannot be guaranteed."
                )
            elif not mod.linked_to_app:
                uncovered.append(mod.module_path)
                coverage_notes.append(
                    f"Module '{mod.module_path}' ({mod.module_type}) has no detectable project(...) dependency linkage from active app module(s); coverage cannot be claimed complete."
                )

        if uncovered:
            coverage_status = "partial"
        else:
            coverage_status = "complete"
            if multi_target_modules and expected_scope == "ALL":
                coverage_notes.append(
                    "Multi-module dependencies are linked and covered via centralized :app ScopedArtifacts.Scope.ALL transform with explicit app package ownership filtering."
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
    elif (
        dynamic_feature_modules
        and agp_ownership_scope == "submodule_local"
        and any(
            m.policy_selected
            for m in modules
            if m.module_type == "android_dynamic_feature"
        )
    ):
        duplicate_vault_risk = True
        duplicate_vault_risk_reason = (
            "Base application plus dynamic feature modules with submodule-local AGP risk duplicate "
            "generated Vault classes unless runtime Vault generation targets only the base module."
        )
    elif library_modules and agp_ownership_scope == "submodule_local":
        duplicate_vault_risk = True
        duplicate_vault_risk_reason = (
            "Submodules declare independent AGP plugins; per-module init injection must target only the "
            "application module to prevent duplicate Vault classes in checkReleaseDuplicateClasses."
        )
    elif dynamic_feature_modules and len(selected_apps) == 1:
        coverage_notes.append(
            "Centralized Vault targets only the base application module; dynamic-feature modules "
            "remain R8-processed without emitting duplicate Vault classes."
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
        app_packages=sorted(discovered_packages),
    )


def extract_project_app_packages(
    project_dir: Path,
    discovery: MultiModuleDiscoveryResult | None = None,
) -> list[str]:
    """Return sorted app-owned package prefixes derived cleanly from modules and sources."""
    mod_disc = discovery or discover_android_modules(project_dir)
    return list(mod_disc.app_packages)


def classify_string_target(
    candidate: TargetCandidate,
    config: DataProtectionConfig,
    module_discovery: MultiModuleDiscoveryResult | None = None,
) -> TargetClassification:
    """
    Deterministically classify a pre-R8 string target candidate using explicit
    policy selection, ownership boundary, and compatibility exclusion rules.

    Never guesses secret sensitivity from identifier names or literal contents.
    """
    symbol_name = _format_symbol_name(candidate)
    target_ref = (
        f"{candidate.class_name}#{symbol_name}" if symbol_name else candidate.class_name
    )
    fingerprint = compute_target_fingerprint(candidate)
    byte_length = compute_candidate_byte_length(candidate)

    app_pkg_set = set(module_discovery.app_packages) if module_discovery else None
    mod_type: str | None = None
    if module_discovery is not None:
        mod_map = {m.module_path: m for m in module_discovery.modules}
        minfo = mod_map.get(_normalize_module_path(candidate.module_name))
        if minfo is not None:
            mod_type = minfo.module_type
    elif not candidate.from_external_dependency and _normalize_module_path(
        candidate.module_name
    ) in (":app", ":mobile"):
        # Standalone unit call without project-wide module discovery treats app module defaults cleanly.
        mod_type = "android_app"

    ownership: CodeOwnershipCategory = candidate.ownership or classify_code_ownership(
        candidate.class_name,
        app_packages=app_pkg_set,
        module_type=mod_type,
        from_external_dependency=candidate.from_external_dependency,
    )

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
            ownership=ownership,
        )

    # 1. Platform / third-party dependency boundary (never indiscriminately transformed!)
    if candidate.is_out_of_scope_library or ownership == "android_platform":
        return _result(
            "out_of_scope",
            "FRAMEWORK_OR_PLATFORM_CLASS",
            f"Target class '{candidate.class_name}' belongs to Android/JDK/Kotlin platform code outside application protection scope.",
            "No action required; platform packages remain untransformed.",
        )

    if ownership == "external_maven_dependency":
        opted_third_party = candidate.class_name in config.include_classes or any(
            _matches_package_rule(candidate.class_name, pkg)
            for pkg in config.include_third_party_packages
        )
        if not opted_third_party:
            return _result(
                "out_of_scope",
                "THIRD_PARTY_DEPENDENCY_EXCLUDED",
                f"External dependency class '{candidate.class_name}' is excluded by default third-party boundary policy.",
                "Add package prefix to 'data_protection.include_third_party_packages' only if transforming this external library is intentional.",
            )

    if ownership == "generated" and candidate.class_name not in config.include_classes:
        short_cls = candidate.class_name.rsplit(".", 1)[-1].split("$", 1)[0]
        if short_cls in ("R", "BR"):
            return _result(
                "resource_related",
                "RESOURCE_IDENTIFIER",
                f"Target '{target_ref}' is generated Android resource class metadata.",
                "Keep generated R/BR classes excluded.",
            )
        return _result(
            "explicitly_excluded",
            "GENERATED_FRAMEWORK_CLASS",
            f"Generated helper class '{candidate.class_name}' is excluded by safe compatibility defaults.",
            "Add class explicitly to 'include_classes' only if protection of this generated class is required.",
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

    # 2. Explicit exclusions take precedence over selection policy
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
                for pkg in (
                    config.include_packages + config.include_third_party_packages
                )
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

    if ownership == "unclassified" and (
        candidate.class_name not in config.include_classes
        and not any(
            _matches_package_rule(candidate.class_name, pkg)
            for pkg in (config.include_packages + config.include_third_party_packages)
        )
    ):
        return _result(
            "out_of_scope",
            "UNCLASSIFIED_OWNERSHIP",
            f"Class '{candidate.class_name}' has unclassified ownership outside detected project app packages.",
            "Explicitly include via 'include_packages'/'include_third_party_packages' if owned by your application.",
            affects_coverage=True,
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

    # 5. Unsupported classfile versions, bytecode patterns, and byte-length bounds
    if candidate.classfile_major is not None and (
        candidate.classfile_major < MIN_SUPPORTED_CLASSFILE_MAJOR
        or candidate.classfile_major > MAX_SUPPORTED_CLASSFILE_MAJOR
    ):
        return _result(
            "unsupported",
            "UNSUPPORTED_CLASSFILE_VERSION",
            f"Class '{candidate.class_name}' uses JVM classfile major version {candidate.classfile_major} outside supported range [{MIN_SUPPORTED_CLASSFILE_MAJOR}..{MAX_SUPPORTED_CLASSFILE_MAJOR}].",
            "Compile target classes with Java 5..21 (target 17 recommended for AGP 8.2).",
            affects_coverage=True,
            is_unsupported=True,
        )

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

    if candidate.bytecode_pattern == "invokedynamic_makeConcatWithConstants":
        if config.concat_mode == "exclude":
            return _result(
                "explicitly_excluded",
                "CONCAT_EXCLUDED_BY_POLICY",
                f"Target '{target_ref}' excluded under 'data_protection.concat_mode: exclude'.",
                "Set 'concat_mode: desugar' to protect string concatenation template fragments.",
                affects_coverage=True,
            )
        if config.concat_mode == "fail" or candidate.source_heuristic:
            code, reason, rem = UNSUPPORTED_BYTECODE_PATTERNS[
                "invokedynamic_makeConcatWithConstants"
            ]
            return _result(
                "unsupported",
                code,
                f"Target '{target_ref}' uses concatenation pattern: {reason}",
                rem,
                affects_coverage=True,
                is_unsupported=True,
            )

    if (
        candidate.bytecode_pattern in UNSUPPORTED_BYTECODE_PATTERNS
        and candidate.bytecode_pattern != "invokedynamic_makeConcatWithConstants"
    ):
        code, reason, rem = UNSUPPORTED_BYTECODE_PATTERNS[candidate.bytecode_pattern]
        return _result(
            "unsupported",
            code,
            f"Target '{target_ref}' uses unsupported pattern '{candidate.bytecode_pattern}': {reason}",
            rem,
            affects_coverage=True,
            is_unsupported=True,
        )

    # 6. Eligible under active selection and safety policy
    return _result(
        "eligible",
        "ELIGIBLE_BY_POLICY",
        f"Target '{target_ref}' satisfies selection policy and bytecode compatibility rules.",
        "Processed by System B Vault AES-GCM bytecode transformer when enabled.",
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


def _qualify_default_file_class(package_name: str, src_file: Path) -> str:
    """Return JVM binary class name for top-level file declarations (e.g. `pkg.FileKt`)."""
    base = src_file.stem
    if src_file.suffix.lower() == ".kt" and not base.endswith("Kt"):
        base = f"{base}Kt"
    return f"{package_name}.{base}" if package_name else base


def extract_source_string_candidates(
    project_dir: Path,
    discovery: MultiModuleDiscoveryResult | None = None,
) -> list[TargetCandidate]:
    """
    Preflight heuristic scanner extracting approximate string candidates from Java/Kotlin
    source files (`source_heuristic=True`) without logging plaintext literals.

    NOTE: This is a preflight heuristic indicator ONLY; authoritative target identification
    occurs on compiled `.class` bytecode inside the OW2 ASM bytecode transformer.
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
            if rel_parts & {"test", "androidtest", "testfixtures", "debug"}:
                continue

            raw_text = src_file.read_text(encoding="utf-8", errors="replace")
            stripped = _strip_comments(raw_text)
            lines = stripped.splitlines()

            current_pkg = ""
            current_class = _qualify_default_file_class("", src_file)
            current_method = ""
            active_ann_name: str | None = None
            ann_paren_depth = 0
            in_triple_quote = False
            triple_buf: list[str] = []
            triple_start_line = 0
            triple_field_name = ""
            triple_method_name = ""
            rel_path = str(src_file.relative_to(resolved_root))

            for idx, line in enumerate(lines, start=1):
                if in_triple_quote:
                    if '"""' in line:
                        end_seg, _ = line.split('"""', 1)
                        triple_buf.append(end_seg)
                        candidates.append(
                            TargetCandidate(
                                class_name=current_class,
                                method_name=""
                                if triple_field_name
                                else triple_method_name,
                                field_name=triple_field_name,
                                literal_value="\n".join(triple_buf),
                                module_name=module.module_path,
                                source_file=rel_path,
                                line_number=triple_start_line,
                                source_heuristic=True,
                            )
                        )
                        in_triple_quote = False
                        triple_buf = []
                    else:
                        triple_buf.append(line)
                    continue

                if '"""' in line:
                    before_tq, after_tq = line.split('"""', 1)
                    code_before = _mask_string_literals(before_tq)
                    tq_field_m = CONST_OR_FIELD_RE.search(code_before)
                    triple_field_name = tq_field_m.group(1) if tq_field_m else ""
                    triple_method_name = current_method
                    triple_start_line = idx
                    if '"""' in after_tq:
                        inner_tq, _ = after_tq.split('"""', 1)
                        candidates.append(
                            TargetCandidate(
                                class_name=current_class,
                                method_name=""
                                if triple_field_name
                                else triple_method_name,
                                field_name=triple_field_name,
                                literal_value=inner_tq,
                                module_name=module.module_path,
                                source_file=rel_path,
                                line_number=idx,
                                source_heuristic=True,
                            )
                        )
                    else:
                        in_triple_quote = True
                        triple_buf = [after_tq]
                    continue

                # Mask quoted strings BEFORE scanning syntactic annotations/reflection/decls
                code_only = _mask_string_literals(line)

                pkg_m = PACKAGE_DECL_RE.match(code_only)
                if pkg_m:
                    current_pkg = pkg_m.group(1)
                    current_class = _qualify_default_file_class(current_pkg, src_file)

                type_m = TYPE_DECL_RE.search(code_only)
                if type_m:
                    cls_simple = type_m.group(1)
                    current_class = (
                        f"{current_pkg}.{cls_simple}" if current_pkg else cls_simple
                    )
                    current_method = ""

                meth_m = METHOD_DECL_RE.search(code_only)
                if meth_m:
                    current_method = meth_m.group(1) or meth_m.group(2) or ""

                field_m = CONST_OR_FIELD_RE.search(code_only)
                field_name = field_m.group(1) if field_m else ""

                ann_m = ANNOTATION_LINE_RE.search(code_only)
                if ann_m and "(" in code_only[ann_m.end() :]:
                    active_ann_name = ann_m.group(1)
                    ann_paren_depth = code_only[ann_m.start() :].count("(") - code_only[
                        ann_m.start() :
                    ].count(")")
                elif active_ann_name is not None:
                    ann_paren_depth += code_only.count("(") - code_only.count(")")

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

                    refl_m = REFLECTION_CALL_RE.search(code_only)
                    is_reflection = refl_m is not None
                    matched_refl = refl_m.group(0).strip() if refl_m else None
                    is_resource = bool(re.search(r"\bR\.\w+\.", code_only))

                    bytecode_pattern: str | None = None
                    if "makeConcatWithConstants" in code_only:
                        bytecode_pattern = "invokedynamic_makeConcatWithConstants"
                    elif re.search(r"\bcase\s+\"", code_only):
                        bytecode_pattern = "string_switch_case"
                    elif re.search(r"\bconst\s+val\b", code_only):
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
                                source_heuristic=True,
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
    Execute System B preflight analysis for a Gradle Android project:
      - Discovers modules and conservatively models instrumentation coverage.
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
                        "Gradle init-script injection binds strictly to AGP-owning project to avoid ClassLoader mismatches."
                    ),
                    remediation="No manual change required; AppShield targets AGP-owning projects automatically.",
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
                    remediation="Verify 'include_modules'/'exclude_modules', project(...) dependency links, and dynamic-feature splits.",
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
    has_blocking_partial = bool(
        config.fail_on_partial_coverage and discovery.coverage_status != "complete"
    )

    summary_message = (
        f"System B preflight target classification (source heuristic): "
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
        has_blocking_partial_coverage=has_blocking_partial,
    )
