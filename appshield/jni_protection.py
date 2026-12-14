"""
AppShield System C4 — JNI Discovery, R8 Compatibility & Verification.

Provides:
1. Java/Kotlin source JNI discovery (static, dynamic, overloaded, escaped names,
   nested/inner classes, multi-package, multi-module, `System.loadLibrary`).
2. C/C++ native JNI registration discovery (static `Java_*`, `JNI_OnLoad`,
   `JNI_OnUnload`, `FindClass` + `JNINativeMethod` + `RegisterNatives`, and
   detection of unsupported/dynamic registration patterns).
3. Targeted R8/ProGuard keep-rule generation inside the staging workspace
   without globally disabling R8 minification.
4. Post-build cross-verification correlating DEX `ACC_NATIVE` methods, R8
   `mapping.txt`, C/C++ registrations, and ELF `.dynsym` across all ABIs.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from appshield.config import NativeProtectionConfig
from appshield.dex import (
    DexNativeMethod,
    DexParseError,
    extract_apk_native_method_details,
)
from appshield.mapping import MappingParseError, R8MappingSummary, parse_r8_mapping
from appshield.native_discovery import (
    NativeProjectDiscoveryReport,
    inspect_packaged_native_libraries,
)
from appshield.native_protection import compute_jni_symbol_name, jni_mangle_part

_COMMENT_LINE_RE = re.compile(r"//[^\n]*")
_COMMENT_BLOCK_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
_STRING_LITERAL_RE = re.compile(r'"([^"\\]*(?:\\.[^"\\]*)*)"')
_PACKAGE_RE = re.compile(r"^\s*package\s+([A-Za-z_][A-Za-z0-9_.]*)\s*;?", re.MULTILINE)
_IMPORT_RE = re.compile(
    r"^\s*import\s+(?:static\s+)?([A-Za-z_][A-Za-z0-9_.*]*)\s*;?", re.MULTILINE
)
_CLASS_DECL_RE = re.compile(
    r"\b(?:class|interface|enum|object)\s+([A-Za-z_$][A-Za-z0-9_$]*)"
)
_JAVA_NATIVE_SIG_RE = re.compile(
    r"\bnative\s+(?:(?:synchronized|final|static|public|private|protected|strictfp)\s+)*"
    r"([A-Za-z_$][A-Za-z0-9_$.<>?,\s\[\]]*?)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\(([^)]*)\)"
)
_KOTLIN_EXTERNAL_SIG_RE = re.compile(
    r"\bexternal\s+(?:(?:suspend|inline|operator|infix|tailrec|override|public|private|protected|internal)\s+)*"
    r"fun\s+(?:<[^>]+>\s*)?([A-Za-z_$][A-Za-z0-9_$]*)\s*\(([^)]*)\)\s*(?::\s*([A-Za-z_$][A-Za-z0-9_$.<>?,\s\[\]]*))?"
)
_LOAD_LIB_LITERAL_RE = re.compile(r'\bSystem\.loadLibrary\s*\(\s*"([^"]+)"\s*\)')
_LOAD_LIB_ANY_RE = re.compile(r"\bSystem\.loadLibrary\s*\(([^)]+)\)")

_C_STATIC_JNI_RE = re.compile(r"\b(Java_[A-Za-z0-9_]+)\s*\([^;]*\)\s*\{")
_C_JNI_ONLOAD_RE = re.compile(r"\bJNI_OnLoad\s*\(")
_C_JNI_ONUNLOAD_RE = re.compile(r"\bJNI_OnUnload\s*\(")
_C_FIND_CLASS_RE = re.compile(
    r"(?:([A-Za-z_][A-Za-z0-9_]*)\s*=\s*)?"
    r"(?:\(\s*\*\s*[A-Za-z_][A-Za-z0-9_]*\s*\)\s*->\s*FindClass\s*\(\s*[A-Za-z_][A-Za-z0-9_]*\s*,|"
    r"[A-Za-z_][A-Za-z0-9_]*\s*->\s*FindClass\s*\()\s*"
    r'"([^"]+)"\s*\)'
)
_C_FIND_CLASS_DYNAMIC_RE = re.compile(
    r"(?:\(\s*\*\s*[A-Za-z_][A-Za-z0-9_]*\s*\)\s*->\s*FindClass\s*\(\s*[A-Za-z_][A-Za-z0-9_]*\s*,|"
    r"[A-Za-z_][A-Za-z0-9_]*\s*->\s*FindClass\s*\()\s*"
    r'(?!\s*")([^;\n]+)'
)
_C_JNI_METHOD_ARRAY_RE = re.compile(
    r"\bJNINativeMethod\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:\[[^\]]*\])?\s*=\s*\{(.*?)\}\s*;",
    re.DOTALL,
)
_C_JNI_METHOD_ENTRY_RE = re.compile(
    r'\{\s*"([^"]+)"\s*,\s*"([^"]+)"\s*,\s*([^}]+?)\s*\}'
)
_C_REGISTER_NATIVES_RE = re.compile(
    r"(?:\(\s*\*\s*[A-Za-z_][A-Za-z0-9_]*\s*\)\s*->\s*RegisterNatives\s*\(\s*[A-Za-z_][A-Za-z0-9_]*\s*,|"
    r"[A-Za-z_][A-Za-z0-9_]*\s*->\s*RegisterNatives\s*\()\s*"
    r"([A-Za-z_][A-Za-z0-9_]*)\s*,\s*([A-Za-z_][A-Za-z0-9_]*(?:\(\s*\))?)\s*,"
)
_C_DLSYM_JNI_RE = re.compile(r'\bdlsym\s*\([^,]+,\s*"(?:Java_|JNI_OnLoad)')

_JAVA_PRIMITIVES: dict[str, str] = {
    "void": "V",
    "boolean": "Z",
    "byte": "B",
    "char": "C",
    "short": "S",
    "int": "I",
    "long": "J",
    "float": "F",
    "double": "D",
}

_KOTLIN_TYPES: dict[str, str] = {
    "Unit": "V",
    "Boolean": "Z",
    "Byte": "B",
    "Char": "C",
    "Short": "S",
    "Int": "I",
    "Long": "J",
    "Float": "F",
    "Double": "D",
    "String": "Ljava/lang/String;",
    "Any": "Ljava/lang/Object;",
    "ByteArray": "[B",
    "IntArray": "[I",
    "LongArray": "[J",
    "FloatArray": "[F",
    "DoubleArray": "[D",
    "BooleanArray": "[Z",
    "CharArray": "[C",
    "ShortArray": "[S",
}

_JAVA_LANG_TYPES: dict[str, str] = {
    "String": "Ljava/lang/String;",
    "Object": "Ljava/lang/Object;",
    "Class": "Ljava/lang/Class;",
    "Throwable": "Ljava/lang/Throwable;",
    "Integer": "Ljava/lang/Integer;",
    "Long": "Ljava/lang/Long;",
    "Boolean": "Ljava/lang/Boolean;",
    "Double": "Ljava/lang/Double;",
    "Float": "Ljava/lang/Float;",
    "Byte": "Ljava/lang/Byte;",
    "CharSequence": "Ljava/lang/CharSequence;",
}


@dataclass(frozen=True)
class SourceJniMethod:
    """Java or Kotlin `native`/`external fun` declaration discovered in source."""

    module_path: str
    class_name: str
    method_name: str
    descriptor: str | None
    short_jni_symbol: str
    overloaded_jni_symbol: str | None
    is_overloaded: bool
    language: str
    source_file: str
    signature_resolved: bool


@dataclass(frozen=True)
class SourceLoadLibraryCall:
    """`System.loadLibrary(...)` call discovered in Java/Kotlin source."""

    module_path: str
    class_name: str
    library_name: str
    is_dynamic_argument: bool


@dataclass(frozen=True)
class NativeDynamicRegistration:
    """Dynamic `RegisterNatives` entry extracted from C/C++ native source."""

    module_path: str
    class_name: str
    internal_class_name: str
    method_name: str
    signature: str
    native_function: str
    source_file: str


@dataclass(frozen=True)
class NativeJniDiscoveryReport:
    """Correlated Java/Kotlin + C/C++ JNI discovery report."""

    source_methods: tuple[SourceJniMethod, ...]
    load_library_calls: tuple[SourceLoadLibraryCall, ...]
    static_c_exports: tuple[str, ...]
    dynamic_registrations: tuple[NativeDynamicRegistration, ...]
    has_jni_onload: bool
    has_jni_onunload: bool
    find_class_targets: tuple[str, ...]
    unsupported_patterns: tuple[str, ...]
    incomplete_coverage: bool
    incomplete_reasons: tuple[str, ...]
    included_modules: tuple[str, ...]
    excluded_modules: tuple[str, ...]


@dataclass(frozen=True)
class R8JniKeepPlan:
    """Staged R8 compatibility rules preserving JNI bindings without disabling R8."""

    rules_path: Path
    rules_text: str
    preserved_classes: tuple[str, ...]


@dataclass(frozen=True)
class JniVerificationSummary:
    """Structured C4 cross-verification result for `CHK-JNI-01`."""

    jni_methods_discovered: int
    static_methods_count: int
    dynamic_methods_count: int
    jni_bindings_matched: int
    static_exports_preserved: bool
    dynamic_registrations_verified: bool
    r8_compatibility_verified: bool
    abi_coverage_complete: bool
    incomplete_coverage: bool
    incomplete_reasons: tuple[str, ...]
    unsupported_patterns: tuple[str, ...]
    failures: tuple[str, ...]
    details: dict[str, Any]


def _strip_comments(text: str) -> str:
    no_block = _COMMENT_BLOCK_RE.sub(" ", text)
    return _COMMENT_LINE_RE.sub("", no_block)


def mangle_jni_signature(params_descriptor: str) -> str:
    """Mangle a JVM parameter descriptor substring (inside `(...)`) per JNI spec."""
    return jni_mangle_part(params_descriptor)


def compute_overloaded_jni_symbol_name(
    class_name: str, method_name: str, descriptor: str
) -> str:
    """Compute the overloaded JNI symbol `Java_<cls>_<method>__<mangled_params>`."""
    base = compute_jni_symbol_name(class_name, method_name)
    if descriptor.startswith("(") and ")" in descriptor:
        params = descriptor[1 : descriptor.index(")")]
        return f"{base}__{mangle_jni_signature(params)}"
    return base


def _split_top_level_params(param_str: str) -> list[str]:
    """Split a Java/Kotlin parameter list by top-level commas, respecting generics."""
    cleaned = param_str.strip()
    if not cleaned:
        return []
    parts: list[str] = []
    depth = 0
    start = 0
    for idx, ch in enumerate(cleaned):
        if ch in "<([":
            depth += 1
        elif ch in ">)]" and depth > 0:
            depth -= 1
        elif ch == "," and depth == 0:
            parts.append(cleaned[start:idx].strip())
            start = idx + 1
    tail = cleaned[start:].strip()
    if tail:
        parts.append(tail)
    return parts


def _resolve_type_descriptor(
    raw_type: str,
    *,
    package: str,
    imports: dict[str, str],
    language: str,
) -> str | None:
    """Resolve a Java or Kotlin type expression to a JVM descriptor, or `None` if ambiguous."""
    t = raw_type.strip()
    if not t:
        return None
    # Strip trailing Kotlin nullability '?' or annotations/generics
    if t.endswith("?"):
        t = t[:-1].strip()
    if "<" in t:
        t = t[: t.index("<")].strip()

    array_dims = 0
    if t.endswith("..."):
        t = t[:-3].strip()
        array_dims += 1
    while t.endswith("[]"):
        t = t[:-2].strip()
        array_dims += 1
    while language == "kotlin" and t.startswith("Array<") and t.endswith(">"):
        t = t[6:-1].strip()
        array_dims += 1

    prefix = "[" * array_dims

    if t in _JAVA_PRIMITIVES:
        return f"{prefix}{_JAVA_PRIMITIVES[t]}"
    if language == "kotlin" and t in _KOTLIN_TYPES:
        return f"{prefix}{_KOTLIN_TYPES[t]}"
    if t in _JAVA_LANG_TYPES:
        return f"{prefix}{_JAVA_LANG_TYPES[t]}"
    if t in imports:
        return f"{prefix}L{imports[t].replace('.', '/')};"
    if "." in t:
        return f"{prefix}L{t.replace('.', '/')};"
    if package:
        # Assume same-package type only if uppercase identifier; still deterministic
        return f"{prefix}L{package.replace('.', '/')}/{t};"
    return None


def _build_descriptor(
    params: list[str],
    ret_type: str,
    *,
    package: str,
    imports: dict[str, str],
    language: str,
) -> tuple[str | None, bool]:
    """Build `(params)ret` JVM descriptor from parsed parameter & return types."""
    ret_desc = _resolve_type_descriptor(
        ret_type, package=package, imports=imports, language=language
    )
    if ret_desc is None:
        return None, False

    param_descs: list[str] = []
    for p in params:
        p_clean = p.strip()
        if not p_clean:
            continue
        if language == "kotlin":
            # `vararg name: Type` or `name: Type`
            if ":" not in p_clean:
                return None, False
            type_part = p_clean.split(":", 1)[1].strip()
            if "=" in type_part:
                type_part = type_part.split("=", 1)[0].strip()
            if p_clean.lstrip().startswith("vararg "):
                type_part = f"{type_part}[]"
        else:
            # Java: `[final] Type name`
            tokens = p_clean.split()
            if len(tokens) < 2:
                return None, False
            type_tokens = [tok for tok in tokens[:-1] if tok != "final"]
            if not type_tokens:
                return None, False
            type_part = " ".join(type_tokens)

        p_desc = _resolve_type_descriptor(
            type_part, package=package, imports=imports, language=language
        )
        if p_desc is None:
            return None, False
        param_descs.append(p_desc)

    return f"({''.join(param_descs)}){ret_desc}", True


def _extract_class_spans(text: str) -> list[tuple[int, int, str]]:
    """Map character offsets to enclosing class names (supporting nested `$` classes)."""
    spans: list[tuple[int, int, str]] = []
    stack: list[tuple[str, int, int]] = []  # (name, start_pos, brace_depth)
    brace_depth = 0
    pending_class: str | None = None

    # Tokenize braces and class declarations in order
    token_re = re.compile(
        r"\b(?:class|interface|enum|object)\s+([A-Za-z_$][A-Za-z0-9_$]*)|\{|\}"
    )
    for m in token_re.finditer(text):
        tok = m.group(0)
        if tok == "{":
            brace_depth += 1
            if pending_class is not None:
                full = f"{stack[-1][0]}${pending_class}" if stack else pending_class
                stack.append((full, m.start(), brace_depth))
                pending_class = None
        elif tok == "}":
            while stack and stack[-1][2] == brace_depth:
                cls_name, start_pos, _ = stack.pop()
                spans.append((start_pos, m.end(), cls_name))
            if brace_depth > 0:
                brace_depth -= 1
        else:
            pending_class = m.group(1)
    return spans


def _enclosing_class_at(
    pos: int, spans: list[tuple[int, int, str]], fallback: str
) -> str:
    """Return the innermost enclosing class name at character offset `pos`."""
    best: tuple[int, str] | None = None
    for start, end, cls_name in spans:
        if start <= pos <= end:
            length = end - start
            if best is None or length < best[0]:
                best = (length, cls_name)
    return best[1] if best is not None else fallback


def discover_jni_project(
    discovery: NativeProjectDiscoveryReport,
) -> NativeJniDiscoveryReport:
    """
    Correlate Java/Kotlin `native`/`external fun` declarations, `System.loadLibrary`,
    and C/C++ static `Java_*` / dynamic `RegisterNatives` registrations across all
    included native modules.
    """
    included_set = set(discovery.included_modules)
    raw_source_records: list[
        tuple[str, str, str, str | None, str, str, bool]
    ] = []  # (mod, fqcn, method, desc, lang, file, sig_ok)
    load_calls: list[SourceLoadLibraryCall] = []
    seen_loads: set[tuple[str, str, str, bool]] = set()

    static_c_exports: list[str] = []
    seen_static_c: set[str] = set()
    dynamic_regs: list[NativeDynamicRegistration] = []
    seen_dyn: set[tuple[str, str, str]] = set()
    find_class_targets: list[str] = []
    seen_fc: set[str] = set()
    unsupported_patterns: list[str] = []
    incomplete_reasons: list[str] = []
    has_jni_onload = False
    has_jni_onunload = False

    for mod in discovery.modules:
        if mod.module_path not in included_set:
            continue
        src_root = mod.module_dir / "src" / "main"
        if not src_root.is_dir():
            continue

        # 1. Scan Java & Kotlin sources
        for src_file in sorted(src_root.rglob("*"), key=lambda p: str(p)):
            if not src_file.is_file() or src_file.suffix not in (".java", ".kt"):
                continue
            lang = "java" if src_file.suffix == ".java" else "kotlin"
            clean_text = _strip_comments(
                src_file.read_text(encoding="utf-8", errors="replace")
            )
            pkg_m = _PACKAGE_RE.search(clean_text)
            pkg = pkg_m.group(1) if pkg_m else ""
            imports: dict[str, str] = {}
            for imp_m in _IMPORT_RE.finditer(clean_text):
                fq_imp = imp_m.group(1)
                if not fq_imp.endswith(".*"):
                    imports[fq_imp.rsplit(".", 1)[-1]] = fq_imp

            spans = _extract_class_spans(clean_text)
            cls_m = _CLASS_DECL_RE.search(clean_text)
            fallback_cls = cls_m.group(1) if cls_m else src_file.stem

            if lang == "java":
                for m in _JAVA_NATIVE_SIG_RE.finditer(clean_text):
                    ret_raw, method_name, params_raw = (
                        m.group(1).strip(),
                        m.group(2).strip(),
                        m.group(3).strip(),
                    )
                    simple_cls = _enclosing_class_at(m.start(), spans, fallback_cls)
                    fqcn = f"{pkg}.{simple_cls}" if pkg else simple_cls
                    desc, sig_ok = _build_descriptor(
                        _split_top_level_params(params_raw),
                        ret_raw,
                        package=pkg,
                        imports=imports,
                        language="java",
                    )
                    raw_source_records.append(
                        (
                            mod.module_path,
                            fqcn,
                            method_name,
                            desc,
                            "java",
                            src_file.as_posix(),
                            sig_ok,
                        )
                    )
            else:
                for m in _KOTLIN_EXTERNAL_SIG_RE.finditer(clean_text):
                    method_name = m.group(1).strip()
                    params_raw = m.group(2).strip()
                    ret_raw = (m.group(3) or "Unit").strip()
                    simple_cls = _enclosing_class_at(m.start(), spans, fallback_cls)
                    fqcn = f"{pkg}.{simple_cls}" if pkg else simple_cls
                    desc, sig_ok = _build_descriptor(
                        _split_top_level_params(params_raw),
                        ret_raw,
                        package=pkg,
                        imports=imports,
                        language="kotlin",
                    )
                    raw_source_records.append(
                        (
                            mod.module_path,
                            fqcn,
                            method_name,
                            desc,
                            "kotlin",
                            src_file.as_posix(),
                            sig_ok,
                        )
                    )

            for lm in _LOAD_LIB_ANY_RE.finditer(clean_text):
                arg = lm.group(1).strip()
                lit_m = _STRING_LITERAL_RE.fullmatch(arg)
                simple_cls = _enclosing_class_at(lm.start(), spans, fallback_cls)
                fqcn = f"{pkg}.{simple_cls}" if pkg else simple_cls
                if lit_m:
                    lib_name = lit_m.group(1)
                    key = (mod.module_path, fqcn, lib_name, False)
                    if key not in seen_loads:
                        seen_loads.add(key)
                        load_calls.append(
                            SourceLoadLibraryCall(
                                module_path=mod.module_path,
                                class_name=fqcn,
                                library_name=lib_name,
                                is_dynamic_argument=False,
                            )
                        )
                else:
                    key = (mod.module_path, fqcn, arg, True)
                    if key not in seen_loads:
                        seen_loads.add(key)
                        load_calls.append(
                            SourceLoadLibraryCall(
                                module_path=mod.module_path,
                                class_name=fqcn,
                                library_name=arg,
                                is_dynamic_argument=True,
                            )
                        )
                        unsupported_patterns.append(
                            f"{mod.module_path}: dynamic System.loadLibrary({arg}) in {fqcn}"
                        )

        # 2. Scan C/C++ sources for static Java_* exports and RegisterNatives
        for c_file in sorted(src_root.rglob("*"), key=lambda p: str(p)):
            if not c_file.is_file() or c_file.suffix.lower() not in (
                ".c",
                ".cc",
                ".cpp",
                ".cxx",
                ".h",
                ".hpp",
            ):
                continue
            c_text = _strip_comments(
                c_file.read_text(encoding="utf-8", errors="replace")
            )
            if _C_JNI_ONLOAD_RE.search(c_text):
                has_jni_onload = True
            if _C_JNI_ONUNLOAD_RE.search(c_text):
                has_jni_onunload = True
            for sm in _C_STATIC_JNI_RE.finditer(c_text):
                sym = sm.group(1)
                if sym not in seen_static_c:
                    seen_static_c.add(sym)
                    static_c_exports.append(sym)

            if _C_DLSYM_JNI_RE.search(c_text):
                unsupported_patterns.append(
                    f"{mod.module_path}: dlsym-based JNI lookup in {c_file.name}"
                )

            class_vars: dict[str, str] = {}
            for fcm in _C_FIND_CLASS_RE.finditer(c_text):
                var_name = fcm.group(1)
                internal_cls = fcm.group(2)
                dotted_cls = internal_cls.replace("/", ".")
                if dotted_cls not in seen_fc:
                    seen_fc.add(dotted_cls)
                    find_class_targets.append(dotted_cls)
                if var_name:
                    class_vars[var_name] = internal_cls

            for dyn_fc in _C_FIND_CLASS_DYNAMIC_RE.finditer(c_text):
                arg_expr = dyn_fc.group(1).strip()
                if arg_expr and not arg_expr.startswith('"'):
                    unsupported_patterns.append(
                        f"{mod.module_path}: non-literal FindClass({arg_expr}) in {c_file.name}"
                    )

            method_tables: dict[str, list[tuple[str, str, str]]] = {}
            for arr_m in _C_JNI_METHOD_ARRAY_RE.finditer(c_text):
                t_name = arr_m.group(1)
                body = arr_m.group(2)
                entries: list[tuple[str, str, str]] = []
                for ent_m in _C_JNI_METHOD_ENTRY_RE.finditer(body):
                    entries.append(
                        (
                            ent_m.group(1).strip(),
                            ent_m.group(2).strip(),
                            ent_m.group(3).strip(),
                        )
                    )
                if entries:
                    method_tables[t_name] = entries
                else:
                    unsupported_patterns.append(
                        f"{mod.module_path}: non-literal JNINativeMethod table '{t_name}' in {c_file.name}"
                    )

            for reg_m in _C_REGISTER_NATIVES_RE.finditer(c_text):
                cls_var = reg_m.group(1).strip()
                tbl_var = reg_m.group(2).strip()
                internal_cls = class_vars.get(cls_var)
                table_entries = method_tables.get(tbl_var)
                if internal_cls is None:
                    unsupported_patterns.append(
                        f"{mod.module_path}: RegisterNatives({cls_var}, {tbl_var}) with unresolved class variable in {c_file.name}"
                    )
                    continue
                if table_entries is None:
                    unsupported_patterns.append(
                        f"{mod.module_path}: RegisterNatives({cls_var}, {tbl_var}) with unresolved method table in {c_file.name}"
                    )
                    continue
                dotted_cls = internal_cls.replace("/", ".")
                for m_name, m_sig, fn_ref in table_entries:
                    d_key = (dotted_cls, m_name, m_sig)
                    if d_key not in seen_dyn:
                        seen_dyn.add(d_key)
                        dynamic_regs.append(
                            NativeDynamicRegistration(
                                module_path=mod.module_path,
                                class_name=dotted_cls,
                                internal_class_name=internal_cls,
                                method_name=m_name,
                                signature=m_sig,
                                native_function=fn_ref,
                                source_file=c_file.as_posix(),
                            )
                        )

    # Count occurrences per (class_name, method_name) to detect overloads
    pair_counts: dict[tuple[str, str], int] = {}
    for _mod, fqcn, m_name, _desc, _lang, _file, _ok in raw_source_records:
        pair_counts[(fqcn, m_name)] = pair_counts.get((fqcn, m_name), 0) + 1

    source_methods: list[SourceJniMethod] = []
    for mod_p, fqcn, m_name, desc, lang, s_file, sig_ok in raw_source_records:
        is_overloaded = pair_counts.get((fqcn, m_name), 0) > 1
        short_sym = compute_jni_symbol_name(fqcn, m_name)
        overloaded_sym = (
            compute_overloaded_jni_symbol_name(fqcn, m_name, desc)
            if desc is not None
            else None
        )
        if is_overloaded and not sig_ok:
            incomplete_reasons.append(
                f"Overloaded native method {fqcn}.{m_name} has unresolved parameter types in {Path(s_file).name}."
            )
        source_methods.append(
            SourceJniMethod(
                module_path=mod_p,
                class_name=fqcn,
                method_name=m_name,
                descriptor=desc,
                short_jni_symbol=short_sym,
                overloaded_jni_symbol=overloaded_sym,
                is_overloaded=is_overloaded,
                language=lang,
                source_file=s_file,
                signature_resolved=sig_ok,
            )
        )

    if unsupported_patterns:
        incomplete_reasons.extend(unsupported_patterns)

    return NativeJniDiscoveryReport(
        source_methods=tuple(source_methods),
        load_library_calls=tuple(load_calls),
        static_c_exports=tuple(static_c_exports),
        dynamic_registrations=tuple(dynamic_regs),
        has_jni_onload=has_jni_onload,
        has_jni_onunload=has_jni_onunload,
        find_class_targets=tuple(find_class_targets),
        unsupported_patterns=tuple(unsupported_patterns),
        incomplete_coverage=bool(incomplete_reasons),
        incomplete_reasons=tuple(incomplete_reasons),
        included_modules=discovery.included_modules,
        excluded_modules=discovery.excluded_modules,
    )


def generate_jni_r8_keep_rules(
    *,
    work_dir: Path,
    jni_discovery: NativeJniDiscoveryReport,
    preserve_runtime_integrity_class: bool = False,
    preserve_runtime_defense_classes: bool = False,
    preserve_licensing_classes: bool = False,
) -> R8JniKeepPlan:
    """
    Generate targeted R8/ProGuard keep rules inside `work_dir` so R8 preserves
    JNI class names, native method names, and descriptor classes without
    globally disabling R8 minification or obfuscation.
    """
    work_dir.mkdir(parents=True, exist_ok=True)
    rules_path = (work_dir / "appshield_jni_keep.pro").resolve()

    preserved: list[str] = []
    seen: set[str] = set()
    for jm in jni_discovery.source_methods:
        if jm.class_name not in seen:
            seen.add(jm.class_name)
            preserved.append(jm.class_name)
    for dr in jni_discovery.dynamic_registrations:
        if dr.class_name not in seen:
            seen.add(dr.class_name)
            preserved.append(dr.class_name)
    for fc in jni_discovery.find_class_targets:
        if fc not in seen:
            seen.add(fc)
            preserved.append(fc)

    lines = [
        "# Auto-generated by AppShield System C4 (Targeted JNI R8 Compatibility)",
        "-keepclasseswithmembernames,includedescriptorclasses class * {",
        "    native <methods>;",
        "}",
    ]
    for cls in sorted(preserved):
        lines.extend(
            [
                f"-keepnames class {cls}",
                f"-keepclassmembers,includedescriptorclasses class {cls} {{",
                "    native <methods>;",
                "}",
            ]
        )

    if preserve_runtime_integrity_class:
        lines.extend(
            [
                "-keep class com.appshield.nativeintegrity.NativeIntegrityVerifier { *; }",
                "-keep class com.appshield.nativeintegrity.NativeIntegrityVerifier$IntegrityStatus { *; }",
            ]
        )
    if preserve_runtime_defense_classes:
        lines.extend(
            [
                "-keep class com.appshield.runtime.AppShieldRuntimeDefense { *; }",
                "-keep class com.appshield.runtime.AppShieldRuntimeDefense$RuntimeReport { *; }",
                "-keep class com.appshield.runtime.AppShieldRuntimeInitProvider { *; }",
            ]
        )
    if preserve_licensing_classes:
        lines.extend(
            [
                "-keep class com.appshield.runtime.AppShieldLicenseVerifier { *; }",
                "-keep class com.appshield.runtime.AppShieldLicenseVerifier$LicenseEvaluation { *; }",
            ]
        )

    rules_text = "\n".join(lines) + "\n"
    rules_path.write_text(rules_text, encoding="utf-8")
    return R8JniKeepPlan(
        rules_path=rules_path,
        rules_text=rules_text,
        preserved_classes=tuple(sorted(preserved)),
    )


def _match_r8_renaming(
    mapping_summary: R8MappingSummary | None,
    expected_classes: set[str],
    expected_native_methods: set[tuple[str, str]],
) -> tuple[bool, list[str]]:
    """
    Verify against R8 `mapping.txt` that no JNI-bound class or `native` method
    was renamed by R8.
    """
    if mapping_summary is None:
        return False, ["R8 mapping file unavailable for JNI compatibility check."]

    failures: list[str] = []
    for cls_name in sorted(expected_classes):
        cls_map = mapping_summary.classes.get(cls_name)
        if cls_map is not None and cls_map.is_renamed:
            failures.append(
                f"R8 renamed JNI class '{cls_name}' -> '{cls_map.obfuscated_name}', breaking FindClass/static JNI."
            )

    for cls_name, meth_name in sorted(expected_native_methods):
        cls_map = mapping_summary.classes.get(cls_name)
        if cls_map is None:
            continue
        for mm in cls_map.methods:
            if mm.original_name == meth_name and mm.is_renamed:
                failures.append(
                    f"R8 renamed native method '{cls_name}.{meth_name}' -> '{mm.obfuscated_name}'."
                )

    return len(failures) == 0, failures


def verify_jni_compatibility(
    *,
    apk_path: Path,
    mapping_file: Path | None,
    jni_discovery: NativeJniDiscoveryReport,
    native_config: NativeProtectionConfig,
    expected_abis: tuple[str, ...] = (),
) -> JniVerificationSummary:
    """
    Cross-verify compiled APK DEX `ACC_NATIVE` methods, R8 `mapping.txt`,
    C/C++ registrations, and ELF `.dynsym` exports across all expected ABIs.

    Never returns a passing summary from source scanning alone: inspects real
    compiled DEX and ELF artifacts inside `apk_path`.
    """
    failures: list[str] = []
    incomplete_reasons: list[str] = list(jni_discovery.incomplete_reasons)

    # 1. Inspect compiled DEX ACC_NATIVE methods
    try:
        dex_methods: list[DexNativeMethod] = extract_apk_native_method_details(apk_path)
    except (DexParseError, OSError) as exc:
        return JniVerificationSummary(
            jni_methods_discovered=len(jni_discovery.source_methods),
            static_methods_count=0,
            dynamic_methods_count=len(jni_discovery.dynamic_registrations),
            jni_bindings_matched=0,
            static_exports_preserved=False,
            dynamic_registrations_verified=False,
            r8_compatibility_verified=False,
            abi_coverage_complete=False,
            incomplete_coverage=True,
            incomplete_reasons=tuple(incomplete_reasons),
            unsupported_patterns=jni_discovery.unsupported_patterns,
            failures=(f"Failed to parse DEX native methods from APK: {exc}",),
            details={"dex_parsed": False},
        )

    dex_by_triple: dict[tuple[str, str, str], DexNativeMethod] = {
        (m.class_name, m.method_name, m.descriptor): m for m in dex_methods
    }
    dex_by_pair: dict[tuple[str, str], list[DexNativeMethod]] = {}
    for m in dex_methods:
        dex_by_pair.setdefault((m.class_name, m.method_name), []).append(m)

    # 2. Inspect packaged ELF libraries & ABI coverage
    packaged_libs = inspect_packaged_native_libraries(apk_path)
    packaged_abis = {lib.abi for lib in packaged_libs}
    expected_abi_set = set(expected_abis or native_config.abis)
    missing_abis = sorted(expected_abi_set - packaged_abis) if expected_abi_set else []
    abi_coverage_complete = len(packaged_libs) > 0 and not missing_abis
    if not packaged_libs:
        failures.append("No native .so libraries found in packaged APK.")
    if missing_abis:
        failures.append(f"Expected ABI(s) missing from packaged APK: {missing_abis}")

    packaged_lib_names = {lib.name for lib in packaged_libs}
    for lc in jni_discovery.load_library_calls:
        if lc.is_dynamic_argument:
            continue
        expected_so = f"lib{lc.library_name}.so"
        if expected_so not in packaged_lib_names:
            failures.append(
                f"System.loadLibrary('{lc.library_name}') in {lc.class_name} references missing '{expected_so}'."
            )

    # 3. Parse R8 mapping.txt and verify JNI classes/methods were not renamed
    mapping_summary: R8MappingSummary | None = None
    if mapping_file is not None and mapping_file.is_file():
        try:
            mapping_summary = parse_r8_mapping(mapping_file)
        except (MappingParseError, OSError) as exc:
            failures.append(f"Failed to parse R8 mapping file for JNI audit: {exc}")

    expected_jni_classes = {
        *(m.class_name for m in jni_discovery.source_methods),
        *(r.class_name for r in jni_discovery.dynamic_registrations),
        *jni_discovery.find_class_targets,
    }
    expected_native_pairs = {
        (m.class_name, m.method_name) for m in jni_discovery.source_methods
    } | {(r.class_name, r.method_name) for r in jni_discovery.dynamic_registrations}

    r8_ok, r8_failures = _match_r8_renaming(
        mapping_summary, expected_jni_classes, expected_native_pairs
    )
    failures.extend(r8_failures)

    # 4. Classify dynamic vs static JNI methods
    dyn_by_triple = {
        (r.class_name, r.method_name, r.signature): r
        for r in jni_discovery.dynamic_registrations
    }
    dyn_by_pair: dict[tuple[str, str], list[NativeDynamicRegistration]] = {}
    for r in jni_discovery.dynamic_registrations:
        dyn_by_pair.setdefault((r.class_name, r.method_name), []).append(r)

    # Verify dynamic RegisterNatives registrations against DEX + JNI_OnLoad
    dynamic_verified = True
    matched_bindings = 0

    if jni_discovery.dynamic_registrations:
        # Every ABI's .so must export JNI_OnLoad (unless another lib in same ABI exports it)
        for abi in sorted(packaged_abis):
            abi_exports: set[str] = set()
            for lib in packaged_libs:
                if lib.abi == abi and lib.elf_info is not None:
                    abi_exports.update(lib.elf_info.exported_dynamic_symbols)
            if "JNI_OnLoad" not in abi_exports:
                dynamic_verified = False
                failures.append(
                    f"ABI '{abi}': dynamic RegisterNatives present in C/C++, but JNI_OnLoad is not exported in .dynsym."
                )

        for reg in jni_discovery.dynamic_registrations:
            triple = (reg.class_name, reg.method_name, reg.signature)
            if triple in dex_by_triple:
                matched_bindings += 1
            elif (reg.class_name, reg.method_name) in dex_by_pair:
                actual_sigs = [
                    d.descriptor for d in dex_by_pair[(reg.class_name, reg.method_name)]
                ]
                dynamic_verified = False
                failures.append(
                    f"Dynamic RegisterNatives signature mismatch for {reg.class_name}.{reg.method_name}: "
                    f"C/C++ has '{reg.signature}', DEX has {actual_sigs}."
                )
            else:
                dynamic_verified = False
                failures.append(
                    f"Dynamic RegisterNatives target {reg.class_name}.{reg.method_name}{reg.signature} "
                    f"not found as ACC_NATIVE method in compiled DEX."
                )

    # Verify static JNI methods (those NOT dynamically registered)
    static_methods: list[DexNativeMethod] = []
    for dm in dex_methods:
        if (dm.class_name, dm.method_name, dm.descriptor) in dyn_by_triple:
            continue
        if (dm.class_name, dm.method_name) in dyn_by_pair:
            # Pair matched by name but signature mismatched (already caught above)
            continue
        static_methods.append(dm)

    # Also check source methods that weren't in DEX (e.g. stripped/renamed/missing)
    for sm in jni_discovery.source_methods:
        if (sm.class_name, sm.method_name) not in dex_by_pair:
            failures.append(
                f"Source native method {sm.class_name}.{sm.method_name} missing from compiled APK DEX (stripped or renamed by R8)."
            )

    static_ok = True
    overloaded_dex_pairs = {k for k, v in dex_by_pair.items() if len(v) > 1}

    for dm in static_methods:
        short_sym = compute_jni_symbol_name(dm.class_name, dm.method_name)
        long_sym = compute_overloaded_jni_symbol_name(
            dm.class_name, dm.method_name, dm.descriptor
        )
        is_overloaded = (dm.class_name, dm.method_name) in overloaded_dex_pairs
        sym_matched_all_abis = True
        for abi in sorted(packaged_abis):
            abi_exports = set()
            for lib in packaged_libs:
                if lib.abi == abi and lib.elf_info is not None:
                    abi_exports.update(lib.elf_info.exported_dynamic_symbols)
            if is_overloaded:
                found_in_abi = long_sym in abi_exports
                expected_desc = long_sym
            else:
                found_in_abi = (short_sym in abi_exports) or (long_sym in abi_exports)
                expected_desc = f"{short_sym} (or {long_sym})"
            if not found_in_abi:
                sym_matched_all_abis = False
                static_ok = False
                failures.append(
                    f"ABI '{abi}': missing static JNI export '{expected_desc}' for {dm.class_name}.{dm.method_name}{dm.descriptor}."
                )
        if sym_matched_all_abis:
            matched_bindings += 1

    # Check ABI ELF validity
    for lib in packaged_libs:
        if lib.elf_info is None:
            failures.append(
                f"{lib.abi}/{lib.name}: ELF parse failed ({lib.parse_error})."
            )
        elif lib.abi_matches is False:
            failures.append(f"{lib.abi}/{lib.name}: {lib.abi_match_detail}.")

    if jni_discovery.unsupported_patterns and native_config.fail_on_unsupported_jni:
        failures.append(
            "Unsupported JNI registration pattern(s) detected: "
            + "; ".join(jni_discovery.unsupported_patterns)
        )

    total_discovered = max(len(jni_discovery.source_methods), len(dex_methods))
    return JniVerificationSummary(
        jni_methods_discovered=total_discovered,
        static_methods_count=len(static_methods),
        dynamic_methods_count=len(jni_discovery.dynamic_registrations),
        jni_bindings_matched=matched_bindings,
        static_exports_preserved=static_ok and len(packaged_libs) > 0,
        dynamic_registrations_verified=dynamic_verified,
        r8_compatibility_verified=r8_ok,
        abi_coverage_complete=abi_coverage_complete,
        incomplete_coverage=jni_discovery.incomplete_coverage,
        incomplete_reasons=tuple(incomplete_reasons),
        unsupported_patterns=jni_discovery.unsupported_patterns,
        failures=tuple(failures),
        details={
            "dex_native_methods_count": len(dex_methods),
            "source_native_methods_count": len(jni_discovery.source_methods),
            "load_library_calls": [
                {
                    "class": c.class_name,
                    "library": c.library_name,
                    "dynamic": c.is_dynamic_argument,
                }
                for c in jni_discovery.load_library_calls
            ],
            "has_jni_onload": jni_discovery.has_jni_onload,
            "has_jni_onunload": jni_discovery.has_jni_onunload,
            "packaged_abis": sorted(packaged_abis),
            "expected_abis": sorted(expected_abi_set),
        },
    )
