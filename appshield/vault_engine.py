"""
AppShield System B — Cryptographic Vault, OW2 ASM Bytecode Transformer & AGP Engine Orchestration.

Provides:
- Offline JDK 17+ toolchain and cached OW2 ASM 9.2 / AGP 8.2+ JAR discovery (no network downloads).
- Compilation of bundled Java sources (`VaultRuntimeTemplate` at `--release 8` for Android API 24+,
  `VaultCryptoEngine`/`VaultClassGenerator`/`AppShieldBytecodeEngine` at `--release 17`,
  and `AppShieldInitRegistrar`/`AppShieldTransformTask` for AGP `ScopedArtifacts`).
- Deterministic JSON policy synthesis from validated `DataProtectionConfig` + `MultiModuleDiscoveryResult`.
- AGP-ownership-aware Gradle `--init-script` generation binding strictly to `com.android.application`.
- Redacted ephemeral transform ledger parsing (`appshield_vault_targets.json`) for `CHK-VLT-01`.
"""

from __future__ import annotations

import base64
import json
import os
import re
import secrets
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from appshield.config import (
    DataProtectionConfig,
    validate_data_protection_invariants,
)
from appshield.data_protection import (
    DataProtectionError,
    MultiModuleDiscoveryResult,
)

JAVA_SOURCE_ROOT = Path(__file__).resolve().parent / "java"

CORE_JAVA_RELATIVE_PATHS: tuple[str, ...] = (
    "com/appshield/vault/core/MiniJson.java",
    "com/appshield/vault/core/VaultRuntimeTemplate.java",
    "com/appshield/vault/core/VaultCryptoEngine.java",
    "com/appshield/vault/core/VaultClassGenerator.java",
    "com/appshield/vault/core/AppShieldBytecodeEngine.java",
)

RUNTIME_TEMPLATE_RELATIVE_PATH = "com/appshield/vault/core/VaultRuntimeTemplate.java"

AGP_JAVA_RELATIVE_PATHS: tuple[str, ...] = (
    "com/appshield/vault/agp/AppShieldTransformTask.java",
    "com/appshield/vault/agp/AppShieldInitRegistrar.java",
)

REQUIRED_ASM_ARTIFACTS: tuple[str, ...] = (
    "asm",
    "asm-commons",
    "asm-tree",
    "asm-analysis",
    "asm-util",
)


@dataclass(frozen=True)
class JavaToolchainInfo:
    """Discovered offline JDK 17+ toolchain binaries and version."""

    java_home: Path
    javac_bin: Path
    java_bin: Path
    jar_bin: Path
    major_version: int
    version_output: str


@dataclass(frozen=True)
class OfflineAgpJars:
    """Resolved local offline JAR dependencies for core ASM and AGP 8.2+ plugin compilation."""

    asm_jars: tuple[Path, ...]
    agp_api_jar: Path
    kotlin_stdlib_jar: Path
    gradle_api_jar: Path
    groovy_jars: tuple[Path, ...]


@dataclass(frozen=True)
class VaultTransformLedger:
    """
    In-memory representation of the ephemeral System B bytecode transform ledger.

    Plaintext fields (`targets_plaintext`, `concat_fragments_plaintext`,
    `reflection_preserved_plaintext`) are marked `repr=False` and NEVER included
    in `to_redacted_summary()`.
    """

    vault_applied: bool
    vault_class: str
    vault_descriptor: str
    entries_count: int
    transformed_calls_count: int
    classes_visited_count: int
    classes_transformed_count: int
    platform_skipped_count: int
    third_party_skipped_count: int
    generated_skipped_count: int
    unclassified_skipped_count: int
    unsupported_count: int
    counts_by_category: dict[str, int]
    targets_plaintext: tuple[str, ...] = field(default=(), repr=False)
    concat_fragments_plaintext: tuple[str, ...] = field(default=(), repr=False)
    reflection_preserved_plaintext: tuple[str, ...] = field(default=(), repr=False)
    diagnostics: tuple[dict[str, Any], ...] = field(default=())
    module_excluded_skipped_count: int = 0
    included_modules: tuple[str, ...] = ()
    excluded_modules: tuple[str, ...] = ()
    transformed_modules: tuple[str, ...] = ()
    skipped_modules: tuple[str, ...] = ()
    uncovered_modules: tuple[str, ...] = ()

    def to_redacted_summary(self) -> dict[str, Any]:
        """Serialize strictly redacted telemetry suitable for reports and metadata."""
        return {
            "vault_applied": self.vault_applied,
            "vault_class": self.vault_class,
            "vault_descriptor": self.vault_descriptor,
            "entries_count": self.entries_count,
            "transformed_calls_count": self.transformed_calls_count,
            "classes_visited_count": self.classes_visited_count,
            "classes_transformed_count": self.classes_transformed_count,
            "platform_skipped_count": self.platform_skipped_count,
            "third_party_skipped_count": self.third_party_skipped_count,
            "generated_skipped_count": self.generated_skipped_count,
            "unclassified_skipped_count": self.unclassified_skipped_count,
            "module_excluded_skipped_count": self.module_excluded_skipped_count,
            "unsupported_count": self.unsupported_count,
            "included_modules": list(self.included_modules),
            "excluded_modules": list(self.excluded_modules),
            "transformed_modules": list(self.transformed_modules),
            "skipped_modules": list(self.skipped_modules),
            "uncovered_modules": list(self.uncovered_modules),
            "counts_by_category": dict(self.counts_by_category),
            "targets_count": len(self.targets_plaintext),
            "concat_fragments_count": len(self.concat_fragments_plaintext),
            "reflection_preserved_count": len(self.reflection_preserved_plaintext),
            "diagnostics": [dict(d) for d in self.diagnostics],
        }


def _exe_name(base: str) -> str:
    return f"{base}.exe" if os.name == "nt" else base


def _parse_javac_major(version_text: str) -> int | None:
    m = re.search(r"javac\s+(\d+)(?:\.(\d+))?", version_text)
    if not m:
        return None
    major = int(m.group(1))
    if major == 1 and m.group(2):
        return int(m.group(2))
    return major


def _probe_jdk_home(candidate: Path) -> JavaToolchainInfo | None:
    if not candidate.is_dir():
        return None
    javac_bin = candidate / "bin" / _exe_name("javac")
    java_bin = candidate / "bin" / _exe_name("java")
    jar_bin = candidate / "bin" / _exe_name("jar")
    if not (javac_bin.is_file() and java_bin.is_file() and jar_bin.is_file()):
        return None
    try:
        proc = subprocess.run(
            [str(javac_bin), "-version"],
            capture_output=True,
            text=True,
            timeout=15,
            shell=False,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    combined = f"{proc.stdout}\n{proc.stderr}".strip()
    major = _parse_javac_major(combined)
    if proc.returncode != 0 or major is None or major < 17:
        return None
    return JavaToolchainInfo(
        java_home=candidate.resolve(),
        javac_bin=javac_bin.resolve(),
        java_bin=java_bin.resolve(),
        jar_bin=jar_bin.resolve(),
        major_version=major,
        version_output=combined,
    )


def find_jdk17_toolchain(jdk_home_override: Path | None = None) -> JavaToolchainInfo:
    """Locate an installed offline JDK 17+ toolchain (`javac`, `java`, `jar`)."""
    candidates: list[Path] = []
    if jdk_home_override is not None:
        candidates.append(jdk_home_override)
    env_java_home = os.environ.get("JAVA_HOME", "").strip()
    if env_java_home:
        candidates.append(Path(env_java_home))
    which_javac = shutil.which("javac")
    if which_javac:
        candidates.append(Path(which_javac).resolve().parent.parent)

    user_jdk_dir = Path.home() / ".jdk"
    if user_jdk_dir.is_dir():
        jdk_dirs = sorted(
            [p for p in user_jdk_dir.iterdir() if p.is_dir()],
            key=lambda p: p.name,
            reverse=True,
        )
        candidates.extend(jdk_dirs)

    for root in (
        Path("C:/Program Files/Eclipse Adoptium"),
        Path("C:/Program Files/Java"),
        Path("/usr/lib/jvm"),
    ):
        if root.is_dir():
            sub_dirs = sorted(
                [p for p in root.iterdir() if p.is_dir()],
                key=lambda p: p.name,
                reverse=True,
            )
            candidates.extend(sub_dirs)

    seen: set[Path] = set()
    for cand in candidates:
        try:
            resolved = cand.resolve()
        except OSError:
            continue
        if resolved in seen:
            continue
        seen.add(resolved)
        info = _probe_jdk_home(resolved)
        if info is not None:
            return info

    raise DataProtectionError(
        "System B requires an offline JDK 17+ toolchain (`javac`, `java`, `jar`), "
        "but none was found via JAVA_HOME, PATH, or ~/.jdk/."
    )


def _resolve_gradle_user_home(gradle_home_override: Path | None = None) -> Path:
    if gradle_home_override is not None:
        return gradle_home_override.resolve()
    env_gradle = os.environ.get("GRADLE_USER_HOME", "").strip()
    if env_gradle:
        return Path(env_gradle).resolve()
    return (Path.home() / ".gradle").resolve()


def _find_cached_module_jar(
    gradle_home: Path,
    group: str,
    artifact: str,
    preferred_version: str | None = None,
) -> Path | None:
    artifact_dir = gradle_home / "caches" / "modules-2" / "files-2.1" / group / artifact
    if not artifact_dir.is_dir():
        return None

    version_dirs = sorted(
        [d for d in artifact_dir.iterdir() if d.is_dir()],
        key=lambda p: (p.name != preferred_version, p.name),
    )
    for ver_dir in version_dirs:
        candidates = sorted(ver_dir.rglob("*.jar"))
        for jar_path in candidates:
            name = jar_path.name
            if name.endswith(("-sources.jar", "-javadoc.jar", "-tests.jar")):
                continue
            if jar_path.is_file():
                return jar_path.resolve()
    return None


def find_offline_asm_jars(gradle_home_override: Path | None = None) -> tuple[Path, ...]:
    """Locate cached OW2 ASM 9.x JARs inside local Gradle caches without network access."""
    gradle_home = _resolve_gradle_user_home(gradle_home_override)
    found: list[Path] = []
    missing: list[str] = []
    for artifact in REQUIRED_ASM_ARTIFACTS:
        jar = _find_cached_module_jar(
            gradle_home, "org.ow2.asm", artifact, preferred_version="9.2"
        )
        if jar is None:
            missing.append(f"org.ow2.asm:{artifact}")
        else:
            found.append(jar)

    if missing:
        raise DataProtectionError(
            "System B offline OW2 ASM bytecode dependencies missing from local Gradle cache "
            f"({gradle_home}): {', '.join(missing)}"
        )
    return tuple(found)


def find_offline_agp_jars(gradle_home_override: Path | None = None) -> OfflineAgpJars:
    """Locate cached ASM, AGP `gradle-api`, Kotlin stdlib, Gradle API, and Groovy JARs."""
    gradle_home = _resolve_gradle_user_home(gradle_home_override)
    asm_jars = find_offline_asm_jars(gradle_home)

    agp_api_jar = _find_cached_module_jar(
        gradle_home, "com.android.tools.build", "gradle-api", preferred_version="8.2.2"
    )
    if agp_api_jar is None:
        raise DataProtectionError(
            "Offline com.android.tools.build:gradle-api JAR not found in local Gradle cache "
            f"({gradle_home})."
        )

    kotlin_stdlib_jar = _find_cached_module_jar(
        gradle_home, "org.jetbrains.kotlin", "kotlin-stdlib", preferred_version="1.8.20"
    )
    if kotlin_stdlib_jar is None:
        raise DataProtectionError(
            "Offline org.jetbrains.kotlin:kotlin-stdlib JAR not found in local Gradle cache "
            f"({gradle_home})."
        )

    gradle_api_candidates = sorted(
        (gradle_home / "caches").glob("*/generated-gradle-jars/gradle-api-*.jar")
    )
    gradle_api_candidates = [
        p for p in gradle_api_candidates if p.is_file() and "-sources" not in p.name
    ]
    if not gradle_api_candidates:
        raise DataProtectionError(
            f"Offline generated gradle-api-*.jar not found under {gradle_home / 'caches'}."
        )
    gradle_api_jar = min(
        gradle_api_candidates,
        key=lambda p: ("8.2" not in p.name, p.name),
    ).resolve()

    groovy_jars: list[Path] = []
    lib_candidates: list[Path] = []
    for sub in sorted(gradle_home.glob("gradle-*/lib")):
        if sub.is_dir():
            lib_candidates.append(sub)
    wrapper_dists = gradle_home / "wrapper" / "dists"
    if wrapper_dists.is_dir():
        for sub in sorted(wrapper_dists.glob("gradle-*/**/lib")):
            if sub.is_dir():
                lib_candidates.append(sub)

    for lib_dir in lib_candidates:
        found_in_dir = sorted(lib_dir.glob("groovy-*.jar"))
        if found_in_dir:
            groovy_jars = [p.resolve() for p in found_in_dir if p.is_file()]
            break

    if not groovy_jars:
        raise DataProtectionError(
            f"Offline Groovy compiler/runtime JARs (groovy-*.jar) not found under {gradle_home}."
        )

    return OfflineAgpJars(
        asm_jars=asm_jars,
        agp_api_jar=agp_api_jar,
        kotlin_stdlib_jar=kotlin_stdlib_jar,
        gradle_api_jar=gradle_api_jar,
        groovy_jars=tuple(groovy_jars),
    )


def _run_tool(cmd: list[str], *, error_context: str, timeout: int = 120) -> None:
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            shell=False,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise DataProtectionError(f"{error_context}: {exc}") from exc

    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()
        raise DataProtectionError(
            f"{error_context} failed (exit {proc.returncode}): {detail}"
        )


def build_vault_core_jar(
    out_jar: Path,
    *,
    jdk_home_override: Path | None = None,
    gradle_home_override: Path | None = None,
    work_dir: Path | None = None,
) -> Path:
    """
    Compile the bundled System B Core Java engine + Java 8 VaultRuntimeTemplate into `out_jar`.

    - `VaultRuntimeTemplate.java` is compiled with `--release 8 -g:none` for Android API 24+
      compatibility and stripped debug symbols.
    - Engine classes (`MiniJson`, `VaultCryptoEngine`, `VaultClassGenerator`,
      `AppShieldBytecodeEngine`) are compiled with `--release 17` against cached OW2 ASM 9.2 JARs.
    """
    toolchain = find_jdk17_toolchain(jdk_home_override)
    asm_jars = find_offline_asm_jars(gradle_home_override)

    missing_srcs = [
        rel
        for rel in CORE_JAVA_RELATIVE_PATHS
        if not (JAVA_SOURCE_ROOT / rel).is_file()
    ]
    if missing_srcs:
        raise DataProtectionError(
            f"Missing bundled System B Java source files under {JAVA_SOURCE_ROOT}: "
            f"{', '.join(missing_srcs)}"
        )

    staging_root = (
        work_dir if work_dir is not None else out_jar.parent / "_core_build"
    ).resolve()
    classes_dir = staging_root / "classes"
    if classes_dir.exists():
        shutil.rmtree(classes_dir)
    classes_dir.mkdir(parents=True, exist_ok=True)
    out_jar.parent.mkdir(parents=True, exist_ok=True)

    # 1. Compile VaultRuntimeTemplate targeting Java 8 bytecode with no debug metadata.
    runtime_src = JAVA_SOURCE_ROOT / RUNTIME_TEMPLATE_RELATIVE_PATH
    _run_tool(
        [
            str(toolchain.javac_bin),
            "--release",
            "8",
            "-encoding",
            "UTF-8",
            "-g:none",
            "-d",
            str(classes_dir),
            str(runtime_src),
        ],
        error_context="Compiling VaultRuntimeTemplate (--release 8)",
    )

    # 2. Compile ASM engine & crypto generator targeting JDK 17.
    engine_srcs = [
        str(JAVA_SOURCE_ROOT / rel)
        for rel in CORE_JAVA_RELATIVE_PATHS
        if rel != RUNTIME_TEMPLATE_RELATIVE_PATH
    ]
    classpath = os.pathsep.join([str(classes_dir), *[str(j) for j in asm_jars]])
    _run_tool(
        [
            str(toolchain.javac_bin),
            "--release",
            "17",
            "-encoding",
            "UTF-8",
            "-cp",
            classpath,
            "-d",
            str(classes_dir),
            *engine_srcs,
        ],
        error_context="Compiling AppShield System B core engine",
    )

    # 3. Pack classes (including VaultRuntimeTemplate.class resource) into core JAR.
    _run_tool(
        [
            str(toolchain.jar_bin),
            "--create",
            "--file",
            str(out_jar.resolve()),
            "-C",
            str(classes_dir),
            ".",
        ],
        error_context="Packaging appshield-vault-core.jar",
    )
    return out_jar.resolve()


def build_agp_transform_jar(
    out_jar: Path,
    core_jar: Path,
    *,
    jdk_home_override: Path | None = None,
    gradle_home_override: Path | None = None,
    work_dir: Path | None = None,
) -> Path:
    """Compile the AGP 8.2+ ScopedArtifacts task & registrar into `out_jar` offline."""
    toolchain = find_jdk17_toolchain(jdk_home_override)
    agp_jars = find_offline_agp_jars(gradle_home_override)

    missing_srcs = [
        rel for rel in AGP_JAVA_RELATIVE_PATHS if not (JAVA_SOURCE_ROOT / rel).is_file()
    ]
    if missing_srcs:
        raise DataProtectionError(
            f"Missing bundled System B AGP Java source files under {JAVA_SOURCE_ROOT}: "
            f"{', '.join(missing_srcs)}"
        )

    staging_root = (
        work_dir if work_dir is not None else out_jar.parent / "_agp_build"
    ).resolve()
    classes_dir = staging_root / "classes"
    if classes_dir.exists():
        shutil.rmtree(classes_dir)
    classes_dir.mkdir(parents=True, exist_ok=True)
    out_jar.parent.mkdir(parents=True, exist_ok=True)

    cp_entries = [
        str(core_jar.resolve()),
        *[str(j) for j in agp_jars.asm_jars],
        str(agp_jars.agp_api_jar),
        str(agp_jars.kotlin_stdlib_jar),
        str(agp_jars.gradle_api_jar),
        *[str(j) for j in agp_jars.groovy_jars],
    ]
    agp_srcs = [str(JAVA_SOURCE_ROOT / rel) for rel in AGP_JAVA_RELATIVE_PATHS]
    _run_tool(
        [
            str(toolchain.javac_bin),
            "--release",
            "17",
            "-encoding",
            "UTF-8",
            "-cp",
            os.pathsep.join(cp_entries),
            "-d",
            str(classes_dir),
            *agp_srcs,
        ],
        error_context="Compiling AppShield AGP ScopedArtifacts plugin",
    )

    _run_tool(
        [
            str(toolchain.jar_bin),
            "--create",
            "--file",
            str(out_jar.resolve()),
            "-C",
            str(classes_dir),
            ".",
        ],
        error_context="Packaging appshield-agp-plugin.jar",
    )
    return out_jar.resolve()


def select_vault_class_name(
    dp_cfg: DataProtectionConfig,
    *,
    class_name_override: str | None = None,
) -> str:
    """
    Generate an unpredictable Vault runtime FQCN respecting explicit `vault_package` if configured.
    """
    if class_name_override is not None:
        return class_name_override
    pkg = (
        dp_cfg.vault_package.strip()
        if dp_cfg.vault_package and dp_cfg.vault_package.strip()
        else f"com.appshield.v{secrets.token_hex(4)}"
    )
    simple = f"V{secrets.token_hex(4)}"
    return f"{pkg}.{simple}"


def build_transform_policy_payload(
    dp_cfg: DataProtectionConfig,
    module_discovery: MultiModuleDiscoveryResult | None = None,
    *,
    vault_class_name: str | None = None,
) -> dict[str, Any]:
    """
    Construct the validated JSON policy payload consumed by `AppShieldBytecodeEngine.PolicyConfig`.
    """
    invariant_errors = validate_data_protection_invariants(dp_cfg)
    if invariant_errors:
        raise DataProtectionError(
            "Invalid DataProtectionConfig invariants: " + " | ".join(invariant_errors)
        )

    app_packages = (
        list(module_discovery.app_packages) if module_discovery is not None else []
    )
    included_modules: list[str] = []
    excluded_modules: list[str] = []
    uncovered_modules: list[str] = []
    excluded_module_dirs: dict[str, str] = {}
    included_module_dirs: dict[str, str] = {}
    class_to_module: dict[str, str] = {}
    package_to_module: dict[str, str] = {}

    if module_discovery is not None:
        uncovered_modules = list(module_discovery.uncovered_modules)
        pkg_owners: dict[str, set[str]] = {}
        for mod in module_discovery.modules:
            norm_dir = str(mod.module_dir.resolve()).replace("\\", "/")
            is_included = mod.policy_selected and (
                mod.module_type == "android_app" or mod.linked_to_app
            )
            if not mod.policy_selected:
                excluded_modules.append(mod.module_path)
                excluded_module_dirs[mod.module_path] = norm_dir
            elif is_included and mod.module_type != "android_dynamic_feature":
                included_modules.append(mod.module_path)
                included_module_dirs[mod.module_path] = norm_dir
            for cls_fqcn in mod.source_classes:
                class_to_module.setdefault(cls_fqcn, mod.module_path)
            for mod_pkg in mod.source_packages:
                if mod_pkg:
                    pkg_owners.setdefault(mod_pkg, set()).add(mod.module_path)
        for mod_pkg, owners in sorted(pkg_owners.items()):
            if len(owners) == 1:
                package_to_module[mod_pkg] = next(iter(owners))

    chosen_vault_class = select_vault_class_name(
        dp_cfg, class_name_override=vault_class_name
    )
    return {
        "selection_mode": dp_cfg.selection_mode,
        "app_packages": app_packages,
        "include_packages": list(dp_cfg.include_packages),
        "include_classes": list(dp_cfg.include_classes),
        "explicit_targets": list(dp_cfg.explicit_targets),
        "include_third_party_packages": list(dp_cfg.include_third_party_packages),
        "exclude_packages": list(dp_cfg.exclude_packages),
        "exclude_classes": list(dp_cfg.exclude_classes),
        "exclude_patterns": list(dp_cfg.exclude_patterns),
        "included_modules": included_modules,
        "excluded_modules": excluded_modules,
        "uncovered_modules": uncovered_modules,
        "excluded_module_dirs": excluded_module_dirs,
        "included_module_dirs": included_module_dirs,
        "class_to_module": class_to_module,
        "package_to_module": package_to_module,
        "max_string_length_bytes": int(dp_cfg.max_string_length_bytes),
        "concat_mode": dp_cfg.concat_mode,
        "fail_on_unsupported": bool(dp_cfg.fail_on_unsupported),
        "vault_class_name": chosen_vault_class,
    }


def _groovy_str(value: str | Path) -> str:
    text = str(value).replace("\\", "/")
    return json.dumps(text)


def generate_gradle_init_script(
    *,
    core_jar: Path,
    agp_plugin_jar: Path,
    asm_jars: tuple[Path, ...] | list[Path],
    policy_file: Path,
    ledger_out_file: Path,
    target_variant: str,
    module_discovery: MultiModuleDiscoveryResult,
    dp_cfg: DataProtectionConfig,
) -> str:
    """
    Generate an AGP-ownership-aware Gradle `--init-script` registering pre-R8 Vault transform.

    ClassLoader safety:
    - When `agp_ownership_scope == "submodule_local"`, classpath JARs are injected directly
      into the AGP-owning application module buildscript(s) rather than root buildscript.
    - Only `com.android.application` plugins register `AppShieldInitRegistrar` (never
      `com.android.library`), ensuring one single centralized Vault class without duplicate
      DEX collisions across multi-module builds.
    """
    classpath_jars = [core_jar, agp_plugin_jar, *asm_jars]
    cp_literals = ",\n                    ".join(
        _groovy_str(p.resolve()) for p in classpath_jars
    )

    selected_app_modules = [
        m.module_path
        for m in module_discovery.modules
        if m.module_type == "android_app" and m.policy_selected
    ]
    if not selected_app_modules:
        selected_app_modules = list(module_discovery.app_modules)

    target_paths_literal = ", ".join(_groovy_str(m) for m in selected_app_modules)
    inject_on_submodules = module_discovery.agp_ownership_scope == "submodule_local"
    use_all_scope = module_discovery.expected_instrumentation_scope == "ALL"

    # Never fail silently: if AGP is missing or variant never configured, registrar never leaves fake ledger.
    return f"""// Generated ephemerally by AppShield System B — do not commit.
import java.io.File

def appshieldTargetApps = [{target_paths_literal}] as Set<String>
def appshieldInjectSubmodules = {"true" if inject_on_submodules else "false"}
def appshieldUseAllScope = {"true" if use_all_scope else "false"}
def appshieldTargetVariant = {_groovy_str(target_variant.lower())}
def appshieldPolicyPath = {_groovy_str(policy_file.resolve())}
def appshieldLedgerPath = {_groovy_str(ledger_out_file.resolve())}

gradle.beforeProject {{ proj ->
    def shouldInjectCp = appshieldInjectSubmodules
            ? appshieldTargetApps.contains(proj.path)
            : (proj.path == ":")
    if (shouldInjectCp) {{
        proj.buildscript {{
            dependencies {{
                classpath files(
                    {cp_literals}
                )
            }}
        }}
    }}

    if (appshieldTargetApps.isEmpty() || appshieldTargetApps.contains(proj.path)) {{
        proj.pluginManager.withPlugin("com.android.application") {{
            def androidComponents = proj.extensions.findByName("androidComponents")
            if (androidComponents == null) {{
                throw new GradleException("AppShield System B: androidComponents extension not found on " + proj.path)
            }}
            def loader = androidComponents.class.classLoader
            Class registrarClass
            try {{
                registrarClass = Class.forName("com.appshield.vault.agp.AppShieldInitRegistrar", true, loader)
            }} catch (ClassNotFoundException ignored) {{
                registrarClass = Class.forName("com.appshield.vault.agp.AppShieldInitRegistrar", true, proj.buildscript.classLoader)
            }}
            registrarClass.getMethod(
                    "register",
                    org.gradle.api.Project.class,
                    Object.class,
                    String.class,
                    String.class,
                    String.class,
                    boolean.class
            ).invoke(
                    null,
                    proj,
                    androidComponents,
                    appshieldTargetVariant,
                    appshieldPolicyPath,
                    appshieldLedgerPath,
                    appshieldUseAllScope
            )
        }}
    }}
}}
"""


def run_bytecode_transform_cli(
    *,
    core_jar: Path,
    asm_jars: tuple[Path, ...] | list[Path],
    policy_file: Path,
    out_jar: Path,
    ledger_file: Path,
    input_dirs: list[Path] | None = None,
    input_jars: list[Path] | None = None,
    jdk_home_override: Path | None = None,
) -> VaultTransformLedger:
    """Invoke `com.appshield.vault.core.AppShieldBytecodeEngine` cleanly offline on directories/JARs."""
    toolchain = find_jdk17_toolchain(jdk_home_override)
    cp = os.pathsep.join(
        [str(core_jar.resolve()), *[str(j.resolve()) for j in asm_jars]]
    )
    cmd: list[str] = [
        str(toolchain.java_bin),
        "-cp",
        cp,
        "com.appshield.vault.core.AppShieldBytecodeEngine",
        "--policy",
        str(policy_file.resolve()),
        "--out-jar",
        str(out_jar.resolve()),
        "--ledger",
        str(ledger_file.resolve()),
    ]
    for d in input_dirs or []:
        cmd.extend(["--in-dir", str(d.resolve())])
    for j in input_jars or []:
        cmd.extend(["--in-jar", str(j.resolve())])

    _run_tool(cmd, error_context="Running AppShieldBytecodeEngine CLI")
    return load_vault_ledger(ledger_file)


def _decode_b64_list(raw_items: Any, *, field_name: str) -> tuple[str, ...]:
    if raw_items is None:
        return ()
    if not isinstance(raw_items, list):
        raise DataProtectionError(
            f"Vault ledger field '{field_name}' must be a JSON list."
        )
    decoded: list[str] = []
    for item in raw_items:
        if not isinstance(item, str):
            raise DataProtectionError(
                f"Vault ledger entry in '{field_name}' must be base64 string."
            )
        try:
            decoded.append(base64.b64decode(item.encode("ascii")).decode("utf-8"))
        except Exception as exc:
            raise DataProtectionError(
                f"Invalid base64/UTF-8 entry in Vault ledger '{field_name}': {exc}"
            ) from exc
    return tuple(decoded)


def load_vault_ledger(ledger_path: Path) -> VaultTransformLedger:
    """Read and validate `appshield_vault_targets.json` emitted during bytecode transform."""
    if not ledger_path.is_file():
        raise DataProtectionError(
            f"Expected System B Vault ledger file was not produced: {ledger_path}"
        )
    try:
        raw_data = json.loads(ledger_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise DataProtectionError(
            f"Failed to parse System B Vault ledger {ledger_path}: {exc}"
        ) from exc

    if not isinstance(raw_data, dict):
        raise DataProtectionError("System B Vault ledger root must be a JSON object.")

    counts_raw = raw_data.get("counts_by_category") or {}
    if not isinstance(counts_raw, dict):
        raise DataProtectionError(
            "Vault ledger 'counts_by_category' must be an object."
        )
    counts = {str(k): int(v) for k, v in counts_raw.items()}

    diag_raw = raw_data.get("diagnostics") or []
    if not isinstance(diag_raw, list):
        raise DataProtectionError("Vault ledger 'diagnostics' must be a list.")

    return VaultTransformLedger(
        vault_applied=bool(raw_data.get("vault_applied", False)),
        vault_class=str(raw_data.get("vault_class", "")),
        vault_descriptor=str(raw_data.get("vault_descriptor", "")),
        entries_count=int(raw_data.get("entries_count", 0)),
        transformed_calls_count=int(raw_data.get("transformed_calls_count", 0)),
        classes_visited_count=int(raw_data.get("classes_visited_count", 0)),
        classes_transformed_count=int(raw_data.get("classes_transformed_count", 0)),
        platform_skipped_count=int(raw_data.get("platform_skipped_count", 0)),
        third_party_skipped_count=int(raw_data.get("third_party_skipped_count", 0)),
        generated_skipped_count=int(raw_data.get("generated_skipped_count", 0)),
        unclassified_skipped_count=int(raw_data.get("unclassified_skipped_count", 0)),
        module_excluded_skipped_count=int(
            raw_data.get("module_excluded_skipped_count", 0)
        ),
        unsupported_count=int(raw_data.get("unsupported_count", 0)),
        included_modules=tuple(
            str(m) for m in (raw_data.get("included_modules") or [])
        ),
        excluded_modules=tuple(
            str(m) for m in (raw_data.get("excluded_modules") or [])
        ),
        transformed_modules=tuple(
            str(m) for m in (raw_data.get("transformed_modules") or [])
        ),
        skipped_modules=tuple(str(m) for m in (raw_data.get("skipped_modules") or [])),
        uncovered_modules=tuple(
            str(m) for m in (raw_data.get("uncovered_modules") or [])
        ),
        counts_by_category=counts,
        targets_plaintext=_decode_b64_list(
            raw_data.get("targets_base64"), field_name="targets_base64"
        ),
        concat_fragments_plaintext=_decode_b64_list(
            raw_data.get("concat_fragments_base64"),
            field_name="concat_fragments_base64",
        ),
        reflection_preserved_plaintext=_decode_b64_list(
            raw_data.get("reflection_preserved_base64"),
            field_name="reflection_preserved_base64",
        ),
        diagnostics=tuple(dict(d) for d in diag_raw if isinstance(d, dict)),
    )


__all__ = [
    "AGP_JAVA_RELATIVE_PATHS",
    "CORE_JAVA_RELATIVE_PATHS",
    "JAVA_SOURCE_ROOT",
    "REQUIRED_ASM_ARTIFACTS",
    "JavaToolchainInfo",
    "OfflineAgpJars",
    "VaultTransformLedger",
    "build_agp_transform_jar",
    "build_transform_policy_payload",
    "build_vault_core_jar",
    "find_jdk17_toolchain",
    "find_offline_agp_jars",
    "find_offline_asm_jars",
    "generate_gradle_init_script",
    "load_vault_ledger",
    "run_bytecode_transform_cli",
    "select_vault_class_name",
]
