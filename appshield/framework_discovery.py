"""
AppShield Framework Discovery & Compatibility Matrix (Systems Z, AA, AE).

Detects native Android, Flutter, and React Native Android project structures
without modifying source files, and builds explicit capability matrices that
separate Android host protection from framework-managed runtime/application logic.
"""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Literal

try:
    import yaml

    HAVE_YAML = True
except ImportError:  # pragma: no cover
    HAVE_YAML = False

FrameworkType = Literal["native_android", "flutter", "react_native", "unknown"]

FLUTTER_GRADLE_MARKERS: tuple[str, ...] = (
    "dev.flutter.flutter-gradle-plugin",
    "dev.flutter.flutter-plugin-loader",
    "flutter_tools/gradle",
    "flutter.gradle",
    "io.flutter",
)

REACT_NATIVE_GRADLE_MARKERS: tuple[str, ...] = (
    "com.facebook.react",
    "@react-native/gradle-plugin",
    "react.gradle",
    "com.facebook.react.rootproject",
    "react-native-gradle-plugin",
)


@dataclass(frozen=True)
class CapabilityEntry:
    """Single component row in a framework capability matrix."""

    component: str
    category: Literal[
        "android_host",
        "framework_managed",
        "third_party_plugins",
        "generated_resources",
        "precompiled_runtime",
        "application_assets",
    ]
    status: Literal["PROTECTED_BY_HOST_PIPELINE", "PRESERVED", "OUT_OF_SCOPE"]
    notes: str


@dataclass(frozen=True)
class FrameworkCapabilityMatrix:
    """Explicit boundary between Android host protection and framework logic."""

    framework: FrameworkType
    android_host_supported: bool
    framework_logic_protected: bool
    entries: list[CapabilityEntry] = field(default_factory=list)
    boundary_statement: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize capability matrix to a JSON-compatible dictionary."""
        return {
            "framework": self.framework,
            "android_host_supported": self.android_host_supported,
            "framework_logic_protected": self.framework_logic_protected,
            "boundary_statement": self.boundary_statement,
            "entries": [asdict(entry) for entry in self.entries],
        }


@dataclass(frozen=True)
class FrameworkDiscoveryResult:
    """Structured result of framework and Android host project discovery."""

    project_dir: Path
    framework: FrameworkType
    is_supported: bool
    android_dir: Path | None
    app_name: str | None = None
    framework_version: str | None = None
    application_id: str | None = None
    agp_version: str | None = None
    kotlin_version: str | None = None
    gradle_version: str | None = None
    lockfile_path: Path | None = None
    flavors: list[str] = field(default_factory=list)
    plugins_or_modules: list[str] = field(default_factory=list)
    hermes_enabled: bool | None = None
    new_arch_enabled: bool | None = None
    capability_matrix: FrameworkCapabilityMatrix | None = None
    diagnostics: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Serialize discovery result for reports and JSON output."""
        return {
            "project_dir": str(self.project_dir),
            "framework": self.framework,
            "is_supported": self.is_supported,
            "android_dir": str(self.android_dir) if self.android_dir else None,
            "app_name": self.app_name,
            "framework_version": self.framework_version,
            "application_id": self.application_id,
            "agp_version": self.agp_version,
            "kotlin_version": self.kotlin_version,
            "gradle_version": self.gradle_version,
            "lockfile_path": str(self.lockfile_path) if self.lockfile_path else None,
            "flavors": list(self.flavors),
            "plugins_or_modules": list(self.plugins_or_modules),
            "hermes_enabled": self.hermes_enabled,
            "new_arch_enabled": self.new_arch_enabled,
            "capability_matrix": (
                self.capability_matrix.to_dict() if self.capability_matrix else None
            ),
            "diagnostics": list(self.diagnostics),
            "warnings": list(self.warnings),
            "errors": list(self.errors),
        }


def _read_text_safe(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return ""


def _collect_android_gradle_texts(android_dir: Path) -> dict[str, str]:
    candidates = [
        android_dir / "settings.gradle",
        android_dir / "settings.gradle.kts",
        android_dir / "build.gradle",
        android_dir / "build.gradle.kts",
        android_dir / "app" / "build.gradle",
        android_dir / "app" / "build.gradle.kts",
        android_dir / "gradle.properties",
    ]
    return {
        str(p.relative_to(android_dir)).replace("\\", "/"): _read_text_safe(p)
        for p in candidates
        if p.is_file()
    }


def _extract_gradle_wrapper_version(android_dir: Path) -> str | None:
    props = android_dir / "gradle" / "wrapper" / "gradle-wrapper.properties"
    if not props.is_file():
        return None
    text = _read_text_safe(props)
    m = re.search(r"gradle-([0-9]+(?:\.[0-9]+)+)-(?:bin|all)\.zip", text)
    return m.group(1) if m else None


def _extract_agp_and_kotlin_versions(
    gradle_texts: dict[str, str],
) -> tuple[str | None, str | None]:
    combined = "\n".join(gradle_texts.values())
    agp: str | None = None
    kotlin: str | None = None

    m_agp = re.search(
        r"""com\.android\.(?:application|library)['"\)\s]+version\s+['"]([0-9][^'"]+)['"]""",
        combined,
    )
    if not m_agp:
        m_agp = re.search(
            r"""com\.android\.tools\.build:gradle:([0-9][^'"\s]+)""",
            combined,
        )
    if m_agp:
        agp = m_agp.group(1)
    elif (
        "com.facebook.react:react-native-gradle-plugin" in combined
        or "com.facebook.react.rootproject" in combined
    ):
        agp = "managed-by-react-native-gradle-plugin"

    m_kt = re.search(
        r"""org\.jetbrains\.kotlin\.android['"\)\s]+version\s+['"]([0-9][^'"]+)['"]""",
        combined,
    )
    if not m_kt:
        m_kt = re.search(
            r"""org\.jetbrains\.kotlin:kotlin-gradle-plugin:([0-9][^'"\s]+)""",
            combined,
        )
    if not m_kt:
        m_kt = re.search(
            r"""\bkotlinVersion\s*=\s*['"]([0-9][^'"]+)['"]""",
            combined,
        )
    if m_kt:
        kotlin = m_kt.group(1)

    return agp, kotlin


def _extract_application_id_and_flavors(
    gradle_texts: dict[str, str],
) -> tuple[str | None, list[str]]:
    app_build = (
        gradle_texts.get("app/build.gradle.kts")
        or gradle_texts.get("app/build.gradle")
        or ""
    )
    app_id: str | None = None
    m_id = re.search(r"""applicationId\s*(?:=|\s)\s*["']([^"']+)["']""", app_build)
    if m_id:
        app_id = m_id.group(1)

    flavors: list[str] = []
    pf_match = re.search(r"productFlavors\s*\{(.*?)\n\s*\}", app_build, re.DOTALL)
    if pf_match:
        block = pf_match.group(1)
        for m in re.finditer(
            r"""(?:create\(["']([A-Za-z0-9_]+)["']\)|^\s*([A-Za-z0-9_]+)\s*\{)""",
            block,
            re.MULTILINE,
        ):
            name = m.group(1) or m.group(2)
            if name and name not in flavors:
                flavors.append(name)
    return app_id, flavors


def build_framework_capability_matrix(
    framework: FrameworkType,
) -> FrameworkCapabilityMatrix:
    """Build an explicit capability matrix for the given framework type."""
    if framework == "flutter":
        return FrameworkCapabilityMatrix(
            framework="flutter",
            android_host_supported=True,
            framework_logic_protected=False,
            boundary_statement=(
                "AppShield protects and verifies the Android host wrapper (R8, signing, "
                "alignment, native ELF/JNI checks). Dart AOT application logic (libapp.so) "
                "and Flutter engine binaries (libflutter.so) are NOT transformed or obfuscated "
                "by Java/Kotlin R8/Vault pipelines."
            ),
            entries=[
                CapabilityEntry(
                    component="Android host Activity/Application & Java/Kotlin bridge",
                    category="android_host",
                    status="PROTECTED_BY_HOST_PIPELINE",
                    notes="Processed by Android R8, signing, alignment, and verification checks.",
                ),
                CapabilityEntry(
                    component="Dart AOT snapshot & business logic (libapp.so)",
                    category="framework_managed",
                    status="OUT_OF_SCOPE",
                    notes="Dart AOT code is outside Java/Kotlin R8 and String Vault scope.",
                ),
                CapabilityEntry(
                    component="Flutter engine runtime (libflutter.so)",
                    category="precompiled_runtime",
                    status="PRESERVED",
                    notes="Precompiled framework runtime preserved without modification.",
                ),
                CapabilityEntry(
                    component="Third-party Flutter Android plugins",
                    category="third_party_plugins",
                    status="PRESERVED",
                    notes="Plugin registration and third-party plugin code are preserved.",
                ),
                CapabilityEntry(
                    component="Generated Flutter resources & flutter_assets/",
                    category="application_assets",
                    status="PRESERVED",
                    notes="Bundled Flutter assets and generated resources remain intact.",
                ),
            ],
        )

    if framework == "react_native":
        return FrameworkCapabilityMatrix(
            framework="react_native",
            android_host_supported=True,
            framework_logic_protected=False,
            boundary_statement=(
                "AppShield protects and verifies the Android host wrapper (R8, signing, "
                "alignment, native ELF/JNI checks). JavaScript and Hermes bytecode bundles "
                "(index.android.bundle) are NOT protected by Java/Kotlin R8/Vault pipelines."
            ),
            entries=[
                CapabilityEntry(
                    component="Android host Activity/Application & Java/Kotlin bridge",
                    category="android_host",
                    status="PROTECTED_BY_HOST_PIPELINE",
                    notes="Processed by Android R8, signing, alignment, and verification checks.",
                ),
                CapabilityEntry(
                    component="JavaScript / Hermes bundle (index.android.bundle)",
                    category="framework_managed",
                    status="OUT_OF_SCOPE",
                    notes="JS/Hermes application logic is outside Java/Kotlin protection scope.",
                ),
                CapabilityEntry(
                    component="React Native / Hermes runtime (libreactnative*.so, libhermes.so)",
                    category="precompiled_runtime",
                    status="PRESERVED",
                    notes="Precompiled framework runtime libraries preserved without modification.",
                ),
                CapabilityEntry(
                    component="Autolinked native modules",
                    category="third_party_plugins",
                    status="PRESERVED",
                    notes="Autolinking registration and native module bindings are preserved.",
                ),
                CapabilityEntry(
                    component="Generated React Native resources & assets",
                    category="application_assets",
                    status="PRESERVED",
                    notes="Framework-generated resources and assets remain intact.",
                ),
            ],
        )

    if framework == "native_android":
        return FrameworkCapabilityMatrix(
            framework="native_android",
            android_host_supported=True,
            framework_logic_protected=True,
            boundary_statement=(
                "Native Android project: Java/Kotlin application modules are within "
                "AppShield R8/Vault/signing/verification scope within configured module boundaries."
            ),
            entries=[
                CapabilityEntry(
                    component="Android application Java/Kotlin modules",
                    category="android_host",
                    status="PROTECTED_BY_HOST_PIPELINE",
                    notes="Subject to R8, String/Asset Vault, signing, and verification checks.",
                ),
            ],
        )

    return FrameworkCapabilityMatrix(
        framework="unknown",
        android_host_supported=False,
        framework_logic_protected=False,
        boundary_statement="Unsupported or unrecognized project layout.",
        entries=[],
    )


def _discover_flutter_project(project_dir: Path) -> FrameworkDiscoveryResult | None:
    pubspec_path = project_dir / "pubspec.yaml"
    if not pubspec_path.is_file():
        return None

    diagnostics: list[str] = []
    warnings: list[str] = []
    errors: list[str] = []

    pubspec_data: Any = None
    if HAVE_YAML:
        try:
            pubspec_data = yaml.safe_load(_read_text_safe(pubspec_path))
        except yaml.YAMLError as exc:
            errors.append(f"Invalid pubspec.yaml YAML syntax: {exc}")
            pubspec_data = None

    if not isinstance(pubspec_data, dict):
        # Not a valid Flutter pubspec mapping; do not classify by filename alone.
        if errors:
            return FrameworkDiscoveryResult(
                project_dir=project_dir,
                framework="unknown",
                is_supported=False,
                android_dir=None,
                errors=errors,
            )
        return None

    deps = pubspec_data.get("dependencies") or {}
    has_flutter_dep = isinstance(deps, dict) and "flutter" in deps
    has_flutter_section = isinstance(pubspec_data.get("flutter"), dict)
    if not has_flutter_dep and not has_flutter_section:
        # Pure Dart package (not a Flutter app)
        return None

    app_name = pubspec_data.get("name")
    if not isinstance(app_name, str) or not app_name.strip():
        errors.append("pubspec.yaml is missing a valid 'name' field.")
        app_name = None

    env = pubspec_data.get("environment") or {}
    sdk_constraint = (
        str(env.get("sdk")) if isinstance(env, dict) and env.get("sdk") else None
    )

    plugins = (
        sorted(k for k in deps if k != "flutter") if isinstance(deps, dict) else []
    )
    lockfile = project_dir / "pubspec.lock"
    if not lockfile.is_file():
        warnings.append(
            "pubspec.lock not found; run 'flutter pub get' to lock Dart/Flutter dependencies."
        )

    android_dir = project_dir / "android"
    if not android_dir.is_dir():
        errors.append(
            "Flutter project does not contain an 'android/' directory. "
            "Run 'flutter create --platforms=android .' or target an Android-enabled Flutter app."
        )
        return FrameworkDiscoveryResult(
            project_dir=project_dir,
            framework="flutter",
            is_supported=False,
            android_dir=None,
            app_name=app_name,
            framework_version=sdk_constraint,
            lockfile_path=lockfile if lockfile.is_file() else None,
            plugins_or_modules=plugins,
            capability_matrix=build_framework_capability_matrix("flutter"),
            diagnostics=diagnostics,
            warnings=warnings,
            errors=errors,
        )

    gradle_texts = _collect_android_gradle_texts(android_dir)
    combined_gradle = "\n".join(gradle_texts.values())
    has_flutter_gradle = any(
        marker in combined_gradle for marker in FLUTTER_GRADLE_MARKERS
    )
    if not has_flutter_gradle:
        errors.append(
            "android/ exists alongside pubspec.yaml, but Flutter Gradle integration "
            "(dev.flutter.flutter-gradle-plugin or flutter.gradle) was not detected."
        )

    agp_ver, kt_ver = _extract_agp_and_kotlin_versions(gradle_texts)
    gradle_ver = _extract_gradle_wrapper_version(android_dir)
    app_id, flavors = _extract_application_id_and_flavors(gradle_texts)

    local_props = android_dir / "local.properties"
    if not local_props.is_file():
        diagnostics.append(
            "android/local.properties not present; Flutter SDK path must be available via "
            "FLUTTER_ROOT or generated by 'flutter pub get' / 'flutter build' during staging."
        )

    if not (project_dir / ".dart_tool" / "package_config.json").is_file():
        diagnostics.append(
            ".dart_tool/package_config.json not present; offline Gradle build may require "
            "'flutter pub get --offline' if Flutter plugin paths are unresolved."
        )

    return FrameworkDiscoveryResult(
        project_dir=project_dir,
        framework="flutter",
        is_supported=len(errors) == 0,
        android_dir=android_dir,
        app_name=app_name,
        framework_version=sdk_constraint,
        application_id=app_id,
        agp_version=agp_ver,
        kotlin_version=kt_ver,
        gradle_version=gradle_ver,
        lockfile_path=lockfile if lockfile.is_file() else None,
        flavors=flavors,
        plugins_or_modules=plugins,
        capability_matrix=build_framework_capability_matrix("flutter"),
        diagnostics=diagnostics,
        warnings=warnings,
        errors=errors,
    )


def _discover_react_native_project(
    project_dir: Path,
) -> FrameworkDiscoveryResult | None:
    pkg_json_path = project_dir / "package.json"
    if not pkg_json_path.is_file():
        return None

    diagnostics: list[str] = []
    warnings: list[str] = []
    errors: list[str] = []

    try:
        pkg_data = json.loads(_read_text_safe(pkg_json_path))
    except json.JSONDecodeError as exc:
        return FrameworkDiscoveryResult(
            project_dir=project_dir,
            framework="unknown",
            is_supported=False,
            android_dir=None,
            errors=[f"Invalid package.json syntax: {exc}"],
        )

    if not isinstance(pkg_data, dict):
        return None

    deps = pkg_data.get("dependencies") or {}
    dev_deps = pkg_data.get("devDependencies") or {}
    all_deps: dict[str, Any] = {}
    if isinstance(deps, dict):
        all_deps.update(deps)
    if isinstance(dev_deps, dict):
        all_deps.update(dev_deps)

    if "react-native" not in all_deps:
        return None

    app_name = pkg_data.get("name")
    if not isinstance(app_name, str) or not app_name.strip():
        errors.append("package.json is missing a valid 'name' field.")
        app_name = None

    rn_version = str(all_deps.get("react-native"))
    modules = sorted(
        k
        for k in (deps.keys() if isinstance(deps, dict) else [])
        if k not in ("react", "react-native")
    )

    lockfile: Path | None = None
    for candidate in (
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "bun.lockb",
    ):
        p = project_dir / candidate
        if p.is_file():
            lockfile = p
            break
    if lockfile is None:
        warnings.append(
            "No package-manager lockfile (package-lock.json, yarn.lock, pnpm-lock.yaml) found."
        )

    if not (project_dir / "node_modules").is_dir():
        diagnostics.append(
            "node_modules/ directory is absent; install npm/yarn/pnpm dependencies before running offline Gradle builds."
        )

    android_dir = project_dir / "android"
    if not android_dir.is_dir():
        errors.append("React Native project does not contain an 'android/' directory.")
        return FrameworkDiscoveryResult(
            project_dir=project_dir,
            framework="react_native",
            is_supported=False,
            android_dir=None,
            app_name=app_name,
            framework_version=rn_version,
            lockfile_path=lockfile,
            plugins_or_modules=modules,
            capability_matrix=build_framework_capability_matrix("react_native"),
            diagnostics=diagnostics,
            warnings=warnings,
            errors=errors,
        )

    gradle_texts = _collect_android_gradle_texts(android_dir)
    combined_gradle = "\n".join(gradle_texts.values())
    has_rn_gradle = any(
        marker in combined_gradle for marker in REACT_NATIVE_GRADLE_MARKERS
    )
    if not has_rn_gradle:
        errors.append(
            "android/ exists alongside package.json, but React Native Gradle integration "
            "(com.facebook.react or @react-native/gradle-plugin) was not detected."
        )

    agp_ver, kt_ver = _extract_agp_and_kotlin_versions(gradle_texts)
    gradle_ver = _extract_gradle_wrapper_version(android_dir)
    app_id, flavors = _extract_application_id_and_flavors(gradle_texts)

    gradle_props = gradle_texts.get("gradle.properties", "")
    hermes_enabled: bool | None = None
    m_hermes = re.search(
        r"^\s*hermesEnabled\s*=\s*(true|false)", gradle_props, re.MULTILINE
    )
    if m_hermes:
        hermes_enabled = m_hermes.group(1).lower() == "true"

    new_arch_enabled: bool | None = None
    m_arch = re.search(
        r"^\s*newArchEnabled\s*=\s*(true|false)", gradle_props, re.MULTILINE
    )
    if m_arch:
        new_arch_enabled = m_arch.group(1).lower() == "true"

    return FrameworkDiscoveryResult(
        project_dir=project_dir,
        framework="react_native",
        is_supported=len(errors) == 0,
        android_dir=android_dir,
        app_name=app_name,
        framework_version=rn_version,
        application_id=app_id,
        agp_version=agp_ver,
        kotlin_version=kt_ver,
        gradle_version=gradle_ver,
        lockfile_path=lockfile,
        flavors=flavors,
        plugins_or_modules=modules,
        hermes_enabled=hermes_enabled,
        new_arch_enabled=new_arch_enabled,
        capability_matrix=build_framework_capability_matrix("react_native"),
        diagnostics=diagnostics,
        warnings=warnings,
        errors=errors,
    )


def discover_framework_project(project_dir: Path) -> FrameworkDiscoveryResult:
    """
    Detect whether `project_dir` is a Flutter, React Native, or native Android project.

    Never modifies `project_dir`. Distinguishes Android host compatibility from
    framework-managed Dart/JavaScript application logic.
    """
    resolved = Path(project_dir).resolve()
    if not resolved.is_dir():
        return FrameworkDiscoveryResult(
            project_dir=resolved,
            framework="unknown",
            is_supported=False,
            android_dir=None,
            capability_matrix=build_framework_capability_matrix("unknown"),
            errors=[f"Project directory does not exist: '{resolved}'."],
        )

    flutter_res = _discover_flutter_project(resolved)
    if flutter_res is not None:
        return flutter_res

    rn_res = _discover_react_native_project(resolved)
    if rn_res is not None:
        return rn_res

    # Native Android Gradle project check
    has_gradle_root = any(
        (resolved / name).is_file()
        for name in (
            "settings.gradle",
            "settings.gradle.kts",
            "build.gradle",
            "build.gradle.kts",
        )
    )
    if has_gradle_root:
        gradle_texts = _collect_android_gradle_texts(resolved)
        agp_ver, kt_ver = _extract_agp_and_kotlin_versions(gradle_texts)
        gradle_ver = _extract_gradle_wrapper_version(resolved)
        app_id, flavors = _extract_application_id_and_flavors(gradle_texts)
        return FrameworkDiscoveryResult(
            project_dir=resolved,
            framework="native_android",
            is_supported=True,
            android_dir=resolved,
            app_name=resolved.name,
            application_id=app_id,
            agp_version=agp_ver,
            kotlin_version=kt_ver,
            gradle_version=gradle_ver,
            flavors=flavors,
            capability_matrix=build_framework_capability_matrix("native_android"),
        )

    return FrameworkDiscoveryResult(
        project_dir=resolved,
        framework="unknown",
        is_supported=False,
        android_dir=None,
        capability_matrix=build_framework_capability_matrix("unknown"),
        errors=[
            f"Could not detect a Flutter, React Native, or native Android Gradle project in '{resolved}'."
        ],
    )
