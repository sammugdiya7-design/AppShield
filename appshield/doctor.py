"""
AppShield Doctor: Environment and prerequisite tool detection.
Inspects local tools (Java, Gradle, Android SDK, build-tools, wrapper) without modifying the system.
Clearly distinguishes missing dependencies, detected versions, selected target versions,
and live build validation status.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess  # nosec B404
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from appshield.gradle import (
    check_gradle_cache_dependencies,
    get_wrapper_distribution_version,
    parse_gradle_version,
)


@dataclass(frozen=True)
class ToolReport:
    """Toolchain or prerequisite inspection result."""

    name: str
    is_available: bool
    version: str | None
    required: bool
    remediation_hint: str
    path: str | None = None
    target_version: str | None = None
    validated_live: bool = False


def check_command_version(cmd: list[str]) -> str | None:
    """Safely run a command to query its version, returning the first non-empty line."""
    try:
        proc = subprocess.run(  # nosec B603
            cmd,
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        combined = (proc.stdout + "\n" + proc.stderr).strip()
        lines = [line.strip() for line in combined.splitlines() if line.strip()]
        return lines[0] if lines else "Installed"
    except (subprocess.SubprocessError, OSError, UnicodeDecodeError):
        return None


def parse_java_version(version_output: str) -> tuple[int | None, str]:
    """
    Parse the Java major version and full version string from 'java -version' output.
    Examples:
      - 'java version "1.8.0_401"' -> (8, "1.8.0_401")
      - 'openjdk version "17.0.9" 2023-10-17' -> (17, "17.0.9")
      - 'java version "21.0.1"' -> (21, "21.0.1")
    """
    # Check for legacy 1.x versioning (e.g. 1.8 -> Java 8)
    m_legacy = re.search(r'version\s+"1\.(\d+)[^"]*"', version_output)
    if m_legacy:
        major = int(m_legacy.group(1))
        m_full = re.search(r'version\s+"([^"]+)"', version_output)
        full_ver = m_full.group(1) if m_full else f"1.{major}"
        return major, full_ver

    # Modern versioning (e.g. "17.0.9", "21")
    m_modern = re.search(r'version\s+"(\d+)(?:\.([^"]+))?"', version_output)
    if m_modern:
        major = int(m_modern.group(1))
        m_full = re.search(r'version\s+"([^"]+)"', version_output)
        full_ver = m_full.group(1) if m_full else str(major)
        return major, full_ver

    return None, version_output.strip()


def run_doctor_checks(
    project_dir: Path | None = None,
    config: Any = None,
) -> list[ToolReport]:
    """
    Inspect host system, Android SDK, and project environment for build prerequisites.
    When `config` is supplied, adds configuration-aware checks (e.g., Build-Tools 35.0.0+
    for 16 KB page-size alignment, bundletool/jarsigner for AAB, NDK/CMake for native).
    """
    reports: list[ToolReport] = []

    # 1. Java runtime (java)
    java_path = shutil.which("java")
    if java_path:
        raw_ver = check_command_version(["java", "-version"]) or ""
        major, ver_str = parse_java_version(raw_ver)
        if major is not None and major < 17:
            reports.append(
                ToolReport(
                    name="Java Runtime (java)",
                    is_available=False,
                    version=f"Detected Java {major} ({ver_str}) - Incompatible",
                    target_version="OpenJDK 17 (17.0.x)",
                    required=True,
                    remediation_hint=f"Detected Java {major}. Android Gradle Plugin 8.2 requires OpenJDK 17 or higher. "
                    "Install OpenJDK 17 and configure PATH.",
                    path=java_path,
                    validated_live=False,
                )
            )
        else:
            reports.append(
                ToolReport(
                    name="Java Runtime (java)",
                    is_available=True,
                    version=f"Java {major} ({ver_str})"
                    if major
                    else (ver_str or "Installed"),
                    target_version="OpenJDK 17 (17.0.x)",
                    required=True,
                    remediation_hint="",
                    path=java_path,
                    validated_live=False,
                )
            )
    else:
        reports.append(
            ToolReport(
                name="Java Runtime (java)",
                is_available=False,
                version=None,
                target_version="OpenJDK 17 (17.0.x)",
                required=True,
                remediation_hint="Install OpenJDK 17 or higher and ensure 'java' is on PATH. (e.g. from adoptium.net)",
                validated_live=False,
            )
        )

    # 2. Java compiler (javac)
    javac_path = shutil.which("javac")
    if javac_path:
        raw_ver = check_command_version(["javac", "-version"]) or ""
        reports.append(
            ToolReport(
                name="Java Compiler (javac)",
                is_available=True,
                version=raw_ver or "Installed",
                target_version="JDK 17 javac",
                required=False,
                remediation_hint="",
                path=javac_path,
                validated_live=False,
            )
        )
    else:
        reports.append(
            ToolReport(
                name="Java Compiler (javac)",
                is_available=False,
                version=None,
                target_version="JDK 17 javac",
                required=False,
                remediation_hint="Ensure full OpenJDK 17 (not just JRE) is installed and 'JAVA_HOME/bin' is on PATH.",
                validated_live=False,
            )
        )

    # 3. JAVA_HOME environment variable (with Android Studio JBR hint)
    java_home = os.environ.get("JAVA_HOME")
    if java_home and Path(java_home).is_dir():
        java_exe = Path(java_home) / "bin" / ("java.exe" if os.name == "nt" else "java")
        if java_exe.is_file():
            reports.append(
                ToolReport(
                    name="JAVA_HOME Variable",
                    is_available=True,
                    version=java_home,
                    target_version="Points to OpenJDK 17 directory",
                    required=True,
                    remediation_hint="",
                    path=java_home,
                    validated_live=False,
                )
            )
        else:
            reports.append(
                ToolReport(
                    name="JAVA_HOME Variable",
                    is_available=False,
                    version=f"{java_home} (missing bin/java)",
                    target_version="Points to OpenJDK 17 directory",
                    required=True,
                    remediation_hint=f"JAVA_HOME is set to '{java_home}' but does not contain a valid 'bin/java' executable.",
                    path=java_home,
                    validated_live=False,
                )
            )
    else:
        jbr_candidates = (
            [
                Path(os.environ["ProgramFiles"]) / "Android" / "Android Studio" / "jbr"
                for _ in [0]
                if os.environ.get("ProgramFiles")
            ]
            if os.name == "nt"
            else [Path("/Applications/Android Studio.app/Contents/jbr/Contents/Home")]
        )
        found_jbr = next(
            (p for p in jbr_candidates if (p / "bin").is_dir()),
            None,
        )
        jbr_hint = (
            f" Found Android Studio JBR at '{found_jbr}'."
            if found_jbr is not None
            else ""
        )
        reports.append(
            ToolReport(
                name="JAVA_HOME Variable",
                is_available=False,
                version=None,
                target_version="Points to OpenJDK 17 directory",
                required=True,
                remediation_hint=(
                    "Set JAVA_HOME environment variable pointing to your OpenJDK 17 installation directory."
                    + jbr_hint
                ),
                validated_live=False,
            )
        )

    # 4. Android SDK (ANDROID_HOME -> ANDROID_SDK_ROOT -> local.properties -> OS default)
    env_home = os.environ.get("ANDROID_HOME")
    env_root = os.environ.get("ANDROID_SDK_ROOT")
    android_home = env_home or env_root
    sdk_source = (
        "ANDROID_HOME" if env_home else ("ANDROID_SDK_ROOT" if env_root else "")
    )
    conflict_hint = ""
    if (
        env_home
        and env_root
        and Path(env_home).is_dir()
        and Path(env_root).is_dir()
        and Path(env_home).resolve() != Path(env_root).resolve()
    ):
        conflict_hint = (
            f"Note: ANDROID_HOME ('{env_home}') and ANDROID_SDK_ROOT ('{env_root}') "
            "point to different directories; using ANDROID_HOME."
        )

    android_sdk_dir: Path | None = None
    if android_home and Path(android_home).is_dir():
        android_sdk_dir = Path(android_home)
        reports.append(
            ToolReport(
                name="Android SDK (ANDROID_HOME)",
                is_available=True,
                version=(
                    android_home
                    if sdk_source == "ANDROID_HOME"
                    else f"{android_home} (via {sdk_source})"
                ),
                target_version="Android SDK Directory",
                required=True,
                remediation_hint=conflict_hint,
                path=android_home,
                validated_live=False,
            )
        )
    else:
        fallback_sdk: Path | None = None
        fallback_source = ""
        if project_dir is not None:
            local_props = project_dir / "local.properties"
            if local_props.is_file():
                try:
                    for raw_line in local_props.read_text(
                        encoding="utf-8"
                    ).splitlines():
                        line = raw_line.strip()
                        if line.startswith("sdk.dir="):
                            raw_sdk = (
                                line.split("=", 1)[1]
                                .strip()
                                .replace("\\\\", "\\")
                                .replace("\\:", ":")
                            )
                            cand_lp = Path(raw_sdk)
                            if cand_lp.is_dir():
                                fallback_sdk = cand_lp
                                fallback_source = "local.properties"
                            break
                except OSError:
                    pass
        if fallback_sdk is None and os.name == "nt" and os.environ.get("LOCALAPPDATA"):
            win_cand = Path(os.environ["LOCALAPPDATA"]) / "Android" / "Sdk"
            if win_cand.is_dir():
                fallback_sdk = win_cand
                fallback_source = "LOCALAPPDATA"
        elif fallback_sdk is None and os.name != "nt" and os.environ.get("HOME"):
            for unix_cand in (
                Path(os.environ["HOME"]) / "Android" / "Sdk",
                Path(os.environ["HOME"]) / "Library" / "Android" / "sdk",
            ):
                if unix_cand.is_dir():
                    fallback_sdk = unix_cand
                    fallback_source = "HOME"
                    break

        if fallback_sdk is not None:
            android_sdk_dir = fallback_sdk
            reports.append(
                ToolReport(
                    name="Android SDK (ANDROID_HOME)",
                    is_available=True,
                    version=f"{fallback_sdk} (discovered via {fallback_source}; ANDROID_HOME unset)",
                    target_version="Android SDK Directory",
                    required=True,
                    remediation_hint=(
                        f"Discovered SDK at '{fallback_sdk}' via {fallback_source}; "
                        f"export ANDROID_HOME='{fallback_sdk}' for consistent Gradle CLI runs."
                    ),
                    path=str(fallback_sdk),
                    validated_live=False,
                )
            )
        else:
            reports.append(
                ToolReport(
                    name="Android SDK (ANDROID_HOME)",
                    is_available=False,
                    version=None,
                    target_version="Android SDK Directory",
                    required=True,
                    remediation_hint="Set ANDROID_HOME environment variable pointing to your Android SDK installation directory.",
                    validated_live=False,
                )
            )

    # 5. Android SDK Platform (34+)
    platform_installed = False
    platform_version_label: str | None = None
    platform_path: Path | None = None
    if android_sdk_dir is not None and (android_sdk_dir / "platforms").is_dir():
        plat_dirs = sorted(
            [
                d
                for d in (android_sdk_dir / "platforms").iterdir()
                if d.is_dir() and d.name.startswith("android-")
            ],
            key=lambda d: d.name,
            reverse=True,
        )
        supported_plats: list[Path] = []
        for pd in plat_dirs:
            raw_api = pd.name.removeprefix("android-").split(".")[0]
            if raw_api.isdigit() and int(raw_api) >= 34:
                supported_plats.append(pd)
        if supported_plats:
            platform_installed = True
            platform_path = supported_plats[0]
            platform_version_label = (
                f"Installed ({', '.join(p.name for p in supported_plats)})"
            )

    reports.append(
        ToolReport(
            name="Android SDK Platform 34",
            is_available=platform_installed,
            version=platform_version_label,
            target_version="platforms;android-34+ (API Level 34+)",
            required=True,
            remediation_hint="Install Android SDK Platform 34+ via SDK Manager: sdkmanager 'platforms;android-34'"
            if not platform_installed
            else "",
            path=str(platform_path) if platform_path else None,
            validated_live=False,
        )
    )

    # 6. Android SDK Build-Tools (34.0.0+)
    bt_installed = False
    bt_version_label: str | None = None
    bt_34_path: Path | None = None
    if android_sdk_dir is not None and (android_sdk_dir / "build-tools").is_dir():
        bt_dirs = sorted(
            [d for d in (android_sdk_dir / "build-tools").iterdir() if d.is_dir()],
            key=lambda d: d.name,
            reverse=True,
        )
        supported_bts: list[Path] = []
        for btd in bt_dirs:
            parts = [int(x) for x in btd.name.split(".") if x.isdigit()]
            if parts and parts[0] >= 34:
                supported_bts.append(btd)
        if supported_bts:
            bt_installed = True
            bt_34_path = supported_bts[0]
            bt_version_label = f"Installed ({', '.join(p.name for p in supported_bts)})"

    reports.append(
        ToolReport(
            name="Android SDK Build-Tools 34.0.0",
            is_available=bt_installed,
            version=bt_version_label,
            target_version="build-tools;34.0.0+",
            required=True,
            remediation_hint="Install Android SDK Build-Tools 34.0.0+ via SDK Manager: sdkmanager 'build-tools;34.0.0'"
            if not bt_installed
            else "",
            path=str(bt_34_path) if bt_34_path else None,
            validated_live=False,
        )
    )

    # 7. Gradle Build Tool / Complete Wrapper / System Gradle
    # A project wrapper is ONLY valid if BOTH the script AND gradle-wrapper.jar exist.
    has_wrapper_script = False
    has_wrapper_jar = False
    gradlew_script_path: Path | None = None
    wrapper_props_path: Path | None = None

    if project_dir:
        cand_sh = project_dir / "gradlew"
        cand_bat = project_dir / "gradlew.bat"
        if cand_bat.is_file() if os.name == "nt" else cand_sh.is_file():
            gradlew_script_path = cand_bat if os.name == "nt" else cand_sh
            has_wrapper_script = True
        elif cand_sh.is_file():
            gradlew_script_path = cand_sh
            has_wrapper_script = True
        elif cand_bat.is_file():
            gradlew_script_path = cand_bat
            has_wrapper_script = True

        jar_cand = project_dir / "gradle" / "wrapper" / "gradle-wrapper.jar"
        has_wrapper_jar = jar_cand.is_file()
        props_cand = project_dir / "gradle" / "wrapper" / "gradle-wrapper.properties"
        if props_cand.is_file():
            wrapper_props_path = props_cand

    is_complete_wrapper = has_wrapper_script and has_wrapper_jar
    gradle_system = shutil.which("gradle")

    if is_complete_wrapper and gradlew_script_path is not None:
        # Check declared wrapper distribution version
        dec_parts, dec_str = (
            get_wrapper_distribution_version(wrapper_props_path)
            if wrapper_props_path
            else (None, None)
        )
        if dec_parts is not None and dec_parts < (8, 2):
            reports.append(
                ToolReport(
                    name="Gradle Build Tool",
                    is_available=False,
                    version=f"Gradle {dec_str} (wrapper)",
                    target_version="Gradle 8.2+",
                    required=True,
                    remediation_hint=f"Project Gradle Wrapper declares Gradle {dec_str}, which is below required Gradle 8.2+. Update gradle-wrapper.properties.",
                    path=str(gradlew_script_path),
                    validated_live=False,
                )
            )
        else:
            ver_label = (
                f"Gradle {dec_str} (wrapper)"
                if dec_str
                else "gradlew (complete wrapper)"
            )
            reports.append(
                ToolReport(
                    name="Gradle Build Tool",
                    is_available=True,
                    version=ver_label,
                    target_version="Gradle 8.2+",
                    required=True,
                    remediation_hint="",
                    path=str(gradlew_script_path),
                    validated_live=False,
                )
            )
    elif gradle_system:
        # System Gradle fallback
        ver_output = check_command_version(["gradle", "--version"])
        parsed_sys_ver = parse_gradle_version(ver_output or "") if ver_output else None
        sys_ver_str = (
            ".".join(str(x) for x in parsed_sys_ver) if parsed_sys_ver else None
        )

        if parsed_sys_ver is not None and parsed_sys_ver < (8, 2):
            reports.append(
                ToolReport(
                    name="Gradle Build Tool",
                    is_available=False,
                    version=f"Gradle {sys_ver_str} (system)",
                    target_version="Gradle 8.2+",
                    required=True,
                    remediation_hint=f"Detected system Gradle {sys_ver_str}. Android Gradle Plugin 8.2 requires Gradle 8.2 or higher.",
                    path=gradle_system,
                    validated_live=False,
                )
            )
        else:
            reports.append(
                ToolReport(
                    name="Gradle Build Tool",
                    is_available=True,
                    version=(
                        f"Gradle {sys_ver_str} (system)"
                        if sys_ver_str
                        else (ver_output or "System Gradle")
                    ),
                    target_version="Gradle 8.2+",
                    required=True,
                    remediation_hint="",
                    path=gradle_system,
                    validated_live=False,
                )
            )
    else:
        # Neither complete wrapper nor system gradle available
        if has_wrapper_script and not has_wrapper_jar:
            hint = (
                "Gradle Wrapper script exists, but 'gradle/wrapper/gradle-wrapper.jar' is missing "
                "and no system 'gradle' was found on PATH. Live execution requires a complete wrapper "
                "('gradlew' + 'gradle-wrapper.jar') or system Gradle 8.2+."
            )
            v_desc = "Incomplete wrapper (missing gradle-wrapper.jar)"
        else:
            hint = "Ensure project contains a complete 'gradlew' wrapper ('gradlew' + 'gradle-wrapper.jar') or install Gradle 8.2+ system-wide."
            v_desc = None

        reports.append(
            ToolReport(
                name="Gradle Build Tool",
                is_available=False,
                version=v_desc,
                target_version="Gradle 8.2+",
                required=True,
                remediation_hint=hint,
                path=str(gradlew_script_path) if gradlew_script_path else None,
                validated_live=False,
            )
        )

    # 8. zipalign
    zipalign_path: str | None = None
    if bt_34_path:
        cand_zip = bt_34_path / ("zipalign.exe" if os.name == "nt" else "zipalign")
        if cand_zip.is_file():
            zipalign_path = str(cand_zip)
    if zipalign_path is None:
        zipalign_path = shutil.which("zipalign")

    reports.append(
        ToolReport(
            name="zipalign",
            is_available=bool(zipalign_path),
            version=check_command_version(["zipalign", "-h"])
            if zipalign_path
            else None,
            target_version="Build-Tools 34.0.0 zipalign",
            required=True,
            remediation_hint="Required for aligning APK packages. Found in $ANDROID_HOME/build-tools/34.0.0/zipalign",
            path=zipalign_path,
            validated_live=False,
        )
    )

    # 9. apksigner
    apksigner_path: str | None = None
    if bt_34_path:
        cand_apk = bt_34_path / ("apksigner.bat" if os.name == "nt" else "apksigner")
        if cand_apk.is_file():
            apksigner_path = str(cand_apk)
    if apksigner_path is None:
        apksigner_path = shutil.which("apksigner")

    reports.append(
        ToolReport(
            name="apksigner",
            is_available=bool(apksigner_path),
            version=check_command_version(["apksigner", "--version"])
            if apksigner_path
            else None,
            target_version="Build-Tools 34.0.0 apksigner",
            required=True,
            remediation_hint="Required for signing and signature verification. Found in $ANDROID_HOME/build-tools/34.0.0/apksigner",
            path=apksigner_path,
            validated_live=False,
        )
    )

    # 10. Project-specific diagnostics (when project_dir is provided)
    if project_dir is not None:
        proj = project_dir.resolve()

        # 10a. Android Gradle Project Structure (maintains compatibility with Phase 3 tests)
        is_supported, reasons = is_android_gradle_project(proj)
        reports.append(
            ToolReport(
                name="Android Gradle Project Structure",
                is_available=is_supported,
                version="Supported Android Gradle Project" if is_supported else None,
                target_version="Standard Android Gradle layout",
                required=True,
                remediation_hint="; ".join(reasons) if not is_supported else "",
                path=str(proj),
                validated_live=False,
            )
        )

        # 10b. Gradle Wrapper Properties & Distribution URL
        wrapper_props_file = proj / "gradle" / "wrapper" / "gradle-wrapper.properties"
        dist_url: str | None = None
        has_sha256 = False
        if wrapper_props_file.is_file():
            content = wrapper_props_file.read_text(encoding="utf-8", errors="replace")
            m_url = re.search(r"distributionUrl\s*=\s*(.+)", content)
            if m_url:
                dist_url = m_url.group(1).strip()
            if "distributionSha256Sum" in content:
                has_sha256 = True

        reports.append(
            ToolReport(
                name="Gradle Distribution Configuration",
                is_available=dist_url is not None,
                version=f"Configured: {dist_url}"
                + (" (checksum pinned)" if has_sha256 else " (no checksum pin)")
                if dist_url
                else None,
                target_version="Gradle 8.2 (gradle-8.2-bin.zip)",
                required=True,
                remediation_hint="Missing or malformed 'gradle/wrapper/gradle-wrapper.properties' with distributionUrl."
                if dist_url is None
                else "",
                path=str(wrapper_props_file) if wrapper_props_file.is_file() else None,
                validated_live=False,
            )
        )

        # 10c. Gradle Wrapper JAR (gradle-wrapper.jar)
        wrapper_jar_file = proj / "gradle" / "wrapper" / "gradle-wrapper.jar"
        wrapper_jar_exists = wrapper_jar_file.is_file()
        reports.append(
            ToolReport(
                name="Gradle Wrapper JAR (gradle-wrapper.jar)",
                is_available=wrapper_jar_exists,
                version="Present in gradle/wrapper/"
                if wrapper_jar_exists
                else "Missing from gradle/wrapper/",
                target_version="gradle-wrapper.jar (Gradle 8.2 bootstrap)",
                required=False,
                remediation_hint="The Gradle Wrapper JAR is omitted from git tracking. "
                "Live execution will require adding a trusted wrapper JAR or having Gradle installed system-wide. "
                "Do not download silently.",
                path=str(wrapper_jar_file) if wrapper_jar_exists else None,
                validated_live=False,
            )
        )

        # 10d. Declared Android Gradle Plugin (AGP) Version
        agp_detected: str | None = None
        agp_build_path: Path | None = None
        agp_candidates = [
            proj / "settings.gradle",
            proj / "settings.gradle.kts",
            proj / "build.gradle",
            proj / "build.gradle.kts",
            proj / "app" / "build.gradle",
            proj / "app" / "build.gradle.kts",
        ]
        for child in sorted(proj.iterdir()):
            if (
                child.is_dir()
                and not child.name.startswith(".")
                and child.name != "app"
            ):
                agp_candidates.append(child / "build.gradle")
                agp_candidates.append(child / "build.gradle.kts")

        for b_cand in agp_candidates:
            if b_cand.is_file():
                txt = b_cand.read_text(encoding="utf-8", errors="replace")
                m_agp = re.search(
                    r"['\"]com\.android\.application['\"]\s+version\s+['\"]([^'\"]+)['\"]",
                    txt,
                )
                if m_agp:
                    agp_detected = m_agp.group(1)
                    agp_build_path = b_cand
                    break
                m_agp_alt = re.search(
                    r"id\s*\(?['\"]com\.android\.application['\"]\)?\s+version\s+['\"]([^'\"]+)['\"]",
                    txt,
                )
                if m_agp_alt:
                    agp_detected = m_agp_alt.group(1)
                    agp_build_path = b_cand
                    break
                m_cp = re.search(r"com\.android\.tools\.build:gradle:([0-9.]+)", txt)
                if m_cp:
                    agp_detected = m_cp.group(1)
                    agp_build_path = b_cand
                    break
                if (
                    "com.facebook.react:react-native-gradle-plugin" in txt
                    or "com.facebook.react.rootproject" in txt
                ):
                    agp_detected = "managed-by-react-native-gradle-plugin"
                    agp_build_path = b_cand
                    break

        reports.append(
            ToolReport(
                name="Android Gradle Plugin (AGP)",
                is_available=agp_detected is not None,
                version=f"AGP {agp_detected} (declared in build scripts)"
                if agp_detected
                else None,
                target_version="AGP 8.2.2",
                required=True,
                remediation_hint="Could not detect 'com.android.application' version in project build scripts."
                if agp_detected is None
                else "",
                path=str(agp_build_path) if agp_build_path else None,
                validated_live=False,
            )
        )

        # 10e. Android Release Minification & R8 Rules Configuration
        from appshield.adapters.android import AndroidPipelineAdapter
        from appshield.adapters.flutter import FlutterAndroidAdapter
        from appshield.adapters.react_native import ReactNativeAndroidAdapter
        from appshield.framework_discovery import discover_framework_project

        fw_root = proj.parent if proj.name == "android" else proj
        fw_disc = discover_framework_project(fw_root)
        if fw_disc.framework == "flutter":
            inspection = FlutterAndroidAdapter().validate_project(fw_root)
        elif fw_disc.framework == "react_native":
            inspection = ReactNativeAndroidAdapter().validate_project(fw_root)
        else:
            inspection = AndroidPipelineAdapter().validate_project(proj)

        r8_version_label: str | None = None
        if inspection.is_supported:
            if inspection.rules_file:
                r8_version_label = (
                    f"minifyEnabled=true; rules='{inspection.rules_file.name}'"
                )
            else:
                r8_version_label = "minifyEnabled=true (framework release defaults)"

        reports.append(
            ToolReport(
                name="Android Release R8 Configuration",
                is_available=inspection.is_supported,
                version=r8_version_label,
                target_version="minifyEnabled=true with ProGuard/R8 rules",
                required=True,
                remediation_hint="; ".join(inspection.errors)
                if not inspection.is_supported
                else "",
                path=str(inspection.build_file) if inspection.build_file else None,
                validated_live=False,
            )
        )

    # Configuration-aware prerequisite checks (System Q)
    if config is not None:
        nat_cfg = getattr(config, "native_protection", None)
        ver_cfg = getattr(config, "verification", None)
        ver_checks = set(getattr(ver_cfg, "checks", []) or [])
        needs_16k_bt = bool(
            (nat_cfg is not None and nat_cfg.enabled)
            or "native_16k" in ver_checks
            or "CHK-NAT-16K" in ver_checks
        )
        if needs_16k_bt:
            bt_35_installed = False
            bt_35_label: str | None = None
            bt_35_path: Path | None = None
            if (
                android_sdk_dir is not None
                and (android_sdk_dir / "build-tools").is_dir()
            ):
                bt_35_dirs = sorted(
                    [
                        d
                        for d in (android_sdk_dir / "build-tools").iterdir()
                        if d.is_dir()
                    ],
                    key=lambda d: d.name,
                    reverse=True,
                )
                supported_35 = [
                    btd
                    for btd in bt_35_dirs
                    if next(
                        (int(x) for x in btd.name.split(".") if x.isdigit()),
                        0,
                    )
                    >= 35
                ]
                if supported_35:
                    bt_35_installed = True
                    bt_35_path = supported_35[0]
                    bt_35_label = (
                        f"Installed ({', '.join(p.name for p in supported_35)})"
                    )
            reports.append(
                ToolReport(
                    name="Android SDK Build-Tools 35.0.0+ (16 KB zipalign)",
                    is_available=bt_35_installed,
                    version=bt_35_label,
                    target_version="build-tools;35.0.0+ (zipalign -P 16)",
                    required=False,
                    remediation_hint=(
                        "Install Build-Tools 35.0.0+ for 16 KB page-size APK zipalign (-P 16): "
                        "sdkmanager 'build-tools;35.0.0'"
                    )
                    if not bt_35_installed
                    else "",
                    path=str(bt_35_path) if bt_35_path else None,
                    validated_live=False,
                )
            )

        android_cfg = getattr(config, "android", None)
        if (
            android_cfg is not None
            and getattr(android_cfg, "artifact_format", "apk") == "aab"
        ):
            from appshield.bundletool import (
                BUNDLETOOL_PINNED_VERSION,
                bundletool_missing_remediation,
                find_bundletool,
            )
            from appshield.signing import find_jarsigner

            js_path = find_jarsigner()
            signing_req = bool(
                getattr(getattr(android_cfg, "signing", None), "enabled", False)
            )
            reports.append(
                ToolReport(
                    name="JDK jarsigner (AAB signing)",
                    is_available=js_path is not None,
                    version=str(js_path) if js_path else None,
                    target_version="OpenJDK 17+ jarsigner",
                    required=signing_req,
                    remediation_hint=(
                        "Ensure OpenJDK 17+ bin/jarsigner is on PATH or under JAVA_HOME."
                        if js_path is None
                        else ""
                    ),
                    path=str(js_path) if js_path else None,
                    validated_live=False,
                )
            )
            configured_bt = getattr(android_cfg, "bundletool_path", None)
            bt_info = find_bundletool(configured_bt)
            reports.append(
                ToolReport(
                    name="Android bundletool (AAB validation)",
                    is_available=bt_info is not None,
                    version=bt_info.version if bt_info else None,
                    target_version=f"bundletool {BUNDLETOOL_PINNED_VERSION}",
                    required=configured_bt is not None,
                    remediation_hint=bundletool_missing_remediation()
                    if bt_info is None
                    else "",
                    path=str(bt_info.path) if bt_info else None,
                    validated_live=False,
                )
            )

        if (
            nat_cfg is not None
            and nat_cfg.enabled
            and nat_cfg.mode in ("compile", "protect")
        ):
            from appshield.native_toolchain import discover_native_toolchain

            tc = discover_native_toolchain()
            tool_map = tc.tool_map()
            clang_info = tool_map.get("ndk_clang")
            cmake_info = tool_map.get("cmake")
            ndk_ready = bool(
                tc.active_ndk is not None
                and clang_info is not None
                and clang_info.status == "FOUND"
                and cmake_info is not None
                and cmake_info.status == "FOUND"
            )
            ndk_rev = (
                tc.active_ndk.source_properties_revision or tc.active_ndk.revision_dir
                if tc.active_ndk is not None
                else None
            )
            ndk_path = str(tc.active_ndk.path) if tc.active_ndk is not None else None
            reports.append(
                ToolReport(
                    name="Android NDK & CMake (Native compile)",
                    is_available=ndk_ready,
                    version=f"NDK {ndk_rev}" if ndk_rev else None,
                    target_version="Android NDK r26+ and CMake 3.22+",
                    required=True,
                    remediation_hint=(
                        "Install Android NDK and CMake via Android SDK Manager (e.g., ndk;30.0.16248370 and cmake;3.22.1)."
                        if not ndk_ready
                        else ""
                    ),
                    path=ndk_path,
                    validated_live=False,
                )
            )

    return reports


def get_android_keystore_doctor_report(config: Any = None) -> dict[str, Any]:
    """
    Report Android Keystore configuration and capability status for `appshield doctor`.
    Explicitly separates config support, local observed security level,
    runtime verification status, and independent hardware attestation.
    """
    from appshield.android_keystore import build_keystore_status_report
    from appshield.config import AndroidKeystoreConfig

    ks_cfg = getattr(config, "android_keystore", None)
    if not isinstance(ks_cfg, AndroidKeystoreConfig):
        ks_cfg = AndroidKeystoreConfig()
    return build_keystore_status_report(ks_cfg).to_dict()


def get_offline_dependency_cache_reports(
    gradle_user_home: Path | None = None,
) -> list[ToolReport]:
    """
    Inspect the local Gradle dependency cache (without issuing any network requests)
    to report whether AGP and R8 artifacts appear available for offline builds.
    Distinguishes missing offline cache entries from missing host toolchain binaries.
    """
    cache_info = check_gradle_cache_dependencies(gradle_user_home=gradle_user_home)
    resolved_home = gradle_user_home or (
        Path(os.environ["GRADLE_USER_HOME"])
        if "GRADLE_USER_HOME" in os.environ
        else Path.home() / ".gradle"
    )
    cache_path = str(resolved_home / "caches" / "modules-2" / "files-2.1")

    agp_cached = bool(cache_info.get("agp_cached", False))
    r8_cached = bool(cache_info.get("r8_cached", False))
    r8_status = str(
        cache_info.get("r8_status") or ("AVAILABLE" if r8_cached else "NOT_FOUND")
    )
    r8_source = cache_info.get("r8_source")

    if r8_status == "AVAILABLE":
        r8_ver = (
            f"AVAILABLE ({r8_source})" if r8_source else "AVAILABLE (offline-ready)"
        )
        r8_hint = ""
    elif r8_status == "UNKNOWN":
        r8_ver = "UNKNOWN (AGP cached; standalone R8/builder layout unrecognized)"
        r8_hint = (
            "AGP is cached, but standalone com.android.tools:r8 or builder was not found; "
            "run 'appshield protect --allow-network-dependencies' if an offline build fails."
        )
    else:
        r8_ver = None
        r8_hint = "R8 compiler artifacts not found in local Gradle cache; run first build with '--allow-network-dependencies' or pre-populate cache."

    return [
        ToolReport(
            name="Gradle Offline Cache (AGP)",
            is_available=agp_cached,
            version="AVAILABLE (offline-ready)" if agp_cached else None,
            target_version="com.android.tools.build:gradle",
            required=False,
            remediation_hint=(
                ""
                if agp_cached
                else "AGP plugin artifacts not found in local Gradle cache; run first build with '--allow-network-dependencies' or pre-populate cache."
            ),
            path=cache_path if cache_info.get("cache_dir_exists") else None,
            validated_live=False,
        ),
        ToolReport(
            name="Gradle Offline Cache (R8)",
            is_available=r8_cached,
            version=r8_ver,
            target_version="com.android.tools:r8 / AGP builder",
            required=False,
            remediation_hint=r8_hint,
            path=cache_path if cache_info.get("cache_dir_exists") else None,
            validated_live=False,
        ),
    ]


def get_native_toolchain_reports(
    sdk_dir: Path | None = None,
    *,
    native_compilation_requested: bool = False,
) -> list[ToolReport]:
    """
    Return informational ToolReport entries for Android NDK, CMake, Ninja, Clang,
    and LLVM inspection binaries without requiring native tools for Java/R8 runs.
    """
    from appshield.native_toolchain import discover_native_toolchain

    nt_report = discover_native_toolchain(
        sdk_dir=sdk_dir,
        native_compilation_requested=native_compilation_requested,
    )
    reports: list[ToolReport] = []
    for entry in nt_report.tools:
        if entry.tool_id == "android_sdk":
            continue
        is_ok = entry.status in ("FOUND", "NOT_REQUIRED")
        target = (
            f"{nt_report.ndk_candidate_label} ({nt_report.ndk_candidate_revision}) [candidate]"
            if entry.tool_id == "ndk"
            else entry.name
        )
        reports.append(
            ToolReport(
                name=f"Native: {entry.name} [{entry.status}]",
                is_available=is_ok,
                version=entry.version or (entry.path if is_ok else None),
                target_version=target,
                required=entry.required,
                remediation_hint=entry.detail if not is_ok else "",
                path=entry.path,
                validated_live=False,
            )
        )
    return reports


def is_android_gradle_project(project_dir: Path) -> tuple[bool, list[str]]:
    """
    Inspect a directory to determine if it is a supported Android Gradle project.
    Checks for:
      - Directory existence
      - Gradle wrapper script ('gradlew' or 'gradlew.bat')
      - Settings file ('settings.gradle' or 'settings.gradle.kts')
      - Application build file ('app/build.gradle' or 'build.gradle')
    Returns (is_supported, missing_reasons).
    """
    resolved = project_dir.resolve()
    reasons: list[str] = []

    if not resolved.exists():
        return False, [f"Project directory does not exist: '{resolved}'"]
    if not resolved.is_dir():
        return False, [f"Project path is not a directory: '{resolved}'"]

    has_gradlew = (resolved / "gradlew").is_file() or (
        resolved / "gradlew.bat"
    ).is_file()
    if not has_gradlew:
        reasons.append(
            "Missing Gradle wrapper script ('gradlew' or 'gradlew.bat') in project root"
        )

    has_settings = (resolved / "settings.gradle").is_file() or (
        resolved / "settings.gradle.kts"
    ).is_file()
    if not has_settings:
        reasons.append(
            "Missing Gradle settings file ('settings.gradle' or 'settings.gradle.kts')"
        )

    has_app_build = (
        (resolved / "app" / "build.gradle").is_file()
        or (resolved / "app" / "build.gradle.kts").is_file()
        or (resolved / "build.gradle").is_file()
        or (resolved / "build.gradle.kts").is_file()
        or any(
            child.is_dir()
            and not child.name.startswith(".")
            and (
                (
                    (child / "build.gradle").is_file()
                    and "com.android.application"
                    in (child / "build.gradle").read_text(
                        encoding="utf-8", errors="replace"
                    )
                )
                or (
                    (child / "build.gradle.kts").is_file()
                    and "com.android.application"
                    in (child / "build.gradle.kts").read_text(
                        encoding="utf-8", errors="replace"
                    )
                )
            )
            for child in resolved.iterdir()
        )
    )
    if not has_app_build:
        reasons.append(
            "Missing Android application build file ('app/build.gradle' or 'build.gradle')"
        )

    return len(reasons) == 0, reasons


@dataclass(frozen=True)
class ToolchainCompatibilityReport:
    """Version-aware compatibility assessment for Android & framework toolchains."""

    framework: str
    agp_version: str | None
    gradle_version: str | None
    kotlin_version: str | None
    jdk_major: int | None
    status: str  # COMPATIBLE | WARNING | INCOMPATIBLE | INCOMPLETE_METADATA
    notes: list[str]
    setup_guidance: list[str]


def _parse_ver_tuple(ver: str | None) -> tuple[int, ...] | None:
    if not ver:
        return None
    parts = re.findall(r"\d+", ver)
    if not parts:
        return None
    return tuple(int(p) for p in parts[:3])


def evaluate_toolchain_compatibility(
    *,
    agp_version: str | None = None,
    gradle_version: str | None = None,
    kotlin_version: str | None = None,
    jdk_major: int | None = None,
    sdk_dir: Path | None = None,
    framework: str = "native_android",
) -> ToolchainCompatibilityReport:
    """
    Evaluate AGP, Gradle, Kotlin, and JDK compatibility against official Android
    toolchain requirements without making network calls.
    """
    notes: list[str] = []
    guidance: list[str] = []
    status = "COMPATIBLE"

    agp_t = _parse_ver_tuple(agp_version)
    gradle_t = _parse_ver_tuple(gradle_version)

    if jdk_major is not None and jdk_major < 17:
        status = "INCOMPATIBLE"
        notes.append(
            f"JDK {jdk_major} is below the minimum JDK 17 required by AGP 8.x/9.x."
        )
        guidance.append("Install OpenJDK 17+ (or set JAVA_HOME to Android Studio JBR).")

    if agp_t is not None and gradle_t is not None:
        min_gradle: tuple[int, ...] | None = None
        if agp_t >= (9, 0):
            min_gradle = (9, 0)
        elif agp_t >= (8, 8):
            min_gradle = (8, 11)
        elif agp_t >= (8, 7):
            min_gradle = (8, 9)
        elif agp_t >= (8, 5):
            min_gradle = (8, 7)
        elif agp_t >= (8, 2):
            min_gradle = (8, 2)

        if min_gradle is not None and gradle_t < min_gradle:
            status = "INCOMPATIBLE"
            req_str = ".".join(str(x) for x in min_gradle)
            notes.append(
                f"AGP {agp_version} requires Gradle {req_str}+, but wrapper specifies Gradle {gradle_version}."
            )
            guidance.append(
                f"Update android/gradle/wrapper/gradle-wrapper.properties to Gradle {req_str}+."
            )
    elif agp_t is None and gradle_t is None:
        status = "INCOMPLETE_METADATA"
        notes.append(
            "AGP and Gradle wrapper versions could not both be determined from project files."
        )

    if sdk_dir is not None and os.name == "nt" and " " in str(sdk_dir):
        if status == "COMPATIBLE":
            status = "WARNING"
        notes.append(
            f"Android SDK path '{sdk_dir}' contains spaces, which can break NDK/CMake builds on Windows."
        )
        guidance.append(
            "Consider relocating Android SDK to a space-free path (e.g., C:\\Android\\Sdk) for native/Flutter NDK builds."
        )

    if framework == "flutter":
        guidance.extend(
            [
                "Run 'flutter pub get' (or 'flutter pub get --offline' when cached) before offline AppShield builds.",
                "AppShield protects the Android host wrapper (R8, signing, alignment); Dart AOT code (libapp.so) is outside R8/Vault scope.",
            ]
        )
    elif framework == "react_native":
        guidance.extend(
            [
                "Ensure 'node_modules/' and package lockfile are present before offline Android builds.",
                "Enable 'enableProguardInReleaseBuilds = true' in android/app/build.gradle for R8 host protection; JS/Hermes bundles remain outside Java/Kotlin scope.",
            ]
        )
    else:
        guidance.extend(
            [
                "Use '--format apk' or '--format aab' with 'appshield protect -c appshield.yaml'.",
                "For AAB workflows, provide bundletool 1.17.2+ and jarsigner; pass '--allow-network-dependencies' once to warm offline Gradle caches.",
            ]
        )

    return ToolchainCompatibilityReport(
        framework=framework,
        agp_version=agp_version,
        gradle_version=gradle_version,
        kotlin_version=kotlin_version,
        jdk_major=jdk_major,
        status=status,
        notes=notes,
        setup_guidance=guidance,
    )


def get_framework_toolchain_reports(project_dir: Path) -> list[ToolReport]:
    """Return framework-specific ToolReport entries for Flutter or React Native projects."""
    from appshield.framework_discovery import discover_framework_project

    discovery = discover_framework_project(project_dir)
    reports: list[ToolReport] = []

    if discovery.framework == "flutter":
        flutter_path = shutil.which("flutter")
        reports.append(
            ToolReport(
                name="Flutter SDK (flutter)",
                is_available=flutter_path is not None,
                version=(
                    check_command_version(["flutter", "--version"])
                    if flutter_path
                    else None
                ),
                target_version="Flutter 3.x+",
                required=True,
                remediation_hint=(
                    ""
                    if flutter_path
                    else "Install Flutter SDK and ensure 'flutter' is on PATH."
                ),
                path=flutter_path,
            )
        )
        dart_path = shutil.which("dart")
        reports.append(
            ToolReport(
                name="Dart SDK (dart)",
                is_available=dart_path is not None,
                version=(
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
    elif discovery.framework == "react_native":
        node_path = shutil.which("node")
        reports.append(
            ToolReport(
                name="Node.js (node)",
                is_available=node_path is not None,
                version=(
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
        reports.append(
            ToolReport(
                name="npm (npm)",
                is_available=npm_path is not None,
                version=(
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

    return reports
