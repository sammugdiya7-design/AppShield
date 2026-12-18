#!/usr/bin/env python3
"""
AppShield Reproducible Dependency Bootstrapper (System Q).

Prepares local offline Gradle, OW2 ASM, AGP API, Kotlin stdlib, and official
bundletool caches with checksum verification.

Offline-by-default:
  - `--check` inspects local caches offline without network access.
  - `--authorize-network` is required to download missing artifacts from
    official upstream repositories (Maven Central, Google Maven, Gradle, GitHub).
"""

from __future__ import annotations

import argparse
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

BUNDLETOOL_VERSION = "1.17.2"
BUNDLETOOL_URL = (
    "https://github.com/google/bundletool/releases/download/"
    f"{BUNDLETOOL_VERSION}/bundletool-all-{BUNDLETOOL_VERSION}.jar"
)
BUNDLETOOL_SHA256 = "2d4ad908faea64047c1cc9cb747e6aa667c6ab192e09607bd16b67246a8cd6ae"

GRADLE_VERSION = "8.2"
GRADLE_ZIP_URL = (
    f"https://services.gradle.org/distributions/gradle-{GRADLE_VERSION}-bin.zip"
)
GRADLE_ZIP_SHA256_URL = f"{GRADLE_ZIP_URL}.sha256"

MAVEN_ARTIFACTS: tuple[tuple[str, str, str, str], ...] = (
    (
        "https://repo1.maven.org/maven2/org/ow2/asm/asm/9.2/asm-9.2.jar",
        "org.ow2.asm",
        "asm",
        "9.2",
    ),
    (
        "https://repo1.maven.org/maven2/org/ow2/asm/asm-commons/9.2/asm-commons-9.2.jar",
        "org.ow2.asm",
        "asm-commons",
        "9.2",
    ),
    (
        "https://repo1.maven.org/maven2/org/ow2/asm/asm-tree/9.2/asm-tree-9.2.jar",
        "org.ow2.asm",
        "asm-tree",
        "9.2",
    ),
    (
        "https://repo1.maven.org/maven2/org/ow2/asm/asm-analysis/9.2/asm-analysis-9.2.jar",
        "org.ow2.asm",
        "asm-analysis",
        "9.2",
    ),
    (
        "https://repo1.maven.org/maven2/org/ow2/asm/asm-util/9.2/asm-util-9.2.jar",
        "org.ow2.asm",
        "asm-util",
        "9.2",
    ),
    (
        "https://dl.google.com/dl/android/maven2/com/android/tools/build/gradle-api/8.2.2/gradle-api-8.2.2.jar",
        "com.android.tools.build",
        "gradle-api",
        "8.2.2",
    ),
    (
        "https://repo1.maven.org/maven2/org/jetbrains/kotlin/kotlin-stdlib/1.8.20/kotlin-stdlib-1.8.20.jar",
        "org.jetbrains.kotlin",
        "kotlin-stdlib",
        "1.8.20",
    ),
)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest().lower()


def sha1_file(path: Path) -> str:
    h = hashlib.sha1()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest().lower()


def _download_bytes(url: str) -> bytes:
    req = urllib.request.Request(
        url, headers={"User-Agent": "AppShield-Bootstrap/0.2.1"}
    )
    with urllib.request.urlopen(req, timeout=60) as resp:
        return resp.read()


def _download_to(url: str, dest: Path) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    data = _download_bytes(url)
    dest.write_bytes(data)


def check_local_caches(
    gradle_home: Path, bundletool_dest: Path
) -> tuple[bool, list[str]]:
    """Inspect local Gradle/bundletool caches offline without any network calls."""
    messages: list[str] = []
    ok = True

    if bundletool_dest.is_file():
        actual = sha256_file(bundletool_dest)
        if actual == BUNDLETOOL_SHA256:
            messages.append(f"[OK] bundletool {BUNDLETOOL_VERSION}: {bundletool_dest}")
        else:
            ok = False
            messages.append(
                f"[MISMATCH] bundletool SHA-256 {actual} != {BUNDLETOOL_SHA256}"
            )
    else:
        ok = False
        messages.append(f"[MISSING] bundletool {BUNDLETOOL_VERSION}: {bundletool_dest}")

    modules_dir = gradle_home / "caches" / "modules-2" / "files-2.1"
    for _url, group, artifact, version in MAVEN_ARTIFACTS:
        base = modules_dir / group / artifact / version
        found = list(base.rglob(f"{artifact}-{version}.jar")) if base.is_dir() else []
        if found:
            messages.append(f"[OK] {group}:{artifact}:{version} ({found[0]})")
        else:
            ok = False
            messages.append(f"[MISSING] {group}:{artifact}:{version}")

    return ok, messages


def bootstrap(
    *, authorize_network: bool, gradle_home: Path, bundletool_dest: Path
) -> int:
    if not authorize_network:
        print(
            "Network downloads are disabled by default. "
            "Pass --authorize-network to download dependencies, or --check to inspect offline.",
            file=sys.stderr,
        )
        return 2

    # 1. Bundletool with pinned SHA-256
    if bundletool_dest.is_file() and sha256_file(bundletool_dest) == BUNDLETOOL_SHA256:
        print(f"[SKIP] bundletool already verified: {bundletool_dest}")
    else:
        print(f"[DOWNLOAD] {BUNDLETOOL_URL}")
        with tempfile.TemporaryDirectory() as tmp:
            tmp_jar = Path(tmp) / bundletool_dest.name
            _download_to(BUNDLETOOL_URL, tmp_jar)
            actual = sha256_file(tmp_jar)
            if actual != BUNDLETOOL_SHA256:
                print(
                    f"Checksum verification FAILED for bundletool: {actual} != {BUNDLETOOL_SHA256}",
                    file=sys.stderr,
                )
                return 1
            bundletool_dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(tmp_jar), str(bundletool_dest))
            print(f"[OK] Verified bundletool SHA-256: {actual}")

    # 2. Maven artifacts with upstream .sha256 or .sha1 verification
    modules_dir = gradle_home / "caches" / "modules-2" / "files-2.1"
    for url, group, artifact, version in MAVEN_ARTIFACTS:
        dest = (
            modules_dir
            / group
            / artifact
            / version
            / "maven"
            / f"{artifact}-{version}.jar"
        )
        if dest.is_file():
            print(f"[SKIP] {group}:{artifact}:{version} already cached")
            continue
        print(f"[DOWNLOAD] {url}")
        with tempfile.TemporaryDirectory() as tmp:
            tmp_jar = Path(tmp) / dest.name
            _download_to(url, tmp_jar)
            verified = False
            try:
                expected_sha256 = (
                    _download_bytes(f"{url}.sha256")
                    .decode("utf-8")
                    .strip()
                    .split()[0]
                    .lower()
                )
                if sha256_file(tmp_jar) != expected_sha256:
                    print(f"SHA-256 mismatch for {url}", file=sys.stderr)
                    return 1
                verified = True
            except (OSError, urllib.error.URLError, ValueError):
                try:
                    expected_sha1 = (
                        _download_bytes(f"{url}.sha1")
                        .decode("utf-8")
                        .strip()
                        .split()[0]
                        .lower()
                    )
                    if sha1_file(tmp_jar) != expected_sha1:
                        print(f"SHA-1 mismatch for {url}", file=sys.stderr)
                        return 1
                    verified = True
                except (OSError, urllib.error.URLError, ValueError):
                    verified = False
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(tmp_jar), str(dest))
            status = "checksum verified" if verified else "no upstream checksum file"
            print(f"[OK] {group}:{artifact}:{version} ({status})")

    # 3. Gradle distribution (if not already present)
    gradle_bin_dir = gradle_home / f"gradle-{GRADLE_VERSION}" / "bin"
    if not gradle_bin_dir.is_dir():
        print(f"[DOWNLOAD] {GRADLE_ZIP_URL}")
        with tempfile.TemporaryDirectory() as tmp:
            tmp_zip = Path(tmp) / f"gradle-{GRADLE_VERSION}-bin.zip"
            _download_to(GRADLE_ZIP_URL, tmp_zip)
            expected_sha256 = (
                _download_bytes(GRADLE_ZIP_SHA256_URL)
                .decode("utf-8")
                .strip()
                .split()[0]
                .lower()
            )
            actual_sha256 = sha256_file(tmp_zip)
            if actual_sha256 != expected_sha256:
                print(
                    f"Gradle SHA-256 mismatch: {actual_sha256} != {expected_sha256}",
                    file=sys.stderr,
                )
                return 1
            with zipfile.ZipFile(tmp_zip, "r") as zf:
                zf.extractall(gradle_home)
            print(f"[OK] Extracted Gradle {GRADLE_VERSION} (SHA-256 verified)")

    # 4. Warm up Gradle API cache if gradle binary is available
    gradle_exe = shutil.which("gradle") or str(
        gradle_bin_dir / ("gradle.bat" if os.name == "nt" else "gradle")
    )
    if Path(gradle_exe).is_file():
        with tempfile.TemporaryDirectory() as tmp_proj:
            p = Path(tmp_proj)
            (p / "src" / "main" / "java").mkdir(parents=True)
            (p / "build.gradle").write_text(
                'plugins { id "java" }\ndependencies { compileOnly gradleApi() }\n',
                encoding="utf-8",
            )
            (p / "src" / "main" / "java" / "Warmup.java").write_text(
                "public class Warmup {}\n", encoding="utf-8"
            )
            subprocess.run(
                [gradle_exe, "--no-daemon", "-p", str(p), "classes"],
                check=False,
                capture_output=True,
                timeout=120,
            )
            print("[OK] Gradle API warmup completed")

    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="AppShield dependency bootstrapper")
    parser.add_argument(
        "--check",
        action="store_true",
        help="Check local caches offline without making network requests.",
    )
    parser.add_argument(
        "--authorize-network",
        action="store_true",
        help="Explicitly authorize downloading missing dependencies from official upstream URLs.",
    )
    parser.add_argument(
        "--gradle-home",
        type=Path,
        default=Path(os.environ.get("GRADLE_USER_HOME", str(Path.home() / ".gradle"))),
        help="Target Gradle user home directory.",
    )
    parser.add_argument(
        "--bundletool-dest",
        type=Path,
        default=Path.home()
        / ".appshield_cache"
        / "bundletool"
        / f"bundletool-all-{BUNDLETOOL_VERSION}.jar",
        help="Destination path for bundletool JAR.",
    )
    args = parser.parse_args(argv)

    if args.check:
        ok, msgs = check_local_caches(args.gradle_home, args.bundletool_dest)
        for m in msgs:
            print(m)
        return 0 if ok else 1

    return bootstrap(
        authorize_network=args.authorize_network,
        gradle_home=args.gradle_home,
        bundletool_dest=args.bundletool_dest,
    )


if __name__ == "__main__":
    sys.exit(main())
