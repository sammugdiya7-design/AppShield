"""
AppShield System I1 — Android Artifact Abstraction.

Distinguishes APK, Android App Bundle (AAB), bundletool APK Set (APKS),
and individual split APKs using actual archive structure rather than file
extensions alone.
"""

from __future__ import annotations

import hashlib
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

ArtifactKind = Literal["apk", "aab", "apks", "split_apk"]


class ArtifactTypeError(Exception):
    """Raised when an artifact cannot be inspected or has an unknown structure."""


@dataclass(frozen=True)
class ArtifactDescriptor:
    """Structured metadata describing an Android build or distribution artifact."""

    kind: ArtifactKind
    path: Path
    sha256: str
    size_bytes: int
    modules: tuple[str, ...] = ()
    abis: tuple[str, ...] = ()
    is_signed: bool = False
    metadata: dict[str, str] = field(default_factory=dict)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest().lower()


def detect_artifact_kind(artifact_path: Path) -> ArtifactKind:
    """
    Detect whether `artifact_path` is an APK, AAB, APKS, or split APK
    by inspecting its ZIP entry layout.
    """
    resolved = artifact_path.resolve()
    if not resolved.is_file():
        raise ArtifactTypeError(f"Artifact file does not exist: '{resolved}'")

    try:
        with zipfile.ZipFile(resolved, "r") as zf:
            names = set(zf.namelist())
    except zipfile.BadZipFile as exc:
        raise ArtifactTypeError(
            f"Artifact is not a valid ZIP archive: '{resolved}': {exc}"
        ) from exc

    # APKS (bundletool APK Set): contains toc.pb or splits/*.apk / standalones/*.apk
    if "toc.pb" in names or any(
        n.startswith(("splits/", "standalones/")) and n.endswith(".apk") for n in names
    ):
        return "apks"

    # AAB (Android App Bundle): contains BundleConfig.pb or base/manifest/AndroidManifest.xml
    if "BundleConfig.pb" in names or "base/manifest/AndroidManifest.xml" in names:
        return "aab"

    # APK / split APK: contains AndroidManifest.xml
    if "AndroidManifest.xml" in names:
        stem_lower = resolved.stem.lower()
        if (
            ".split" in stem_lower
            or stem_lower.startswith("split_config.")
            or (
                not any(n.startswith("classes") and n.endswith(".dex") for n in names)
                and any(n.startswith("lib/") and n.endswith(".so") for n in names)
            )
        ):
            return "split_apk"
        return "apk"

    raise ArtifactTypeError(
        f"Unrecognized Android archive layout for '{resolved}' "
        "(missing AndroidManifest.xml, BundleConfig.pb, and toc.pb)."
    )


def describe_artifact(artifact_path: Path) -> ArtifactDescriptor:
    """Inspect an Android artifact and return an `ArtifactDescriptor`."""
    resolved = artifact_path.resolve()
    kind = detect_artifact_kind(resolved)
    sha = _sha256_file(resolved)
    size = resolved.stat().st_size

    modules: set[str] = set()
    abis: set[str] = set()
    is_signed = False

    with zipfile.ZipFile(resolved, "r") as zf:
        for name in zf.namelist():
            if kind == "aab":
                parts = name.split("/")
                if len(parts) >= 2 and parts[0] not in ("META-INF", "BUNDLE-METADATA"):
                    modules.add(parts[0])
                if len(parts) >= 4 and parts[1] == "lib" and parts[3].endswith(".so"):
                    abis.add(parts[2])
            elif kind in ("apk", "split_apk"):
                parts = name.split("/")
                if len(parts) >= 3 and parts[0] == "lib" and parts[2].endswith(".so"):
                    abis.add(parts[1])
            elif kind == "apks" and name.endswith(".apk"):
                modules.add(name)

            if name.startswith("META-INF/") and name.upper().endswith(
                (".RSA", ".DSA", ".EC", ".SF")
            ):
                is_signed = True

    return ArtifactDescriptor(
        kind=kind,
        path=resolved,
        sha256=sha,
        size_bytes=size,
        modules=tuple(sorted(modules)),
        abis=tuple(sorted(abis)),
        is_signed=is_signed,
        metadata={"filename": resolved.name},
    )
