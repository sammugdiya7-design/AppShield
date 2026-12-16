"""
AppShield Portable Verification Evidence Bundle.

Allows `appshield verify` to reproduce full Systems A–E verification outside
the original build session without disclosing plaintext secrets, private keys,
HMAC key shares, or raw R8 mappings.

Security invariants:
- Strictly bound to the exact APK SHA-256 (`apk_sha256`); stale or mismatched
  evidence bundles fail closed.
- Vault targets are stored exclusively as MUTF-8 SHA-256 digests (`target_mutf8_sha256`),
  never plaintext literals.
- Private keys, keystore passwords, and runtime HMAC keys are never included.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

from appshield.dex import encode_mutf8
from appshield.licensing import (
    LicensingError,
    _b64u_encode,
    _canonical_json_bytes,
    normalize_public_key_b64,
    strict_json_loads,
)
from appshield.server_auth import _sign_payload_b64, _verify_payload_b64

PORTABLE_EVIDENCE_SCHEMA_VERSION = "1.0"
_ALLOWED_EVIDENCE_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "artifact_kind",
        "apk_filename",
        "apk_sha256",
        "apks_sha256",
        "generated_apk_hashes",
        "module_results",
        "build_id",
        "is_real_build",
        "expected_fixture_classes",
        "expected_entry_points",
        "vault_evidence",
        "native_integrity_manifest",
        "runtime_defense_evidence",
        "licensing_evidence",
        "bundle_signature_b64",
    }
)


class EvidenceBundleError(Exception):
    """Raised when a portable verification evidence bundle is invalid or mismatched."""


def compute_file_sha256(path: Path) -> str:
    """Compute lowercase SHA-256 hex digest of a file."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest().lower()


def build_portable_evidence_bundle(
    *,
    apk_path: Path,
    build_id: str | None = None,
    is_real_build: bool = True,
    expected_fixture_classes: list[str] | None = None,
    expected_entry_points: list[str] | None = None,
    vault_applied: bool = False,
    vault_class: str = "",
    vault_entries_count: int = 0,
    vault_transformed_calls_count: int = 0,
    protected_target_literals: list[str] | None = None,
    native_integrity_manifest_dict: dict[str, Any] | None = None,
    runtime_defense_enabled: bool = False,
    runtime_defense_manifest_authenticated: bool = False,
    licensing_enabled: bool = False,
    expected_package_name: str | None = None,
    artifact_kind: str = "apk",
    apks_sha256: str | None = None,
    generated_apk_hashes: dict[str, str] | None = None,
    module_results: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a redaction-safe, artifact-bound portable verification evidence dictionary."""
    target_hashes = sorted(
        {
            hashlib.sha256(encode_mutf8(lit)).hexdigest().lower()
            for lit in (protected_target_literals or [])
            if lit
        }
    )
    bundle: dict[str, Any] = {
        "schema_version": PORTABLE_EVIDENCE_SCHEMA_VERSION,
        "artifact_kind": artifact_kind,
        "apk_filename": apk_path.name,
        "apk_sha256": compute_file_sha256(apk_path),
        "build_id": build_id,
        "is_real_build": bool(is_real_build),
        "expected_fixture_classes": list(expected_fixture_classes or []),
        "expected_entry_points": list(expected_entry_points or []),
        "vault_evidence": {
            "vault_applied": bool(vault_applied),
            "vault_class": vault_class,
            "entries_count": int(vault_entries_count),
            "transformed_calls_count": int(vault_transformed_calls_count),
            "target_mutf8_sha256": target_hashes,
        },
        "native_integrity_manifest": native_integrity_manifest_dict,
        "runtime_defense_evidence": {
            "enabled": bool(runtime_defense_enabled),
            "manifest_authenticated": bool(runtime_defense_manifest_authenticated),
        },
        "licensing_evidence": {
            "enabled": bool(licensing_enabled),
            "expected_package_name": expected_package_name,
        },
    }
    if apks_sha256 is not None:
        bundle["apks_sha256"] = apks_sha256
    if generated_apk_hashes is not None:
        bundle["generated_apk_hashes"] = dict(generated_apk_hashes)
    if module_results is not None:
        bundle["module_results"] = dict(module_results)
    return bundle


def export_portable_evidence_bundle(
    bundle: dict[str, Any],
    dest_path: Path,
) -> Path:
    """Write portable verification evidence JSON deterministically."""
    dest_path.parent.mkdir(parents=True, exist_ok=True)
    dest_path.write_text(
        json.dumps(bundle, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return dest_path


def sign_portable_evidence_bundle(
    bundle: dict[str, Any],
    private_key_b64: str,
) -> dict[str, Any]:
    """Attach an ECDSA P-256 signature over the canonical evidence payload."""
    unsigned = {k: v for k, v in bundle.items() if k != "bundle_signature_b64"}
    payload_b64 = _b64u_encode(_canonical_json_bytes(unsigned))
    sig_b64 = _sign_payload_b64(payload_b64, private_key_b64)
    signed = dict(unsigned)
    signed["bundle_signature_b64"] = sig_b64
    return signed


def load_and_validate_evidence_bundle(
    bundle_path: Path,
    apk_path: Path,
    *,
    public_key_b64: str | None = None,
) -> dict[str, Any]:
    """
    Load a portable verification evidence bundle, strictly validate schema and
    duplicate-key safety, verify it matches the target APK's SHA-256 digest,
    and optionally verify its ECDSA P-256 signature.
    """
    if not bundle_path.is_file():
        raise EvidenceBundleError(f"Evidence bundle not found: '{bundle_path}'")
    try:
        raw_text = bundle_path.read_text(encoding="utf-8")
        data = strict_json_loads(raw_text)
    except (OSError, LicensingError) as exc:
        raise EvidenceBundleError(
            f"Failed to parse evidence bundle '{bundle_path}': {exc}"
        ) from exc

    unknown = sorted(set(data.keys()) - _ALLOWED_EVIDENCE_KEYS)
    if unknown:
        raise EvidenceBundleError(
            f"Unknown field(s) in evidence bundle: {', '.join(unknown)}"
        )
    if data.get("schema_version") != PORTABLE_EVIDENCE_SCHEMA_VERSION:
        raise EvidenceBundleError(
            f"Unsupported evidence bundle schema_version: {data.get('schema_version')!r}"
        )

    expected_sha = str(data.get("apk_sha256") or "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", expected_sha):
        raise EvidenceBundleError("Evidence bundle missing valid 'apk_sha256'.")

    v_ev = data.get("vault_evidence")
    if isinstance(v_ev, dict):
        hashes = v_ev.get("target_mutf8_sha256")
        if hashes is not None and (
            not isinstance(hashes, list)
            or any(
                not isinstance(h, str) or not re.fullmatch(r"[0-9a-f]{64}", h)
                for h in hashes
            )
        ):
            raise EvidenceBundleError(
                "Evidence bundle 'vault_evidence.target_mutf8_sha256' must contain 64-char hex SHA-256 digests."
            )

    actual_sha = compute_file_sha256(apk_path)
    if expected_sha != actual_sha:
        raise EvidenceBundleError(
            f"Evidence bundle APK SHA-256 mismatch: bundle={expected_sha[:12]}... "
            f"!= artifact={actual_sha[:12]}... (stale or wrong-artifact evidence rejected)."
        )

    provenance = "UNVERIFIED_SIDECAR"
    if public_key_b64 is not None:
        sig_b64 = data.get("bundle_signature_b64")
        if not isinstance(sig_b64, str) or not sig_b64.strip():
            raise EvidenceBundleError(
                "Evidence public key was provided, but bundle is unsigned ('bundle_signature_b64' missing)."
            )
        unsigned = {k: v for k, v in data.items() if k != "bundle_signature_b64"}
        payload_b64 = _b64u_encode(_canonical_json_bytes(unsigned))
        if not _verify_payload_b64(
            payload_b64, sig_b64.strip(), normalize_public_key_b64(public_key_b64)
        ):
            raise EvidenceBundleError(
                "Evidence bundle ECDSA P-256 signature verification FAILED."
            )
        provenance = "AUTHENTICATED"

    result = dict(data)
    result["_evidence_provenance"] = provenance
    return result
