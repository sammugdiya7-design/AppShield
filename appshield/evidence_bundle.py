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
    *,
    allow_overwrite: bool = False,
) -> Path:
    """Write portable verification evidence JSON deterministically."""
    if dest_path.is_symlink():
        raise EvidenceBundleError(
            f"Refusing to write evidence bundle to symlink path: '{dest_path}'"
        )
    if dest_path.exists() and not allow_overwrite:
        raise EvidenceBundleError(
            f"Evidence bundle destination already exists (pass --overwrite to replace): '{dest_path}'"
        )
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


_MAX_EVIDENCE_FILE_BYTES = 16 * 1024 * 1024


def _validate_bool_field(obj: dict[str, Any], key: str, *, context: str) -> None:
    if key in obj and not isinstance(obj[key], bool):
        raise EvidenceBundleError(
            f"Evidence bundle '{context}.{key}' must be a boolean."
        )


def _validate_nonneg_int_field(obj: dict[str, Any], key: str, *, context: str) -> None:
    val = obj.get(key)
    if val is not None and (
        isinstance(val, bool) or not isinstance(val, int) or val < 0
    ):
        raise EvidenceBundleError(
            f"Evidence bundle '{context}.{key}' must be a non-negative integer."
        )


def _validate_str_list(val: Any, *, field_name: str) -> None:
    if not isinstance(val, list) or any(not isinstance(item, str) for item in val):
        raise EvidenceBundleError(
            f"Evidence bundle '{field_name}' must be a list of strings."
        )


def _validate_nested_evidence_schema(data: dict[str, Any]) -> None:
    """Strictly validate nested fields and types of a portable evidence bundle."""
    artifact_kind = data.get("artifact_kind", "apk")
    if artifact_kind not in ("apk", "aab"):
        raise EvidenceBundleError(
            f"Evidence bundle 'artifact_kind' must be 'apk' or 'aab', got {artifact_kind!r}."
        )
    if "apk_filename" in data and (
        not isinstance(data["apk_filename"], str) or not data["apk_filename"].strip()
    ):
        raise EvidenceBundleError(
            "Evidence bundle 'apk_filename' must be a non-empty string."
        )
    if (
        "build_id" in data
        and data["build_id"] is not None
        and not isinstance(data["build_id"], str)
    ):
        raise EvidenceBundleError(
            "Evidence bundle 'build_id' must be a string or null."
        )
    if "is_real_build" in data and not isinstance(data["is_real_build"], bool):
        raise EvidenceBundleError("Evidence bundle 'is_real_build' must be a boolean.")
    if "expected_fixture_classes" in data:
        _validate_str_list(
            data["expected_fixture_classes"], field_name="expected_fixture_classes"
        )
    if "expected_entry_points" in data:
        _validate_str_list(
            data["expected_entry_points"], field_name="expected_entry_points"
        )

    if "vault_evidence" in data:
        v_ev = data["vault_evidence"]
        if not isinstance(v_ev, dict):
            raise EvidenceBundleError(
                "Evidence bundle 'vault_evidence' must be a JSON object."
            )
        _validate_bool_field(v_ev, "vault_applied", context="vault_evidence")
        if "vault_class" in v_ev and not isinstance(v_ev["vault_class"], str):
            raise EvidenceBundleError(
                "Evidence bundle 'vault_evidence.vault_class' must be a string."
            )
        _validate_nonneg_int_field(v_ev, "entries_count", context="vault_evidence")
        _validate_nonneg_int_field(
            v_ev, "transformed_calls_count", context="vault_evidence"
        )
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

    if (
        "native_integrity_manifest" in data
        and data["native_integrity_manifest"] is not None
        and not isinstance(data["native_integrity_manifest"], dict)
    ):
        raise EvidenceBundleError(
            "Evidence bundle 'native_integrity_manifest' must be a JSON object or null."
        )

    if "runtime_defense_evidence" in data:
        rd_ev = data["runtime_defense_evidence"]
        if not isinstance(rd_ev, dict):
            raise EvidenceBundleError(
                "Evidence bundle 'runtime_defense_evidence' must be a JSON object."
            )
        _validate_bool_field(rd_ev, "enabled", context="runtime_defense_evidence")
        _validate_bool_field(
            rd_ev, "manifest_authenticated", context="runtime_defense_evidence"
        )

    if "licensing_evidence" in data:
        lic_ev = data["licensing_evidence"]
        if not isinstance(lic_ev, dict):
            raise EvidenceBundleError(
                "Evidence bundle 'licensing_evidence' must be a JSON object."
            )
        _validate_bool_field(lic_ev, "enabled", context="licensing_evidence")
        if (
            "expected_package_name" in lic_ev
            and lic_ev["expected_package_name"] is not None
            and not isinstance(lic_ev["expected_package_name"], str)
        ):
            raise EvidenceBundleError(
                "Evidence bundle 'licensing_evidence.expected_package_name' must be a string or null."
            )

    if (
        "apks_sha256" in data
        and data["apks_sha256"] is not None
        and (
            not isinstance(data["apks_sha256"], str)
            or not re.fullmatch(r"[0-9a-f]{64}", data["apks_sha256"].strip().lower())
        )
    ):
        raise EvidenceBundleError(
            "Evidence bundle 'apks_sha256' must be a 64-char hex SHA-256 digest."
        )

    if "generated_apk_hashes" in data and data["generated_apk_hashes"] is not None:
        gah = data["generated_apk_hashes"]
        if not isinstance(gah, dict) or any(
            not isinstance(k, str)
            or not isinstance(v, str)
            or not re.fullmatch(r"[0-9a-f]{64}", v.strip().lower())
            for k, v in gah.items()
        ):
            raise EvidenceBundleError(
                "Evidence bundle 'generated_apk_hashes' must map ABI/file keys to 64-char hex SHA-256 digests."
            )

    if (
        "module_results" in data
        and data["module_results"] is not None
        and not isinstance(data["module_results"], dict)
    ):
        raise EvidenceBundleError(
            "Evidence bundle 'module_results' must be a JSON object."
        )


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
        if bundle_path.stat().st_size > _MAX_EVIDENCE_FILE_BYTES:
            raise EvidenceBundleError(
                f"Evidence bundle '{bundle_path}' exceeds maximum size limit ({_MAX_EVIDENCE_FILE_BYTES} bytes)."
            )
        raw_text = bundle_path.read_text(encoding="utf-8")
        data = strict_json_loads(raw_text)
    except (OSError, UnicodeDecodeError, LicensingError) as exc:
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

    raw_sha = data.get("apk_sha256")
    if not isinstance(raw_sha, str):
        raise EvidenceBundleError("Evidence bundle missing valid 'apk_sha256'.")
    expected_sha = raw_sha.strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", expected_sha):
        raise EvidenceBundleError("Evidence bundle missing valid 'apk_sha256'.")

    _validate_nested_evidence_schema(data)

    actual_sha = compute_file_sha256(apk_path)
    if expected_sha != actual_sha:
        raise EvidenceBundleError(
            f"Evidence bundle APK SHA-256 mismatch: bundle={expected_sha[:12]}... "
            f"!= artifact={actual_sha[:12]}... (stale or wrong-artifact evidence rejected)."
        )

    sig_b64 = data.get("bundle_signature_b64")
    has_sig = isinstance(sig_b64, str) and bool(sig_b64.strip())
    provenance = "UNVERIFIED_SIDECAR"
    if public_key_b64 is not None:
        if not isinstance(sig_b64, str) or not sig_b64.strip():
            raise EvidenceBundleError(
                "Evidence public key was provided, but bundle is unsigned ('bundle_signature_b64' missing)."
            )
        unsigned = {k: v for k, v in data.items() if k != "bundle_signature_b64"}
        payload_b64 = _b64u_encode(_canonical_json_bytes(unsigned))
        try:
            sig_ok = _verify_payload_b64(
                payload_b64, sig_b64.strip(), normalize_public_key_b64(public_key_b64)
            )
        except LicensingError as exc:
            raise EvidenceBundleError(
                f"Evidence bundle ECDSA P-256 signature verification error: {exc}"
            ) from exc
        if not sig_ok:
            raise EvidenceBundleError(
                "Evidence bundle ECDSA P-256 signature verification FAILED."
            )
        provenance = "AUTHENTICATED"

    result = dict(data)
    result["_evidence_provenance"] = provenance
    result["_evidence_signed"] = has_sig
    return result
