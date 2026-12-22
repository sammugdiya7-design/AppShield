"""
AppShield System V — Secure Key Lifecycle Management.

Provides explicit role separation (`license_signing`, `evidence_signing`,
`apk_upload_signing`, `server_auth_signing`), a metadata-only key registry
(never storing private keys), key rotation, key revocation, and an honest
hardware-backed keystore feasibility assessment.
"""

from __future__ import annotations

import json
import platform
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from appshield.licensing import (
    LicensingError,
    compute_public_key_id,
    generate_ecdsa_keypair,
    normalize_public_key_b64,
    strict_json_loads,
)

KEY_REGISTRY_SCHEMA_VERSION = "1.0"
VALID_KEY_ROLES: frozenset[str] = frozenset(
    {
        "license_signing",
        "evidence_signing",
        "apk_upload_signing",
        "server_auth_signing",
    }
)
VALID_KEY_STATUSES: frozenset[str] = frozenset({"active", "rotated_retired", "revoked"})


class KeyLifecycleError(LicensingError):
    """Raised on key lifecycle, registry, rotation, or revocation errors."""


@dataclass
class KeyMetadata:
    """Public metadata for a managed cryptographic key (never stores private keys)."""

    key_id: str
    role: str
    owner: str
    status: str
    created_at_utc: str
    public_key_path: str
    rotated_from_key_id: str | None = None
    revoked_at_utc: str | None = None
    revocation_reason: str | None = None


@dataclass
class KeyRegistry:
    """Metadata-only registry tracking trust anchors, rotations, and revocations."""

    schema_version: str = KEY_REGISTRY_SCHEMA_VERSION
    keys: dict[str, KeyMetadata] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "keys": {kid: asdict(meta) for kid, meta in sorted(self.keys.items())},
        }

    def revoked_key_ids(self) -> set[str]:
        return {k for k, m in self.keys.items() if m.status == "revoked"}

    def active_keys(self, *, role: str | None = None) -> list[KeyMetadata]:
        return [
            m
            for m in self.keys.values()
            if m.status == "active" and (role is None or m.role == role)
        ]


def load_key_registry(path: Path) -> KeyRegistry:
    """Load and validate a key registry JSON file."""
    if not path.is_file():
        raise KeyLifecycleError(f"Key registry not found: '{path}'")
    try:
        raw = strict_json_loads(path.read_text(encoding="utf-8"))
    except (OSError, LicensingError) as exc:
        raise KeyLifecycleError(f"Failed to read key registry '{path}': {exc}") from exc

    if raw.get("schema_version") != KEY_REGISTRY_SCHEMA_VERSION:
        raise KeyLifecycleError(
            f"Unsupported key registry schema_version: {raw.get('schema_version')!r}"
        )
    raw_keys = raw.get("keys")
    if not isinstance(raw_keys, dict):
        raise KeyLifecycleError("Key registry 'keys' must be a JSON object.")

    parsed: dict[str, KeyMetadata] = {}
    for kid, item in raw_keys.items():
        if not isinstance(item, dict):
            raise KeyLifecycleError(f"Key entry '{kid}' must be a JSON object.")
        role = str(item.get("role") or "")
        status = str(item.get("status") or "")
        if role not in VALID_KEY_ROLES:
            raise KeyLifecycleError(f"Invalid key role for '{kid}': {role!r}")
        if status not in VALID_KEY_STATUSES:
            raise KeyLifecycleError(f"Invalid key status for '{kid}': {status!r}")
        parsed[kid] = KeyMetadata(
            key_id=str(item.get("key_id") or kid),
            role=role,
            owner=str(item.get("owner") or ""),
            status=status,
            created_at_utc=str(item.get("created_at_utc") or ""),
            public_key_path=str(item.get("public_key_path") or ""),
            rotated_from_key_id=item.get("rotated_from_key_id"),
            revoked_at_utc=item.get("revoked_at_utc"),
            revocation_reason=item.get("revocation_reason"),
        )
    return KeyRegistry(schema_version=KEY_REGISTRY_SCHEMA_VERSION, keys=parsed)


def save_key_registry(registry: KeyRegistry, path: Path) -> Path:
    """Persist a key registry deterministically without private key material."""
    if path.is_symlink():
        raise KeyLifecycleError(f"Refusing to write key registry to symlink: '{path}'")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(registry.to_dict(), indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return path


def register_public_key(
    registry: KeyRegistry,
    *,
    public_key_path: Path,
    role: str,
    owner: str,
    allow_existing: bool = False,
) -> KeyMetadata:
    """Register an existing ECDSA public key in the lifecycle registry."""
    if role not in VALID_KEY_ROLES:
        raise KeyLifecycleError(
            f"Unsupported key role {role!r}. Valid roles: {sorted(VALID_KEY_ROLES)}"
        )
    if not owner.strip():
        raise KeyLifecycleError("Key 'owner' must be a non-empty identifier.")
    if not public_key_path.is_file():
        raise KeyLifecycleError(f"Public key not found: '{public_key_path}'")

    pub_b64 = normalize_public_key_b64(public_key_path.read_text(encoding="utf-8"))
    key_id = compute_public_key_id(pub_b64)
    if key_id in registry.keys and not allow_existing:
        raise KeyLifecycleError(
            f"Key '{key_id}' is already registered (refusing accidental replacement)."
        )
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    meta = KeyMetadata(
        key_id=key_id,
        role=role,
        owner=owner.strip(),
        status="active",
        created_at_utc=now_iso,
        public_key_path=str(public_key_path.resolve()),
    )
    registry.keys[key_id] = meta
    return meta


def rotate_ecdsa_keypair(
    registry: KeyRegistry,
    *,
    old_key_id: str,
    new_private_out: Path,
    new_public_out: Path,
    owner: str | None = None,
    overwrite: bool = False,
) -> tuple[KeyMetadata, Path, Path]:
    """
    Rotate an active keypair: generate a new ECDSA P-256 keypair with restricted
    permissions, retire the previous key (`rotated_retired`), and record lineage.
    """
    old_meta = registry.keys.get(old_key_id)
    if old_meta is None:
        raise KeyLifecycleError(f"Cannot rotate unknown key_id: '{old_key_id}'")
    if old_meta.status == "revoked":
        raise KeyLifecycleError(
            f"Refusing to rotate revoked key '{old_key_id}'; register a fresh key instead."
        )

    priv_p, pub_p, new_key_id = generate_ecdsa_keypair(
        new_private_out, new_public_out, overwrite=overwrite
    )
    old_meta.status = "rotated_retired"
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    new_meta = KeyMetadata(
        key_id=new_key_id,
        role=old_meta.role,
        owner=(owner or old_meta.owner).strip(),
        status="active",
        created_at_utc=now_iso,
        public_key_path=str(pub_p.resolve()),
        rotated_from_key_id=old_key_id,
    )
    registry.keys[new_key_id] = new_meta
    return new_meta, priv_p, pub_p


def revoke_key(
    registry: KeyRegistry,
    *,
    key_id: str,
    reason: str = "unspecified",
) -> KeyMetadata:
    """Revoke a managed key in the registry."""
    meta = registry.keys.get(key_id)
    if meta is None:
        raise KeyLifecycleError(f"Cannot revoke unknown key_id: '{key_id}'")
    meta.status = "revoked"
    meta.revoked_at_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    meta.revocation_reason = reason.strip() or "unspecified"
    return meta


@dataclass(frozen=True)
class HardwareKeystoreAssessment:
    """Honest feasibility assessment for hardware-backed key management."""

    host_platform: str
    host_hardware_keystore_supported: bool
    android_tee_strongbox_applicable: str
    host_kms_hsm_required: str
    summary: str


def assess_hardware_backed_keystore() -> HardwareKeystoreAssessment:
    """Return an accurate assessment of hardware-backed key management feasibility."""
    return HardwareKeystoreAssessment(
        host_platform=f"{platform.system()} {platform.release()}",
        host_hardware_keystore_supported=False,
        android_tee_strongbox_applicable=(
            "Android Keystore / StrongBox hardware-backed keys protect on-device "
            "runtime keys on physical Android devices; they are not available to the "
            "host Python build CLI."
        ),
        host_kms_hsm_required=(
            "Host-side build/license/evidence signing keys require external cloud KMS "
            "(AWS KMS, GCP Cloud KMS, Azure Key Vault) or PKCS#11 HSM integration, "
            "which is not bundled in local-only AppShield."
        ),
        summary=(
            "NOT IMPLEMENTED on host: private keys use OS file permissions "
            "(0600 POSIX / Windows ACLs). Hardware-backed host signing remains deferred."
        ),
    )


def validate_key_registry_integrity(registry: KeyRegistry) -> list[str]:
    """Validate structural integrity, rotation lineage, and public-only hygiene.

    Returns a list of error strings; an empty list means the registry passed.
    """
    issues: list[str] = []
    if registry.schema_version != KEY_REGISTRY_SCHEMA_VERSION:
        issues.append(
            f"Unsupported schema_version: {registry.schema_version!r} "
            f"(expected {KEY_REGISTRY_SCHEMA_VERSION!r})."
        )
    for map_key, meta in sorted(registry.keys.items()):
        if meta.key_id != map_key:
            issues.append(
                f"Key entry '{map_key}' has mismatched key_id {meta.key_id!r}."
            )
        if meta.role not in VALID_KEY_ROLES:
            issues.append(f"Key '{map_key}' has invalid role {meta.role!r}.")
        if meta.status not in VALID_KEY_STATUSES:
            issues.append(f"Key '{map_key}' has invalid status {meta.status!r}.")
        if meta.rotated_from_key_id is not None:
            if meta.rotated_from_key_id == meta.key_id:
                issues.append(f"Key '{map_key}' cannot rotate from itself.")
            elif meta.rotated_from_key_id not in registry.keys:
                issues.append(
                    f"Key '{map_key}' references missing rotated_from_key_id "
                    f"'{meta.rotated_from_key_id}'."
                )
        if meta.status == "revoked" and not (meta.revoked_at_utc or "").strip():
            issues.append(f"Revoked key '{map_key}' is missing revoked_at_utc.")
        for field_name, val in (
            ("owner", meta.owner),
            ("public_key_path", meta.public_key_path),
            ("revocation_reason", meta.revocation_reason or ""),
        ):
            if "PRIVATE KEY" in val.upper():
                issues.append(
                    f"Key '{map_key}' field '{field_name}' contains private-key marker."
                )
    return issues


def assess_android_keystore_readiness() -> dict[str, Any]:
    """Honest assessment of Android Keystore and StrongBox support.

    Never claims hardware-backed key protection without live device attestation.
    """
    return {
        "host_platform": f"{platform.system()} {platform.release()}",
        "android_keystore_attestation_verified": False,
        "strongbox_verified": False,
        "status": "REQUIRES_LIVE_DEVICE_ATTESTATION",
        "required_external_inputs": [
            "physical_arm64_device_with_tee_or_strongbox",
            "on_device_key_attestation_certificate_chain",
            "server_side_attestation_verification",
        ],
        "notes": (
            "Host-side AppShield manages metadata and file-backed ECDSA P-256 keys "
            "with OS permissions. Hardware-backed Android Keystore / StrongBox "
            "verification requires executing attestation on a physical device."
        ),
    }
