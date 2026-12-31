"""Targeted coverage and stability tests for Stage E1 priority modules."""

from __future__ import annotations

import json
from argparse import Namespace
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

from appshield.auth_store import AuthStoreError, SQLiteAuthStore
from appshield.cli import cmd_evidence, cmd_keys, cmd_verify, main
from appshield.config import VerificationConfig
from appshield.key_lifecycle import (
    KeyLifecycleError,
    KeyMetadata,
    KeyRegistry,
    load_key_registry,
    register_public_key,
    revoke_key,
    rotate_ecdsa_keypair,
    save_key_registry,
    validate_key_registry_integrity,
)
from appshield.licensing import generate_ecdsa_keypair
from appshield.verification.models import ObjectiveCheckResult, VerificationReport
from appshield.verify_policy import evaluate_verification_policy


def test_key_lifecycle_error_and_integrity_branches(tmp_path: Path) -> None:
    missing_reg = tmp_path / "missing.json"
    with pytest.raises(KeyLifecycleError):
        load_key_registry(missing_reg)

    bad_schema = tmp_path / "bad_schema.json"
    bad_schema.write_text(
        json.dumps({"schema_version": "9.9", "keys": {}}), encoding="utf-8"
    )
    with pytest.raises(KeyLifecycleError):
        load_key_registry(bad_schema)

    bad_keys = tmp_path / "bad_keys.json"
    bad_keys.write_text(
        json.dumps({"schema_version": "1.0", "keys": []}), encoding="utf-8"
    )
    with pytest.raises(KeyLifecycleError):
        load_key_registry(bad_keys)

    bad_role = tmp_path / "bad_role.json"
    bad_role.write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "keys": {"k1": {"role": "invalid", "status": "active"}},
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(KeyLifecycleError):
        load_key_registry(bad_role)

    bad_status = tmp_path / "bad_status.json"
    bad_status.write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "keys": {"k1": {"role": "license_signing", "status": "bogus"}},
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(KeyLifecycleError):
        load_key_registry(bad_status)

    reg = KeyRegistry()
    with pytest.raises(KeyLifecycleError):
        register_public_key(
            reg, public_key_path=tmp_path / "no.pem", role="bad", owner="ci"
        )
    with pytest.raises(KeyLifecycleError):
        register_public_key(
            reg, public_key_path=tmp_path / "no.pem", role="license_signing", owner="  "
        )
    with pytest.raises(KeyLifecycleError):
        register_public_key(
            reg, public_key_path=tmp_path / "no.pem", role="license_signing", owner="ci"
        )

    priv1 = tmp_path / "k1.priv"
    pub1 = tmp_path / "k1.pub"
    generate_ecdsa_keypair(priv1, pub1)
    meta = register_public_key(
        reg, public_key_path=pub1, role="license_signing", owner="ci"
    )
    assert len(reg.active_keys(role="license_signing")) == 1

    with pytest.raises(KeyLifecycleError):
        register_public_key(
            reg, public_key_path=pub1, role="license_signing", owner="ci"
        )

    with pytest.raises(KeyLifecycleError):
        rotate_ecdsa_keypair(
            reg,
            old_key_id="unknown",
            new_private_out=tmp_path / "k2.priv",
            new_public_out=tmp_path / "k2.pub",
        )

    revoke_key(reg, key_id=meta.key_id, reason="compromised")
    assert meta.key_id in reg.revoked_key_ids()
    with pytest.raises(KeyLifecycleError):
        rotate_ecdsa_keypair(
            reg,
            old_key_id=meta.key_id,
            new_private_out=tmp_path / "k2.priv",
            new_public_out=tmp_path / "k2.pub",
        )
    with pytest.raises(KeyLifecycleError):
        revoke_key(reg, key_id="unknown", reason="none")

    reg_path = tmp_path / "reg.json"
    save_key_registry(reg, reg_path)
    loaded = load_key_registry(reg_path)
    assert loaded.keys[meta.key_id].status == "revoked"

    bad_reg = KeyRegistry(
        schema_version="2.0",
        keys={
            "a": KeyMetadata(
                key_id="b",
                role="bad_role",
                owner="BEGIN PRIVATE KEY",
                status="revoked",
                created_at_utc="",
                public_key_path="pub",
                rotated_from_key_id="b",
            )
        },
    )
    issues = validate_key_registry_integrity(bad_reg)
    assert len(issues) >= 5


def test_verify_policy_advisory_and_strict_branches() -> None:
    def _chk(
        cid: str, status: str = "PASS", outcome: str = "VERIFIED"
    ) -> ObjectiveCheckResult:
        return ObjectiveCheckResult(
            check_id=cid,
            name=cid,
            category="cat",
            outcome=outcome,  # type: ignore[arg-type]
            status=status,  # type: ignore[arg-type]
            what_it_proves="p",
            what_it_does_not_prove="np",
            observed_metric="m",
        )

    base_checks = [_chk("CHK-APK-01"), _chk("CHK-SYM-01"), _chk("CHK-ALN-01")]
    for prov, expected_auth in (
        ("UNVERIFIED_SIDECAR", "UNVERIFIED"),
        ("MISSING", "MISSING"),
        ("IN_MEMORY", "IN_MEMORY"),
    ):
        rep = VerificationReport(
            audit_version="1.0",
            project_name="P",
            generated_at="2026-01-01T00:00:00Z",
            artifact={
                "signature_type": "unsigned",
                "evidence_provenance": prov,
                "is_real_build": False,
            },
            summary={},
            objective_checks=base_checks,
            is_verified_protected=False,
            disclaimer="d",
        )
        adv = evaluate_verification_policy(
            rep, VerificationConfig(enabled=True), strict=False
        )
        assert adv.command_exit_code == 0
        assert adv.status_label == "STATIC_PASSED"
        assert adv.evidence_authenticity == expected_auth

        strict_res = evaluate_verification_policy(
            rep, VerificationConfig(enabled=True), strict=True
        )
        assert strict_res.command_exit_code == 1
        assert strict_res.status_label == "REJECTED"


def test_cli_error_paths_and_subcommands(tmp_path: Path) -> None:
    assert main(["info"]) == 0
    assert main(["keys", "assess-hardware"]) == 0
    assert cmd_keys(Namespace(keys_command=None)) == 2
    assert (
        cmd_keys(Namespace(keys_command="list", registry=tmp_path / "missing.json"))
        == 1
    )
    assert cmd_evidence(Namespace(evidence_command=None)) == 2
    assert (
        cmd_verify(
            artifact_path=tmp_path / "missing.apk",
            mapping_file=None,
            config_path=None,
            output_path=None,
            overwrite=False,
        )
        == 1
    )


def test_sqlite_auth_store_backup_and_restore(tmp_path: Path) -> None:
    db_path = tmp_path / "auth.db"
    backup_path = tmp_path / "backup.db"
    with SQLiteAuthStore(db_path) as store:
        assert store.schema_version() == 1
        store.backup_to(backup_path)
    assert backup_path.is_file()

    with pytest.raises(AuthStoreError):
        SQLiteAuthStore.restore_from(tmp_path / "nonexistent.db", db_path)
