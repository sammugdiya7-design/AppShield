"""Regression tests for portable verification evidence bundles."""

import hashlib
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from appshield.dex import encode_mutf8
from appshield.evidence_bundle import (
    EvidenceBundleError,
    build_portable_evidence_bundle,
    export_portable_evidence_bundle,
    load_and_validate_evidence_bundle,
)
from appshield.verify import VerificationEngine

pytestmark = pytest.mark.unit


def test_portable_evidence_bundle_redacts_secrets_and_binds_apk_sha256(
    tmp_path: Path,
) -> None:
    apk_path = tmp_path / "app-protected.apk"
    apk_path.write_bytes(b"PK\x03\x04valid-apk-bytes")

    secret = "SUPER_SECRET_VAULT_LITERAL_999"
    bundle = build_portable_evidence_bundle(
        apk_path=apk_path,
        build_id="bld-123",
        vault_applied=True,
        vault_class="com.example.Vault",
        vault_entries_count=1,
        vault_transformed_calls_count=1,
        protected_target_literals=[secret],
        runtime_defense_enabled=True,
        runtime_defense_manifest_authenticated=True,
        licensing_enabled=True,
        expected_package_name="com.example.app",
    )
    bundle_path = export_portable_evidence_bundle(
        bundle, tmp_path / "app-protected.evidence.json"
    )
    raw_text = bundle_path.read_text(encoding="utf-8")
    assert secret not in raw_text
    assert hashlib.sha256(encode_mutf8(secret)).hexdigest() in raw_text

    loaded = load_and_validate_evidence_bundle(bundle_path, apk_path)
    assert loaded["build_id"] == "bld-123"

    # Modify APK -> must fail closed on SHA-256 mismatch
    tampered_apk = tmp_path / "app-tampered.apk"
    tampered_apk.write_bytes(b"PK\x03\x04tampered-apk-bytes")
    with pytest.raises(EvidenceBundleError, match="SHA-256 mismatch"):
        load_and_validate_evidence_bundle(bundle_path, tampered_apk)

    # Corrupted JSON -> must fail closed
    bundle_path.write_text("{not valid json", encoding="utf-8")
    with pytest.raises(EvidenceBundleError):
        load_and_validate_evidence_bundle(bundle_path, apk_path)


def test_check_vlt_01_supports_hashed_targets_and_catches_leaks(tmp_path: Path) -> None:
    apk_path = tmp_path / "app-release.apk"
    apk_path.write_bytes(b"PK\x03\x04stub")
    secret = "VAULT_API_TOKEN_98765"
    secret_hash = hashlib.sha256(encode_mutf8(secret)).hexdigest()

    summary = SimpleNamespace(
        dex_files_count=1,
        total_strings=2,
        total_type_ids=1,
        total_class_defs=1,
        unique_class_descriptors=["Lcom/example/Vault;"],
        class_descriptors_by_dex={"classes.dex": ["Lcom/example/Vault;"]},
        raw_strings=[],
    )

    clean_ev = SimpleNamespace(
        dex_file_count=1,
        vault_classes_found=["Lcom/example/Vault;"],
        vault_dex_files=["classes.dex"],
        vault_invoke_static_count=1,
        has_aes_gcm_cipher_ref=True,
        const_string_raw_bytes=[b"safe_literal"],
        non_structural_raw_bytes=[b"safe_literal"],
    )
    engine = VerificationEngine()
    with (
        patch("appshield.verify.inspect_apk_dex_raw_strings", return_value=[]),
        patch("appshield.verify.inspect_apk_dex", return_value=summary),
        patch("appshield.verify.inspect_apk_dex_vault_evidence", return_value=clean_ev),
    ):
        res_pass = engine.check_vlt_01(
            apk_path,
            vault_applied=True,
            protected_target_hashes=[secret_hash],
        )
    assert res_pass.status == "PASS"
    assert res_pass.details["targets_checked"] == 1

    # Leak present in const-string -> must FAIL
    leak_ev = SimpleNamespace(
        dex_file_count=1,
        vault_classes_found=["Lcom/example/Vault;"],
        vault_dex_files=["classes.dex"],
        vault_invoke_static_count=1,
        has_aes_gcm_cipher_ref=True,
        const_string_raw_bytes=[encode_mutf8(secret)],
        non_structural_raw_bytes=[encode_mutf8(secret)],
    )
    with (
        patch("appshield.verify.inspect_apk_dex_raw_strings", return_value=[]),
        patch("appshield.verify.inspect_apk_dex", return_value=summary),
        patch("appshield.verify.inspect_apk_dex_vault_evidence", return_value=leak_ev),
    ):
        res_fail = engine.check_vlt_01(
            apk_path,
            vault_applied=True,
            protected_target_hashes=[secret_hash],
        )
    assert res_fail.status == "FAIL"
    assert res_fail.details["leaks_detected_count"] == 1
    assert json.dumps(res_fail.details).find(secret) == -1
