"""Regression tests for System B + C/D CHK-VLT-01 compatibility."""

from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from appshield.verify import VerificationEngine

pytestmark = pytest.mark.unit


def _make_stub_apk_and_summaries(
    tmp_path: Path,
    *,
    non_structural_raw_bytes: list[bytes],
    const_string_raw_bytes: list[bytes],
) -> tuple[Path, SimpleNamespace, SimpleNamespace]:
    apk_path = tmp_path / "app-release.apk"
    apk_path.write_bytes(b"PK\x03\x04stub")

    summary = SimpleNamespace(
        dex_files_count=1,
        total_strings=len(non_structural_raw_bytes),
        total_type_ids=1,
        total_class_defs=1,
        unique_class_descriptors=["Lcom/example/Vault;"],
        class_descriptors_by_dex={"classes.dex": ["Lcom/example/Vault;"]},
        raw_strings=[],
    )
    evidence = SimpleNamespace(
        dex_file_count=1,
        vault_classes_found=["Lcom/example/Vault;"],
        vault_dex_files=["classes.dex"],
        vault_invoke_static_count=1,
        has_aes_gcm_cipher_ref=True,
        const_string_raw_bytes=const_string_raw_bytes,
        non_structural_raw_bytes=non_structural_raw_bytes,
    )
    return apk_path, summary, evidence


def test_check_vlt_01_ignores_1byte_non_bytecode_and_excluded_loadlibrary(
    tmp_path: Path,
) -> None:
    """1-byte delimiter in non_structural_raw_bytes and excluded System.loadLibrary name must not false-positive."""
    apk_path, summary, evidence = _make_stub_apk_and_summaries(
        tmp_path,
        non_structural_raw_bytes=[
            b":",
            b"libappshield_native_sample.so",
            b"other_ok",
        ],
        const_string_raw_bytes=[b"other_ok"],
    )
    engine = VerificationEngine()
    with (
        patch("appshield.verify.inspect_apk_dex_raw_strings", return_value=[]),
        patch("appshield.verify.inspect_apk_dex", return_value=summary),
        patch(
            "appshield.verify.inspect_apk_dex_vault_evidence",
            return_value=evidence,
        ),
    ):
        res = engine.check_vlt_01(
            apk_path,
            vault_applied=True,
            protected_target_literals=[
                ":",
                "appshield_native_sample",
                "SECRET_TOKEN_XYZ",
            ],
            excluded_structural_targets={"appshield_native_sample"},
        )
    assert res.status == "PASS"
    assert res.outcome == "VERIFIED"


def test_check_vlt_01_still_catches_real_secret_and_1byte_const_string(
    tmp_path: Path,
) -> None:
    """Real secret in non_structural_raw_bytes and 1-byte literal in const-string bytecode must still FAIL."""
    apk_path, summary, evidence = _make_stub_apk_and_summaries(
        tmp_path,
        non_structural_raw_bytes=[b":", b"VAULT_API_TOKEN_98765"],
        const_string_raw_bytes=[b":"],
    )
    engine = VerificationEngine()
    with (
        patch("appshield.verify.inspect_apk_dex_raw_strings", return_value=[]),
        patch("appshield.verify.inspect_apk_dex", return_value=summary),
        patch(
            "appshield.verify.inspect_apk_dex_vault_evidence",
            return_value=evidence,
        ),
    ):
        res = engine.check_vlt_01(
            apk_path,
            vault_applied=True,
            protected_target_literals=[":", "VAULT_API_TOKEN_98765"],
        )
    assert res.status == "FAIL"
    assert res.outcome == "FAILED"
    assert res.details["leaks_detected_count"] == 2
