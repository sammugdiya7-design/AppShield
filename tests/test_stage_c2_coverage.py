"""Stage C2 coverage, compatibility, and test-classification completeness tests."""

from __future__ import annotations

import ast
import json
import zipfile
from pathlib import Path
from unittest import mock

import pytest

import appshield.verification as pkg_ver
import appshield.verify as facade_ver
from appshield.adapters.flutter import FlutterAndroidAdapter
from appshield.cli import main as cli_main
from appshield.config import (
    AndroidConfig,
    AppShieldConfig,
    InputConfig,
    OutputConfig,
    SigningConfig,
)
from appshield.native_integrity import (
    NATIVE_INTEGRITY_SCHEMA_VERSION,
    NativeIntegrityError,
    build_native_integrity_manifest,
    parse_native_integrity_manifest,
)

pytestmark = pytest.mark.unit


def test_all_test_files_have_tier_markers() -> None:
    """Every test file in tests/ must declare module-level or per-test tier markers."""
    valid_tiers = {"unit", "jvm", "android_build", "android_runtime"}
    tests_dir = Path(__file__).resolve().parent
    missing: list[str] = []
    for path in sorted(tests_dir.glob("test_*.py")):
        src = path.read_text(encoding="utf-8")
        tree = ast.parse(src)
        has_module_mark = "pytestmark" in src and any(t in src for t in valid_tiers)
        if has_module_mark:
            continue
        for node in tree.body:
            if isinstance(node, ast.FunctionDef) and node.name.startswith("test_"):
                decs = ",".join(ast.unparse(d) for d in node.decorator_list)
                if not any(f"pytest.mark.{t}" in decs for t in valid_tiers):
                    missing.append(f"{path.name}::{node.name}")
    assert missing == [], f"Unclassified tests found: {missing}"


def test_verify_facade_and_verification_package_compatibility() -> None:
    """appshield.verify facade preserves identical classes and functions."""
    assert facade_ver.VerificationEngine is pkg_ver.VerificationEngine
    assert facade_ver.VerificationReport is pkg_ver.VerificationReport
    assert facade_ver.ObjectiveCheckResult is pkg_ver.ObjectiveCheckResult
    assert facade_ver.STANDARD_DISCLAIMER == pkg_ver.STANDARD_DISCLAIMER
    assert callable(facade_ver.evaluate_verification_policy)
    assert callable(facade_ver.export_report_json)
    assert callable(facade_ver.format_report_terminal)
    assert callable(facade_ver.format_report_markdown)


def _valid_manifest_dict() -> dict[str, object]:
    return {
        "schema_version": NATIVE_INTEGRITY_SCHEMA_VERSION,
        "project_name": "Demo",
        "build_id": "b1",
        "signing_cert_sha256": "a" * 64,
        "libraries": [
            {
                "abi": "arm64-v8a",
                "name": "libdemo.so",
                "sha256": "b" * 64,
                "size_bytes": 1024,
                "gnu_build_id": "deadbeef",
                "ownership": "included",
            }
        ],
    }


@pytest.mark.parametrize(
    "mutator",
    [
        lambda d: d.update({"schema_version": "99.0"}),
        lambda d: d.update({"project_name": ""}),
        lambda d: d.update({"build_id": 123}),
        lambda d: d.update({"signing_cert_sha256": "not-hex"}),
        lambda d: d.update({"libraries": []}),
        lambda d: d["libraries"].__setitem__(0, "bad"),  # type: ignore[index]
        lambda d: d["libraries"][0].update({"abi": "mips64"}),  # type: ignore[index]
        lambda d: d["libraries"][0].update({"name": "bad/lib.so"}),  # type: ignore[index]
        lambda d: d["libraries"][0].update({"sha256": "short"}),  # type: ignore[index]
        lambda d: d["libraries"][0].update({"size_bytes": True}),  # type: ignore[index]
        lambda d: d["libraries"][0].update({"gnu_build_id": "xyz!"}),  # type: ignore[index]
        lambda d: d["libraries"][0].update({"ownership": "unknown"}),  # type: ignore[index]
        lambda d: d["libraries"].append(dict(d["libraries"][0])),  # type: ignore[union-attr]
    ],
)
def test_parse_native_integrity_manifest_rejects_invalid_schemas(
    mutator: object,
) -> None:
    payload = _valid_manifest_dict()
    mutator(payload)  # type: ignore[operator]
    with pytest.raises(NativeIntegrityError):
        parse_native_integrity_manifest(json.dumps(payload))


def test_parse_native_integrity_manifest_file_and_json_errors(tmp_path: Path) -> None:
    with pytest.raises(NativeIntegrityError, match="not found"):
        parse_native_integrity_manifest(tmp_path / "missing.json")
    with pytest.raises(NativeIntegrityError, match="Malformed"):
        parse_native_integrity_manifest("{bad")
    with pytest.raises(NativeIntegrityError, match="JSON object"):
        parse_native_integrity_manifest("[]")

    empty_apk = tmp_path / "empty.apk"
    with zipfile.ZipFile(empty_apk, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"x")
    with pytest.raises(NativeIntegrityError, match="no .so libraries"):
        build_native_integrity_manifest(
            apk_path=empty_apk, project_name="Demo", build_id="b1"
        )


def test_flutter_adapter_prerequisites_and_error_paths(tmp_path: Path) -> None:
    adapter = FlutterAndroidAdapter()
    with mock.patch("appshield.adapters.flutter.shutil.which", return_value=None):
        checks = adapter.check_prerequisites(tmp_path)
    flutter_chk = next(c for c in checks if c.tool_name == "Flutter SDK (flutter)")
    assert flutter_chk.is_available is False

    # Unsupported directory fails cleanly in stage_and_protect
    bad_proj = tmp_path / "not_flutter"
    bad_proj.mkdir()
    cfg = AppShieldConfig(
        version="1.0",
        project_name="BadFlutter",
        platform="android",
        input=InputConfig(project_dir=bad_proj),
        output=OutputConfig(dir=tmp_path / "out", overwrite_existing=True),
        android=AndroidConfig(signing=SigningConfig(enabled=False)),
    )
    res = adapter.stage_and_protect(cfg)
    assert res.success is False
    assert res.error_message is not None

    # stage_rules delegates into android/ subdir when present
    fl_stage = tmp_path / "fl_stage"
    (fl_stage / "android" / "app").mkdir(parents=True)
    (fl_stage / "android" / "gradlew").write_text("#!/bin/sh\n", encoding="utf-8")
    (fl_stage / "android" / "gradlew.bat").write_text("@echo off\r\n", encoding="utf-8")
    (fl_stage / "android" / "settings.gradle").write_text(
        "include ':app'\n", encoding="utf-8"
    )
    (fl_stage / "android" / "app" / "proguard-rules.pro").write_text(
        "# rules\n", encoding="utf-8"
    )
    (fl_stage / "android" / "app" / "build.gradle").write_text(
        "plugins { id 'com.android.application' }\n"
        "android { buildTypes { release { minifyEnabled true\n"
        "proguardFiles 'proguard-rules.pro' } } }\n",
        encoding="utf-8",
    )
    staged_rules = adapter.stage_rules(fl_stage)
    assert staged_rules.is_file()
    assert staged_rules.parent.name == "app"


def test_cli_keys_evidence_license_and_verify_error_paths(tmp_path: Path) -> None:
    # keys subcommand coverage
    assert cli_main(["keys"]) == 2
    assert cli_main(["keys", "assess-hardware"]) == 0
    reg_path = tmp_path / "reg.json"
    assert cli_main(["keys", "list", "--registry", str(reg_path)]) == 1

    # evidence & license missing subcommands
    assert cli_main(["evidence"]) == 2
    assert cli_main(["license"]) == 2
    assert (
        cli_main(
            [
                "evidence",
                "sign",
                "--evidence",
                str(tmp_path / "missing.json"),
                "--private-key",
                str(tmp_path / "missing.b64"),
            ]
        )
        == 1
    )

    # verify error paths
    assert cli_main(["verify", str(tmp_path / "no_such.apk")]) == 1
    assert cli_main(["verify", str(tmp_path)]) == 1

    apk = tmp_path / "demo.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"manifest")
        zf.writestr("classes.dex", b"dex\n037\x00" + b"\x00" * 104)

    assert cli_main(["verify", str(apk), "-m", str(tmp_path / "missing.txt")]) == 1
    assert cli_main(["verify", str(apk), "-m", str(tmp_path)]) == 1
    assert cli_main(["verify", str(apk), "-c", str(tmp_path / "missing.yaml")]) == 1

    ev = tmp_path / "demo.evidence.json"
    ev.write_text("{}", encoding="utf-8")
    assert (
        cli_main(
            [
                "verify",
                str(apk),
                "--evidence",
                str(ev),
                "--evidence-public-key",
                str(tmp_path / "missing_pub.b64"),
            ]
        )
        == 1
    )

    # Overwrite protection on -o audit_report.json
    existing_out = tmp_path / "report.json"
    existing_out.write_text("existing", encoding="utf-8")
    assert cli_main(["verify", str(apk), "-o", str(existing_out)]) == 1


def test_verification_models_all_status_properties_and_runtime_checks(
    tmp_path: Path,
) -> None:
    """Exercise VerificationReport status properties and runtime_checks branches."""
    from appshield.config import LicensingConfig, OverwriteError, RuntimeDefenseConfig
    from appshield.verification.models import ObjectiveCheckResult, VerificationReport
    from appshield.verification.native_checks import (
        check_jni_01,
        check_nat_01,
        check_nat_16k,
        check_nat_int,
    )
    from appshield.verification.runtime_checks import check_lic_auth_01, check_rtd_01

    def chk(
        cid: str,
        status: str = "PASS",
        outcome: str = "VERIFIED",
        metric: str = "ok",
        details: dict[str, object] | None = None,
    ) -> ObjectiveCheckResult:
        return ObjectiveCheckResult(
            check_id=cid,
            name=cid,
            category="test",
            outcome=outcome,  # type: ignore[arg-type]
            status=status,  # type: ignore[arg-type]
            what_it_proves="p",
            what_it_does_not_prove="np",
            observed_metric=metric,
            details=details or {},
        )

    # Disabled / missing / partial / inconclusive / failed / skipped states
    rep_min = VerificationReport(
        audit_version="1.0",
        project_name="P",
        generated_at="2026-01-01T00:00:00Z",
        artifact={
            "name": "a.apk",
            "sha256": "a" * 64,
            "size_bytes": 1,
            "is_real_build": False,
            "signature_type": "unsigned",
            "verification_enabled": False,
            "data_protection_enabled": True,
            "native_protection_enabled": True,
            "runtime_defense_enabled": True,
            "licensing_enabled": True,
        },
        summary={
            "total_checks": 0,
            "passed": 0,
            "failed": 0,
            "skipped": 0,
            "info": 0,
            "inconclusive": 0,
        },
        objective_checks=[],
        is_verified_protected=False,
        disclaimer="d",
    )
    assert rep_min.vault_verification_status == "MISSING_EVIDENCE"
    assert rep_min.native_verification_status == "MISSING_EVIDENCE"
    assert rep_min.jni_verification_status == "MISSING_EVIDENCE"
    assert rep_min.native_integrity_status == "MISSING_EVIDENCE"
    assert rep_min.runtime_defense_status == "MISSING_EVIDENCE"
    assert rep_min.licensing_status == "MISSING_EVIDENCE"
    assert rep_min.page_size_16k_status == "NOT_RUN"
    assert rep_min.verification_status == "INCOMPLETE (Simulated Build)"
    assert "NOT READY" in rep_min.installation_readiness_status

    rep_ver_off = VerificationReport(
        audit_version="1.0",
        project_name="P",
        generated_at="2026-01-01T00:00:00Z",
        artifact={
            "name": "a.apk",
            "sha256": "a" * 64,
            "size_bytes": 1,
            "is_real_build": True,
            "signature_type": "production_signed",
            "verification_enabled": False,
            "data_protection_enabled": True,
            "native_protection_enabled": True,
            "runtime_defense_enabled": True,
            "licensing_enabled": True,
        },
        summary={
            "total_checks": 6,
            "passed": 0,
            "failed": 0,
            "skipped": 6,
            "info": 0,
            "inconclusive": 0,
        },
        objective_checks=[
            chk("CHK-VLT-01", status="INCONCLUSIVE", outcome="UNSUPPORTED"),
            chk("CHK-NAT-01", status="SKIPPED", outcome="INFORMATIONAL"),
            chk("CHK-JNI-01", status="FAIL", outcome="FAILED"),
            chk("CHK-NAT-INT", status="INCONCLUSIVE", outcome="UNSUPPORTED"),
            chk("CHK-NAT-16K", status="SKIPPED", outcome="INFORMATIONAL"),
            chk("CHK-RTD-01", status="FAIL", outcome="FAILED"),
            chk(
                "CHK-LIC-01",
                status="PASS",
                outcome="VERIFIED",
                details={"runtime_executed": True},
            ),
        ],
        is_verified_protected=False,
        disclaimer="d",
    )
    assert rep_ver_off.verification_status == "REJECTED (Verification Disabled)"
    assert rep_ver_off.vault_verification_status == "INCONCLUSIVE"
    assert rep_ver_off.native_verification_status == "DISCOVERY_ONLY"
    assert rep_ver_off.jni_verification_status == "FAILED"
    assert rep_ver_off.native_integrity_status == "INCONCLUSIVE"
    assert rep_ver_off.page_size_16k_status == "SKIPPED"
    assert rep_ver_off.runtime_defense_status == "FAILED"
    assert rep_ver_off.licensing_status == "ARTIFACT_AND_RUNTIME_VERIFIED"

    # runtime_checks & native_checks disabled/missing paths
    apk = tmp_path / "dummy.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"x")

    rtd_skip = check_rtd_01(
        apk, runtime_defense_config=RuntimeDefenseConfig(enabled=False)
    )
    assert rtd_skip.status == "SKIPPED"
    rtd_fail = check_rtd_01(
        apk, runtime_defense_config=RuntimeDefenseConfig(enabled=True)
    )
    assert rtd_fail.status == "FAIL"

    lic_chk, auth_chk = check_lic_auth_01(
        apk, licensing_config=LicensingConfig(enabled=False)
    )
    assert lic_chk.status == "SKIPPED"
    assert auth_chk.status == "SKIPPED"

    lic_cfg = LicensingConfig(
        enabled=True, mode="enforce", expected_package_name="com.demo"
    )
    lic_fail, auth_fail = check_lic_auth_01(apk, licensing_config=lic_cfg)
    assert lic_fail.status == "FAIL"
    assert auth_fail.status == "FAIL"

    assert check_nat_01(apk, native_protection_config=None).status == "SKIPPED"
    assert check_jni_01(apk, native_protection_config=None).status == "SKIPPED"
    assert check_nat_16k(apk, native_protection_config=None).status == "SKIPPED"
    assert check_nat_int(apk, native_protection_config=None).status == "SKIPPED"

    # android_export report & mapping overwrite error paths
    from appshield.adapters.android_export import (
        export_verification_reports,
        export_verified_release,
    )

    out_dir = tmp_path / "exp_out"
    cfg = AppShieldConfig(
        version="1.0",
        project_name="Exp",
        platform="android",
        input=InputConfig(project_dir=tmp_path),
        output=OutputConfig(dir=out_dir, overwrite_existing=False),
        android=AndroidConfig(signing=SigningConfig(enabled=False)),
    )

    class _FakeManifest:
        def to_json(self, indent: int = 2) -> str:
            return "{}"

    logs: list[str] = []
    dest = export_verification_reports(
        config=cfg,
        verification_report=rep_min,
        native_integrity_manifest=_FakeManifest(),
        rtd_manifest=_FakeManifest(),
        logs=logs,
    )
    assert dest.is_file()
    assert (out_dir / "appshield_native_integrity.json").is_file()
    assert (out_dir / "appshield_runtime_manifest.json").is_file()

    existing_map = tmp_path / "existing_map.txt"
    existing_map.write_text("m", encoding="utf-8")
    with pytest.raises(OverwriteError):
        export_verified_release(
            config=cfg,
            sandbox=None,
            signing_res=None,
            mapping_file=existing_map,
            mapping_out=existing_map,
            target_filename="out.apk",
            provenance_meta={},
            build_res=None,
            expected_fixture_classes=[],
            entries=[],
            vault_ledger=None,
            native_integrity_manifest=None,
            native_ledger=None,
            jni_discovery=None,
            rtd_manifest=None,
            logs=[],
        )
