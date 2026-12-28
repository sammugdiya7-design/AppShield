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
    """Every collected test item (including class methods and mixed modules) must declare a tier marker."""
    valid_tiers = {"unit", "jvm", "android_build", "android_runtime"}
    tests_dir = Path(__file__).resolve().parent
    missing: list[str] = []

    def _has_tier(decs: list[ast.expr]) -> bool:
        txt = ",".join(ast.unparse(d) for d in decs)
        return any(f"pytest.mark.{t}" in txt for t in valid_tiers)

    for path in sorted(tests_dir.glob("test_*.py")):
        src = path.read_text(encoding="utf-8")
        tree = ast.parse(src)
        has_module_mark = any(
            isinstance(n, ast.Assign)
            and any(isinstance(t, ast.Name) and t.id == "pytestmark" for t in n.targets)
            and any(t in ast.unparse(n.value) for t in valid_tiers)
            for n in tree.body
        )
        if has_module_mark:
            continue
        for node in tree.body:
            if (
                isinstance(node, ast.FunctionDef)
                and node.name.startswith("test_")
                and not _has_tier(node.decorator_list)
            ):
                missing.append(f"{path.name}::{node.name}")
            elif isinstance(node, ast.ClassDef) and node.name.startswith("Test"):
                if _has_tier(node.decorator_list):
                    continue
                for sub in node.body:
                    if (
                        isinstance(sub, ast.FunctionDef)
                        and sub.name.startswith("test_")
                        and not _has_tier(sub.decorator_list)
                    ):
                        missing.append(f"{path.name}::{node.name}::{sub.name}")
    assert missing == [], f"Unclassified test items found: {missing}"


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


def test_verify_native_integrity_detects_tampering_and_missing_libs(
    tmp_path: Path,
) -> None:
    """Exercise verify_native_integrity pass, SHA-256 tamper, missing, extra, and cert mismatch."""
    import hashlib
    import struct

    from appshield.elf import EM_AARCH64, ET_DYN, PAGE_SIZE_16K, PF_R, PF_X, PT_LOAD
    from appshield.native_integrity import verify_native_integrity

    # Build a minimal valid ELF64 aarch64 shared library
    ehdr = bytearray(64)
    ehdr[0:4] = b"\x7fELF"
    ehdr[4] = 2  # ELFCLASS64
    ehdr[5] = 1  # ELFDATA2LSB
    ehdr[6] = 1  # EV_CURRENT
    struct.pack_into(
        "<HHIQQQIHHHHHH",
        ehdr,
        16,
        ET_DYN,
        EM_AARCH64,
        1,
        0,
        64,
        0,
        0,
        64,
        56,
        1,
        64,
        0,
        0,
    )
    phdr = struct.pack(
        "<IIQQQQQQ", PT_LOAD, PF_R | PF_X, 0, 0, 0, 120, 120, PAGE_SIZE_16K
    )
    elf_bytes = bytes(ehdr) + phdr

    apk = tmp_path / "nat.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"x")
        zf.writestr("lib/arm64-v8a/libdemo.so", elf_bytes)

    manifest = build_native_integrity_manifest(
        apk_path=apk, project_name="NatDemo", build_id="b1"
    )
    ok_rep = verify_native_integrity(
        apk_path=apk,
        manifest=manifest,
        expected_abis=("arm64-v8a",),
        actual_cert_sha256_override=None,
    )
    assert ok_rep.verified is True
    assert ok_rep.tamper_detected is False

    # Missing expected ABI & injected unexpected library
    apk_extra = tmp_path / "nat_extra.apk"
    with zipfile.ZipFile(apk_extra, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"x")
        zf.writestr("lib/arm64-v8a/libdemo.so", elf_bytes)
        zf.writestr("lib/arm64-v8a/libevil.so", elf_bytes)
    rep_extra = verify_native_integrity(
        apk_path=apk_extra,
        manifest=manifest,
        expected_abis=("arm64-v8a", "x86_64"),
    )
    assert rep_extra.verified is False
    assert any("Unexpected/unregistered" in f for f in rep_extra.failures)
    assert any("Expected ABI(s) missing" in f for f in rep_extra.failures)

    # Tampered library bytes + cert mismatch + missing NativeIntegrityVerifier
    apk_tampered = tmp_path / "nat_tampered.apk"
    with zipfile.ZipFile(apk_tampered, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"x")
        zf.writestr("lib/arm64-v8a/libdemo.so", elf_bytes + b"\x00\x00")
    manifest_signed = parse_native_integrity_manifest(
        json.dumps(
            {
                "schema_version": NATIVE_INTEGRITY_SCHEMA_VERSION,
                "project_name": "NatDemo",
                "build_id": "b1",
                "signing_cert_sha256": hashlib.sha256(b"good").hexdigest(),
                "libraries": [
                    {
                        "abi": "arm64-v8a",
                        "name": "libdemo.so",
                        "sha256": manifest.libraries[0].sha256,
                        "size_bytes": len(elf_bytes),
                        "ownership": "included",
                    }
                ],
            }
        )
    )
    rep_tampered = verify_native_integrity(
        apk_path=apk_tampered,
        manifest=manifest_signed,
        require_runtime_verifier=True,
        dex_summary=None,
        actual_cert_sha256_override=hashlib.sha256(b"evil").hexdigest(),
    )
    assert rep_tampered.verified is False
    assert any("tampered/modified" in f for f in rep_tampered.failures)
    assert any("certificate mismatch" in f for f in rep_tampered.failures)
    assert any("DEX summary unavailable" in f for f in rep_tampered.failures)


def test_android_adapter_validation_and_stage_rules_edge_cases(tmp_path: Path) -> None:
    """Exercise AndroidPipelineAdapter.validate_project and stage_rules error branches."""
    from appshield.adapters.android import AndroidPipelineAdapter
    from appshield.adapters.base import RuleStagingError

    adapter = AndroidPipelineAdapter()
    assert adapter.validate_project(tmp_path / "missing").is_supported is False
    f_not_dir = tmp_path / "file.txt"
    f_not_dir.write_text("x", encoding="utf-8")
    assert adapter.validate_project(f_not_dir).is_supported is False

    with pytest.raises(RuleStagingError, match="does not exist"):
        adapter.stage_rules(tmp_path / "missing_stage")

    # Project with -dontobfuscate in rules fails stage_rules
    proj = tmp_path / "bad_rules_proj"
    (proj / "app").mkdir(parents=True)
    (proj / "gradlew").write_text("#!/bin/sh\n", encoding="utf-8")
    (proj / "gradlew.bat").write_text("@echo off\r\n", encoding="utf-8")
    (proj / "settings.gradle.kts").write_text('include(":app")\n', encoding="utf-8")
    (proj / "app" / "proguard-rules.pro").write_text(
        "-dontobfuscate\n", encoding="utf-8"
    )
    (proj / "app" / "build.gradle.kts").write_text(
        'plugins { id("com.android.application") }\n'
        'android { buildTypes { getByName("release") { isMinifyEnabled = true; '
        'proguardFiles("proguard-rules.pro") } } }\n',
        encoding="utf-8",
    )
    insp = adapter.validate_project(proj)
    assert insp.is_supported is False
    assert any("-dontobfuscate" in e for e in insp.errors)


def test_sandbox_parallel_manifest_and_stage_timings(tmp_path: Path) -> None:
    """Exercise parallel compute_source_manifest (>32 files) and stage_timings_ms."""
    from appshield.sandbox import SandboxManager

    src = tmp_path / "src_many"
    src.mkdir()
    for idx in range(40):
        (src / f"f_{idx:02d}.txt").write_text(f"payload-{idx}", encoding="utf-8")

    with SandboxManager(src, staging_parent=tmp_path / "stg") as sb:
        assert sb.staging_dir.is_dir()
        sb.verify_source_integrity()
        assert "pre_integrity_ms" in sb.last_stage_timings_ms
        assert "file_copy_ms" in sb.last_stage_timings_ms
        assert "post_integrity_ms" in sb.last_stage_timings_ms
        assert sb.initial_manifest is not None
        assert len(sb.initial_manifest.file_hashes) == 40
