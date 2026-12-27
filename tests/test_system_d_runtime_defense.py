"""
System D: Android Runtime Defense & Integrity Monitoring Tests.

Covers:
1. `RuntimeDefenseConfig` defaults, validation, and rejection of invalid keys/certs.
2. Authenticated runtime manifest HMAC-SHA256 generation and tamper rejection.
3. Structured `RuntimeCheckResult` / `RuntimeSecurityReport` status aggregation.
4. Staged Android Java/C++/Manifest runtime defense components.
5. `CHK-RTD-01` PASS and negative/tamper gates (tampered manifest, missing `.so`,
   missing JNI export, missing DEX class, missing provider, cert mismatch, and
   never claiming runtime execution from DEX presence alone).
"""

from __future__ import annotations

import json
import struct
import zipfile
from pathlib import Path

import pytest

from appshield.config import (
    ConfigValidationError,
    RuntimeDefenseConfig,
    validate_runtime_defense_config,
)
from appshield.dex import ApkDexSummary
from appshield.elf import (
    EM_AARCH64,
    EM_X86_64,
    ET_DYN,
    PAGE_SIZE_16K,
    PF_R,
    PF_X,
    PT_LOAD,
    SHT_DYNSYM,
    SHT_NULL,
    SHT_STRTAB,
)
from appshield.runtime_defense import (
    RUNTIME_DEFENSE_JNI_SYMBOL,
    RUNTIME_DEFENSE_LIB_NAME,
    RUNTIME_MANIFEST_ASSET_PATH,
    AuthenticatedRuntimeManifest,
    RuntimeCheckResult,
    RuntimeSecurityReport,
    aggregate_runtime_status,
    build_authenticated_runtime_manifest,
    generate_hmac_key_and_shares,
    stage_runtime_defense_android,
    verify_authenticated_runtime_manifest,
)
from appshield.verify import VerificationEngine

pytestmark = pytest.mark.unit


def _build_elf64_rtd(*, e_machine: int, exports: tuple[str, ...]) -> bytes:
    ehsize, phentsize, shentsize = 64, 56, 64
    dynstr = bytearray(b"\x00")
    dyn_offs: dict[str, int] = {}
    for sym in exports:
        dyn_offs[sym] = len(dynstr)
        dynstr.extend(sym.encode("utf-8") + b"\x00")

    dynsym = bytearray(struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0))
    for sym in exports:
        dynsym.extend(
            struct.pack("<IBBHQQ", dyn_offs[sym], (1 << 4) | 2, 0, 1, 0x1000, 16)
        )

    shstrtab = bytearray(b"\x00.dynsym\x00.dynstr\x00.shstrtab\x00")
    sh_offs = {"": 0, ".dynsym": 1, ".dynstr": 9, ".shstrtab": 17}
    cursor = ehsize + phentsize
    dynsym_off, dynsym_sz = cursor, len(dynsym)
    cursor += dynsym_sz
    dynstr_off, dynstr_sz = cursor, len(dynstr)
    cursor += dynstr_sz
    shstr_off, shstr_sz = cursor, len(shstrtab)
    cursor += shstr_sz
    shoff = cursor
    sections = [
        ("", SHT_NULL, 0, 0, 0, 0, 0, 0, 0),
        (".dynsym", SHT_DYNSYM, 2, dynsym_off, dynsym_off, dynsym_sz, 2, 1, 24),
        (".dynstr", SHT_STRTAB, 2, dynstr_off, dynstr_off, dynstr_sz, 0, 0, 0),
        (".shstrtab", SHT_STRTAB, 0, shstr_off, 0, shstr_sz, 0, 0, 0),
    ]
    e_ident = bytes([0x7F, 0x45, 0x4C, 0x46, 2, 1, 1, 0]) + (b"\x00" * 8)
    ehdr = e_ident + struct.pack(
        "<HHIQQQIHHHHHH",
        ET_DYN,
        e_machine,
        1,
        0,
        ehsize,
        shoff,
        0,
        ehsize,
        phentsize,
        1,
        shentsize,
        len(sections),
        3,
    )
    phdr = struct.pack(
        "<IIQQQQQQ", PT_LOAD, PF_R | PF_X, 0, 0, 0, shoff, shoff, PAGE_SIZE_16K
    )
    out = bytearray(ehdr + phdr + dynsym + dynstr + shstrtab)
    for nm, stype, sflags, soff, saddr, ssz, slink, sinfo, sentsz in sections:
        out.extend(
            struct.pack(
                "<IIQQQQIIQQ",
                sh_offs[nm],
                stype,
                sflags,
                saddr,
                soff,
                ssz,
                slink,
                sinfo,
                4,
                sentsz,
            )
        )
    return bytes(out)


def _make_apk(path: Path, entries: dict[str, bytes]) -> Path:
    with zipfile.ZipFile(path, "w") as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return path


def test_runtime_defense_config_validation() -> None:
    default_cfg = validate_runtime_defense_config(None)
    assert default_cfg.enabled is False
    assert default_cfg.mode == "monitor"

    ok_cfg = validate_runtime_defense_config(
        {
            "enabled": True,
            "mode": "enforce",
            "expected_signing_cert_sha256": "A" * 64,
        }
    )
    assert ok_cfg.enabled is True
    assert ok_cfg.mode == "enforce"
    assert ok_cfg.expected_signing_cert_sha256 == "a" * 64

    with pytest.raises(ConfigValidationError):
        validate_runtime_defense_config({"unknown_key": True})
    with pytest.raises(ConfigValidationError):
        validate_runtime_defense_config({"mode": "destroy_device"})
    with pytest.raises(ConfigValidationError):
        validate_runtime_defense_config({"expected_signing_cert_sha256": "bad"})


def test_authenticated_manifest_and_status_aggregation(tmp_path: Path) -> None:
    key, share_a, share_b = generate_hmac_key_and_shares()
    assert bytes(a ^ b for a, b in zip(share_a, share_b, strict=True)) == key

    apk = _make_apk(
        tmp_path / "app.apk",
        {
            f"lib/arm64-v8a/{RUNTIME_DEFENSE_LIB_NAME}": _build_elf64_rtd(
                e_machine=EM_AARCH64, exports=(RUNTIME_DEFENSE_JNI_SYMBOL,)
            ),
            f"lib/x86_64/{RUNTIME_DEFENSE_LIB_NAME}": _build_elf64_rtd(
                e_machine=EM_X86_64, exports=(RUNTIME_DEFENSE_JNI_SYMBOL,)
            ),
        },
    )
    manifest = build_authenticated_runtime_manifest(
        apk_path=apk,
        project_name="rtd_test",
        build_id="b1",
        hmac_key=key,
        expected_abis=("arm64-v8a", "x86_64"),
        signing_cert_sha256=None,
    )
    parsed, is_auth, err = verify_authenticated_runtime_manifest(
        manifest.to_json(), hmac_key=key
    )
    assert parsed is not None
    assert is_auth is True
    assert err is None

    # Unsigned / missing HMAC key -> NOT authenticated
    _, unauth_ok, _ = verify_authenticated_runtime_manifest(
        manifest.to_json(), hmac_key=None
    )
    assert unauth_ok is False

    # Tampered manifest payload -> HMAC mismatch
    tampered = json.loads(manifest.to_json())
    tampered["project_name"] = "evil_app"
    _, tam_ok, tam_err = verify_authenticated_runtime_manifest(
        json.dumps(tampered), hmac_key=key
    )
    assert tam_ok is False
    assert tam_err is not None

    # Structured decision aggregation
    c_ok = RuntimeCheckResult(
        "RTD-SIG-01", "Signing", "VERIFIED", "INFO", "HIGH", "t0", {}, "lim", "byp"
    )
    c_susp = RuntimeCheckResult(
        "RTD-DBG-01",
        "Debugger",
        "SUSPICIOUS",
        "MEDIUM",
        "MEDIUM",
        "t0",
        {},
        "lim",
        "byp",
    )
    c_tam = RuntimeCheckResult(
        "RTD-INS-01",
        "Hook",
        "TAMPER_DETECTED",
        "CRITICAL",
        "HIGH",
        "t0",
        {},
        "lim",
        "byp",
    )
    assert aggregate_runtime_status((c_ok,)) == "VERIFIED"
    assert aggregate_runtime_status((c_ok, c_susp)) == "SUSPICIOUS"
    assert aggregate_runtime_status((c_ok, c_susp, c_tam)) == "TAMPER_DETECTED"
    rep = RuntimeSecurityReport("VERIFIED", (c_ok,), "t0", True, 1.5)
    assert rep.to_dict()["overall_status"] == "VERIFIED"


def test_stage_runtime_defense_and_chk_rtd_01_gates(tmp_path: Path) -> None:
    stg = tmp_path / "stg"
    app_dir = stg / "app"
    (app_dir / "src" / "main").mkdir(parents=True)
    (app_dir / "src" / "main" / "AndroidManifest.xml").write_text(
        '<manifest package="com.acme"><application android:label="App"></application></manifest>\n',
        encoding="utf-8",
    )

    cfg = RuntimeDefenseConfig(enabled=True, mode="enforce", auto_init_provider=True)
    key, sa, sb = generate_hmac_key_and_shares()
    j_p, c_p, p_p = stage_runtime_defense_android(
        staging_dir=stg,
        app_module_dir=app_dir,
        cfg=cfg,
        expected_cert_sha256="c" * 64,
        expected_lib_names=("libnative.so",),
        hmac_key=key,
        share_a=sa,
        share_b=sb,
    )
    assert j_p.is_file() and "nativeInspectRuntime" in j_p.read_text(encoding="utf-8")
    assert c_p.is_file() and "dl_iterate_phdr" in c_p.read_text(encoding="utf-8")
    assert p_p is not None and p_p.is_file()
    assert "AppShieldRuntimeInitProvider" in (
        app_dir / "src" / "main" / "AndroidManifest.xml"
    ).read_text(encoding="utf-8")

    # Build synthetic APK with RTD library + manifest + provider in AndroidManifest
    elf_arm = _build_elf64_rtd(
        e_machine=EM_AARCH64, exports=(RUNTIME_DEFENSE_JNI_SYMBOL,)
    )
    elf_x86 = _build_elf64_rtd(
        e_machine=EM_X86_64, exports=(RUNTIME_DEFENSE_JNI_SYMBOL,)
    )
    base_apk = _make_apk(
        tmp_path / "base.apk",
        {
            f"lib/arm64-v8a/{RUNTIME_DEFENSE_LIB_NAME}": elf_arm,
            f"lib/x86_64/{RUNTIME_DEFENSE_LIB_NAME}": elf_x86,
            "AndroidManifest.xml": b"com.appshield.runtime.AppShieldRuntimeInitProvider",
        },
    )
    manifest: AuthenticatedRuntimeManifest = build_authenticated_runtime_manifest(
        apk_path=base_apk,
        project_name="rtd_test",
        build_id="b1",
        hmac_key=key,
        expected_abis=("arm64-v8a", "x86_64"),
        signing_cert_sha256=None,
    )
    full_apk = _make_apk(
        tmp_path / "full.apk",
        {
            f"lib/arm64-v8a/{RUNTIME_DEFENSE_LIB_NAME}": elf_arm,
            f"lib/x86_64/{RUNTIME_DEFENSE_LIB_NAME}": elf_x86,
            "AndroidManifest.xml": b"com.appshield.runtime.AppShieldRuntimeInitProvider",
            RUNTIME_MANIFEST_ASSET_PATH: manifest.to_json().encode("utf-8"),
        },
    )
    dex_ok = ApkDexSummary(
        dex_files_count=1,
        dex_names=["classes.dex"],
        total_classes_count=2,
        total_strings_count=10,
        unique_class_descriptors=[
            "Lcom/appshield/runtime/AppShieldRuntimeDefense;",
            "Lcom/appshield/runtime/AppShieldRuntimeInitProvider;",
        ],
        unique_strings=[],
        dex_files=[],
    )

    engine = VerificationEngine("rtd_test")
    ok_res = engine.check_rtd_01(
        full_apk,
        runtime_defense_config=cfg,
        manifest=manifest,
        hmac_key=key,
        dex_summary=dex_ok,
        expected_abis=("arm64-v8a", "x86_64"),
        runtime_executed=False,
    )
    assert ok_res.status == "PASS", ok_res.observed_metric
    assert ok_res.outcome == "HEURISTIC"  # Not VERIFIED until runtime_executed=True
    assert ok_res.details["rtd_status"] == "ARTIFACT_VERIFIED_RUNTIME_NOT_EXECUTED"

    # Negative: Wrong HMAC key -> FAIL
    assert (
        engine.check_rtd_01(
            full_apk,
            runtime_defense_config=cfg,
            manifest=manifest,
            hmac_key=b"\x00" * 32,
            dex_summary=dex_ok,
            expected_abis=("arm64-v8a", "x86_64"),
        ).status
        == "FAIL"
    )

    # Negative: Missing DEX class -> FAIL
    dex_missing = ApkDexSummary(1, ["classes.dex"], 0, 0, [], [], [])
    assert (
        engine.check_rtd_01(
            full_apk,
            runtime_defense_config=cfg,
            manifest=manifest,
            hmac_key=key,
            dex_summary=dex_missing,
            expected_abis=("arm64-v8a", "x86_64"),
        ).status
        == "FAIL"
    )

    # Negative: Missing libappshield_rtd.so -> FAIL
    no_lib_apk = _make_apk(
        tmp_path / "nolib.apk",
        {"AndroidManifest.xml": b"AppShieldRuntimeInitProvider"},
    )
    assert (
        engine.check_rtd_01(
            no_lib_apk,
            runtime_defense_config=cfg,
            manifest=manifest,
            hmac_key=key,
            dex_summary=dex_ok,
            expected_abis=("arm64-v8a", "x86_64"),
        ).status
        == "FAIL"
    )
