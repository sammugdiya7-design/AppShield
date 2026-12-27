"""
Comprehensive unit and integration tests for AppShield System B — Phase B1:
  - Configuration (`DataProtectionConfig`, validation, serialization, defaults)
  - Multi-module Android/Gradle discovery & instrumentation coverage modelling
  - Deterministic pre-R8 target classification & safety/compatibility exclusions
  - Redacted structured diagnostics (zero plaintext target secret exposure)
  - Byte-level DEX Modified UTF-8 (MUTF-8) helpers
  - Verification foundation (`CHK-VLT-01`) & AndroidPipelineAdapter B1 preflight wiring
"""

from __future__ import annotations

import json
import shutil
import zipfile
from collections.abc import Sequence
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from appshield.adapters.android import AndroidPipelineAdapter
from appshield.cli import cmd_verify
from appshield.config import (
    CANONICAL_VERIFICATION_CHECKS,
    CHECK_KEY_TO_ID,
    ConfigValidationError,
    DataProtectionConfig,
    load_config,
    validate_and_parse_config,
)
from appshield.data_protection import (
    TargetCandidate,
    analyze_project_string_targets,
    classify_string_target,
    discover_android_modules,
    extract_source_string_candidates,
)
from appshield.dex import (
    DexParseError,
    create_synthetic_dex,
    decode_mutf8,
    encode_mutf8,
    extract_dex_raw_strings,
    inspect_apk_dex,
    inspect_apk_dex_raw_strings,
    mutf8_utf16_length,
    parse_dex_header,
)
from appshield.gradle import GradleBuildResult, GradleRunner
from appshield.signing import SigningResult
from appshield.verify import VerificationEngine

pytestmark = pytest.mark.unit


def _make_base_raw_config(project_dir: Path, output_dir: Path) -> dict[str, Any]:
    return {
        "version": "1.0",
        "project_name": "B1TestApp",
        "platform": "android",
        "input": {"project_dir": str(project_dir)},
        "output": {"dir": str(output_dir), "overwrite_existing": True},
        "android": {
            "project_type": "gradle",
            "build_variant": "release",
            "gradle_task": "assembleRelease",
            "offline": True,
        },
    }


def _create_android_project(
    root: Path,
    *,
    with_core_library: bool = False,
    with_dynamic_feature: bool = False,
    with_jvm_module: bool = False,
    submodule_local_agp: bool = False,
) -> None:
    root.mkdir(parents=True, exist_ok=True)
    (root / "gradlew").write_text("#!/bin/sh\n", encoding="utf-8")
    (root / "gradlew.bat").write_text("@echo off\r\n", encoding="utf-8")
    includes = ['":app"']
    if with_core_library:
        includes.append('":core"')
    if with_dynamic_feature:
        includes.append('":feature_pay"')
    if with_jvm_module:
        includes.append('":shared_jvm"')

    (root / "settings.gradle.kts").write_text(
        f'rootProject.name = "SampleMulti"\ninclude({", ".join(includes)})\n',
        encoding="utf-8",
    )

    if submodule_local_agp:
        (root / "build.gradle.kts").write_text("// Root has no AGP\n", encoding="utf-8")
        app_plugin_block = 'id("com.android.application") version "8.2.2"'
        lib_plugin_block = 'id("com.android.library") version "8.2.2"'
        dyn_plugin_block = 'id("com.android.dynamic-feature") version "8.2.2"'
    else:
        (root / "build.gradle.kts").write_text(
            'plugins {\n    id("com.android.application") version "8.2.2" apply false\n}\n',
            encoding="utf-8",
        )
        app_plugin_block = 'id("com.android.application")'
        lib_plugin_block = 'id("com.android.library")'
        dyn_plugin_block = 'id("com.android.dynamic-feature")'

    app_dir = root / "app"
    (app_dir / "src" / "main" / "java" / "com" / "acme" / "app").mkdir(
        parents=True, exist_ok=True
    )
    (app_dir / "src" / "main" / "kotlin" / "com" / "acme" / "app").mkdir(
        parents=True, exist_ok=True
    )
    app_deps: list[str] = []
    if with_core_library:
        app_deps.append('    implementation(project(":core"))')
    if with_jvm_module:
        app_deps.append('    implementation(project(":shared_jvm"))')
    deps_block = (
        "\ndependencies {\n" + "\n".join(app_deps) + "\n}\n" if app_deps else ""
    )

    (app_dir / "build.gradle.kts").write_text(
        f"""plugins {{
    {app_plugin_block}
    id("org.jetbrains.kotlin.android")
}}
android {{
    compileSdk = 34
    defaultConfig {{
        minSdk = 24
        targetSdk = 34
    }}
    buildTypes {{
        getByName("release") {{
            isMinifyEnabled = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }}
    }}
}}{deps_block}
""",
        encoding="utf-8",
    )
    (app_dir / "proguard-rules.pro").write_text("# App R8 rules\n", encoding="utf-8")
    (app_dir / "src" / "main" / "AndroidManifest.xml").write_text(
        """<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.acme.app">
    <application>
        <activity android:name=".MainActivity" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity>
    </application>
</manifest>
""",
        encoding="utf-8",
    )
    (
        app_dir / "src" / "main" / "java" / "com" / "acme" / "app" / "SecretHolder.java"
    ).write_text(
        """package com.acme.app;
public class SecretHolder {
    public static final String API_TOKEN = "B1_SECRET_VALUE_Java99";
    public static void lookup() throws Exception {
        Class.forName("com.acme.app.DynamicPlugin");
    }
    public static int switchTest(String mode) {
        switch (mode) {
            case "SWITCH_SENSITIVE_KEY": return 1;
            default: return 0;
        }
    }
}
""",
        encoding="utf-8",
    )
    (
        app_dir / "src" / "main" / "kotlin" / "com" / "acme" / "app" / "VaultSample.kt"
    ).write_text(
        """package com.acme.app
@kotlin.Metadata(d1 = ["KOTLIN_METADATA_SIG_SECRET_CHECK"], d2 = ["VaultSample"])
class VaultSample {
    @com.google.gson.annotations.SerializedName("wire_key_alpha")
    val wireKey: String = "wire_key_alpha"
    val secretEmoji = "B1_SECRET_EMOJI_\U0001f510_VALUE"
    fun interp(x: String): String = "B1_TEMPLATE_SECRET_${x}"
    fun resRef(): Int = R.string.app_name
}
""",
        encoding="utf-8",
    )

    if with_core_library:
        core_dir = root / "core"
        (core_dir / "src" / "main" / "kotlin" / "com" / "acme" / "core").mkdir(
            parents=True, exist_ok=True
        )
        (core_dir / "build.gradle.kts").write_text(
            f'plugins {{\n    {lib_plugin_block}\n    id("org.jetbrains.kotlin.android")\n}}\n',
            encoding="utf-8",
        )
        (
            core_dir
            / "src"
            / "main"
            / "kotlin"
            / "com"
            / "acme"
            / "core"
            / "CoreKeys.kt"
        ).write_text(
            'package com.acme.core\nclass CoreKeys {\n    val coreKey = "CORE_B1_TOKEN_001"\n}\n',
            encoding="utf-8",
        )

    if with_dynamic_feature:
        feat_dir = root / "feature_pay"
        (feat_dir / "src" / "main" / "java" / "com" / "acme" / "pay").mkdir(
            parents=True, exist_ok=True
        )
        (feat_dir / "build.gradle.kts").write_text(
            f"plugins {{\n    {dyn_plugin_block}\n}}\n", encoding="utf-8"
        )
        (
            feat_dir
            / "src"
            / "main"
            / "java"
            / "com"
            / "acme"
            / "pay"
            / "PayModule.java"
        ).write_text(
            'package com.acme.pay;\npublic class PayModule { String p = "PAY_B1_KEY"; }\n',
            encoding="utf-8",
        )

    if with_jvm_module:
        jvm_dir = root / "shared_jvm"
        (jvm_dir / "src" / "main" / "kotlin" / "com" / "acme" / "shared").mkdir(
            parents=True, exist_ok=True
        )
        (jvm_dir / "build.gradle.kts").write_text(
            'plugins {\n    kotlin("jvm")\n}\n', encoding="utf-8"
        )
        (
            jvm_dir
            / "src"
            / "main"
            / "kotlin"
            / "com"
            / "acme"
            / "shared"
            / "Shared.kt"
        ).write_text(
            'package com.acme.shared\nobject Shared { val id = "SHARED_ID" }\n',
            encoding="utf-8",
        )


def _package_apk(dex_map: dict[str, bytes], dest_apk: Path) -> Path:
    dest_apk.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(dest_apk, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in dex_map.items():
            zf.writestr(name, data)
        zf.writestr("AndroidManifest.xml", b"binary-manifest-placeholder")
        zf.writestr("resources.arsc", b"resources-placeholder")
    return dest_apk


class _MockProtectGradleRunner(GradleRunner):
    """Offline mock Gradle runner that generates a valid APK + mapping without Android SDK."""

    def __init__(
        self,
        project_dir: Path,
        dex_strings: list[str],
        dex_classes: list[str] | None = None,
    ) -> None:
        super().__init__(project_dir=project_dir, offline=True, no_daemon=True)
        self.dex_strings = dex_strings
        self.dex_classes = dex_classes or [
            "a.a",
            "a.b",
            "com.acme.app.MainActivity",
        ]
        self.is_simulated = False
        self.called = False

    def run_task(
        self,
        tasks: str | Sequence[str],
        extra_args: Sequence[str] | None = None,
        extra_env: dict[str, str] | None = None,
    ) -> GradleBuildResult:
        self.called = True
        apk_out = (
            self.project_dir
            / "app"
            / "build"
            / "outputs"
            / "apk"
            / "release"
            / "app-release-unsigned.apk"
        )
        mapping_out = (
            self.project_dir
            / "app"
            / "build"
            / "outputs"
            / "mapping"
            / "release"
            / "mapping.txt"
        )
        dex_bytes = create_synthetic_dex(
            classes=self.dex_classes,
            strings=self.dex_strings,
        )
        _package_apk({"classes.dex": dex_bytes}, apk_out)
        mapping_out.parent.mkdir(parents=True, exist_ok=True)
        mapping_out.write_text(
            """# compiler: R8
# compiler_version: 8.2.47
com.acme.app.SecretHolder -> a.a:
    java.lang.String API_TOKEN -> a
    1:2:void lookup() -> a
com.acme.app.VaultSample -> a.b:
    1:2:java.lang.String interp(java.lang.String) -> a
com.acme.app.MainActivity -> com.acme.app.MainActivity:
    1:2:void onCreate(android.os.Bundle) -> onCreate
""",
            encoding="utf-8",
        )
        return GradleBuildResult(
            success=True,
            exit_code=0,
            command=["./gradlew", "assembleRelease"],
            duration_seconds=0.1,
            stdout="BUILD SUCCESSFUL",
            stderr="",
            apk_path=apk_out,
            mapping_file=mapping_out,
            is_simulated=False,
            metadata={"build_id": "mock-b1-build"},
        )


# ---------------------------------------------------------------------------
# 1. Configuration Defaults, Serialization & Validation Tests
# ---------------------------------------------------------------------------


def test_data_protection_config_defaults_and_registry_compatibility(
    tmp_path: Path,
) -> None:
    proj = tmp_path / "proj"
    proj.mkdir()
    raw = _make_base_raw_config(proj, tmp_path / "out")

    cfg = validate_and_parse_config(raw)

    assert cfg.data_protection.enabled is False
    assert cfg.data_protection.selection_mode == "explicit"
    assert cfg.data_protection.max_string_length_bytes == 16_384
    assert cfg.data_protection.fail_on_unsupported is False
    assert cfg.data_protection.emit_diagnostics is True
    assert cfg.data_protection.redact_diagnostics is True

    # Canonical checks MUST remain the 7 baseline checks for backward compatibility
    assert cfg.verification.checks == list(CANONICAL_VERIFICATION_CHECKS)
    assert len(cfg.verification.checks) == 7
    assert CHECK_KEY_TO_ID["vault_verification"] == "CHK-VLT-01"

    as_dict = cfg.to_dict()
    assert as_dict["data_protection"]["enabled"] is False
    assert as_dict["data_protection"]["selection_mode"] == "explicit"


def test_data_protection_config_full_parsing_and_yaml_roundtrip(
    tmp_path: Path,
) -> None:
    proj = tmp_path / "proj"
    proj.mkdir()
    cfg_file = tmp_path / "appshield.yaml"
    cfg_file.write_text(
        f"""
version: "1.0"
project_name: B1YamlTest
platform: android
input:
  project_dir: "{proj.as_posix()}"
output:
  dir: "{(tmp_path / "out").as_posix()}"
data_protection:
  enabled: true
  selection_mode: explicit
  include_packages:
    - com.acme.app
  exclude_packages:
    - com.acme.generated
  exclude_classes:
    - com.acme.app.PublicStrings
  exclude_patterns:
    - ".*#DEBUG_.*"
  explicit_targets:
    - "com.acme.core.Keys#API_TOKEN"
  include_modules:
    - ":app"
    - ":core"
  exclude_modules:
    - ":feature_demo"
  max_string_length_bytes: 8192
  fail_on_unsupported: true
  emit_diagnostics: true
  redact_diagnostics: true
verification:
  checks:
    - build_execution
    - apk_structure
    - symbol_renaming_ratio
    - signature_integrity
    - package_alignment
    - string_pool_inspection
    - structural_decompilation_info
    - vault_verification
""",
        encoding="utf-8",
    )

    loaded = load_config(cfg_file)
    assert loaded.data_protection.enabled is True
    assert loaded.data_protection.selection_mode == "explicit"
    assert loaded.data_protection.include_packages == ["com.acme.app"]
    assert loaded.data_protection.exclude_packages == ["com.acme.generated"]
    assert loaded.data_protection.exclude_classes == ["com.acme.app.PublicStrings"]
    assert loaded.data_protection.exclude_patterns == [".*#DEBUG_.*"]
    assert loaded.data_protection.explicit_targets == ["com.acme.core.Keys#API_TOKEN"]
    assert loaded.data_protection.include_modules == [":app", ":core"]
    assert loaded.data_protection.exclude_modules == [":feature_demo"]
    assert loaded.data_protection.max_string_length_bytes == 8192
    assert loaded.data_protection.fail_on_unsupported is True
    assert "vault_verification" in loaded.verification.checks


@pytest.mark.parametrize(
    ("bad_dp", "expected_substr"),
    [
        ("invalid", "dictionary"),
        ({"unknown_field": True}, "Unknown key"),
        ({"enabled": "yes"}, "boolean"),
        ({"fail_on_unsupported": 1}, "boolean"),
        ({"redact_diagnostics": False}, "redact_diagnostics"),
        ({"selection_mode": "heuristic_secrets"}, "selection_mode"),
        ({"max_string_length_bytes": True}, "integer"),
        ({"max_string_length_bytes": 0}, "between 1 and 65535"),
        ({"max_string_length_bytes": 70000}, "between 1 and 65535"),
        ({"exclude_patterns": ["[unclosed("]}, "Invalid regex"),
        ({"include_packages": ["com/acme/bad"]}, "dot-separated"),
        ({"include_classes": ["   "]}, "empty"),
        ({"include_modules": ["not valid module"]}, "Gradle module paths"),
        (
            {"selection_mode": "all_app_classes", "include_packages": ["com.acme.app"]},
            "Configuration conflict",
        ),
        (
            {
                "selection_mode": "all_app_classes",
                "explicit_targets": ["com.acme.app.Keys#TOKEN"],
            },
            "Configuration conflict",
        ),
        ({"concat_mode": "magic"}, "concat_mode"),
        ({"vault_package": "android.security.v"}, "vault_package"),
        ({"fail_on_partial_coverage": "yes"}, "boolean"),
    ],
)
def test_data_protection_config_validation_rejects_invalid_inputs(
    tmp_path: Path, bad_dp: Any, expected_substr: str
) -> None:
    proj = tmp_path / "proj"
    proj.mkdir()
    raw = _make_base_raw_config(proj, tmp_path / "out")
    raw["data_protection"] = bad_dp

    with pytest.raises(ConfigValidationError, match=expected_substr):
        validate_and_parse_config(raw)


# ---------------------------------------------------------------------------
# 2. MUTF-8 Byte-Level DEX Fidelity Tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "sample",
    [
        "",
        "ascii_token_123",
        "key\x00with_embedded_nul",
        "emoji_🔐_payload_\U0001f680",
        "mixed_\x00_café_€_🔐",
    ],
)
def test_mutf8_roundtrip_and_spec_compliance(sample: str) -> None:
    encoded = encode_mutf8(sample)
    # MUTF-8 must never contain raw 0x00 bytes
    assert b"\x00" not in encoded
    if "\x00" in sample:
        assert b"\xc0\x80" in encoded
    # 4-byte supplementary codepoint expands into two 3-byte CESU-8 surrogates (6 bytes)
    if "\U0001f510" in sample:
        assert b"\xed\xa0\xbd\xed\xb4\x90" in encoded

    assert decode_mutf8(encoded, errors="strict") == sample
    assert mutf8_utf16_length(sample) == len(sample.encode("utf-16-le")) // 2


def test_mutf8_strict_rejects_corrupt_bytes() -> None:
    with pytest.raises(DexParseError):
        decode_mutf8(b"bad\x00nul", errors="strict")
    with pytest.raises(DexParseError):
        decode_mutf8(
            b"\xf0\x9f\x94\x90", errors="strict"
        )  # standard 4-byte UTF-8 != MUTF-8
    # Replace handler survives cleanly
    assert "\ufffd" in decode_mutf8(b"bad\xffend", errors="replace")


def test_dex_raw_string_extraction_preserves_exact_mutf8_bytes(
    tmp_path: Path,
) -> None:
    special_nul = "prefix\x00suffix"
    special_emoji = "token_🔐_live"
    dex_bytes = create_synthetic_dex(
        classes=["com.acme.App"],
        strings=[special_nul, special_emoji],
    )
    header = parse_dex_header(dex_bytes)
    raw_list = extract_dex_raw_strings(dex_bytes, header)
    assert encode_mutf8(special_nul) in raw_list
    assert encode_mutf8(special_emoji) in raw_list

    apk_path = _package_apk({"classes.dex": dex_bytes}, tmp_path / "mutf8.apk")
    apk_raw = inspect_apk_dex_raw_strings(apk_path)
    assert encode_mutf8(special_nul) in apk_raw
    assert encode_mutf8(special_emoji) in apk_raw

    summary = inspect_apk_dex(apk_path)
    assert special_nul in summary.unique_strings
    assert special_emoji in summary.unique_strings


# ---------------------------------------------------------------------------
# 3. Deterministic Classification, Selection, Exclusions & Redaction
# ---------------------------------------------------------------------------


def test_classifier_does_not_guess_secret_sensitivity_in_explicit_mode() -> None:
    cfg = DataProtectionConfig(
        enabled=True,
        selection_mode="explicit",
        include_packages=["com.acme.vault"],
    )
    unselected_secret = TargetCandidate(
        class_name="com.acme.other.AuthConfig",
        field_name="STRIPE_LIVE_SECRET_KEY",
        literal_value="sk_live_MUST_NOT_GUESS",
    )
    res = classify_string_target(unselected_secret, cfg)
    assert res.category == "not_selected_by_policy"
    assert "sk_live_MUST_NOT_GUESS" not in res.reason
    assert res.target_fingerprint is not None

    selected_explicit = TargetCandidate(
        class_name="com.acme.vault.Settings",
        field_name="PUBLIC_LABEL",
        literal_value="HelloWorld",
    )
    res2 = classify_string_target(selected_explicit, cfg)
    assert res2.category == "eligible"


def test_classifier_explicit_target_exclusions_and_pattern_matching() -> None:
    cfg = DataProtectionConfig(
        enabled=True,
        selection_mode="all_app_classes",
        exclude_packages=["com.acme.gen"],
        exclude_classes=["com.acme.app.SkipMe"],
        exclude_patterns=[r".*#DEBUG_.*"],
        exclude_modules=[":excluded_mod"],
    )

    assert (
        classify_string_target(
            TargetCandidate(class_name="com.acme.gen.Helper", literal_value="v"), cfg
        ).category
        == "explicitly_excluded"
    )
    assert (
        classify_string_target(
            TargetCandidate(class_name="com.acme.app.SkipMe", literal_value="v"), cfg
        ).category
        == "explicitly_excluded"
    )
    assert (
        classify_string_target(
            TargetCandidate(
                class_name="com.acme.app.Flags",
                field_name="DEBUG_BANNER",
                literal_value="dbg",
            ),
            cfg,
        ).category
        == "explicitly_excluded"
    )
    assert (
        classify_string_target(
            TargetCandidate(
                class_name="com.acme.feat.F",
                module_name=":excluded_mod",
                literal_value="v",
            ),
            cfg,
        ).category
        == "explicitly_excluded"
    )


def test_classifier_compatibility_categories_and_unsupported_constructs() -> None:
    cfg = DataProtectionConfig(
        enabled=True,
        selection_mode="all_app_classes",
        max_string_length_bytes=128,
    )

    cases = [
        (
            TargetCandidate(class_name="androidx.core.Foo", literal_value="x"),
            "out_of_scope",
        ),
        (
            TargetCandidate(
                class_name="com.acme.app.R$string", literal_value="app_name"
            ),
            "resource_related",
        ),
        (
            TargetCandidate(
                class_name="com.acme.app.ResUser",
                is_resource_related=True,
                literal_value="title_main",
            ),
            "resource_related",
        ),
        (
            TargetCandidate(
                class_name="com.acme.app.KtClass",
                is_kotlin_metadata=True,
                annotation_name="kotlin.Metadata",
                literal_value="d1_blob",
            ),
            "kotlin_metadata_sensitive",
        ),
        (
            TargetCandidate(
                class_name="com.acme.app.Annotated",
                is_annotation_value=True,
                annotation_name="Deprecated",
                literal_value="old api",
            ),
            "annotation_sensitive",
        ),
        (
            TargetCandidate(
                class_name="com.acme.app.Reflector",
                is_reflection_target=True,
                reflection_api="Class.forName",
                literal_value="com.acme.app.PluginImpl",
            ),
            "reflection_sensitive",
        ),
        (
            TargetCandidate(
                class_name="com.acme.app.PayloadDto",
                is_serialization_key=True,
                serialization_framework="SerializedName",
                literal_value="auth_token",
            ),
            "serialization_sensitive",
        ),
        (
            TargetCandidate(
                class_name="com.acme.app.HugeBlob",
                literal_value="A" * 200,
            ),
            "unsupported",
        ),
        (
            TargetCandidate(
                class_name="com.acme.app.ConcatUser",
                bytecode_pattern="invokedynamic_makeConcatWithConstants",
                literal_value="part1_\x01",
            ),
            "eligible",
        ),
        (
            TargetCandidate(
                class_name="com.acme.app.SwitchUser",
                bytecode_pattern="string_switch_case",
                literal_value="CASE_SECRET",
            ),
            "unsupported",
        ),
    ]

    for cand, expected in cases:
        classified = classify_string_target(cand, cfg)
        assert classified.category == expected, (
            f"Expected {expected} for {cand.class_name}, got {classified.category}"
        )

    concat_cand = TargetCandidate(
        class_name="com.acme.app.ConcatUser",
        bytecode_pattern="invokedynamic_makeConcatWithConstants",
        literal_value="part1_\x01",
    )
    assert (
        classify_string_target(
            concat_cand,
            DataProtectionConfig(
                enabled=True, selection_mode="all_app_classes", concat_mode="fail"
            ),
        ).category
        == "unsupported"
    )
    assert (
        classify_string_target(
            concat_cand,
            DataProtectionConfig(
                enabled=True, selection_mode="all_app_classes", concat_mode="exclude"
            ),
        ).category
        == "explicitly_excluded"
    )


def test_diagnostics_never_leak_plaintext_target_secrets(tmp_path: Path) -> None:
    _create_android_project(tmp_path)
    cfg = DataProtectionConfig(
        enabled=True,
        selection_mode="all_app_classes",
        fail_on_unsupported=False,
    )
    report = analyze_project_string_targets(tmp_path, cfg)

    serialized = json.dumps(report.to_redacted_dict(), ensure_ascii=False)
    for secret in (
        "B1_SECRET_VALUE_Java99",
        "B1_SECRET_EMOJI_\U0001f510_VALUE",
        "B1_TEMPLATE_SECRET_",
        "SWITCH_SENSITIVE_KEY",
        "KOTLIN_METADATA_SIG_SECRET_CHECK",
    ):
        assert secret not in serialized, (
            f"Plaintext literal leaked in diagnostics: {secret}"
        )

    # Verify required structured categories were detected cleanly
    assert report.counts_by_category.get("eligible", 0) >= 2
    assert report.counts_by_category.get("kotlin_metadata_sensitive", 0) >= 1
    assert report.counts_by_category.get("serialization_sensitive", 0) >= 1
    assert report.counts_by_category.get("reflection_sensitive", 0) >= 1
    assert report.counts_by_category.get("unsupported", 0) >= 2
    assert report.diagnostics
    for diag in report.diagnostics:
        assert diag.diagnostic_id.startswith("DP-")
        assert diag.reason_code
        assert diag.remediation


# ---------------------------------------------------------------------------
# 4. Multi-Module Discovery & Coverage Modelling Tests
# ---------------------------------------------------------------------------


def test_multi_module_discovery_complete_and_partial_and_collision_risk(
    tmp_path: Path,
) -> None:
    full_multi = tmp_path / "full_multi"
    _create_android_project(full_multi, with_core_library=True, with_jvm_module=True)

    complete_cfg = DataProtectionConfig(enabled=True, selection_mode="all_app_classes")
    disc_complete = discover_android_modules(full_multi, complete_cfg)
    assert disc_complete.app_modules == [":app"]
    assert disc_complete.library_modules == [":core"]
    assert disc_complete.other_jvm_modules == [":shared_jvm"]
    assert disc_complete.coverage_status == "complete"
    assert disc_complete.expected_instrumentation_scope == "ALL"
    assert disc_complete.duplicate_vault_risk is False
    app_mod = next(m for m in disc_complete.modules if m.module_path == ":app")
    assert app_mod.languages == ["java", "kotlin"]

    partial_cfg = DataProtectionConfig(
        enabled=True,
        selection_mode="all_app_classes",
        exclude_modules=[":core"],
    )
    disc_partial = discover_android_modules(full_multi, partial_cfg)
    assert disc_partial.coverage_status == "partial"
    assert ":core" in disc_partial.uncovered_modules

    dyn_proj = tmp_path / "dyn_proj"
    _create_android_project(
        dyn_proj,
        with_core_library=True,
        with_dynamic_feature=True,
        submodule_local_agp=True,
    )
    disc_dyn = discover_android_modules(dyn_proj, complete_cfg)
    assert disc_dyn.coverage_status == "partial"
    assert ":feature_pay" in disc_dyn.uncovered_modules
    assert disc_dyn.duplicate_vault_risk is True
    assert disc_dyn.agp_ownership_scope == "submodule_local"


def test_source_candidate_extraction_cross_module(tmp_path: Path) -> None:
    _create_android_project(tmp_path, with_core_library=True)
    disc = discover_android_modules(tmp_path)
    candidates = extract_source_string_candidates(tmp_path, discovery=disc)
    modules_seen = {c.module_name for c in candidates}
    assert ":app" in modules_seen
    assert ":core" in modules_seen
    assert any(
        c.class_name == "com.acme.core.CoreKeys" and c.field_name == "coreKey"
        for c in candidates
    )


# ---------------------------------------------------------------------------
# 5. Verification Engine (`CHK-VLT-01`) & Adapter Pipeline Integration
# ---------------------------------------------------------------------------


def test_chk_vlt_01_b1_reports_skipped_honestly_without_claiming_encryption(
    tmp_path: Path,
) -> None:
    _create_android_project(tmp_path)
    apk = _package_apk(
        {
            "classes.dex": create_synthetic_dex(
                ["com.acme.app.a"], ["B1_SECRET_VALUE_Java99"]
            )
        },
        tmp_path / "app.apk",
    )
    dp_cfg = DataProtectionConfig(enabled=True, selection_mode="all_app_classes")
    analysis = analyze_project_string_targets(tmp_path, dp_cfg)

    engine = VerificationEngine(project_name="B1HonestTest")
    report = engine.run_all_checks(
        apk_path=apk,
        is_real_build=True,
        data_protection_config=dp_cfg,
        protection_analysis=analysis,
        vault_applied=False,
    )
    vlt = next(c for c in report.objective_checks if c.check_id == "CHK-VLT-01")
    assert vlt.status == "SKIPPED"
    assert vlt.outcome == "UNSUPPORTED"
    assert "NOT implemented" in vlt.observed_metric
    assert vlt.details["vault_applied"] is False
    assert "B1_SECRET_VALUE_Java99" not in json.dumps(vlt.details)


def test_chk_vlt_01_fail_on_unsupported_blocks_and_redacts_secrets(
    tmp_path: Path,
) -> None:
    _create_android_project(tmp_path)
    dp_cfg = DataProtectionConfig(
        enabled=True,
        selection_mode="all_app_classes",
        fail_on_unsupported=True,
    )
    analysis = analyze_project_string_targets(tmp_path, dp_cfg)
    assert analysis.has_blocking_unsupported is True

    engine = VerificationEngine(project_name="B1BlockTest")
    apk = _package_apk(
        {"classes.dex": create_synthetic_dex(["com.acme.app.a"], ["ok"])},
        tmp_path / "app.apk",
    )
    report = engine.run_all_checks(
        apk_path=apk,
        is_real_build=True,
        data_protection_config=dp_cfg,
        protection_analysis=analysis,
        vault_applied=False,
    )
    vlt = next(c for c in report.objective_checks if c.check_id == "CHK-VLT-01")
    assert vlt.status == "FAIL"
    assert vlt.outcome == "FAILED"


def test_chk_vlt_01_future_vault_verification_exact_mutf8_and_leak_variants(
    tmp_path: Path,
) -> None:
    secret_nul = "api\x00secret_v1"
    secret_emoji = "live_🔐_key_99"
    secret_dup = "DUPLICATE_TOKEN_VALUE"
    secret_frag = "SPLIT_FRAGMENT_SECRET"

    proj = tmp_path / "proj"
    _create_android_project(proj)
    dp_cfg = DataProtectionConfig(enabled=True, selection_mode="all_app_classes")
    complete_analysis = analyze_project_string_targets(proj, dp_cfg)

    engine = VerificationEngine(project_name="VaultFoundationTest")

    # 1. Clean APK (none of the protected targets present) -> PASS
    clean_apk = _package_apk(
        {
            "classes.dex": create_synthetic_dex(["a.b"], ["unrelated_ok"]),
            "classes2.dex": create_synthetic_dex(["c.d"], ["another_safe"]),
        },
        tmp_path / "clean.apk",
    )
    res_pass = engine.check_vlt_01(
        clean_apk,
        dp_cfg,
        complete_analysis,
        vault_applied=True,
        protected_target_literals=[secret_nul, secret_emoji, secret_dup, secret_frag],
    )
    assert res_pass.status == "PASS"
    assert res_pass.outcome == "VERIFIED"

    # 2. Exact MUTF-8 NUL & 4-byte emoji leak detection -> FAIL & redacted
    leak_mutf8_apk = _package_apk(
        {"classes.dex": create_synthetic_dex(["a.b"], [secret_nul, secret_emoji])},
        tmp_path / "leak_mutf8.apk",
    )
    res_mutf8 = engine.check_vlt_01(
        leak_mutf8_apk,
        dp_cfg,
        complete_analysis,
        vault_applied=True,
        protected_target_literals=[secret_nul, secret_emoji],
    )
    assert res_mutf8.status == "FAIL"
    assert res_mutf8.details["leaks_detected_count"] == 2
    assert secret_emoji not in json.dumps(res_mutf8.details)
    assert secret_nul not in json.dumps(res_mutf8.details)

    # 3. Duplicate occurrence in classes2.dex -> FAIL
    leak_dup_apk = _package_apk(
        {
            "classes.dex": create_synthetic_dex(["a.b"], ["safe"]),
            "classes2.dex": create_synthetic_dex(["c.d"], [secret_dup]),
        },
        tmp_path / "leak_dup.apk",
    )
    res_dup = engine.check_vlt_01(
        leak_dup_apk,
        dp_cfg,
        complete_analysis,
        vault_applied=True,
        protected_target_literals=[secret_dup],
    )
    assert res_dup.status == "FAIL"
    assert res_dup.details["leaks"][0]["match_type"] == "exact"

    # 4. Substring fragment leak -> FAIL
    leak_frag_apk = _package_apk(
        {
            "classes.dex": create_synthetic_dex(
                ["a.b"], [f"prefix::{secret_frag}::suffix"]
            )
        },
        tmp_path / "leak_frag.apk",
    )
    res_frag = engine.check_vlt_01(
        leak_frag_apk,
        dp_cfg,
        complete_analysis,
        vault_applied=True,
        protected_target_literals=[secret_frag],
    )
    assert res_frag.status == "FAIL"
    assert res_frag.details["leaks"][0]["match_type"] == "substring_fragment"

    # 5. Partial module coverage fails completeness when vault_applied=True
    multi = tmp_path / "multi"
    _create_android_project(multi, with_core_library=True)
    partial_cfg = DataProtectionConfig(
        enabled=True, selection_mode="all_app_classes", exclude_modules=[":core"]
    )
    partial_analysis = analyze_project_string_targets(multi, partial_cfg)
    res_partial = engine.check_vlt_01(
        clean_apk,
        partial_cfg,
        partial_analysis,
        vault_applied=True,
        protected_target_literals=[secret_dup],
    )
    assert res_partial.status == "FAIL"
    assert "partial" in res_partial.observed_metric.lower()


def test_adapter_stage_and_protect_b1_blocking_and_non_blocking(
    tmp_path: Path,
) -> None:
    proj = tmp_path / "proj"
    _create_android_project(proj)

    # 1. fail_on_unsupported=True fails fast before Gradle runs
    out_block = tmp_path / "out_block"
    cfg_block = validate_and_parse_config(
        {
            **_make_base_raw_config(proj, out_block),
            "data_protection": {
                "enabled": True,
                "selection_mode": "all_app_classes",
                "fail_on_unsupported": True,
            },
        }
    )
    runner_block = _MockProtectGradleRunner(proj, dex_strings=["unrelated"])
    adapter = AndroidPipelineAdapter()
    res_block = adapter.stage_and_protect(
        cfg_block, runner=runner_block, allow_simulated=False
    )
    assert res_block.success is False
    assert runner_block.called is False
    assert res_block.metadata["error_type"] == "UnsupportedDataProtectionPattern"
    assert "B1_SECRET_VALUE_Java99" not in json.dumps(res_block.metadata)

    # 2. fail_on_unsupported=False runs baseline build and attaches B1 CHK-VLT-01
    out_ok = tmp_path / "out_ok"
    cfg_ok = validate_and_parse_config(
        {
            **_make_base_raw_config(proj, out_ok),
            "data_protection": {
                "enabled": True,
                "selection_mode": "all_app_classes",
                "fail_on_unsupported": False,
            },
        }
    )
    runner_ok = _MockProtectGradleRunner(proj, dex_strings=["app_runtime_str"])

    def _fake_sign(
        unsigned_apk: Path, output_dir: Path, **kwargs: object
    ) -> SigningResult:
        output_dir.mkdir(parents=True, exist_ok=True)
        final_apk = output_dir / "app-release-unsigned-aligned.apk"
        shutil.copy2(unsigned_apk, final_apk)
        return SigningResult(
            success=True,
            signature_type="unsigned",
            aligned_apk_path=final_apk,
            final_apk_path=final_apk,
            is_aligned=True,
        )

    with (
        patch("appshield.adapters.android.align_and_sign_apk", side_effect=_fake_sign),
        patch("appshield.verify.find_zipalign", return_value=Path("/bin/zipalign")),
        patch("appshield.verify.verify_zipalign", return_value=True),
    ):
        res_no_ledger = adapter.stage_and_protect(
            cfg_ok, runner=runner_ok, allow_simulated=False
        )
        assert runner_ok.called is True
        # Mock runner did not execute --init-script or emit appshield_vault_targets.json,
        # so System B MUST fail honestly instead of faking a Vault pass.
        assert res_no_ledger.success is False
        assert res_no_ledger.is_verified_protected is False
        assert res_no_ledger.verification_report is not None
        assert res_no_ledger.verification_report.summary["total_checks"] == 8
        vlt_checks = [
            c
            for c in res_no_ledger.verification_report.objective_checks
            if c.check_id == "CHK-VLT-01"
        ]
        assert len(vlt_checks) == 1
        assert vlt_checks[0].status == "FAIL"
        assert vlt_checks[0].details["vault_applied"] is False
        assert vlt_checks[0].details["transform_expected"] is True
        assert "data_protection_analysis" in res_no_ledger.metadata
        assert "B1_SECRET_VALUE_Java99" not in json.dumps(res_no_ledger.metadata)

        # 3. Default data_protection.enabled=False preserves 7-check baseline
        out_default = tmp_path / "out_default"
        cfg_default = validate_and_parse_config(
            _make_base_raw_config(proj, out_default)
        )
        runner_default = _MockProtectGradleRunner(proj, dex_strings=["app_runtime_str"])
        res_default = adapter.stage_and_protect(
            cfg_default, runner=runner_default, allow_simulated=False
        )
        assert res_default.success is True
        assert res_default.verification_report is not None
        assert res_default.verification_report.summary["total_checks"] == 7
        assert "data_protection_analysis" not in res_default.metadata


def test_cli_verify_passes_data_protection_config(tmp_path: Path) -> None:
    proj = tmp_path / "proj"
    _create_android_project(proj)
    cfg_file = tmp_path / "cfg.yaml"
    cfg_file.write_text(
        json.dumps(
            {
                **_make_base_raw_config(proj, tmp_path / "out"),
                "data_protection": {
                    "enabled": True,
                    "selection_mode": "explicit",
                    "include_packages": ["com.acme.app"],
                },
            }
        ),
        encoding="utf-8",
    )
    apk = _package_apk(
        {"classes.dex": create_synthetic_dex(["a.b"], ["hello"])},
        tmp_path / "verify_target.apk",
    )
    out_report = tmp_path / "audit.json"
    cmd_verify(
        artifact_path=apk,
        config_path=cfg_file,
        output_path=out_report,
        overwrite=True,
    )
    report_data = json.loads(out_report.read_text(encoding="utf-8"))
    check_ids = [c["check_id"] for c in report_data["objective_checks"]]
    assert "CHK-VLT-01" in check_ids


# ---------------------------------------------------------------------------
# 6. B1 Audit Remediation Regression Tests (Findings 2.1 - 2.4)
# ---------------------------------------------------------------------------


def test_remediation_2_1_chk_vlt_01_refuses_vacuous_pass_when_targets_missing(
    tmp_path: Path,
) -> None:
    apk = _package_apk(
        {"classes.dex": create_synthetic_dex(["a.b"], ["unrelated"])},
        tmp_path / "vacuous.apk",
    )
    engine = VerificationEngine(project_name="VacuousGuard")
    dp_cfg = DataProtectionConfig(enabled=True, selection_mode="all_app_classes")

    res_none = engine.check_vlt_01(
        apk, dp_cfg, vault_applied=True, protected_target_literals=None
    )
    assert res_none.status == "INCONCLUSIVE"
    assert res_none.outcome != "VERIFIED"

    res_empty = engine.check_vlt_01(
        apk, dp_cfg, vault_applied=True, protected_target_literals=[]
    )
    assert res_empty.status == "INCONCLUSIVE"
    assert res_empty.outcome != "VERIFIED"


def test_remediation_2_3_source_classifier_email_kotlin_top_level_and_triple_quotes(
    tmp_path: Path,
) -> None:
    _create_android_project(tmp_path)
    kt_dir = tmp_path / "app" / "src" / "main" / "kotlin" / "com" / "acme" / "app"
    (kt_dir / "TopLevel.kt").write_text(
        '''package com.acme.app

const val SUPPORT_EMAIL = "admin@example.com"
val RAW_CERT = """LINE_ONE_PEM
LINE_TWO_PEM"""

fun readEmail(): String = SUPPORT_EMAIL
''',
        encoding="utf-8",
    )
    debug_dir = tmp_path / "app" / "src" / "debug" / "java" / "com" / "acme" / "app"
    debug_dir.mkdir(parents=True, exist_ok=True)
    (debug_dir / "DebugOnly.java").write_text(
        'package com.acme.app;\npublic class DebugOnly { static String X = "DEBUG_SKIP"; }\n',
        encoding="utf-8",
    )

    disc = discover_android_modules(tmp_path)
    candidates = extract_source_string_candidates(tmp_path, discovery=disc)
    cfg = DataProtectionConfig(enabled=True, selection_mode="all_app_classes")

    email_cands = [c for c in candidates if c.literal_value == "admin@example.com"]
    assert len(email_cands) == 1
    assert email_cands[0].class_name == "com.acme.app.TopLevelKt"
    assert email_cands[0].is_annotation_value is False
    assert classify_string_target(email_cands[0], cfg, disc).category == "eligible"

    raw_cands = [
        c for c in candidates if c.literal_value == "LINE_ONE_PEM\nLINE_TWO_PEM"
    ]
    assert len(raw_cands) == 1
    assert raw_cands[0].class_name == "com.acme.app.TopLevelKt"
    assert classify_string_target(raw_cands[0], cfg, disc).category == "eligible"

    assert all(c.literal_value != "DEBUG_SKIP" for c in candidates)


def test_remediation_2_4_version_catalog_projectdir_and_unlinked_module_partial_coverage(
    tmp_path: Path,
) -> None:
    proj = tmp_path / "catalog_multi"
    (proj / "gradle").mkdir(parents=True, exist_ok=True)
    (proj / "gradle" / "libs.versions.toml").write_text(
        """[plugins]
android-application = { id = "com.android.application", version = "8.2.2" }
android-library = { id = "com.android.library", version = "8.2.2" }
kotlin-android = { id = "org.jetbrains.kotlin.android", version = "1.8.20" }
""",
        encoding="utf-8",
    )
    (proj / "settings.gradle.kts").write_text(
        """rootProject.name = "CatalogMulti"
include(":app", ":custom_lib", ":orphan_lib")
project(":custom_lib").projectDir = file("modules/custom")
""",
        encoding="utf-8",
    )
    (proj / "build.gradle.kts").write_text(
        """plugins {
    alias(libs.plugins.android.application) apply false
    alias(libs.plugins.android.library) apply false
    alias(libs.plugins.kotlin.android) apply false
}
""",
        encoding="utf-8",
    )

    app_src = proj / "app" / "src" / "main" / "java" / "com" / "acme" / "cat"
    app_src.mkdir(parents=True, exist_ok=True)
    (app_src / "AppMain.java").write_text(
        'package com.acme.cat;\nclass AppMain { String s = "CAT_APP"; }\n',
        encoding="utf-8",
    )
    (proj / "app" / "build.gradle.kts").write_text(
        """plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.android)
}
dependencies {
    implementation(project(":custom_lib"))
}
""",
        encoding="utf-8",
    )

    lib_src = (
        proj / "modules" / "custom" / "src" / "main" / "java" / "com" / "acme" / "lib"
    )
    lib_src.mkdir(parents=True, exist_ok=True)
    (lib_src / "LibKey.java").write_text(
        'package com.acme.lib;\nclass LibKey { String k = "CAT_LIB"; }\n',
        encoding="utf-8",
    )
    (proj / "modules" / "custom" / "build.gradle.kts").write_text(
        """plugins {
    alias(libs.plugins.android.library)
}
""",
        encoding="utf-8",
    )

    orphan_src = (
        proj / "orphan_lib" / "src" / "main" / "java" / "com" / "acme" / "orphan"
    )
    orphan_src.mkdir(parents=True, exist_ok=True)
    (orphan_src / "Orphan.java").write_text(
        'package com.acme.orphan;\nclass Orphan { String o = "ORPHAN"; }\n',
        encoding="utf-8",
    )
    (proj / "orphan_lib" / "build.gradle.kts").write_text(
        """plugins {
    alias(libs.plugins.android.library)
}
""",
        encoding="utf-8",
    )

    cfg = DataProtectionConfig(
        enabled=True,
        selection_mode="all_app_classes",
        fail_on_partial_coverage=True,
    )
    disc = discover_android_modules(proj, cfg)
    assert disc.app_modules == [":app"]
    assert ":custom_lib" in disc.library_modules
    assert ":orphan_lib" in disc.library_modules
    custom_info = next(m for m in disc.modules if m.module_path == ":custom_lib")
    orphan_info = next(m for m in disc.modules if m.module_path == ":orphan_lib")
    assert custom_info.linked_to_app is True
    assert orphan_info.linked_to_app is False
    assert disc.coverage_status == "partial"
    assert ":orphan_lib" in disc.uncovered_modules

    report = analyze_project_string_targets(proj, cfg)
    assert report.has_blocking_partial_coverage is True
