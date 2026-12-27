"""
System C4: JNI Protection, R8 Compatibility & Verification Tests.

Covers:
1. Java/Kotlin JNI discovery (static, dynamic RegisterNatives, overloaded,
   escaped names, nested/inner classes, multi-package, multi-module, loadLibrary).
2. Unsupported registration pattern detection (incomplete_coverage, fail-closed).
3. Targeted R8 keep-rule generation (without globally disabling R8).
4. DEX proto_ids descriptor extraction (`extract_dex_native_method_details`).
5. `CHK-JNI-01` PASS and all negative/failure gates (missing static export,
   wrong RegisterNatives signature, incorrect registration, missing JNI_OnLoad,
   R8-renamed JNI class/method, missing .so, ABI mismatch, partial/unsupported
   patterns, and source-only non-PASS invariant).
"""

from __future__ import annotations

import struct
import zipfile
from pathlib import Path

import pytest

from appshield.config import NativeProtectionConfig
from appshield.dex import (
    ACC_NATIVE,
    DEX_MAGIC,
    ENDIAN_CONSTANT,
    extract_apk_native_method_details,
)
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
from appshield.jni_protection import (
    compute_overloaded_jni_symbol_name,
    discover_jni_project,
    generate_jni_r8_keep_rules,
    verify_jni_compatibility,
)
from appshield.native_discovery import discover_native_project
from appshield.verify import VerificationEngine

pytestmark = pytest.mark.unit


def _encode_uleb128(value: int) -> bytes:
    out = bytearray()
    while True:
        b = value & 0x7F
        value >>= 7
        if value:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def _build_native_dex(
    methods: list[tuple[str, str, str, str]],
) -> bytes:
    """
    Build a minimal valid DEX 035 containing `ACC_NATIVE` methods with exact
    `proto_ids` descriptors.
    Each item in `methods` is `(class_desc, method_name, ret_desc, param_desc_concat)`
    e.g. `("Lcom/acme/Bridge;", "nativeCheck", "I", "I")` or `("Lcom/acme/Bridge;", "nativeMix", "Ljava/lang/String;", "I,Ljava/lang/String;")`.
    """
    strings_set: set[str] = set()
    parsed_methods: list[tuple[str, str, str, list[str]]] = []
    for cls_d, m_name, ret_d, params_csv in methods:
        params = [p for p in params_csv.split(",") if p] if params_csv else []
        parsed_methods.append((cls_d, m_name, ret_d, params))
        strings_set.add(cls_d)
        strings_set.add(m_name)
        strings_set.add(ret_d)
        strings_set.update(params)
        shorty = (
            "V" if ret_d == "V" else ("L" if ret_d.startswith(("L", "[")) else ret_d)
        ) + "".join("L" if p.startswith(("L", "[")) else p for p in params)
        strings_set.add(shorty)

    strings = sorted(strings_set)
    str_idx = {s: i for i, s in enumerate(strings)}

    types = sorted(
        {
            d
            for cls_d, _m, ret_d, params in parsed_methods
            for d in [cls_d, ret_d, *params]
        }
    )
    type_idx = {t: i for i, t in enumerate(types)}

    # Build proto entries
    proto_keys: list[tuple[str, str, tuple[str, ...]]] = []
    for _cls_d, _m, ret_d, params in parsed_methods:
        shorty = (
            "V" if ret_d == "V" else ("L" if ret_d.startswith(("L", "[")) else ret_d)
        ) + "".join("L" if p.startswith(("L", "[")) else p for p in params)
        key = (shorty, ret_d, tuple(params))
        if key not in proto_keys:
            proto_keys.append(key)
    proto_idx_map = {k: i for i, k in enumerate(proto_keys)}

    # Build method_ids
    method_entries: list[tuple[int, int, int]] = []
    for cls_d, m_name, ret_d, params in parsed_methods:
        shorty = (
            "V" if ret_d == "V" else ("L" if ret_d.startswith(("L", "[")) else ret_d)
        ) + "".join("L" if p.startswith(("L", "[")) else p for p in params)
        p_idx = proto_idx_map[(shorty, ret_d, tuple(params))]
        method_entries.append((type_idx[cls_d], p_idx, str_idx[m_name]))

    # Group method indices by class_desc
    by_class: dict[str, list[int]] = {}
    for idx, (cls_d, _m, _r, _p) in enumerate(parsed_methods):
        by_class.setdefault(cls_d, []).append(idx)
    class_descs = sorted(by_class.keys())

    header_size = 0x70
    string_ids_off = header_size
    type_ids_off = string_ids_off + len(strings) * 4
    proto_ids_off = type_ids_off + len(types) * 4
    method_ids_off = proto_ids_off + len(proto_keys) * 12
    class_defs_off = method_ids_off + len(method_entries) * 8
    data_off = class_defs_off + len(class_descs) * 32

    data_buf = bytearray()

    # 1. String data
    string_offs: list[int] = []
    for s in strings:
        string_offs.append(data_off + len(data_buf))
        raw = s.encode("utf-8")
        data_buf.extend(_encode_uleb128(len(s)))
        data_buf.extend(raw + b"\x00")

    # 2. Proto type_lists (4-byte aligned)
    proto_param_offs: list[int] = []
    for _shorty, _ret_d, p_tuple in proto_keys:
        if not p_tuple:
            proto_param_offs.append(0)
        else:
            while (data_off + len(data_buf)) % 4 != 0:
                data_buf.append(0)
            proto_param_offs.append(data_off + len(data_buf))
            data_buf.extend(struct.pack("<I", len(p_tuple)))
            for p in p_tuple:
                data_buf.extend(struct.pack("<H", type_idx[p]))

    # 3. class_data_item per class
    class_data_offs: dict[str, int] = {}
    for cls_d in class_descs:
        class_data_offs[cls_d] = data_off + len(data_buf)
        m_indices = sorted(by_class[cls_d])
        data_buf.extend(_encode_uleb128(0))  # static_fields_size
        data_buf.extend(_encode_uleb128(0))  # instance_fields_size
        data_buf.extend(_encode_uleb128(len(m_indices)))  # direct_methods_size
        data_buf.extend(_encode_uleb128(0))  # virtual_methods_size
        prev_idx = 0
        for m_idx in m_indices:
            data_buf.extend(_encode_uleb128(m_idx - prev_idx))
            data_buf.extend(
                _encode_uleb128(ACC_NATIVE | 0x0009)
            )  # public static native
            data_buf.extend(_encode_uleb128(0))  # code_off = 0 for native
            prev_idx = m_idx

    file_size = data_off + len(data_buf)
    header = struct.pack(
        "<8sI20s" + "I" * 20,
        DEX_MAGIC + b"035\x00",
        0x12345678,
        b"\x00" * 20,
        file_size,
        header_size,
        ENDIAN_CONSTANT,
        0,
        0,
        0,
        len(strings),
        string_ids_off,
        len(types),
        type_ids_off,
        len(proto_keys),
        proto_ids_off,
        0,
        0,
        len(method_entries),
        method_ids_off,
        len(class_descs),
        class_defs_off,
        len(data_buf),
        data_off,
    )

    out = bytearray(header)
    for off in string_offs:
        out.extend(struct.pack("<I", off))
    for t in types:
        out.extend(struct.pack("<I", str_idx[t]))
    for i, (shorty, ret_d, _params) in enumerate(proto_keys):
        out.extend(
            struct.pack("<III", str_idx[shorty], type_idx[ret_d], proto_param_offs[i])
        )
    for c_i, p_i, n_i in method_entries:
        out.extend(struct.pack("<HHI", c_i, p_i, n_i))
    for cls_d in class_descs:
        out.extend(
            struct.pack(
                "<IIIIIIII",
                type_idx[cls_d],
                0x0001,
                0,
                0,
                0,
                0,
                class_data_offs[cls_d],
                0,
            )
        )
    out.extend(data_buf)
    return bytes(out)


def _build_elf64_exports(*, e_machine: int, exported_syms: tuple[str, ...]) -> bytes:
    """Minimal ELF64 shared object with `.dynsym` exports."""
    ehsize, phentsize, shentsize = 64, 56, 64
    dynstr = bytearray(b"\x00")
    dyn_offs: dict[str, int] = {}
    for sym in exported_syms:
        dyn_offs[sym] = len(dynstr)
        dynstr.extend(sym.encode("utf-8") + b"\x00")

    dynsym = bytearray(struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0))
    for sym in exported_syms:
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


def _make_apk(path: Path, *, entries: dict[str, bytes]) -> Path:
    with zipfile.ZipFile(path, "w") as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return path


def _create_multi_module_jni_project(root: Path) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / "settings.gradle").write_text(
        'include ":app", ":native_core", ":excluded_mod"\n', encoding="utf-8"
    )
    for mod in ("app", "native_core", "excluded_mod"):
        mod_dir = root / mod
        (mod_dir / "src" / "main" / "cpp").mkdir(parents=True)
        plugin_id = "com.android.application" if mod == "app" else "com.android.library"
        deps_block = (
            "\ndependencies { implementation project(':native_core') }\n"
            if mod == "app"
            else ""
        )
        (mod_dir / "build.gradle").write_text(
            f"plugins {{ id '{plugin_id}' }}\n"
            "android { externalNativeBuild { cmake { path file('src/main/cpp/CMakeLists.txt') } } }\n"
            + deps_block,
            encoding="utf-8",
        )
        (mod_dir / "src" / "main" / "cpp" / "CMakeLists.txt").write_text(
            f"cmake_minimum_required(VERSION 3.22.1)\nadd_library({mod}_lib SHARED bridge.cpp)\n",
            encoding="utf-8",
        )

    # :app Java with inner class, overloaded methods, escaped underscore, and loadLibrary
    java_dir = root / "app" / "src" / "main" / "java" / "com" / "acme" / "alpha"
    java_dir.mkdir(parents=True)
    (java_dir / "OuterBridge.java").write_text(
        """package com.acme.alpha;
public class OuterBridge {
    static { System.loadLibrary("app_lib"); }
    public static native int nativeMix(int a);
    public static native String nativeMix(int a, String tag);
    public static native String native_echo_v1(String msg);
    public static class Inner {
        public static native int innerDyn(int x);
    }
}
""",
        encoding="utf-8",
    )

    # :native_core Kotlin external fun
    kt_dir = root / "native_core" / "src" / "main" / "kotlin" / "com" / "acme" / "beta"
    kt_dir.mkdir(parents=True)
    (kt_dir / "KotlinBridge.kt").write_text(
        """package com.acme.beta
class KotlinBridge {
    companion object {
        init { System.loadLibrary("native_core_lib") }
    }
    external fun ktPing(): String
}
""",
        encoding="utf-8",
    )

    # :app C++ static + RegisterNatives
    (root / "app" / "src" / "main" / "cpp" / "bridge.cpp").write_text(
        """#include <jni.h>
extern "C" JNIEXPORT jint JNICALL Java_com_acme_alpha_OuterBridge_nativeMix__I(JNIEnv*, jclass, jint a) { return a; }
extern "C" JNIEXPORT jstring JNICALL Java_com_acme_alpha_OuterBridge_nativeMix__ILjava_lang_String_2(JNIEnv* e, jclass, jint, jstring) { return nullptr; }
extern "C" JNIEXPORT jstring JNICALL Java_com_acme_alpha_OuterBridge_native_1echo_1v1(JNIEnv*, jclass, jstring) { return nullptr; }
static jint dyn_impl(JNIEnv*, jclass, jint x) { return x; }
static const JNINativeMethod kInnerMethods[] = {
    {"innerDyn", "(I)I", reinterpret_cast<void*>(dyn_impl)},
};
JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM* vm, void*) {
    JNIEnv* env = nullptr;
    jclass cls = env->FindClass("com/acme/alpha/OuterBridge$Inner");
    env->RegisterNatives(cls, kInnerMethods, 1);
    return JNI_VERSION_1_6;
}
""",
        encoding="utf-8",
    )
    (root / "native_core" / "src" / "main" / "cpp" / "bridge.cpp").write_text(
        """#include <jni.h>
extern "C" JNIEXPORT jstring JNICALL Java_com_acme_beta_KotlinBridge_ktPing(JNIEnv*, jobject) { return nullptr; }
""",
        encoding="utf-8",
    )
    (root / "excluded_mod" / "src" / "main" / "cpp" / "bridge.cpp").write_text(
        """#include <jni.h>
extern "C" JNIEXPORT void JNICALL Java_com_acme_excluded_Ignored_nope(JNIEnv*, jclass) {}
""",
        encoding="utf-8",
    )
    return root


def test_c4_jni_discovery_overloads_escaped_inner_kotlin_and_r8_rules(
    tmp_path: Path,
) -> None:
    proj = _create_multi_module_jni_project(tmp_path / "proj")
    cfg = NativeProtectionConfig(
        enabled=True,
        mode="protect",
        exclude_modules=[":excluded_mod"],
    )
    native_disc = discover_native_project(proj, native_config=cfg)
    jni_disc = discover_jni_project(native_disc)

    assert jni_disc.included_modules == (":app", ":native_core")
    assert ":excluded_mod" in jni_disc.excluded_modules
    assert jni_disc.has_jni_onload is True
    assert not jni_disc.unsupported_patterns
    assert not jni_disc.incomplete_coverage

    by_key = {
        (m.class_name, m.method_name, m.descriptor): m for m in jni_disc.source_methods
    }
    assert ("com.acme.alpha.OuterBridge", "nativeMix", "(I)I") in by_key
    assert (
        "com.acme.alpha.OuterBridge",
        "nativeMix",
        "(ILjava/lang/String;)Ljava/lang/String;",
    ) in by_key
    assert by_key[("com.acme.alpha.OuterBridge", "nativeMix", "(I)I")].is_overloaded
    assert (
        by_key[
            ("com.acme.alpha.OuterBridge", "nativeMix", "(I)I")
        ].overloaded_jni_symbol
        == "Java_com_acme_alpha_OuterBridge_nativeMix__I"
    )
    assert (
        by_key[
            (
                "com.acme.alpha.OuterBridge",
                "nativeMix",
                "(ILjava/lang/String;)Ljava/lang/String;",
            )
        ].overloaded_jni_symbol
        == "Java_com_acme_alpha_OuterBridge_nativeMix__ILjava_lang_String_2"
    )
    assert (
        by_key[
            (
                "com.acme.alpha.OuterBridge",
                "native_echo_v1",
                "(Ljava/lang/String;)Ljava/lang/String;",
            )
        ].short_jni_symbol
        == "Java_com_acme_alpha_OuterBridge_native_1echo_1v1"
    )
    assert ("com.acme.alpha.OuterBridge$Inner", "innerDyn", "(I)I") in by_key
    assert ("com.acme.beta.KotlinBridge", "ktPing", "()Ljava/lang/String;") in by_key

    assert len(jni_disc.dynamic_registrations) == 1
    assert (
        jni_disc.dynamic_registrations[0].class_name
        == "com.acme.alpha.OuterBridge$Inner"
    )
    assert jni_disc.dynamic_registrations[0].signature == "(I)I"

    load_libs = {c.library_name for c in jni_disc.load_library_calls}
    assert load_libs == {"app_lib", "native_core_lib"}

    keep_plan = generate_jni_r8_keep_rules(
        work_dir=tmp_path / "work", jni_discovery=jni_disc
    )
    assert "-dontobfuscate" not in keep_plan.rules_text
    assert "-keepnames class com.acme.alpha.OuterBridge$Inner" in keep_plan.rules_text
    assert "-keepnames class com.acme.beta.KotlinBridge" in keep_plan.rules_text


def test_c4_unsupported_registration_patterns_flagged_incomplete(
    tmp_path: Path,
) -> None:
    proj = _create_multi_module_jni_project(tmp_path / "proj_unsup")
    (proj / "app" / "src" / "main" / "cpp" / "bridge.cpp").write_text(
        """#include <jni.h>
JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM* vm, void*) {
    JNIEnv* env = nullptr;
    jclass cls = env->FindClass(get_dynamic_class_name());
    env->RegisterNatives(cls, get_dynamic_methods(), 1);
    return JNI_VERSION_1_6;
}
""",
        encoding="utf-8",
    )
    cfg = NativeProtectionConfig(
        enabled=True, mode="protect", exclude_modules=[":excluded_mod"]
    )
    jni_disc = discover_jni_project(discover_native_project(proj, native_config=cfg))
    assert jni_disc.incomplete_coverage is True
    assert any("FindClass" in p for p in jni_disc.unsupported_patterns)
    assert any("RegisterNatives" in p for p in jni_disc.unsupported_patterns)


def test_c4_dex_native_method_details_extraction(tmp_path: Path) -> None:
    dex_bytes = _build_native_dex(
        [
            ("Lcom/acme/alpha/OuterBridge;", "nativeMix", "I", "I"),
            (
                "Lcom/acme/alpha/OuterBridge;",
                "nativeMix",
                "Ljava/lang/String;",
                "I,Ljava/lang/String;",
            ),
            ("Lcom/acme/alpha/OuterBridge$Inner;", "innerDyn", "I", "I"),
        ]
    )
    apk = _make_apk(tmp_path / "sample.apk", entries={"classes.dex": dex_bytes})
    details = extract_apk_native_method_details(apk)
    triples = {(d.class_name, d.method_name, d.descriptor) for d in details}
    assert triples == {
        ("com.acme.alpha.OuterBridge", "nativeMix", "(I)I"),
        (
            "com.acme.alpha.OuterBridge",
            "nativeMix",
            "(ILjava/lang/String;)Ljava/lang/String;",
        ),
        ("com.acme.alpha.OuterBridge$Inner", "innerDyn", "(I)I"),
    }


def test_c4_chk_jni_01_pass_and_all_negative_gates(tmp_path: Path) -> None:
    proj = _create_multi_module_jni_project(tmp_path / "proj_ver")
    cfg = NativeProtectionConfig(
        enabled=True,
        mode="protect",
        abis=["arm64-v8a", "x86_64"],
        exclude_modules=[":excluded_mod"],
    )
    jni_disc = discover_jni_project(discover_native_project(proj, native_config=cfg))

    dex_bytes = _build_native_dex(
        [
            ("Lcom/acme/alpha/OuterBridge;", "nativeMix", "I", "I"),
            (
                "Lcom/acme/alpha/OuterBridge;",
                "nativeMix",
                "Ljava/lang/String;",
                "I,Ljava/lang/String;",
            ),
            (
                "Lcom/acme/alpha/OuterBridge;",
                "native_echo_v1",
                "Ljava/lang/String;",
                "Ljava/lang/String;",
            ),
            ("Lcom/acme/alpha/OuterBridge$Inner;", "innerDyn", "I", "I"),
            ("Lcom/acme/beta/KotlinBridge;", "ktPing", "Ljava/lang/String;", ""),
        ]
    )
    mapping = tmp_path / "mapping.txt"
    mapping.write_text(
        """com.acme.alpha.OuterBridge -> com.acme.alpha.OuterBridge:
    int nativeMix(int) -> nativeMix
    java.lang.String nativeMix(int,java.lang.String) -> nativeMix
    java.lang.String native_echo_v1(java.lang.String) -> native_echo_v1
com.acme.alpha.OuterBridge$Inner -> com.acme.alpha.OuterBridge$Inner:
    int innerDyn(int) -> innerDyn
com.acme.beta.KotlinBridge -> com.acme.beta.KotlinBridge:
    java.lang.String ktPing() -> ktPing
com.acme.Formatter -> a.b:
    java.lang.String fmt() -> a
""",
        encoding="utf-8",
    )

    # Note: dynamic `innerDyn` is NOT exported as Java_* in .dynsym — only JNI_OnLoad!
    good_exports_app = (
        "JNI_OnLoad",
        compute_overloaded_jni_symbol_name(
            "com.acme.alpha.OuterBridge", "nativeMix", "(I)I"
        ),
        compute_overloaded_jni_symbol_name(
            "com.acme.alpha.OuterBridge",
            "nativeMix",
            "(ILjava/lang/String;)Ljava/lang/String;",
        ),
        "Java_com_acme_alpha_OuterBridge_native_1echo_1v1",
    )
    good_exports_core = ("Java_com_acme_beta_KotlinBridge_ktPing",)

    good_apk = _make_apk(
        tmp_path / "good.apk",
        entries={
            "classes.dex": dex_bytes,
            "lib/arm64-v8a/libapp_lib.so": _build_elf64_exports(
                e_machine=EM_AARCH64, exported_syms=good_exports_app
            ),
            "lib/arm64-v8a/libnative_core_lib.so": _build_elf64_exports(
                e_machine=EM_AARCH64, exported_syms=good_exports_core
            ),
            "lib/x86_64/libapp_lib.so": _build_elf64_exports(
                e_machine=EM_X86_64, exported_syms=good_exports_app
            ),
            "lib/x86_64/libnative_core_lib.so": _build_elf64_exports(
                e_machine=EM_X86_64, exported_syms=good_exports_core
            ),
        },
    )

    engine = VerificationEngine(project_name="c4_test")
    ok = engine.check_jni_01(
        good_apk,
        native_protection_config=cfg,
        jni_discovery=jni_disc,
        mapping_file=mapping,
        expected_abis=("arm64-v8a", "x86_64"),
    )
    assert ok.status == "PASS", ok.observed_metric
    assert ok.outcome == "VERIFIED"
    assert ok.details["static_exports_preserved"] is True
    assert ok.details["dynamic_registrations_verified"] is True
    assert ok.details["r8_compatibility_verified"] is True
    assert ok.details["abi_coverage_complete"] is True

    # Negative 1: Source-only (no APK) -> NEVER PASS
    no_apk = engine.check_jni_01(
        None,
        native_protection_config=cfg,
        jni_discovery=jni_disc,
        mapping_file=mapping,
    )
    assert no_apk.status == "INCONCLUSIVE"

    # Negative 2: Missing JNI_OnLoad when RegisterNatives present -> FAIL
    no_onload_apk = _make_apk(
        tmp_path / "no_onload.apk",
        entries={
            "classes.dex": dex_bytes,
            "lib/arm64-v8a/libapp_lib.so": _build_elf64_exports(
                e_machine=EM_AARCH64, exported_syms=good_exports_app[1:]
            ),
            "lib/arm64-v8a/libnative_core_lib.so": _build_elf64_exports(
                e_machine=EM_AARCH64, exported_syms=good_exports_core
            ),
            "lib/x86_64/libapp_lib.so": _build_elf64_exports(
                e_machine=EM_X86_64, exported_syms=good_exports_app
            ),
            "lib/x86_64/libnative_core_lib.so": _build_elf64_exports(
                e_machine=EM_X86_64, exported_syms=good_exports_core
            ),
        },
    )
    assert (
        engine.check_jni_01(
            no_onload_apk,
            native_protection_config=cfg,
            jni_discovery=jni_disc,
            mapping_file=mapping,
            expected_abis=("arm64-v8a", "x86_64"),
        ).status
        == "FAIL"
    )

    # Negative 3: Missing static JNI export -> FAIL
    missing_static_apk = _make_apk(
        tmp_path / "missing_static.apk",
        entries={
            "classes.dex": dex_bytes,
            "lib/arm64-v8a/libapp_lib.so": _build_elf64_exports(
                e_machine=EM_AARCH64, exported_syms=good_exports_app[:2]
            ),
            "lib/arm64-v8a/libnative_core_lib.so": _build_elf64_exports(
                e_machine=EM_AARCH64, exported_syms=good_exports_core
            ),
            "lib/x86_64/libapp_lib.so": _build_elf64_exports(
                e_machine=EM_X86_64, exported_syms=good_exports_app
            ),
            "lib/x86_64/libnative_core_lib.so": _build_elf64_exports(
                e_machine=EM_X86_64, exported_syms=good_exports_core
            ),
        },
    )
    assert (
        engine.check_jni_01(
            missing_static_apk,
            native_protection_config=cfg,
            jni_discovery=jni_disc,
            mapping_file=mapping,
            expected_abis=("arm64-v8a", "x86_64"),
        ).status
        == "FAIL"
    )

    # Negative 4: R8 renamed JNI class -> FAIL
    bad_mapping = tmp_path / "bad_mapping.txt"
    bad_mapping.write_text(
        "com.acme.alpha.OuterBridge$Inner -> a.a:\n    int innerDyn(int) -> a\n",
        encoding="utf-8",
    )
    assert (
        engine.check_jni_01(
            good_apk,
            native_protection_config=cfg,
            jni_discovery=jni_disc,
            mapping_file=bad_mapping,
            expected_abis=("arm64-v8a", "x86_64"),
        ).status
        == "FAIL"
    )

    # Negative 5: Wrong RegisterNatives signature -> FAIL
    wrong_sig_dex = _build_native_dex(
        [
            ("Lcom/acme/alpha/OuterBridge;", "nativeMix", "I", "I"),
            (
                "Lcom/acme/alpha/OuterBridge;",
                "nativeMix",
                "Ljava/lang/String;",
                "I,Ljava/lang/String;",
            ),
            (
                "Lcom/acme/alpha/OuterBridge;",
                "native_echo_v1",
                "Ljava/lang/String;",
                "Ljava/lang/String;",
            ),
            (
                "Lcom/acme/alpha/OuterBridge$Inner;",
                "innerDyn",
                "J",
                "J",
            ),  # (J)J != (I)I
            ("Lcom/acme/beta/KotlinBridge;", "ktPing", "Ljava/lang/String;", ""),
        ]
    )
    wrong_sig_apk = _make_apk(
        tmp_path / "wrong_sig.apk",
        entries={
            "classes.dex": wrong_sig_dex,
            "lib/arm64-v8a/libapp_lib.so": _build_elf64_exports(
                e_machine=EM_AARCH64, exported_syms=good_exports_app
            ),
            "lib/arm64-v8a/libnative_core_lib.so": _build_elf64_exports(
                e_machine=EM_AARCH64, exported_syms=good_exports_core
            ),
            "lib/x86_64/libapp_lib.so": _build_elf64_exports(
                e_machine=EM_X86_64, exported_syms=good_exports_app
            ),
            "lib/x86_64/libnative_core_lib.so": _build_elf64_exports(
                e_machine=EM_X86_64, exported_syms=good_exports_core
            ),
        },
    )
    sig_res = engine.check_jni_01(
        wrong_sig_apk,
        native_protection_config=cfg,
        jni_discovery=jni_disc,
        mapping_file=mapping,
        expected_abis=("arm64-v8a", "x86_64"),
    )
    assert sig_res.status == "FAIL"
    assert sig_res.details["dynamic_registrations_verified"] is False

    # Negative 6: ABI mismatch / missing ABI -> FAIL
    missing_abi_apk = _make_apk(
        tmp_path / "missing_abi.apk",
        entries={
            "classes.dex": dex_bytes,
            "lib/x86_64/libapp_lib.so": _build_elf64_exports(
                e_machine=EM_X86_64, exported_syms=good_exports_app
            ),
            "lib/x86_64/libnative_core_lib.so": _build_elf64_exports(
                e_machine=EM_X86_64, exported_syms=good_exports_core
            ),
        },
    )
    assert (
        engine.check_jni_01(
            missing_abi_apk,
            native_protection_config=cfg,
            jni_discovery=jni_disc,
            mapping_file=mapping,
            expected_abis=("arm64-v8a", "x86_64"),
        ).status
        == "FAIL"
    )

    # Negative 7: Missing .so referenced by System.loadLibrary -> FAIL
    missing_lib_apk = _make_apk(
        tmp_path / "missing_lib.apk",
        entries={
            "classes.dex": dex_bytes,
            "lib/arm64-v8a/libapp_lib.so": _build_elf64_exports(
                e_machine=EM_AARCH64, exported_syms=good_exports_app
            ),
            "lib/x86_64/libapp_lib.so": _build_elf64_exports(
                e_machine=EM_X86_64, exported_syms=good_exports_app
            ),
        },
    )
    assert (
        engine.check_jni_01(
            missing_lib_apk,
            native_protection_config=cfg,
            jni_discovery=jni_disc,
            mapping_file=mapping,
            expected_abis=("arm64-v8a", "x86_64"),
        ).status
        == "FAIL"
    )

    # Negative 8: Unsupported pattern -> FAIL when fail_on_unsupported_jni=True, INCONCLUSIVE when False
    (proj / "app" / "src" / "main" / "cpp" / "bridge.cpp").write_text(
        """#include <jni.h>
static jint dyn_impl(JNIEnv*, jclass, jint x) { return x; }
static const JNINativeMethod kInnerMethods[] = {
    {"innerDyn", "(I)I", reinterpret_cast<void*>(dyn_impl)},
};
JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM*, void*) {
    JNIEnv* env = nullptr;
    jclass cls = env->FindClass("com/acme/alpha/OuterBridge$Inner");
    env->RegisterNatives(cls, kInnerMethods, 1);
    jclass extra = env->FindClass(dynamic_cls());
    env->RegisterNatives(extra, unknown_table, 1);
    return JNI_VERSION_1_6;
}
""",
        encoding="utf-8",
    )
    unsup_disc = discover_jni_project(discover_native_project(proj, native_config=cfg))
    assert verify_jni_compatibility(
        apk_path=good_apk,
        mapping_file=mapping,
        jni_discovery=unsup_disc,
        native_config=cfg,
        expected_abis=("arm64-v8a", "x86_64"),
    ).failures
    cfg_lenient = NativeProtectionConfig(
        enabled=True,
        mode="protect",
        abis=["arm64-v8a", "x86_64"],
        exclude_modules=[":excluded_mod"],
        fail_on_unsupported_jni=False,
    )
    assert (
        engine.check_jni_01(
            good_apk,
            native_protection_config=cfg_lenient,
            jni_discovery=unsup_disc,
            mapping_file=mapping,
            expected_abis=("arm64-v8a", "x86_64"),
        ).status
        == "INCONCLUSIVE"
    )
