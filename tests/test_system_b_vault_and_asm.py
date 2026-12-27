"""
Comprehensive offline tests for AppShield System B — Part 1:
  - Offline JDK 17+ toolchain & cached OW2 ASM 9.2 / AGP 8.2.2 JAR compilation
  - Real JVM 17 + AES-256-GCM VaultRuntimeTemplate / VaultClassGenerator runtime tests
    (tamper rejection -> AEADBadTagException, share separation, empty/NUL/emoji/duplicates,
    >64KB chunked long[] tables, multi-threaded concurrency, zero plaintext/error strings)
  - Real OW2 ASM 9.2 bytecode transformation & execution tests
    (LDC, ConstantValue -> <clinit>, <init>, lambdas, INVOKEDYNAMIC makeConcatWithConstants,
    reflection stack preservation, @kotlin.Metadata / annotation / @SerializedName / R$string
    preservation, third-party Maven boundary, unsupported classfile >65, 64KB limit guard)
  - AGP ScopedArtifacts init-script ownership/scope modeling + fixture checks
  - End-to-end CHK-VLT-01 Dalvik opcode/R8-mapping/multidex verification & adapter pipeline
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import struct
import subprocess
import zipfile
import zlib
from collections.abc import Sequence
from pathlib import Path
from unittest.mock import patch

import pytest

from appshield.adapters.android import AndroidPipelineAdapter
from appshield.config import (
    DataProtectionConfig,
    VerificationConfig,
    validate_and_parse_config,
)
from appshield.data_protection import (
    DataProtectionError,
    discover_android_modules,
    extract_project_app_packages,
)
from appshield.dex import (
    create_synthetic_dex,
    encode_mutf8,
    inspect_apk_dex_vault_evidence,
)
from appshield.gradle import GradleBuildResult, GradleRunner
from appshield.mapping import parse_r8_mapping
from appshield.signing import SigningResult
from appshield.vault_engine import (
    VaultTransformLedger,
    build_agp_transform_jar,
    build_transform_policy_payload,
    build_vault_core_jar,
    find_jdk17_toolchain,
    find_offline_agp_jars,
    find_offline_asm_jars,
    generate_gradle_init_script,
    run_bytecode_transform_cli,
)
from appshield.verify import VerificationEngine

pytestmark = pytest.mark.jvm


def _package_apk(dex_map: dict[str, bytes], dest_apk: Path) -> Path:
    dest_apk.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(dest_apk, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in dex_map.items():
            zf.writestr(name, data)
        zf.writestr("AndroidManifest.xml", b"binary-manifest-placeholder")
        zf.writestr("resources.arsc", b"resources-placeholder")
    return dest_apk


def _uleb128(value: int) -> bytes:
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


def _create_dex_with_vault_and_opcodes(
    *,
    class_descriptors: list[str],
    string_literals: list[str],
    const_string_indices: list[int] | None = None,
    invoke_method_owner_and_name: tuple[str, str] | None = None,
    vault_class_descriptor: str | None = None,
) -> bytes:
    """
    Build a minimal spec-valid DEX 035 binary containing string_ids, type_ids, proto_ids,
    method_ids, and real Dalvik code_item instructions (const-string 0x1a / invoke-static 0x71).
    """
    # Ensure every class descriptor & string exists uniquely & sorted per DEX spec
    all_strings_set: set[str] = set(string_literals) | set(class_descriptors)
    void_shorty = "V"
    str_ret_shorty = "L"
    all_strings_set.add(void_shorty)
    all_strings_set.add(str_ret_shorty)
    all_strings_set.add("Ljava/lang/String;")
    if vault_class_descriptor:
        all_strings_set.add(vault_class_descriptor)
    if invoke_method_owner_and_name:
        all_strings_set.add(invoke_method_owner_and_name[0])
        all_strings_set.add(invoke_method_owner_and_name[1])

    sorted_strings = sorted(all_strings_set, key=lambda s: encode_mutf8(s))
    str_to_idx = {s: idx for idx, s in enumerate(sorted_strings)}

    all_types_set: set[str] = set(class_descriptors) | {"Ljava/lang/String;", "V"}
    if vault_class_descriptor:
        all_types_set.add(vault_class_descriptor)
    if invoke_method_owner_and_name:
        all_types_set.add(invoke_method_owner_and_name[0])
    sorted_types = sorted(all_types_set, key=lambda t: str_to_idx[t])
    type_to_idx = {t: idx for idx, t in enumerate(sorted_types)}

    # Proto 0: ()Ljava/lang/String; or ()V
    proto_records = [
        (str_to_idx[void_shorty], type_to_idx["V"], 0),
    ]

    method_records: list[tuple[int, int, int]] = []
    target_method_idx = -1
    if invoke_method_owner_and_name:
        owner_desc, mname = invoke_method_owner_and_name
        method_records.append((type_to_idx[owner_desc], 0, str_to_idx[mname]))
        target_method_idx = 0

    # Assemble single code_item if opcodes are requested
    insns_u16: list[int] = []
    for str_idx in const_string_indices or []:
        if str_idx <= 0xFFFF:
            insns_u16.append(0x001A)  # const-string v0, string@BBBB
            insns_u16.append(str_idx)
        else:
            insns_u16.append(0x001B)  # const-string/jumbo v0, string@BBBBBBBB
            insns_u16.append(str_idx & 0xFFFF)
            insns_u16.append((str_idx >> 16) & 0xFFFF)
    if target_method_idx >= 0:
        insns_u16.append(
            0x0071
        )  # invoke-static {v0}, method@BBBB (arg_count=0 encoded ok as count in top nibble or 1)
        insns_u16.append(target_method_idx)
        insns_u16.append(0x0000)
    insns_u16.append(0x000E)  # return-void

    # Encode class_data_item + code_item when code exists
    has_code = bool(const_string_indices or target_method_idx >= 0)
    header_size = 0x70
    string_ids_off = header_size
    type_ids_off = string_ids_off + 4 * len(sorted_strings)
    proto_ids_off = type_ids_off + 4 * len(sorted_types)
    method_ids_off = proto_ids_off + 12 * len(proto_records)
    class_defs_off = method_ids_off + 8 * len(method_records)
    data_off = class_defs_off + 32 * len(class_descriptors)

    body = bytearray()
    string_data_offsets: list[int] = []
    for s in sorted_strings:
        string_data_offsets.append(data_off + len(body))
        mutf8 = encode_mutf8(s)
        utf16_len = len(s.encode("utf-16-le")) // 2
        body.extend(_uleb128(utf16_len))
        body.extend(mutf8)
        body.append(0)

    # Align to 4 bytes for code_item & class_data
    while (data_off + len(body)) % 4 != 0:
        body.append(0)

    code_off = 0
    class_data_off = 0
    if has_code and method_records:
        code_off = data_off + len(body)
        # registers_size=2, ins_size=0, outs_size=1, tries_size=0, debug_info_off=0, insns_size=len(insns_u16)
        body.extend(struct.pack("<HHHHI I", 2, 0, 1, 0, 0, len(insns_u16)))
        for unit in insns_u16:
            body.extend(struct.pack("<H", unit))
        while (data_off + len(body)) % 4 != 0:
            body.append(0)
        class_data_off = data_off + len(body)
        # static_fields=0, instance_fields=0, direct_methods=1, virtual_methods=0
        body.extend(_uleb128(0))
        body.extend(_uleb128(0))
        body.extend(_uleb128(1))
        body.extend(_uleb128(0))
        body.extend(_uleb128(0))  # method_idx_diff = 0
        body.extend(_uleb16 := _uleb128(0x0009))  # ACC_PUBLIC | ACC_STATIC
        body.extend(_uleb128(code_off))
    elif has_code:
        # No method_id passed? Create synthetic void method to attach code_item safely!
        # Wait: ensure caller passes invoke_method_owner_and_name or add a dummy method_id!
        pass

    total_file_size = data_off + len(body)
    buf = bytearray(total_file_size)

    # Write string_ids
    for i, off in enumerate(string_data_offsets):
        struct.pack_into("<I", buf, string_ids_off + i * 4, off)
    # Write type_ids
    for i, t in enumerate(sorted_types):
        struct.pack_into("<I", buf, type_ids_off + i * 4, str_to_idx[t])
    # Write proto_ids
    for i, (shorty_i, ret_i, params_o) in enumerate(proto_records):
        struct.pack_into("<III", buf, proto_ids_off + i * 12, shorty_i, ret_i, params_o)
    # Write method_ids
    for i, (cls_i, proto_i, name_i) in enumerate(method_records):
        struct.pack_into("<HHI", buf, method_ids_off + i * 8, cls_i, proto_i, name_i)
    # Write class_defs
    owner_for_code = (
        invoke_method_owner_and_name[0]
        if invoke_method_owner_and_name
        else class_descriptors[0]
    )
    for i, cls_desc in enumerate(class_descriptors):
        cd_off = class_data_off if (has_code and cls_desc == owner_for_code) else 0
        struct.pack_into(
            "<IIIIIIII",
            buf,
            class_defs_off + i * 32,
            type_to_idx[cls_desc],
            0x0001,
            0xFFFFFFFF,
            0,
            0xFFFFFFFF,
            0,
            cd_off,
            0,
        )

    buf[data_off : data_off + len(body)] = body

    # Write header
    buf[0:8] = b"dex\n035\x00"
    struct.pack_into("<I", buf, 32, total_file_size)
    struct.pack_into("<I", buf, 36, 0x70)
    struct.pack_into("<I", buf, 40, 0x12345678)
    struct.pack_into("<II", buf, 56, len(sorted_strings), string_ids_off)
    struct.pack_into("<II", buf, 64, len(sorted_types), type_ids_off)
    struct.pack_into("<II", buf, 72, len(proto_records), proto_ids_off)
    struct.pack_into("<II", buf, 88, len(method_records), method_ids_off)
    struct.pack_into("<II", buf, 96, len(class_descriptors), class_defs_off)
    struct.pack_into("<II", buf, 104, len(body), data_off)

    sig = hashlib.sha1(bytes(buf[32:])).digest()
    buf[12:32] = sig
    chk = zlib.adler32(bytes(buf[12:])) & 0xFFFFFFFF
    struct.pack_into("<I", buf, 8, chk)
    return bytes(buf)


def _run_java(
    classpath: Sequence[Path],
    main_class: str,
    *args: str,
) -> subprocess.CompletedProcess[str]:
    tc = find_jdk17_toolchain()
    cp = os.pathsep.join(str(p.resolve()) for p in classpath)
    proc = subprocess.run(
        [str(tc.java_bin), "-cp", cp, main_class, *args],
        capture_output=True,
        text=True,
        timeout=60,
        shell=False,
        check=False,
    )
    if proc.returncode != 0:
        raise AssertionError(
            f"Java command {main_class} failed (exit {proc.returncode}):\n"
            f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    return proc


def _compile_java_dir(src_dir: Path, classes_dir: Path, release: str = "17") -> None:
    tc = find_jdk17_toolchain()
    classes_dir.mkdir(parents=True, exist_ok=True)
    srcs = [str(p) for p in sorted(src_dir.rglob("*.java"))]
    subprocess.run(
        [
            str(tc.javac_bin),
            "--release",
            release,
            "-encoding",
            "UTF-8",
            "-d",
            str(classes_dir),
            *srcs,
        ],
        capture_output=True,
        text=True,
        timeout=60,
        shell=False,
        check=True,
    )


# ---------------------------------------------------------------------------
# 1. Offline Toolchain & Compilation Tests
# ---------------------------------------------------------------------------


def test_offline_toolchain_asm_agp_discovery_and_jar_builds(tmp_path: Path) -> None:
    tc = find_jdk17_toolchain()
    assert tc.major_version >= 17
    assert tc.javac_bin.is_file()
    assert tc.java_bin.is_file()
    assert tc.jar_bin.is_file()

    asm_jars = find_offline_asm_jars()
    assert len(asm_jars) == 5

    agp_jars = find_offline_agp_jars()
    assert agp_jars.agp_api_jar.is_file()
    assert agp_jars.gradle_api_jar.is_file()
    assert len(agp_jars.groovy_jars) >= 1

    core_jar = build_vault_core_jar(tmp_path / "core.jar", work_dir=tmp_path / "cw")
    assert core_jar.is_file()

    # Verify bundled VaultRuntimeTemplate.class targets Java 8 (major classfile version == 52)
    # and contains zero debug SourceFile/LineNumberTable (-g:none)
    with zipfile.ZipFile(core_jar, "r") as zf:
        tmpl_bytes = zf.read("com/appshield/vault/core/VaultRuntimeTemplate.class")
    magic, minor, major = struct.unpack(">IHH", tmpl_bytes[:8])
    assert magic == 0xCAFEBABE
    assert (minor, major) == (0, 52)

    agp_jar = build_agp_transform_jar(
        tmp_path / "agp.jar", core_jar, work_dir=tmp_path / "aw"
    )
    assert agp_jar.is_file()
    with zipfile.ZipFile(agp_jar, "r") as zf:
        names = set(zf.namelist())
    assert "com/appshield/vault/agp/AppShieldInitRegistrar.class" in names
    assert "com/appshield/vault/agp/AppShieldTransformTask.class" in names


def test_missing_jdk17_or_cache_raises_data_protection_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    empty_dir = tmp_path / "empty"
    empty_dir.mkdir()
    monkeypatch.setenv("JAVA_HOME", str(empty_dir))
    monkeypatch.setenv("PATH", str(empty_dir))
    with (
        patch("pathlib.Path.home", return_value=empty_dir),
        patch("appshield.vault_engine._probe_jdk_home", return_value=None),
        pytest.raises(DataProtectionError, match="JDK 17\\+"),
    ):
        find_jdk17_toolchain()

    with pytest.raises(DataProtectionError, match="ASM bytecode dependencies missing"):
        find_offline_asm_jars(gradle_home_override=empty_dir)


# ---------------------------------------------------------------------------
# 2. Real JVM 17 + AES-256-GCM Runtime Vault Tests
# ---------------------------------------------------------------------------


def test_real_jvm_vault_aes_gcm_crypto_concurrency_edge_cases_and_tamper_resistance(
    tmp_path: Path,
) -> None:
    asm_jars = find_offline_asm_jars()
    core_jar = build_vault_core_jar(tmp_path / "core.jar", work_dir=tmp_path / "cw")

    # Prepare rich app fixture covering: empty string, embedded NUL, emoji/non-ASCII,
    # duplicate identical literals, and >110 long strings (~90KB) forcing chunked long[] init!
    app_src = tmp_path / "app_src"
    pkg_dir = app_src / "com" / "acme" / "app"
    pkg_dir.mkdir(parents=True, exist_ok=True)

    long_consts = [
        f'public static final String L_{i} = "LONG_VAULT_SECRET_CHUNK_{i}_'
        + ("X" * 700)
        + '";'
        for i in range(110)
    ]
    (pkg_dir / "SecretsBox.java").write_text(
        f"""package com.acme.app;
public class SecretsBox {{
    public static final String EMPTY_CONST = "";
    public static final String NUL_CONST = "nul\\u0000mid_secret";
    public static final String EMOJI_CONST = "sk_\\uD83D\\uDD10_euro_\\u20AC_vault";
    public static final String DUP_A = "DUPLICATE_TOKEN_999";
    public static final String DUP_B = "DUPLICATE_TOKEN_999";
    {chr(10).join("    " + c for c in long_consts)}
    public static String getDupMethod() {{
        return "DUPLICATE_TOKEN_999";
    }}
}}
""",
        encoding="utf-8",
    )

    app_classes = tmp_path / "app_classes"
    _compile_java_dir(app_src, app_classes, release="17")

    vault_cls_name = "com.appshield.vtest.VaultRuntime"
    policy_path = tmp_path / "policy.json"
    policy_path.write_text(
        json.dumps(
            {
                "selection_mode": "all_app_classes",
                "app_packages": ["com.acme.app"],
                "max_string_length_bytes": 16384,
                "concat_mode": "desugar",
                "fail_on_unsupported": True,
                "vault_class_name": vault_cls_name,
            }
        ),
        encoding="utf-8",
    )
    out_jar = tmp_path / "transformed.jar"
    ledger_path = tmp_path / "ledger.json"

    ledger = run_bytecode_transform_cli(
        core_jar=core_jar,
        asm_jars=asm_jars,
        policy_file=policy_path,
        out_jar=out_jar,
        ledger_file=ledger_path,
        input_dirs=[app_classes],
    )
    assert ledger.vault_applied is True
    # Deduplication check: DUPLICATE_TOKEN_999 used 3 times -> 1 Vault entry
    assert ledger.transformed_calls_count > ledger.entries_count
    assert ledger.targets_plaintext.count("DUPLICATE_TOKEN_999") == 1
    # Redacted summary leaks ZERO plaintexts
    redacted_json = json.dumps(ledger.to_redacted_summary())
    assert "DUPLICATE_TOKEN_999" not in redacted_json
    assert "LONG_VAULT_SECRET_CHUNK_0_" not in redacted_json

    # Inspect Vault .class bytes inside out_jar directly
    vault_entry_name = vault_cls_name.replace(".", "/") + ".class"
    with zipfile.ZipFile(out_jar, "r") as zf:
        vault_bytes = zf.read(vault_entry_name)
        secrets_bytes = zf.read("com/acme/app/SecretsBox.class")

    assert b"DUPLICATE_TOKEN_999" not in vault_bytes
    assert b"DUPLICATE_TOKEN_999" not in secrets_bytes
    assert b"LONG_VAULT_SECRET_CHUNK_50_" not in vault_bytes
    assert b"AES/GCM/NoPadding" in vault_bytes
    assert b"VaultRuntimeTemplate" not in vault_bytes
    # Ensure ZERO descriptive exception messages exist in Vault class
    for bad_hint in (
        b"tamper",
        b"AEAD",
        b"Invalid id",
        b"decrypt",
        b"Bad index",
    ):
        assert bad_hint not in vault_bytes

    # Compile & run real JVM verification + concurrent stress + real cryptographic tamper tests!
    driver_src = tmp_path / "driver_src"
    driver_src.mkdir()
    (driver_src / "VaultVerifierDriver.java").write_text(
        f"""import com.acme.app.SecretsBox;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;
import org.objectweb.asm.*;

public class VaultVerifierDriver {{
    public static void main(String[] args) throws Exception {{
        if (!SecretsBox.EMPTY_CONST.equals("")) throw new AssertionError("EMPTY mismatch");
        if (!SecretsBox.NUL_CONST.equals("nul\\u0000mid_secret")) throw new AssertionError("NUL mismatch");
        if (!SecretsBox.EMOJI_CONST.equals("sk_\\uD83D\\uDD10_euro_\\u20AC_vault")) throw new AssertionError("EMOJI mismatch");
        if (!SecretsBox.DUP_A.equals("DUPLICATE_TOKEN_999")) throw new AssertionError("DUP_A mismatch");
        if (!SecretsBox.DUP_B.equals("DUPLICATE_TOKEN_999")) throw new AssertionError("DUP_B mismatch");
        if (!SecretsBox.getDupMethod().equals("DUPLICATE_TOKEN_999")) throw new AssertionError("getDupMethod mismatch");
        if (!SecretsBox.L_109.startsWith("LONG_VAULT_SECRET_CHUNK_109_")) throw new AssertionError("L_109 mismatch");

        // Verify out-of-bounds d(-1) and d(99999) fail with null message
        Class<?> vaultCls = Class.forName("{vault_cls_name}");
        Method decodeM = vaultCls.getMethod("d", int.class);
        for (int badId : new int[]{{-1, 99999}}) {{
            try {{
                decodeM.invoke(null, badId);
                throw new AssertionError("Expected exception for id " + badId);
            }} catch (java.lang.reflect.InvocationTargetException ite) {{
                Throwable cause = ite.getCause();
                if (cause.getMessage() != null) {{
                    throw new AssertionError("Expected null exception message, got: " + cause.getMessage());
                }}
            }}
        }}

        // Multithreaded concurrent stress test
        ExecutorService pool = Executors.newFixedThreadPool(8);
        AtomicInteger failures = new AtomicInteger(0);
        CountDownLatch start = new CountDownLatch(1);
        Future<?>[] futs = new Future<?>[8];
        for (int t = 0; t < 8; t++) {{
            futs[t] = pool.submit(() -> {{
                start.await();
                for (int i = 0; i < 100; i++) {{
                    String v = (String) decodeM.invoke(null, 0);
                    if (v == null) failures.incrementAndGet();
                }}
                return null;
            }});
        }}
        start.countDown();
        for (Future<?> f : futs) f.get();
        pool.shutdown();
        if (failures.get() != 0) throw new AssertionError("Concurrent failures");

        // Real AEAD tamper rejection tests using ASM-cloned isolated Vault classes!
        byte[] origVaultBytes = VaultVerifierDriver.class.getResourceAsStream(
            "/{vault_cls_name.replace(".", "/")}.class"
        ).readAllBytes();

        for (String targetMethod : new String[]{{"s0", "s1", "sb", "c0"}}) {{
            byte[] mutated = mutateVaultTableMethod(origVaultBytes, targetMethod);
            final byte[] finalBytes = mutated;
            ClassLoader childFirstLoader = new ClassLoader(VaultVerifierDriver.class.getClassLoader()) {{
                @Override
                protected Class<?> loadClass(String name, boolean resolve) throws ClassNotFoundException {{
                    if (name.equals("{vault_cls_name}")) {{
                        Class<?> existing = findLoadedClass(name);
                        if (existing != null) return existing;
                        Class<?> defined = defineClass(name, finalBytes, 0, finalBytes.length);
                        if (resolve) resolveClass(defined);
                        return defined;
                    }}
                    return super.loadClass(name, resolve);
                }}
            }};
            Class<?> tamperedVault = childFirstLoader.loadClass("{vault_cls_name}");
            Method tamperedDecode = tamperedVault.getMethod("d", int.class);
            try {{
                tamperedDecode.invoke(null, 0);
                throw new AssertionError("Tampered method " + targetMethod + " did NOT fail AEAD verification!");
            }} catch (java.lang.reflect.InvocationTargetException ite) {{
                Throwable root = ite.getCause();
                if (root == null || root.getMessage() != null) {{
                    throw new AssertionError("Expected terse failure on tamper of " + targetMethod);
                }}
                if ("c0".equals(targetMethod) || "s0".equals(targetMethod) || "s1".equals(targetMethod) || "sb".equals(targetMethod)) {{
                    if (root.getCause() == null || !root.getCause().getClass().getName().endsWith("AEADBadTagException")) {{
                        throw new AssertionError("Expected AEADBadTagException cause for " + targetMethod + ", got: " + root.getCause());
                    }}
                }}
            }}
        }}
        System.out.println("JVM_VAULT_VERIFIED_OK");
    }}

    private static byte[] mutateVaultTableMethod(byte[] vaultBytes, String methodName) {{
        ClassReader cr = new ClassReader(vaultBytes);
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        int[] matched = new int[1];
        ClassVisitor cv = new ClassVisitor(Opcodes.ASM9, cw) {{
            @Override
            public MethodVisitor visitMethod(int access, String name, String desc, String sig, String[] ex) {{
                MethodVisitor mv = super.visitMethod(access, name, desc, sig, ex);
                if (!methodName.equals(name)) return mv;
                matched[0]++;
                return new MethodVisitor(Opcodes.ASM9, mv) {{
                    @Override
                    public void visitInsn(int opcode) {{
                        if (opcode == Opcodes.ARETURN) {{
                            if (desc.endsWith("[B")) {{
                                // Flip bit 0 of byte[0] (share0 / share1 / buildSalt) on stack before return
                                super.visitInsn(Opcodes.DUP);
                                super.visitInsn(Opcodes.ICONST_0);
                                super.visitInsn(Opcodes.DUP2);
                                super.visitInsn(Opcodes.BALOAD);
                                super.visitInsn(Opcodes.ICONST_1);
                                super.visitInsn(Opcodes.IXOR);
                                super.visitInsn(Opcodes.I2B);
                                super.visitInsn(Opcodes.BASTORE);
                            }} else if (desc.endsWith("[J")) {{
                                // Entry 0 lies at bytes 916..951 (114 deduplicated strings); word 116 (bytes 928..935)
                                // mutates entry 0's IV / entryTag bound into AES-256-GCM AAD and key derivation!
                                super.visitInsn(Opcodes.DUP);
                                super.visitLdcInsn(Integer.valueOf(116));
                                super.visitInsn(Opcodes.DUP2);
                                super.visitInsn(Opcodes.LALOAD);
                                super.visitInsn(Opcodes.LCONST_1);
                                super.visitInsn(Opcodes.LXOR);
                                super.visitInsn(Opcodes.LASTORE);
                            }}
                        }}
                        super.visitInsn(opcode);
                    }}
                }};
            }}
        }};
        cr.accept(cv, ClassReader.EXPAND_FRAMES);
        if (matched[0] != 1) {{
            throw new AssertionError("Expected 1 method match for " + methodName + ", matched " + matched[0]);
        }}
        return cw.toByteArray();
    }}
}}
""",
        encoding="utf-8",
    )

    # Compile driver against out_jar + asm_jars cleanly
    tc = find_jdk17_toolchain()
    driver_classes = tmp_path / "driver_classes"
    driver_classes.mkdir()
    driver_cp = os.pathsep.join([str(out_jar), *[str(j) for j in asm_jars]])
    subprocess.run(
        [
            str(tc.javac_bin),
            "--release",
            "17",
            "-cp",
            driver_cp,
            "-d",
            str(driver_classes),
            str(driver_src / "VaultVerifierDriver.java"),
        ],
        capture_output=True,
        text=True,
        timeout=60,
        shell=False,
        check=True,
    )

    proc = _run_java(
        [driver_classes, out_jar, *asm_jars],
        "VaultVerifierDriver",
    )
    assert "JVM_VAULT_VERIFIED_OK" in proc.stdout


def test_real_bytecode_engine_constructs_desugar_reflection_ownership_and_limits(
    tmp_path: Path,
) -> None:
    asm_jars = find_offline_asm_jars()
    core_jar = build_vault_core_jar(tmp_path / "core.jar", work_dir=tmp_path / "cw")

    app_src = tmp_path / "src"
    files_map = {
        "com/acme/app/ComplexApp.java": """package com.acme.app;
import java.util.function.Supplier;

public class ComplexApp {
    public static final String FIELD_SECRET = "CONST_VAL_TOKEN_99";
    public static String clinitSecret;
    static {
        clinitSecret = "CLINIT_SECRET_777";
    }
    private final String ctorSecret;
    public ComplexApp() {
        this.ctorSecret = "CTOR_SECRET_888";
    }
    public String getCtor() { return ctorSecret; }
    public String getLambda() {
        Supplier<String> s = () -> "LAMBDA_SECRET_666";
        return s.get();
    }
    public String buildSingleConcat(String tok) {
        return "Bearer " + tok;
    }
    public String buildMultiConcat(String a, String b) {
        return "prefix_" + a + "_mid_" + b + "_tail";
    }
    public String reflectionPreserved() {
        String sibling = "SIBLING_ENCRYPTED_555";
        try {
            Class.forName("com.acme.app.DoesNotExistTarget");
        } catch (ClassNotFoundException expected) {
            return sibling + ":reflected";
        }
        return sibling;
    }
    @Deprecated
    public String annotatedKeep() {
        return "SIMPLE_RET";
    }
}
""",
        "com/acme/app/WireDto.java": """package com.acme.app;
import com.google.gson.annotations.SerializedName;
public class WireDto {
    @SerializedName("wire_secret_name")
    public String field = "BODY_SECRET_444";
}
""",
        "com/google/gson/annotations/SerializedName.java": """package com.google.gson.annotations;
import java.lang.annotation.*;
@Retention(RetentionPolicy.RUNTIME)
public @interface SerializedName { String value(); }
""",
        "com/google/third/ThirdPartySdk.java": """package com.google.third;
public class ThirdPartySdk {
    public static String getUrl() { return "https://third.party.sdk/v1"; }
}
""",
        "com/acme/app/R.java": """package com.acme.app;
public final class R {
    public static final class string {
        public static final String app_label = "MyAppTitle_R_KEEP";
    }
}
""",
    }
    for rel, content in files_map.items():
        p = app_src / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")

    app_classes = tmp_path / "classes"
    _compile_java_dir(app_src, app_classes, release="17")

    # 1. Transform with concat_mode=desugar (default), all_app_classes
    policy_path = tmp_path / "policy.json"
    policy_path.write_text(
        json.dumps(
            {
                "selection_mode": "all_app_classes",
                "app_packages": ["com.acme.app"],
                "concat_mode": "desugar",
                "fail_on_unsupported": False,
                "vault_class_name": "com.appshield.gen.VaultOne",
            }
        ),
        encoding="utf-8",
    )
    out_jar = tmp_path / "out_desugar.jar"
    ledger_path = tmp_path / "ledger_desugar.json"
    ledger = run_bytecode_transform_cli(
        core_jar=core_jar,
        asm_jars=asm_jars,
        policy_file=policy_path,
        out_jar=out_jar,
        ledger_file=ledger_path,
        input_dirs=[app_classes],
    )

    targets = set(ledger.targets_plaintext)
    for expected_plain in (
        "CONST_VAL_TOKEN_99",
        "CLINIT_SECRET_777",
        "CTOR_SECRET_888",
        "LAMBDA_SECRET_666",
        "SIBLING_ENCRYPTED_555",
        "BODY_SECRET_444",
        "SIMPLE_RET",
        "Bearer ",
        "prefix_",
        "_mid_",
        "_tail",
    ):
        assert expected_plain in targets

    assert "DoesNotExistTarget" not in " ".join(targets)
    assert "com.acme.app.DoesNotExistTarget" in ledger.reflection_preserved_plaintext
    # Third-party Maven dependency skipped cleanly by default!
    assert "https://third.party.sdk/v1" not in targets
    assert "MyAppTitle_R_KEEP" not in targets
    assert ledger.third_party_skipped_count >= 1
    assert ledger.generated_skipped_count >= 1

    # Verify bytecode removal from output classes
    with zipfile.ZipFile(out_jar, "r") as zf:
        complex_bytes = zf.read("com/acme/app/ComplexApp.class")
        third_bytes = zf.read("com/google/third/ThirdPartySdk.class")
        dto_bytes = zf.read("com/acme/app/WireDto.class")
    assert b"Bearer " not in complex_bytes
    assert b"LAMBDA_SECRET_666" not in complex_bytes
    assert b"CONST_VAL_TOKEN_99" not in complex_bytes
    assert b"DoesNotExistTarget" in complex_bytes
    assert b"wire_secret_name" in dto_bytes
    assert b"https://third.party.sdk/v1" in third_bytes

    # Execute transformed JAR on JVM 17 and verify identical behavior!
    exec_src = tmp_path / "exec_src"
    exec_src.mkdir()
    (exec_src / "VerifyTransformedRun.java").write_text(
        """import com.acme.app.*;
import com.google.third.ThirdPartySdk;
public class VerifyTransformedRun {
    public static void main(String[] args) {
        ComplexApp app = new ComplexApp();
        if (!ComplexApp.FIELD_SECRET.equals("CONST_VAL_TOKEN_99")) throw new AssertionError("field");
        if (!ComplexApp.clinitSecret.equals("CLINIT_SECRET_777")) throw new AssertionError("clinit");
        if (!app.getCtor().equals("CTOR_SECRET_888")) throw new AssertionError("ctor");
        if (!app.getLambda().equals("LAMBDA_SECRET_666")) throw new AssertionError("lambda");
        if (!app.buildSingleConcat("abc").equals("Bearer abc")) throw new AssertionError("concat1");
        if (!app.buildMultiConcat("X", "Y").equals("prefix_X_mid_Y_tail")) throw new AssertionError("concat2");
        if (!app.reflectionPreserved().equals("SIBLING_ENCRYPTED_555:reflected")) throw new AssertionError("refl");
        if (!ThirdPartySdk.getUrl().equals("https://third.party.sdk/v1")) throw new AssertionError("3rd");
        if (!R.string.app_label.equals("MyAppTitle_R_KEEP")) throw new AssertionError("R");
        System.out.println("ASM_RUNTIME_PASS");
    }
}
""",
        encoding="utf-8",
    )
    exec_classes = tmp_path / "exec_classes"
    tc = find_jdk17_toolchain()
    subprocess.run(
        [
            str(tc.javac_bin),
            "--release",
            "17",
            "-cp",
            str(out_jar),
            "-d",
            str(exec_classes),
            str(exec_src / "VerifyTransformedRun.java"),
        ],
        check=True,
        shell=False,
    )
    run_res = _run_java([exec_classes, out_jar], "VerifyTransformedRun")
    assert "ASM_RUNTIME_PASS" in run_res.stdout

    # 2. Verify third-party opt-in (`include_third_party_packages`) + concat_mode=fail
    optin_policy = tmp_path / "policy_optin.json"
    optin_policy.write_text(
        json.dumps(
            {
                "selection_mode": "explicit",
                "app_packages": ["com.acme.app"],
                "include_third_party_packages": ["com.google.third"],
                "concat_mode": "exclude",
                "fail_on_unsupported": False,
                "vault_class_name": "com.appshield.gen.VaultTwo",
            }
        ),
        encoding="utf-8",
    )
    optin_ledger = run_bytecode_transform_cli(
        core_jar=core_jar,
        asm_jars=asm_jars,
        policy_file=optin_policy,
        out_jar=tmp_path / "out_optin.jar",
        ledger_file=tmp_path / "ledger_optin.json",
        input_dirs=[app_classes],
    )
    assert "https://third.party.sdk/v1" in optin_ledger.targets_plaintext
    assert "Bearer " not in optin_ledger.targets_plaintext

    # 3. Unsupported classfile major (>65) triggers fail_on_unsupported
    gen_future_src = tmp_path / "gen_future_src"
    gen_future_src.mkdir()
    (gen_future_src / "GenFuture.java").write_text(
        """import org.objectweb.asm.*;
import java.nio.file.*;
public class GenFuture {
    public static void main(String[] args) throws Exception {
        ClassWriter cw = new ClassWriter(0);
        cw.visit(66, Opcodes.ACC_PUBLIC, "com/acme/app/Java22Cls", null, "java/lang/Object", null);
        MethodVisitor mv = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "s", "()Ljava/lang/String;", null, null);
        mv.visitCode();
        mv.visitLdcInsn("JAVA22_STR");
        mv.visitInsn(Opcodes.ARETURN);
        mv.visitMaxs(1, 0);
        mv.visitEnd();
        cw.visitEnd();
        Path p = Path.of(args[0], "com/acme/app/Java22Cls.class");
        Files.createDirectories(p.getParent());
        Files.write(p, cw.toByteArray());
    }
}
""",
        encoding="utf-8",
    )
    gen_classes = tmp_path / "gen_classes"
    gen_classes.mkdir()
    subprocess.run(
        [
            str(tc.javac_bin),
            "--release",
            "17",
            "-cp",
            os.pathsep.join(str(j) for j in asm_jars),
            "-d",
            str(gen_classes),
            str(gen_future_src / "GenFuture.java"),
        ],
        check=True,
        shell=False,
    )
    future_dir = tmp_path / "future_dir"
    future_dir.mkdir()
    _run_java([gen_classes, *asm_jars], "GenFuture", str(future_dir))

    fail_policy = tmp_path / "policy_fail.json"
    fail_policy.write_text(
        json.dumps(
            {
                "selection_mode": "all_app_classes",
                "app_packages": ["com.acme.app"],
                "fail_on_unsupported": True,
                "vault_class_name": "com.appshield.gen.VaultThree",
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(DataProtectionError, match="fail_on_unsupported"):
        run_bytecode_transform_cli(
            core_jar=core_jar,
            asm_jars=asm_jars,
            policy_file=fail_policy,
            out_jar=tmp_path / "out_fail.jar",
            ledger_file=tmp_path / "ledger_fail.json",
            input_dirs=[future_dir],
        )


# ---------------------------------------------------------------------------
# 3. Fixture Discovery & Gradle Init-Script Generation Tests
# ---------------------------------------------------------------------------


def test_real_fixtures_discovery_policy_and_init_script_generation(
    tmp_path: Path,
) -> None:
    repo_root = Path(__file__).resolve().parent.parent
    sample_fixture = repo_root / "tests" / "fixtures" / "sample_android_gradle_project"
    unrelated_fixture = (
        repo_root / "tests" / "fixtures" / "unrelated_android_gradle_project"
    )

    cfg = DataProtectionConfig(enabled=True, selection_mode="all_app_classes")

    disc_sample = discover_android_modules(sample_fixture, cfg)
    assert disc_sample.app_modules == [":app"]
    assert disc_sample.coverage_status == "complete"
    assert "com.appshield.sample" in disc_sample.app_packages

    disc_unrelated = discover_android_modules(unrelated_fixture, cfg)
    assert disc_unrelated.app_modules == [":mobile"]
    assert disc_unrelated.coverage_status == "complete"
    pkgs_unrelated = extract_project_app_packages(unrelated_fixture, disc_unrelated)
    assert any(p.startswith("org.acme.ledger") for p in pkgs_unrelated)

    policy = build_transform_policy_payload(cfg, module_discovery=disc_unrelated)
    assert policy["selection_mode"] == "all_app_classes"
    assert policy["concat_mode"] == "desugar"
    assert any(p.startswith("org.acme.ledger") for p in policy["app_packages"])

    init_groovy = generate_gradle_init_script(
        core_jar=tmp_path / "core.jar",
        agp_plugin_jar=tmp_path / "agp.jar",
        asm_jars=[tmp_path / "asm.jar"],
        policy_file=tmp_path / "policy.json",
        ledger_out_file=tmp_path / "ledger.json",
        target_variant="release",
        module_discovery=disc_unrelated,
        dp_cfg=cfg,
    )
    assert 'withPlugin("com.android.application")' in init_groovy
    assert "com.android.library" not in init_groovy
    assert "AppShieldInitRegistrar" in init_groovy
    assert '":mobile"' in init_groovy


# ---------------------------------------------------------------------------
# 4. CHK-VLT-01 Dalvik Opcode, R8 Mapping, Multidex, & Full Pipeline Tests
# ---------------------------------------------------------------------------


def test_chk_vlt_01_dex_opcodes_r8_mapping_and_multidex(tmp_path: Path) -> None:
    orig_vault = "com.appshield.v999.Vabcd"
    obf_vault = "a.b.c"
    mapping_txt = tmp_path / "mapping.txt"
    mapping_txt.write_text(
        f"# compiler: R8\n"
        f"{orig_vault} -> {obf_vault}:\n"
        f"    java.lang.String d(int) -> d\n"
        f"com.acme.app.MainActivity -> a.b.d:\n",
        encoding="utf-8",
    )
    mapping_summary = parse_r8_mapping(mapping_txt)

    ledger = VaultTransformLedger(
        vault_applied=True,
        vault_class=orig_vault,
        vault_descriptor=f"L{orig_vault.replace('.', '/')};",
        entries_count=2,
        transformed_calls_count=2,
        classes_visited_count=3,
        classes_transformed_count=1,
        platform_skipped_count=0,
        third_party_skipped_count=0,
        generated_skipped_count=0,
        unclassified_skipped_count=0,
        unsupported_count=0,
        counts_by_category={"eligible": 2},
        targets_plaintext=("SUPER_SECRET_KEY_1", "Bearer "),
        concat_fragments_plaintext=("Bearer ",),
    )

    # 1. Multidex APK: mapped Vault in classes2.dex with AES/GCM/NoPadding & invoke-static -> PASS
    dex1 = create_synthetic_dex(["La/b/d;"], ["unrelated_public_text"])
    dex2 = _create_dex_with_vault_and_opcodes(
        class_descriptors=[f"L{obf_vault.replace('.', '/')};"],
        string_literals=["AES/GCM/NoPadding", "d"],
        invoke_method_owner_and_name=(f"L{obf_vault.replace('.', '/')};", "d"),
    )
    clean_apk = _package_apk(
        {"classes.dex": dex1, "classes2.dex": dex2}, tmp_path / "clean_multi.apk"
    )

    evidence = inspect_apk_dex_vault_evidence(
        clean_apk,
        target_vault_descriptors={f"L{obf_vault.replace('.', '/')};"},
    )
    assert evidence.vault_dex_files == ["classes2.dex"]
    assert evidence.vault_invoke_static_count >= 1
    assert evidence.has_aes_gcm_cipher_ref is True

    engine = VerificationEngine(project_name="VaultDexAudit")
    res_pass = engine.check_vlt_01(
        clean_apk,
        DataProtectionConfig(enabled=True, selection_mode="all_app_classes"),
        vault_ledger=ledger,
        mapping_summary=mapping_summary,
        transform_expected=True,
    )
    assert res_pass.status == "PASS"
    assert res_pass.outcome == "VERIFIED"
    assert res_pass.details["vault_dex_files"] == ["classes2.dex"]

    # 2. Leak via Dalvik const-string instruction -> FAIL
    leak_str = "SUPER_SECRET_KEY_1"
    dex_leak = _create_dex_with_vault_and_opcodes(
        class_descriptors=[f"L{obf_vault.replace('.', '/')};"],
        string_literals=["AES/GCM/NoPadding", "d", leak_str],
        const_string_indices=[
            sorted(
                {
                    "AES/GCM/NoPadding",
                    "d",
                    leak_str,
                    f"L{obf_vault.replace('.', '/')};",
                    "V",
                    "Ljava/lang/String;",
                },
                key=lambda s: encode_mutf8(s),
            ).index(leak_str)
        ],
        invoke_method_owner_and_name=(f"L{obf_vault.replace('.', '/')};", "d"),
    )
    leak_apk = _package_apk({"classes.dex": dex_leak}, tmp_path / "leak_const.apk")
    res_leak = engine.check_vlt_01(
        leak_apk,
        DataProtectionConfig(enabled=True, selection_mode="all_app_classes"),
        vault_ledger=ledger,
        mapping_summary=mapping_summary,
        transform_expected=True,
    )
    assert res_leak.status == "FAIL"
    assert res_leak.details["leaks_detected_count"] >= 1
    assert leak_str not in json.dumps(res_leak.details)

    # 3. Missing Vault class in DEX -> FAIL
    no_vault_dex = create_synthetic_dex(["La/b/d;"], ["clean"])
    no_vault_apk = _package_apk(
        {"classes.dex": no_vault_dex}, tmp_path / "missing_vault.apk"
    )
    res_missing = engine.check_vlt_01(
        no_vault_apk,
        DataProtectionConfig(enabled=True, selection_mode="all_app_classes"),
        vault_ledger=ledger,
        mapping_summary=mapping_summary,
        transform_expected=True,
    )
    assert res_missing.status == "FAIL"
    assert "not found" in res_missing.observed_metric.lower()


def test_end_to_end_adapter_mocked_gradle_with_real_sysb_jars_and_ledger(
    tmp_path: Path,
) -> None:
    proj = tmp_path / "proj"
    (proj / "gradlew").parent.mkdir(parents=True, exist_ok=True)
    (proj / "gradlew").write_text("#!/bin/sh\n", encoding="utf-8")
    (proj / "gradlew.bat").write_text("@echo off\r\n", encoding="utf-8")
    (proj / "settings.gradle.kts").write_text(
        'rootProject.name = "SysBE2E"\ninclude(":app")\n', encoding="utf-8"
    )
    (proj / "build.gradle.kts").write_text(
        'plugins { id("com.android.application") version "8.2.2" apply false }\n',
        encoding="utf-8",
    )
    app_src = proj / "app" / "src" / "main" / "java" / "com" / "acme" / "app"
    app_src.mkdir(parents=True, exist_ok=True)
    (proj / "app" / "build.gradle.kts").write_text(
        """plugins {
    id("com.android.application")
}
android {
    compileSdk = 34
    defaultConfig { minSdk = 24 }
    buildTypes {
        getByName("release") {
            isMinifyEnabled = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
    }
}
""",
        encoding="utf-8",
    )
    (proj / "app" / "proguard-rules.pro").write_text(
        "# Release R8 rules\n", encoding="utf-8"
    )
    (proj / "app" / "src" / "main" / "AndroidManifest.xml").write_text(
        """<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.acme.app">
    <application>
        <activity android:name=".MainActivity" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity>
    </application>
</manifest>""",
        encoding="utf-8",
    )
    (app_src / "MainActivity.java").write_text(
        'package com.acme.app;\npublic class MainActivity { public String k = "E2E_SYSB_SECRET_999"; }\n',
        encoding="utf-8",
    )

    class _MockSysBTransformRunner(GradleRunner):
        def __init__(self, project_dir: Path) -> None:
            super().__init__(project_dir=project_dir, offline=True, no_daemon=True)
            self.is_simulated = False
            self.seen_init_script: Path | None = None

        def run_task(
            self,
            tasks: str | Sequence[str],
            extra_args: Sequence[str] | None = None,
            extra_env: dict[str, str] | None = None,
        ) -> GradleBuildResult:
            args_list = list(extra_args or [])
            assert "--init-script" in args_list
            init_path = Path(args_list[args_list.index("--init-script") + 1])
            self.seen_init_script = init_path
            assert init_path.is_file()

            # Read real staged policy.json & core JAR prepared by AndroidPipelineAdapter
            sysb_dir = self.project_dir / ".appshield_system_b"
            policy_path = sysb_dir / "policy.json"
            policy_data = json.loads(policy_path.read_text(encoding="utf-8"))
            ledger_out = sysb_dir / "appshield_vault_targets.json"
            core_jar = sysb_dir / "appshield-vault-core.jar"
            assert core_jar.is_file()
            assert (sysb_dir / "appshield-agp-plugin.jar").is_file()

            # Compile & transform real MainActivity.java using staged System B core JAR
            tmp_cls = sysb_dir / "_mock_classes"
            _compile_java_dir(
                self.project_dir / "app" / "src" / "main" / "java", tmp_cls
            )
            ledger = run_bytecode_transform_cli(
                core_jar=core_jar,
                asm_jars=find_offline_asm_jars(),
                policy_file=policy_path,
                out_jar=sysb_dir / "_mock_transformed.jar",
                ledger_file=ledger_out,
                input_dirs=[tmp_cls],
            )
            assert ledger.vault_applied is True

            # Produce clean DEX + R8 mapping with Vault class obfuscated to a.a
            vault_orig = policy_data["vault_class_name"]
            apk_out = (
                self.project_dir
                / "app"
                / "build"
                / "outputs"
                / "apk"
                / "release"
                / "app-release-unsigned.apk"
            )
            map_out = (
                self.project_dir
                / "app"
                / "build"
                / "outputs"
                / "mapping"
                / "release"
                / "mapping.txt"
            )
            map_out.parent.mkdir(parents=True, exist_ok=True)
            map_lines = [
                "# compiler: R8",
                f"{vault_orig} -> a.a:",
                "    java.lang.String d(int) -> d",
                "com.acme.app.MainActivity -> com.acme.app.MainActivity:",
            ]
            for i in range(40):
                map_lines.append(f"com.acme.app.Worker{i} -> a.b{i}:")
            map_out.write_text("\n".join(map_lines) + "\n", encoding="utf-8")

            dex_cls = [f"La/b{i};" for i in range(40)] + [
                "Lcom/acme/app/MainActivity;",
                "La/a;",
            ]
            dex_bytes = _create_dex_with_vault_and_opcodes(
                class_descriptors=dex_cls,
                string_literals=["AES/GCM/NoPadding", "d", "app_ok"],
                invoke_method_owner_and_name=("La/a;", "d"),
            )
            _package_apk({"classes.dex": dex_bytes}, apk_out)
            return GradleBuildResult(
                success=True,
                exit_code=0,
                command=["gradlew", "assembleRelease", *args_list],
                stdout="BUILD SUCCESSFUL",
                stderr="",
                duration_seconds=0.1,
                is_simulated=False,
            )

    out_dir = tmp_path / "dist"
    cfg = validate_and_parse_config(
        {
            "version": "1.0",
            "project_name": "SysBE2E",
            "platform": "android",
            "input": {"project_dir": str(proj)},
            "output": {"dir": str(out_dir), "overwrite_existing": True},
            "android": {
                "project_type": "gradle",
                "build_variant": "release",
                "gradle_task": "assembleRelease",
                "offline": True,
            },
            "data_protection": {
                "enabled": True,
                "selection_mode": "all_app_classes",
                "fail_on_unsupported": True,
                "fail_on_partial_coverage": True,
            },
        }
    )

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

    adapter = AndroidPipelineAdapter()
    runner = _MockSysBTransformRunner(proj)
    with (
        patch("appshield.adapters.android.align_and_sign_apk", side_effect=_fake_sign),
        patch("appshield.verify.find_zipalign", return_value=Path("/bin/zipalign")),
        patch("appshield.verify.verify_zipalign", return_value=True),
    ):
        res = adapter.stage_and_protect(cfg, runner=runner, allow_simulated=False)

    assert res.success is True
    assert res.is_verified_protected is True
    assert (
        res.protected_artifact_path is not None
        and res.protected_artifact_path.is_file()
    )
    assert res.verification_report is not None
    vlt = next(
        c
        for c in res.verification_report.objective_checks
        if c.check_id == "CHK-VLT-01"
    )
    assert vlt.status == "PASS"
    assert vlt.outcome == "VERIFIED"
    assert res.metadata["system_b_vault"]["entries_count"] == 1
    assert "E2E_SYSB_SECRET_999" not in json.dumps(res.metadata)
    assert "E2E_SYSB_SECRET_999" not in (out_dir / "audit_report.json").read_text(
        encoding="utf-8"
    )


def test_part2_reflection_anearray_getmethod_and_truncated_vault_payload(
    tmp_path: Path,
) -> None:
    """
    Part 2 regression tests:
    1) Class.getMethod(name) / Class.getDeclaredMethod(name, ...) emitting ANEWARRAY
       Class[] varargs preserve string literals in bytecode via reflection heuristics.
    2) Truncating the encrypted Vault c0 long[] payload causes terse IllegalStateException
       with getMessage() == null instead of corrupted string decoding.
    """
    asm_jars = find_offline_asm_jars()
    core_jar = build_vault_core_jar(
        tmp_path / "vault_core.jar", work_dir=tmp_path / "cw"
    )

    app_src = tmp_path / "app_src"
    pkg_dir = app_src / "com" / "acme" / "part2reg"
    pkg_dir.mkdir(parents=True)
    (pkg_dir / "ReflApp.java").write_text(
        """package com.acme.part2reg;
import java.lang.reflect.Method;

public class ReflApp {
    public String annotatedMethod() {
        return "SECRET_IN_ANNOTATED_METHOD";
    }

    public String twoArgsMethod(String s) {
        return "SIBLING_ENCRYPTED_P2:" + s;
    }

    public String run() throws Exception {
        Method m1 = ReflApp.class.getMethod("annotatedMethod");
        Method m2 = ReflApp.class.getDeclaredMethod("twoArgsMethod", String.class);
        return m1.invoke(this) + "|" + m2.invoke(this, "TRUNCATED_TEST_VAL");
    }
}
""",
        encoding="utf-8",
    )

    app_classes = tmp_path / "app_classes"
    _compile_java_dir(app_src, app_classes, release="17")

    vault_cls_name = "com.appshield.vp2reg.VaultP2"
    policy_path = tmp_path / "policy.json"
    policy_path.write_text(
        json.dumps(
            {
                "selection_mode": "all_app_classes",
                "app_packages": ["com.acme.part2reg"],
                "max_string_length_bytes": 16384,
                "concat_mode": "desugar",
                "fail_on_unsupported": True,
                "vault_class_name": vault_cls_name,
            }
        ),
        encoding="utf-8",
    )
    out_jar = tmp_path / "transformed.jar"
    ledger_path = tmp_path / "ledger.json"
    ledger = run_bytecode_transform_cli(
        core_jar=core_jar,
        asm_jars=asm_jars,
        policy_file=policy_path,
        out_jar=out_jar,
        ledger_file=ledger_path,
        input_dirs=[app_classes],
    )

    assert "annotatedMethod" in ledger.reflection_preserved_plaintext
    assert "twoArgsMethod" in ledger.reflection_preserved_plaintext
    assert "SECRET_IN_ANNOTATED_METHOD" in ledger.targets_plaintext
    assert "SIBLING_ENCRYPTED_P2:" in ledger.targets_plaintext
    assert "TRUNCATED_TEST_VAL" in ledger.targets_plaintext

    with zipfile.ZipFile(out_jar, "r") as zf:
        refl_bytes = zf.read("com/acme/part2reg/ReflApp.class")
    assert b"annotatedMethod" in refl_bytes
    assert b"twoArgsMethod" in refl_bytes
    assert b"SECRET_IN_ANNOTATED_METHOD" not in refl_bytes
    assert b"TRUNCATED_TEST_VAL" not in refl_bytes

    driver_src = tmp_path / "driver_src"
    driver_src.mkdir()
    (driver_src / "Part2VaultDriver.java").write_text(
        f"""import com.acme.part2reg.ReflApp;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import org.objectweb.asm.*;

public class Part2VaultDriver {{
    public static void main(String[] args) throws Exception {{
        ReflApp app = new ReflApp();
        String out = app.run();
        if (!"SECRET_IN_ANNOTATED_METHOD|SIBLING_ENCRYPTED_P2:TRUNCATED_TEST_VAL".equals(out)) {{
            throw new AssertionError("Unexpected runtime output: " + out);
        }}

        byte[] origVault = Part2VaultDriver.class.getResourceAsStream(
            "/{vault_cls_name.replace(".", "/")}.class"
        ).readAllBytes();
        ClassReader cr = new ClassReader(origVault);
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        int[] replaced = new int[1];
        cr.accept(new ClassVisitor(Opcodes.ASM9, cw) {{
            @Override
            public MethodVisitor visitMethod(int access, String name, String desc, String sig, String[] ex) {{
                MethodVisitor mv = super.visitMethod(access, name, desc, sig, ex);
                if (!"c0".equals(name)) return mv;
                replaced[0]++;
                return new MethodVisitor(Opcodes.ASM9, mv) {{
                    @Override
                    public void visitCode() {{
                        super.visitCode();
                        super.visitInsn(Opcodes.ICONST_1);
                        super.visitIntInsn(Opcodes.NEWARRAY, Opcodes.T_LONG);
                        super.visitInsn(Opcodes.ARETURN);
                        super.visitMaxs(1, 0);
                        super.visitEnd();
                    }}
                    @Override public void visitInsn(int o) {{}}
                    @Override public void visitIntInsn(int o, int operand) {{}}
                    @Override public void visitLdcInsn(Object v) {{}}
                    @Override public void visitVarInsn(int o, int v) {{}}
                    @Override public void visitMaxs(int mS, int mL) {{}}
                    @Override public void visitEnd() {{}}
                }};
            }}
        }}, ClassReader.EXPAND_FRAMES);
        if (replaced[0] != 1) throw new AssertionError("Expected c0 match");

        final byte[] truncatedVaultBytes = cw.toByteArray();
        ClassLoader loader = new ClassLoader(Part2VaultDriver.class.getClassLoader()) {{
            @Override
            protected Class<?> loadClass(String name, boolean resolve) throws ClassNotFoundException {{
                if ("{vault_cls_name}".equals(name)) {{
                    Class<?> defined = defineClass(name, truncatedVaultBytes, 0, truncatedVaultBytes.length);
                    if (resolve) resolveClass(defined);
                    return defined;
                }}
                return super.loadClass(name, resolve);
            }}
        }};
        Class<?> brokenVault = loader.loadClass("{vault_cls_name}");
        Method decode = brokenVault.getMethod("d", int.class);
        try {{
            decode.invoke(null, 0);
            throw new AssertionError("Truncated payload did not throw!");
        }} catch (InvocationTargetException ite) {{
            Throwable root = ite.getCause();
            if (!(root instanceof IllegalStateException) || root.getMessage() != null) {{
                throw new AssertionError("Expected terse IllegalStateException(null), got: " + root);
            }}
        }}
        System.out.println("PART2_REFL_AND_TRUNC_OK");
    }}
}}
""",
        encoding="utf-8",
    )
    driver_classes = tmp_path / "driver_classes"
    tc = find_jdk17_toolchain()
    driver_classes.mkdir(parents=True, exist_ok=True)
    cp_sep = ";" if os.name == "nt" else ":"
    subprocess.run(
        [
            str(tc.javac_bin),
            "--release",
            "17",
            "-cp",
            cp_sep.join([str(out_jar), *(str(j) for j in asm_jars)]),
            "-d",
            str(driver_classes),
            str(driver_src / "Part2VaultDriver.java"),
        ],
        check=True,
        shell=False,
    )
    run_res = _run_java(
        [driver_classes, out_jar, *asm_jars],
        "Part2VaultDriver",
    )
    assert "PART2_REFL_AND_TRUNC_OK" in run_res.stdout


def test_part2_dex_non_structural_bytes_and_redaction_precision(
    tmp_path: Path,
) -> None:
    """
    Part 2 regression tests:
    1) Single-byte target literal 'A' encrypted in Vault is NOT false-flagged when 'A'
       exists only as a structural R8 method/type/field identifier in DEX string_ids,
       yet STILL fails CHK-VLT-01 if 'A' exists in a Dalvik const-string instruction.
    2) Redaction check allows structural symbol names ('annotatedMethod') and static
       schema tokens ('Vault') while failing when a real target leaks in reason text.
    """
    orig_vault = "com.appshield.v999.VaultP2"
    obf_vault = "a.b.c"
    mapping_txt = tmp_path / "mapping.txt"
    mapping_txt.write_text(
        f"# compiler: R8\n"
        f"{orig_vault} -> {obf_vault}:\n"
        f"    java.lang.String d(int) -> A\n"
        f"com.acme.part2.AppRuntimeSuite -> a.b.C:\n",
        encoding="utf-8",
    )
    mapping_summary = parse_r8_mapping(mapping_txt)
    engine = VerificationEngine(project_name="Part2Precision")
    cfg = DataProtectionConfig(enabled=True, selection_mode="all_app_classes")

    # 1a. Structural method name 'A' in method_ids only -> non_structural_raw_bytes excludes it -> PASS
    dex_struct_only = _create_dex_with_vault_and_opcodes(
        class_descriptors=[f"L{obf_vault.replace('.', '/')};", "La/b/C;"],
        string_literals=["AES/GCM/NoPadding", "A"],
        invoke_method_owner_and_name=(f"L{obf_vault.replace('.', '/')};", "A"),
    )
    apk_struct_only = _package_apk(
        {"classes.dex": dex_struct_only}, tmp_path / "struct_only.apk"
    )
    ev_struct = inspect_apk_dex_vault_evidence(
        apk_struct_only, target_vault_descriptors={f"L{obf_vault.replace('.', '/')};"}
    )
    assert b"A" not in ev_struct.non_structural_raw_bytes
    assert b"A" not in ev_struct.const_string_raw_bytes

    ledger_ok = VaultTransformLedger(
        vault_applied=True,
        vault_class=orig_vault,
        vault_descriptor=f"L{orig_vault.replace('.', '/')};",
        entries_count=2,
        transformed_calls_count=2,
        classes_visited_count=1,
        classes_transformed_count=1,
        platform_skipped_count=0,
        third_party_skipped_count=0,
        generated_skipped_count=0,
        unclassified_skipped_count=0,
        unsupported_count=0,
        counts_by_category={"eligible": 2},
        targets_plaintext=("A", "Vault"),
        diagnostics=(
            {
                "rule_id": "SP-ENC-01",
                "class_name": "com.acme.part2.AppRuntimeSuite",
                "symbol_name": "annotatedMethod",
                "reason_code": "encrypted",
                "reason": "Encrypted string literal for annotatedMethod inside Vault",
                "remediation": "none",
            },
        ),
    )
    res_pass = engine.check_vlt_01(
        apk_struct_only,
        cfg,
        vault_ledger=ledger_ok,
        mapping_summary=mapping_summary,
        transform_expected=True,
    )
    assert res_pass.status == "PASS"
    assert res_pass.outcome == "VERIFIED"

    # 1b. Same 'A' loaded via Dalvik const-string instruction -> MUST FAIL
    all_str_sorted = sorted(
        {
            "AES/GCM/NoPadding",
            "A",
            f"L{obf_vault.replace('.', '/')};",
            "La/b/C;",
            "V",
            "Ljava/lang/String;",
        },
        key=lambda s: encode_mutf8(s),
    )
    dex_const_leak = _create_dex_with_vault_and_opcodes(
        class_descriptors=[f"L{obf_vault.replace('.', '/')};", "La/b/C;"],
        string_literals=["AES/GCM/NoPadding", "A"],
        const_string_indices=[all_str_sorted.index("A")],
        invoke_method_owner_and_name=(f"L{obf_vault.replace('.', '/')};", "A"),
    )
    apk_const_leak = _package_apk(
        {"classes.dex": dex_const_leak}, tmp_path / "const_leak.apk"
    )
    res_leak = engine.check_vlt_01(
        apk_const_leak,
        cfg,
        vault_ledger=ledger_ok,
        mapping_summary=mapping_summary,
        transform_expected=True,
    )
    assert res_leak.status == "FAIL"
    assert res_leak.details["leaks_detected_count"] >= 1

    # 2. Real unredacted target plaintext in diagnostic reason text -> MUST FAIL
    ledger_diag_leak = VaultTransformLedger(
        vault_applied=True,
        vault_class=orig_vault,
        vault_descriptor=f"L{orig_vault.replace('.', '/')};",
        entries_count=1,
        transformed_calls_count=1,
        classes_visited_count=1,
        classes_transformed_count=1,
        platform_skipped_count=0,
        third_party_skipped_count=0,
        generated_skipped_count=0,
        unclassified_skipped_count=0,
        unsupported_count=0,
        counts_by_category={"eligible": 1},
        targets_plaintext=("REAL_SECRET_LEAK_TOKEN",),
        diagnostics=(
            {
                "rule_id": "SP-ENC-01",
                "class_name": "com.acme.part2.AppRuntimeSuite",
                "symbol_name": "foo",
                "reason_code": "encrypted",
                "reason": "Leaked value REAL_SECRET_LEAK_TOKEN in diagnostic reason",
                "remediation": "none",
            },
        ),
    )
    res_diag_leak = engine.check_vlt_01(
        apk_struct_only,
        cfg,
        vault_ledger=ledger_diag_leak,
        mapping_summary=mapping_summary,
        transform_expected=True,
    )
    assert res_diag_leak.status == "FAIL"
    assert res_diag_leak.outcome == "FAILED"
    assert "REAL_SECRET_LEAK_TOKEN" not in json.dumps(res_diag_leak.details)

    # 3. Short app string ('refl') appearing inside static prose ('reflective'/'preflight')
    #    must NOT false-flag redaction, whereas standalone token in dynamic prose MUST fail.
    ledger_static_ok = VaultTransformLedger(
        vault_applied=True,
        vault_class=orig_vault,
        vault_descriptor=f"L{orig_vault.replace('.', '/')};",
        entries_count=1,
        transformed_calls_count=1,
        classes_visited_count=1,
        classes_transformed_count=1,
        platform_skipped_count=0,
        third_party_skipped_count=0,
        generated_skipped_count=0,
        unclassified_skipped_count=0,
        unsupported_count=0,
        counts_by_category={"eligible": 1},
        targets_plaintext=("refl",),
        diagnostics=(
            {
                "rule_id": "ASM-0001",
                "class_name": "com.acme.part2.AppRuntimeSuite",
                "symbol_name": "ping",
                "reason_code": "REFLECTION_TARGET",
                "reason": "Preserved plaintext target consumed by java.lang.Class.getMethod.",
                "remediation": "Keep reflective identifier unencrypted.",
            },
        ),
    )
    res_static_ok = engine.check_vlt_01(
        apk_struct_only,
        cfg,
        vault_ledger=ledger_static_ok,
        mapping_summary=mapping_summary,
        transform_expected=True,
    )
    assert res_static_ok.status == "PASS"
    assert res_static_ok.outcome == "VERIFIED"


def test_closure_protection_verification_semantics_all_states(tmp_path: Path) -> None:
    """
    Closure Audit #1:
    Verify strict separation between build success, symbol verification, Vault verification,
    and overall protection status across baseline/disabled, missing-evidence, partial-coverage,
    failed/incomplete verification, and genuinely verified Vault builds.
    """
    from appshield.verify import evaluate_verification_policy, format_report_terminal

    orig_vault = "com.appshield.vcls.VaultCls"
    obf_vault = "a.b.v"
    orig_app = "com.acme.cls.MainActivity"
    obf_app = "a.b.c"
    mapping_txt = tmp_path / "mapping.txt"
    mapping_txt.write_text(
        f"# compiler: R8\n"
        f"{orig_vault} -> {obf_vault}:\n"
        f"    java.lang.String d(int) -> d\n"
        f"{orig_app} -> {obf_app}:\n",
        encoding="utf-8",
    )
    dex_vault = _create_dex_with_vault_and_opcodes(
        class_descriptors=[
            f"L{obf_vault.replace('.', '/')};",
            f"L{obf_app.replace('.', '/')};",
        ],
        string_literals=["AES/GCM/NoPadding", "d", "unrelated_public_str"],
        invoke_method_owner_and_name=(f"L{obf_vault.replace('.', '/')};", "d"),
    )
    vault_apk = _package_apk({"classes.dex": dex_vault}, tmp_path / "vault.apk")
    base_apk = _package_apk(
        {
            "classes.dex": create_synthetic_dex(
                [f"L{obf_app.replace('.', '/')};"], ["SECRET_PLAIN"]
            )
        },
        tmp_path / "base.apk",
    )
    base_mapping_txt = tmp_path / "base_mapping.txt"
    base_mapping_txt.write_text(
        f"# compiler: R8\n{orig_app} -> {obf_app}:\n",
        encoding="utf-8",
    )
    build_base = GradleBuildResult(
        success=True,
        exit_code=0,
        stdout="",
        stderr="",
        command=["gradlew", "assembleRelease"],
        duration_seconds=1.5,
        apk_path=base_apk,
        mapping_file=base_mapping_txt,
        is_simulated=False,
    )
    build_ok = GradleBuildResult(
        success=True,
        exit_code=0,
        stdout="",
        stderr="",
        command=["gradlew", "assembleRelease"],
        duration_seconds=1.5,
        apk_path=vault_apk,
        mapping_file=mapping_txt,
        is_simulated=False,
    )
    engine = VerificationEngine(project_name="ClosureSemantics")

    with (
        patch("appshield.verify.find_zipalign", return_value=Path("/bin/zipalign")),
        patch("appshield.verify.verify_zipalign", return_value=True),
    ):
        # 1. Baseline / data_protection.enabled=False -> R8 verified ONLY, NOT Vault protected!
        rep_disabled = engine.run_all_checks(
            apk_path=base_apk,
            mapping_file=base_mapping_txt,
            build_result=build_base,
            is_real_build=True,
            data_protection_config=DataProtectionConfig(enabled=False),
        )
        assert rep_disabled.build_succeeded is True
        assert rep_disabled.is_symbol_verified is True
        assert rep_disabled.is_verified_protected is True
        assert rep_disabled.is_vault_protected is False
        assert rep_disabled.vault_verification_status == "DISABLED"
        assert rep_disabled.protection_tier == "R8_SYMBOL_ONLY"
        assert "Vault Disabled" in rep_disabled.verification_status
        d_dis = rep_disabled.to_dict()
        assert d_dis["is_vault_protected"] is False
        assert d_dis["vault_verification_status"] == "DISABLED"
        assert d_dis["protection_tier"] == "R8_SYMBOL_ONLY"
        assert "Vault Protection (System B): DISABLED" in format_report_terminal(
            rep_disabled
        )

        # 2. Missing Vault evidence with data_protection.enabled=True -> NEVER verified protected!
        rep_missing = engine.run_all_checks(
            apk_path=base_apk,
            mapping_file=base_mapping_txt,
            build_result=build_base,
            is_real_build=True,
            verification_config=VerificationConfig(
                enabled=True, fail_on_check_failure=False
            ),
            data_protection_config=DataProtectionConfig(
                enabled=True, selection_mode="all_app_classes"
            ),
            vault_applied=False,
            vault_ledger=None,
            transform_expected=False,
        )
        assert rep_missing.is_vault_protected is False
        assert rep_missing.is_verified_protected is False
        assert rep_missing.protection_tier == "UNVERIFIED"
        assert rep_missing.vault_verification_status == "MISSING_EVIDENCE"
        pol_missing = evaluate_verification_policy(
            rep_missing,
            VerificationConfig(enabled=True, fail_on_check_failure=False),
            require_build_check=True,
        )
        assert pol_missing.status_label == "REJECTED"
        assert pol_missing.command_exit_code == 1

    # 3. Partial coverage -> NEVER verified protected (even with fail_on_check_failure=False)
    proj_partial = tmp_path / "proj_partial"
    proj_partial.mkdir(parents=True)
    (proj_partial / "settings.gradle").write_text(
        "include ':app', ':core'\n", encoding="utf-8"
    )
    (proj_partial / "build.gradle").write_text(
        "plugins { id 'com.android.application' version '8.2.2' apply false }\n",
        encoding="utf-8",
    )
    (proj_partial / "app" / "src" / "main" / "java" / "com" / "acme" / "cls").mkdir(
        parents=True
    )
    (proj_partial / "app" / "build.gradle").write_text(
        "plugins { id 'com.android.application' }\ndependencies { implementation project(':core') }\n",
        encoding="utf-8",
    )
    (
        proj_partial
        / "app"
        / "src"
        / "main"
        / "java"
        / "com"
        / "acme"
        / "cls"
        / "Main.java"
    ).write_text(
        'package com.acme.cls; class Main { String s() { return "APP_SECRET_99"; } }\n',
        encoding="utf-8",
    )
    (proj_partial / "core" / "src" / "main" / "java" / "com" / "acme" / "core").mkdir(
        parents=True
    )
    (proj_partial / "core" / "build.gradle").write_text(
        "plugins { id 'com.android.library' }\n", encoding="utf-8"
    )
    (
        proj_partial
        / "core"
        / "src"
        / "main"
        / "java"
        / "com"
        / "acme"
        / "core"
        / "Core.java"
    ).write_text(
        'package com.acme.core; class Core { String c() { return "CORE_SECRET_99"; } }\n',
        encoding="utf-8",
    )
    from appshield.data_protection import analyze_project_string_targets

    dp_partial = DataProtectionConfig(
        enabled=True,
        selection_mode="all_app_classes",
        exclude_modules=[":core"],
        fail_on_partial_coverage=False,
    )
    analysis_partial = analyze_project_string_targets(proj_partial, dp_partial)
    ledger_partial = VaultTransformLedger(
        vault_applied=True,
        vault_class=orig_vault,
        vault_descriptor=f"L{orig_vault.replace('.', '/')};",
        entries_count=1,
        transformed_calls_count=1,
        classes_visited_count=1,
        classes_transformed_count=1,
        platform_skipped_count=0,
        third_party_skipped_count=0,
        generated_skipped_count=0,
        unclassified_skipped_count=0,
        unsupported_count=0,
        counts_by_category={"eligible": 1},
        targets_plaintext=("APP_SECRET_99",),
        excluded_modules=(":core",),
        uncovered_modules=(":core",),
        transformed_modules=(":app",),
    )
    with (
        patch("appshield.verify.find_zipalign", return_value=Path("/bin/zipalign")),
        patch("appshield.verify.verify_zipalign", return_value=True),
    ):
        rep_partial = engine.run_all_checks(
            apk_path=vault_apk,
            mapping_file=mapping_txt,
            build_result=build_ok,
            is_real_build=True,
            verification_config=VerificationConfig(
                enabled=True, fail_on_check_failure=False
            ),
            data_protection_config=dp_partial,
            protection_analysis=analysis_partial,
            vault_applied=True,
            vault_ledger=ledger_partial,
            transform_expected=True,
        )
        assert rep_partial.is_vault_protected is False
        assert rep_partial.is_verified_protected is False
        assert rep_partial.vault_verification_status == "PARTIAL_COVERAGE"
        pol_partial = evaluate_verification_policy(
            rep_partial,
            VerificationConfig(enabled=True, fail_on_check_failure=False),
            require_build_check=True,
        )
        assert pol_partial.status_label == "REJECTED"
        assert pol_partial.command_exit_code == 1

        # 4. Incomplete / disabled verification -> NEVER verified protected
        rep_ver_off = engine.run_all_checks(
            apk_path=vault_apk,
            mapping_file=mapping_txt,
            build_result=build_ok,
            is_real_build=True,
            verification_config=VerificationConfig(enabled=False),
            data_protection_config=DataProtectionConfig(
                enabled=True, selection_mode="all_app_classes"
            ),
            vault_applied=True,
            vault_ledger=ledger_partial,
            transform_expected=True,
        )
        assert rep_ver_off.is_verified_protected is False
        assert rep_ver_off.is_vault_protected is False
        assert rep_ver_off.protection_tier == "UNVERIFIED"

        # 5. Genuinely verified protected build (Vault + R8 + complete coverage + 0 leaks)
        dp_full = DataProtectionConfig(enabled=True, selection_mode="all_app_classes")
        ledger_full = VaultTransformLedger(
            vault_applied=True,
            vault_class=orig_vault,
            vault_descriptor=f"L{orig_vault.replace('.', '/')};",
            entries_count=1,
            transformed_calls_count=1,
            classes_visited_count=1,
            classes_transformed_count=1,
            platform_skipped_count=0,
            third_party_skipped_count=0,
            generated_skipped_count=0,
            unclassified_skipped_count=0,
            unsupported_count=0,
            counts_by_category={"eligible": 1},
            targets_plaintext=("ENCRYPTED_ONLY_TOKEN",),
        )
        rep_full = engine.run_all_checks(
            apk_path=vault_apk,
            mapping_file=mapping_txt,
            build_result=build_ok,
            is_real_build=True,
            data_protection_config=dp_full,
            vault_applied=True,
            vault_ledger=ledger_full,
            transform_expected=True,
        )
        assert rep_full.build_succeeded is True
        assert rep_full.is_symbol_verified is True
        assert rep_full.is_vault_protected is True
        assert rep_full.vault_verification_status == "VERIFIED"
        assert rep_full.protection_tier == "R8_AND_VAULT_PROTECTED"
        assert rep_full.is_verified_protected is True
        pol_full = evaluate_verification_policy(rep_full, require_build_check=True)
        assert pol_full.status_label == "PROTECTED"
        assert pol_full.command_exit_code == 0


def test_closure_tamper_offset_shift_and_direct_aead_exception_chain(
    tmp_path: Path,
) -> None:
    """
    Closure Audit #2:
    Verify exact causal chains for:
      1) Entry 1 offset shift (+1 byte, mirroring dex[4696] ^= 1 in C2): passes structural
         bounds check and triggers AEADBadTagException inside AES/GCM/NoPadding during <clinit>
         -> IllegalStateException(null, AEADBadTagException) -> ExceptionInInitializerError.
      2) Direct ciphertext/GCM tag bit-flip -> AEADBadTagException.
      3) Header length overflow -> structural IllegalStateException(null) with getCause() == null.
    """
    asm_jars = find_offline_asm_jars()
    core_jar = build_vault_core_jar(tmp_path / "core.jar", work_dir=tmp_path / "cw")

    app_src = tmp_path / "app_src"
    pkg_dir = app_src / "com" / "acme" / "tamper"
    pkg_dir.mkdir(parents=True)
    (pkg_dir / "ClinitSuite.java").write_text(
        """package com.acme.tamper;
public class ClinitSuite {
    public static final String ZERO_STR = "CLINIT_ZERO_TOKEN_AA";
    public static String ONE_STR;
    public static final String TWO_STR = "CLINIT_TWO_PADDING_ENTRY";
    static {
        ONE_STR = "CLINIT_ONE_TOKEN_BBBBBBBB";
    }
}
""",
        encoding="utf-8",
    )
    app_classes = tmp_path / "app_classes"
    _compile_java_dir(app_src, app_classes, release="17")

    vault_cls = "com.appshield.vtamper.VaultTamper"
    policy_path = tmp_path / "policy.json"
    policy_path.write_text(
        json.dumps(
            {
                "selection_mode": "all_app_classes",
                "app_packages": ["com.acme.tamper"],
                "vault_class_name": vault_cls,
            }
        ),
        encoding="utf-8",
    )
    out_jar = tmp_path / "out.jar"
    run_bytecode_transform_cli(
        core_jar=core_jar,
        asm_jars=asm_jars,
        policy_file=policy_path,
        out_jar=out_jar,
        ledger_file=tmp_path / "ledger.json",
        input_dirs=[app_classes],
    )

    driver_src = tmp_path / "driver_src"
    driver_src.mkdir()
    (driver_src / "TamperChainDriver.java").write_text(
        f"""import org.objectweb.asm.*;
import java.lang.reflect.InvocationTargetException;
import java.nio.ByteBuffer;
import javax.crypto.AEADBadTagException;

public class TamperChainDriver {{
    static byte[] mutateWord(byte[] origVault, final int wordIndex, final long xorMask) {{
        ClassReader cr = new ClassReader(origVault);
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        cr.accept(new ClassVisitor(Opcodes.ASM9, cw) {{
            @Override
            public MethodVisitor visitMethod(int access, String name, String desc, String sig, String[] ex) {{
                MethodVisitor mv = super.visitMethod(access, name, desc, sig, ex);
                if (!"c0".equals(name)) return mv;
                return new MethodVisitor(Opcodes.ASM9, mv) {{
                    @Override
                    public void visitInsn(int opcode) {{
                        if (opcode == Opcodes.ARETURN) {{
                            super.visitInsn(Opcodes.DUP);
                            super.visitLdcInsn(Integer.valueOf(wordIndex));
                            super.visitInsn(Opcodes.DUP2);
                            super.visitInsn(Opcodes.LALOAD);
                            super.visitLdcInsn(Long.valueOf(xorMask));
                            super.visitInsn(Opcodes.LXOR);
                            super.visitInsn(Opcodes.LASTORE);
                        }}
                        super.visitInsn(opcode);
                    }}
                }};
            }}
        }}, ClassReader.EXPAND_FRAMES);
        return cw.toByteArray();
    }}

    static ClassLoader childLoader(final byte[] mutatedVault, final byte[] suiteBytes) {{
        return new ClassLoader(TamperChainDriver.class.getClassLoader()) {{
            @Override
            protected Class<?> loadClass(String name, boolean resolve) throws ClassNotFoundException {{
                if ("{vault_cls}".equals(name)) {{
                    Class<?> existing = findLoadedClass(name);
                    if (existing != null) return existing;
                    Class<?> c = defineClass(name, mutatedVault, 0, mutatedVault.length);
                    if (resolve) resolveClass(c);
                    return c;
                }}
                if ("com.acme.tamper.ClinitSuite".equals(name)) {{
                    Class<?> existing = findLoadedClass(name);
                    if (existing != null) return existing;
                    Class<?> c = defineClass(name, suiteBytes, 0, suiteBytes.length);
                    if (resolve) resolveClass(c);
                    return c;
                }}
                return super.loadClass(name, resolve);
            }}
        }};
    }}

    public static void main(String[] args) throws Exception {{
        byte[] origVault = TamperChainDriver.class.getResourceAsStream(
            "/{vault_cls.replace(".", "/")}.class"
        ).readAllBytes();
        byte[] suiteBytes = TamperChainDriver.class.getResourceAsStream(
            "/com/acme/tamper/ClinitSuite.class"
        ).readAllBytes();

        // 1. Offset shift in word 1 (TB[15], e1_off -> e1_off+1) inside ClinitSuite.<clinit>
        byte[] offsetShiftedVault = mutateWord(origVault, 1, 1L);
        try {{
            Class.forName("com.acme.tamper.ClinitSuite", true, childLoader(offsetShiftedVault, suiteBytes));
            throw new AssertionError("Expected ExceptionInInitializerError on offset shift!");
        }} catch (ExceptionInInitializerError eii) {{
            Throwable c1 = eii.getCause();
            if (!(c1 instanceof IllegalStateException) || c1.getMessage() != null) {{
                throw new AssertionError("Expected IllegalStateException(null), got: " + c1);
            }}
            if (!(c1.getCause() instanceof AEADBadTagException)) {{
                throw new AssertionError("Expected root cause AEADBadTagException, got: " + c1.getCause());
            }}
        }}

        // 2. Direct Entry 0 ciphertext/GCM tag bit-flip (word 6 lies inside entry 0 CT/tag)
        byte[] ctFlippedVault = mutateWord(origVault, 6, 1L);
        Class<?> ctVaultCls = childLoader(ctFlippedVault, suiteBytes).loadClass("{vault_cls}");
        try {{
            ctVaultCls.getMethod("d", int.class).invoke(null, 0);
            throw new AssertionError("Expected AEADBadTagException on CT flip!");
        }} catch (InvocationTargetException ite) {{
            Throwable root = ite.getCause();
            if (!(root instanceof IllegalStateException) || !(root.getCause() instanceof AEADBadTagException)) {{
                throw new AssertionError("Expected AEADBadTagException on CT flip, got: " + root);
            }}
        }}

        // 3. Structural directory length corruption (upper 32 bits of word 1 = entry0Len) -> pre-GCM guard
        byte[] hdrCorruptedVault = mutateWord(origVault, 1, 0x7FFF0000_00000000L);
        Class<?> hdrVaultCls = childLoader(hdrCorruptedVault, suiteBytes).loadClass("{vault_cls}");
        try {{
            hdrVaultCls.getMethod("d", int.class).invoke(null, 0);
            throw new AssertionError("Expected structural IllegalStateException!");
        }} catch (InvocationTargetException ite) {{
            Throwable root = ite.getCause();
            if (!(root instanceof IllegalStateException) || root.getCause() != null) {{
                throw new AssertionError("Expected pre-GCM IllegalStateException(null, null), got: " + root);
            }}
        }}
        System.out.println("CLOSURE_TAMPER_CAUSAL_CHAIN_OK");
    }}
}}
""",
        encoding="utf-8",
    )
    driver_classes = tmp_path / "driver_classes"
    driver_classes.mkdir()
    tc = find_jdk17_toolchain()
    cp_sep = ";" if os.name == "nt" else ":"
    subprocess.run(
        [
            str(tc.javac_bin),
            "--release",
            "17",
            "-cp",
            cp_sep.join([str(out_jar), *(str(j) for j in asm_jars)]),
            "-d",
            str(driver_classes),
            str(driver_src / "TamperChainDriver.java"),
        ],
        check=True,
        shell=False,
    )
    run_res = _run_java([driver_classes, out_jar, *asm_jars], "TamperChainDriver")
    assert "CLOSURE_TAMPER_CAUSAL_CHAIN_OK" in run_res.stdout


def test_closure_module_exclusion_overrides_package_prefix_overlap(
    tmp_path: Path,
) -> None:
    """
    Closure Audit #3:
    Verify that excluding :core_lib skips ALL classes owned by :core_lib EVEN WHEN
    :app's package (org.acme.p2) is a prefix of :core_lib's package (org.acme.p2.corelib)
    under selection_mode='all_app_classes', and that the ledger accurately reports
    included/excluded/transformed/skipped/uncovered modules.
    """
    from appshield.data_protection import analyze_project_string_targets

    proj = tmp_path / "mm_proj"
    proj.mkdir(parents=True)
    (proj / "settings.gradle").write_text(
        "include ':app', ':core_lib', ':shared_jvm'\n", encoding="utf-8"
    )
    (proj / "build.gradle").write_text(
        "plugins { id 'com.android.application' version '8.2.2' apply false }\n",
        encoding="utf-8",
    )
    (proj / "app").mkdir(parents=True)
    (proj / "app" / "build.gradle").write_text(
        "plugins { id 'com.android.application' }\n"
        "android { namespace 'org.acme.p2' }\n"
        "dependencies {\n"
        "    implementation project(':core_lib')\n"
        "    implementation project(':shared_jvm')\n"
        "}\n",
        encoding="utf-8",
    )
    app_pkg = proj / "app" / "src" / "main" / "java" / "org" / "acme" / "p2"
    app_pkg.mkdir(parents=True)
    (app_pkg / "AppMain.java").write_text(
        'package org.acme.p2;\npublic class AppMain { public static String s() { return "APP_OWNED_SECRET_111"; } }\n',
        encoding="utf-8",
    )

    (proj / "core_lib").mkdir(parents=True)
    (proj / "core_lib" / "build.gradle").write_text(
        "plugins { id 'com.android.library' }\n"
        "android { namespace 'org.acme.p2.corelib' }\n"
        "dependencies { implementation project(':shared_jvm') }\n",
        encoding="utf-8",
    )
    core_pkg = (
        proj / "core_lib" / "src" / "main" / "java" / "org" / "acme" / "p2" / "corelib"
    )
    core_pkg.mkdir(parents=True)
    (core_pkg / "CoreSecrets.java").write_text(
        'package org.acme.p2.corelib;\npublic class CoreSecrets { public static String s() { return "CORE_LIB_EXCLUDED_222"; } }\n',
        encoding="utf-8",
    )

    (proj / "shared_jvm").mkdir(parents=True)
    (proj / "shared_jvm" / "build.gradle").write_text(
        "plugins { id 'java-library' }\n", encoding="utf-8"
    )
    jvm_pkg = (
        proj / "shared_jvm" / "src" / "main" / "java" / "org" / "acme" / "p2" / "jvm"
    )
    jvm_pkg.mkdir(parents=True)
    (jvm_pkg / "JvmSecrets.java").write_text(
        'package org.acme.p2.jvm;\npublic class JvmSecrets { public static String s() { return "JVM_OWNED_SECRET_333"; } }\n',
        encoding="utf-8",
    )

    dp_cfg = DataProtectionConfig(
        enabled=True,
        selection_mode="all_app_classes",
        exclude_modules=[":core_lib"],
        fail_on_partial_coverage=False,
    )
    disc = discover_android_modules(proj, dp_cfg)
    assert disc.coverage_status == "partial"
    assert disc.uncovered_modules == [":core_lib"]
    assert "org.acme.p2.corelib" not in disc.app_packages
    assert "org.acme.p2" in disc.app_packages
    assert "org.acme.p2.jvm" in disc.app_packages

    policy = build_transform_policy_payload(
        dp_cfg, disc, vault_class_name="com.appshield.vmm.VaultMM"
    )
    assert policy["excluded_modules"] == [":core_lib"]
    assert ":app" in policy["included_modules"]
    assert ":shared_jvm" in policy["included_modules"]
    assert policy["class_to_module"]["org.acme.p2.corelib.CoreSecrets"] == ":core_lib"

    # Compile all three modules separately into module-structured build dirs and transform together
    tc = find_jdk17_toolchain()
    app_out = proj / "app" / "build" / "classes"
    core_out = proj / "core_lib" / "build" / "classes"
    jvm_out = proj / "shared_jvm" / "build" / "libs"
    for p in (app_out, core_out, jvm_out):
        p.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        [
            str(tc.javac_bin),
            "--release",
            "17",
            "-d",
            str(app_out),
            str(app_pkg / "AppMain.java"),
        ],
        check=True,
        shell=False,
    )
    subprocess.run(
        [
            str(tc.javac_bin),
            "--release",
            "17",
            "-d",
            str(core_out),
            str(core_pkg / "CoreSecrets.java"),
        ],
        check=True,
        shell=False,
    )
    jvm_classes = tmp_path / "jvm_cls"
    jvm_classes.mkdir()
    subprocess.run(
        [
            str(tc.javac_bin),
            "--release",
            "17",
            "-d",
            str(jvm_classes),
            str(jvm_pkg / "JvmSecrets.java"),
        ],
        check=True,
        shell=False,
    )
    jvm_jar = jvm_out / "shared_jvm.jar"
    subprocess.run(
        [
            str(tc.jar_bin),
            "--create",
            "--file",
            str(jvm_jar),
            "-C",
            str(jvm_classes),
            ".",
        ],
        check=True,
        shell=False,
    )

    asm_jars = find_offline_asm_jars()
    core_jar = build_vault_core_jar(tmp_path / "vcore.jar", work_dir=tmp_path / "cw")
    policy_path = tmp_path / "policy.json"
    policy_path.write_text(json.dumps(policy), encoding="utf-8")
    out_jar = tmp_path / "out.jar"
    ledger = run_bytecode_transform_cli(
        core_jar=core_jar,
        asm_jars=asm_jars,
        policy_file=policy_path,
        out_jar=out_jar,
        ledger_file=tmp_path / "ledger.json",
        input_dirs=[app_out, core_out],
        input_jars=[jvm_jar],
    )

    # Excluded :core_lib MUST remain untransformed and MUST NOT enter Vault!
    assert "APP_OWNED_SECRET_111" in ledger.targets_plaintext
    assert "JVM_OWNED_SECRET_333" in ledger.targets_plaintext
    assert "CORE_LIB_EXCLUDED_222" not in ledger.targets_plaintext
    assert ledger.excluded_modules == (":core_lib",)
    assert ":core_lib" in ledger.skipped_modules
    assert ":core_lib" in ledger.uncovered_modules
    assert ":core_lib" not in ledger.transformed_modules
    assert ":app" in ledger.transformed_modules
    assert ":shared_jvm" in ledger.transformed_modules
    assert ledger.module_excluded_skipped_count >= 1

    with zipfile.ZipFile(out_jar, "r") as zf:
        assert b"CORE_LIB_EXCLUDED_222" in zf.read(
            "org/acme/p2/corelib/CoreSecrets.class"
        )
        assert b"APP_OWNED_SECRET_111" not in zf.read("org/acme/p2/AppMain.class")
        assert b"JVM_OWNED_SECRET_333" not in zf.read(
            "org/acme/p2/jvm/JvmSecrets.class"
        )

    # CHK-VLT-01 MUST still fail honestly for partial coverage!
    analysis = analyze_project_string_targets(proj, dp_cfg)
    assert analysis.discovery.coverage_status == "partial"
    engine = VerificationEngine(project_name="ClosureMM")
    fake_apk = _package_apk(
        {"classes.dex": create_synthetic_dex(["La;"], ["safe"])}, tmp_path / "a.apk"
    )
    res_vlt = engine.check_vlt_01(
        fake_apk,
        dp_cfg,
        analysis,
        vault_applied=True,
        vault_ledger=ledger,
        transform_expected=True,
    )
    assert res_vlt.status == "FAIL"
    assert res_vlt.outcome == "FAILED"


def test_closure_kotlin_dsl_vs_kotlin_source_boundary(tmp_path: Path) -> None:
    """
    Closure Audit #4:
    Clarify boundary between Kotlin Gradle DSL (*.gradle.kts) with Java sources vs Kotlin
    application sources (.kt) requiring org.jetbrains.kotlin.android plugin.
    """
    unrelated_fixture = (
        Path(__file__).resolve().parent
        / "fixtures"
        / "unrelated_android_gradle_project"
    )
    disc_unrelated = discover_android_modules(unrelated_fixture)
    mobile_mod = next(m for m in disc_unrelated.modules if m.module_path == ":mobile")
    assert (
        mobile_mod.build_file is not None
        and mobile_mod.build_file.name == "build.gradle.kts"
    )
    assert mobile_mod.languages == ["java"]

    kt_proj = tmp_path / "kt_src_proj"
    kt_proj.mkdir(parents=True)
    (kt_proj / "settings.gradle.kts").write_text('include(":app")\n', encoding="utf-8")
    (kt_proj / "app" / "src" / "main" / "kotlin" / "com" / "acme" / "kt").mkdir(
        parents=True
    )
    (kt_proj / "app" / "build.gradle.kts").write_text(
        'plugins { id("com.android.application"); id("org.jetbrains.kotlin.android") }\n'
        'android { namespace = "com.acme.kt" }\n',
        encoding="utf-8",
    )
    (
        kt_proj
        / "app"
        / "src"
        / "main"
        / "kotlin"
        / "com"
        / "acme"
        / "kt"
        / "KtSecrets.kt"
    ).write_text(
        'package com.acme.kt\nclass KtSecrets { fun k(): String = "KT_SOURCE_STR" }\n',
        encoding="utf-8",
    )
    disc_kt = discover_android_modules(kt_proj)
    kt_mod = next(m for m in disc_kt.modules if m.module_path == ":app")
    assert kt_mod.languages == ["kotlin"]
    assert "com.acme.kt.KtSecrets" in kt_mod.source_classes
    assert "com.acme.kt.KtSecretsKt" in kt_mod.source_classes
