"""
AppShield Android Keystore Integration (FR-022 Device-Generated Local Data Protection).

Provides opt-in Android Keystore integration for device-generated AES-256-GCM
keys and local application data protection on Android devices.

Security boundaries and honest limitations:
- Device-generated Android Keystore keys protect data created on the device.
- They do NOT protect packaged build-time secrets (strings/assets) without a
  suitable server provisioning or key-exchange design.
- Locally observed KeyInfo security levels (Software / TEE / StrongBox) are
  explicitly distinguished from independently verified hardware attestation
  (which requires a server-side key attestation certificate chain check).
- Software-backed keys are NEVER represented as hardware-backed, and a
  hardware-backed policy is NEVER silently downgraded.
- Android Keystore keys are bound to the app UID and device keystore; they are
  not included in Android Auto Backup / cloud restore and are lost on
  uninstall/reinstall.
"""

from __future__ import annotations

import json
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from appshield.config import AndroidKeystoreConfig, AppShieldError
from appshield.dex import ApkDexSummary

KEYSTORE_CONFIG_ASSET = "appshield_keystore_config.json"
KEYSTORE_MANAGER_CLASS = "com.appshield.keystore.AppShieldKeystoreManager"

KeystoreStatus = Literal[
    "SUPPORTED_BY_CONFIG",
    "RUNTIME_CAPABILITY_UNKNOWN",
    "SOFTWARE_BACKED",
    "HARDWARE_BACKED_TEE",
    "STRONGBOX_BACKED",
    "UNAVAILABLE",
    "RUNTIME_VERIFICATION_PENDING",
]

BACKUP_AND_RESTORE_LIMITATIONS: tuple[str, ...] = (
    "Android Keystore keys are non-exportable and bound to the device and app UID.",
    "Keys are NOT backed up or restored across devices or reinstalls via Android Auto Backup.",
    "If encrypted local blobs are restored without the original Keystore key, decryption fails with KEY_MISSING_OR_REINSTALLED.",
    "Device-generated Keystore keys protect local runtime data and cannot protect packaged build-time secrets without external provisioning.",
)


class AndroidKeystoreError(AppShieldError):
    """Raised when Android Keystore staging or configuration fails."""


@dataclass(frozen=True)
class AndroidKeystoreStatusReport:
    """Structured Android Keystore capability and verification status."""

    enabled: bool
    config_status: KeystoreStatus
    local_observed_security_level: KeystoreStatus
    hardware_attestation_verified: bool
    runtime_verification_status: KeystoreStatus
    preferred_security_level: str
    fallback_policy: str
    backup_limitations: tuple[str, ...] = BACKUP_AND_RESTORE_LIMITATIONS
    recovery_instructions: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled,
            "config_status": self.config_status,
            "local_observed_security_level": self.local_observed_security_level,
            "hardware_attestation_verified": self.hardware_attestation_verified,
            "runtime_verification_status": self.runtime_verification_status,
            "preferred_security_level": self.preferred_security_level,
            "fallback_policy": self.fallback_policy,
            "backup_limitations": list(self.backup_limitations),
            "recovery_instructions": list(self.recovery_instructions),
        }


def build_keystore_status_report(
    cfg: AndroidKeystoreConfig,
    *,
    observed_level: KeystoreStatus | None = None,
    runtime_verified: bool = False,
) -> AndroidKeystoreStatusReport:
    """Build an honest Keystore status report separating config, local observation, and attestation."""
    if not cfg.enabled:
        return AndroidKeystoreStatusReport(
            enabled=False,
            config_status="UNAVAILABLE",
            local_observed_security_level="RUNTIME_CAPABILITY_UNKNOWN",
            hardware_attestation_verified=False,
            runtime_verification_status="UNAVAILABLE",
            preferred_security_level=cfg.preferred_security_level,
            fallback_policy=cfg.fallback_policy,
            recovery_instructions=[
                "Enable 'android_keystore.enabled: true' in appshield.yaml to stage Android Keystore support."
            ],
        )

    local_level: KeystoreStatus = observed_level or "RUNTIME_CAPABILITY_UNKNOWN"
    runtime_status: KeystoreStatus = (
        local_level
        if (runtime_verified and observed_level is not None)
        else "RUNTIME_VERIFICATION_PENDING"
    )
    recovery: list[str] = []
    if local_level == "RUNTIME_CAPABILITY_UNKNOWN":
        recovery.append(
            "Run the protected build on a target Android device or emulator to observe actual TEE/StrongBox/Software capability."
        )
    if cfg.fallback_policy != "allow_software" and local_level == "SOFTWARE_BACKED":
        recovery.append(
            "Configured policy rejects software-backed keys. Run on hardware with TEE/StrongBox or explicitly set 'android_keystore.fallback_policy: allow_software' for emulator/legacy testing."
        )
    recovery.append(
        "Hardware attestation remains unverified until a server-side key attestation certificate chain check is performed."
    )

    return AndroidKeystoreStatusReport(
        enabled=True,
        config_status="SUPPORTED_BY_CONFIG",
        local_observed_security_level=local_level,
        hardware_attestation_verified=False,
        runtime_verification_status=runtime_status,
        preferred_security_level=cfg.preferred_security_level,
        fallback_policy=cfg.fallback_policy,
        recovery_instructions=recovery,
    )


_KEYSTORE_MANAGER_JAVA_TEMPLATE = """package com.appshield.keystore;

import android.content.Context;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.os.Build;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyInfo;
import android.security.keystore.KeyPermanentlyInvalidatedException;
import android.security.keystore.KeyProperties;
import java.io.ByteArrayOutputStream;
import java.lang.reflect.Method;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.KeyStore;
import java.security.UnrecoverableKeyException;
import java.util.Arrays;
import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;

/**
 * AppShield Android Keystore Manager (FR-022 Opt-In Device Key Protection).
 *
 * Manages device-generated non-exportable AES-256-GCM keys in AndroidKeyStore
 * with explicit security-level detection (StrongBox / TEE / Software),
 * non-silent fallback enforcement, key rotation, invalidation handling, and
 * key deletion.
 *
 * Note: Locally observed KeyInfo security levels are NOT independently
 * verified hardware attestation. Server-side key attestation certificate
 * chain validation is required for remote hardware trust.
 */
public final class AppShieldKeystoreManager {{
    public static final String LEVEL_STRONGBOX = "STRONGBOX_BACKED";
    public static final String LEVEL_TEE = "HARDWARE_BACKED_TEE";
    public static final String LEVEL_SOFTWARE = "SOFTWARE_BACKED";
    public static final String LEVEL_UNAVAILABLE = "UNAVAILABLE";
    public static final String LEVEL_UNKNOWN = "RUNTIME_CAPABILITY_UNKNOWN";

    public static final String STATUS_OK = "OK";
    public static final String ERR_KEY_MISSING = "KEY_MISSING_OR_REINSTALLED";
    public static final String ERR_KEY_INVALIDATED = "KEY_PERMANENTLY_INVALIDATED";
    public static final String ERR_STRONGBOX_UNAVAILABLE = "STRONGBOX_REQUIRED_UNAVAILABLE";
    public static final String ERR_HARDWARE_UNAVAILABLE = "HARDWARE_BACKED_REQUIRED_UNAVAILABLE";
    public static final String ERR_DECRYPT_INTEGRITY = "DECRYPTION_INTEGRITY_FAILED";
    public static final String ERR_KEYSTORE_FAILED = "KEYSTORE_OPERATION_FAILED";

    private static final String ANDROID_KEYSTORE = "AndroidKeyStore";
    private static final String PREFS_NAME = "appshield_keystore_meta";
    private static final String PREF_ACTIVE_GEN = "active_generation";
    private static final byte[] ENVELOPE_MAGIC = new byte[] {{'A', 'S', 'K', 'S'}};
    private static final byte ENVELOPE_VERSION = 1;

    private static final String KEY_ALIAS_PREFIX = {key_alias_prefix_lit};
    private static final String DEFAULT_PREFERRED_LEVEL = {preferred_level_lit};
    private static final String DEFAULT_FALLBACK_POLICY = {fallback_policy_lit};
    private static final boolean REQUIRE_USER_AUTH = {require_user_auth_lit};
    private static final boolean INVALIDATED_BY_BIOMETRIC = {invalidated_by_bio_lit};
    private static final int RETAIN_PREVIOUS_GENS = {retain_prev_gens_lit};

    private AppShieldKeystoreManager() {{}}

    public static final class CapabilityReport {{
        public final boolean androidKeystoreAvailable;
        public final boolean strongBoxFeatureAdvertised;
        public final String observedSecurityLevel;
        public final boolean hardwareAttestationVerified;
        public final String detail;

        public CapabilityReport(
                boolean androidKeystoreAvailable,
                boolean strongBoxFeatureAdvertised,
                String observedSecurityLevel,
                String detail) {{
            this.androidKeystoreAvailable = androidKeystoreAvailable;
            this.strongBoxFeatureAdvertised = strongBoxFeatureAdvertised;
            this.observedSecurityLevel = observedSecurityLevel;
            this.hardwareAttestationVerified = false;
            this.detail = detail;
        }}
    }}

    public static final class KeyResult {{
        public final boolean success;
        public final String statusCode;
        public final String alias;
        public final int generation;
        public final String securityLevel;
        public final boolean nonExportable;
        public final boolean hardwareAttestationVerified;
        public final String message;
        public final String recoveryHint;

        public KeyResult(
                boolean success,
                String statusCode,
                String alias,
                int generation,
                String securityLevel,
                boolean nonExportable,
                String message,
                String recoveryHint) {{
            this.success = success;
            this.statusCode = statusCode;
            this.alias = alias;
            this.generation = generation;
            this.securityLevel = securityLevel;
            this.nonExportable = nonExportable;
            this.hardwareAttestationVerified = false;
            this.message = message;
            this.recoveryHint = recoveryHint;
        }}
    }}

    public static final class CryptoResult {{
        public final boolean success;
        public final String statusCode;
        public final byte[] data;
        public final int keyGeneration;
        public final String securityLevel;
        public final String message;
        public final String recoveryHint;

        public CryptoResult(
                boolean success,
                String statusCode,
                byte[] data,
                int keyGeneration,
                String securityLevel,
                String message,
                String recoveryHint) {{
            this.success = success;
            this.statusCode = statusCode;
            this.data = data;
            this.keyGeneration = keyGeneration;
            this.securityLevel = securityLevel;
            this.message = message;
            this.recoveryHint = recoveryHint;
        }}
    }}

    public static String aliasForGeneration(int generation) {{
        return KEY_ALIAS_PREFIX + "_v" + generation;
    }}

    public static CapabilityReport detectCapabilities(Context context) {{
        boolean ksAvailable = false;
        boolean strongBoxFeature = false;
        if (context != null && Build.VERSION.SDK_INT >= 28) {{
            PackageManager pm = context.getPackageManager();
            if (pm != null) {{
                strongBoxFeature = pm.hasSystemFeature("android.hardware.strongbox_keystore");
            }}
        }}
        try {{
            KeyStore ks = KeyStore.getInstance(ANDROID_KEYSTORE);
            ks.load(null);
            ksAvailable = true;
        }} catch (Exception e) {{
            return new CapabilityReport(
                    false,
                    strongBoxFeature,
                    LEVEL_UNAVAILABLE,
                    "AndroidKeyStore unavailable: " + e.getClass().getSimpleName());
        }}
        return new CapabilityReport(
                ksAvailable,
                strongBoxFeature,
                LEVEL_UNKNOWN,
                "AndroidKeyStore loaded; generate or inspect a key to observe TEE/StrongBox/Software level (local KeyInfo only, not remote attestation).");
    }}

    public static KeyResult ensureKey(Context context) {{
        return ensureKey(context, DEFAULT_PREFERRED_LEVEL, DEFAULT_FALLBACK_POLICY);
    }}

    public static KeyResult ensureKey(
            Context context,
            String preferredLevel,
            String fallbackPolicy) {{
        if (context == null) {{
            return new KeyResult(
                    false,
                    ERR_KEYSTORE_FAILED,
                    "",
                    0,
                    LEVEL_UNAVAILABLE,
                    false,
                    "Context must not be null.",
                    "Pass a valid Android application Context.");
        }}
        if (Build.VERSION.SDK_INT < 23) {{
            return new KeyResult(
                    false,
                    ERR_KEYSTORE_FAILED,
                    "",
                    0,
                    LEVEL_UNAVAILABLE,
                    false,
                    "Android Keystore AES-GCM requires API 23+.",
                    "Upgrade target device to Android 6.0 (API 23) or newer.");
        }}
        SharedPreferences prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
        int gen = prefs.getInt(PREF_ACTIVE_GEN, 1);
        if (gen < 1) {{
            gen = 1;
        }}
        String alias = aliasForGeneration(gen);
        try {{
            KeyStore ks = KeyStore.getInstance(ANDROID_KEYSTORE);
            ks.load(null);
            if (ks.containsAlias(alias)) {{
                SecretKey existing = (SecretKey) ks.getKey(alias, null);
                if (existing != null) {{
                    String level = inspectSecurityLevel(existing);
                    boolean nonExportable = (existing.getEncoded() == null);
                    if (!policyAcceptsLevel(preferredLevel, fallbackPolicy, level)) {{
                        return rejectDisallowedLevel(alias, gen, level, preferredLevel, fallbackPolicy, false);
                    }}
                    return new KeyResult(
                            true,
                            STATUS_OK,
                            alias,
                            gen,
                            level,
                            nonExportable,
                            "Existing AndroidKeyStore key active.",
                            "");
                }}
            }}
        }} catch (UnrecoverableKeyException e) {{
            return new KeyResult(
                    false,
                    ERR_KEY_INVALIDATED,
                    alias,
                    gen,
                    LEVEL_UNAVAILABLE,
                    true,
                    "Key unrecoverable: " + e.getMessage(),
                    "Rotate or regenerate the device key and re-initialize local encrypted state.");
        }} catch (Exception e) {{
            return new KeyResult(
                    false,
                    ERR_KEYSTORE_FAILED,
                    alias,
                    gen,
                    LEVEL_UNAVAILABLE,
                    false,
                    "Failed to inspect AndroidKeyStore: " + e.getMessage(),
                    "Verify AndroidKeyStore availability and app permissions.");
        }}
        KeyResult generated = generateKeyWithPolicy(alias, gen, preferredLevel, fallbackPolicy);
        if (generated.success) {{
            prefs.edit().putInt(PREF_ACTIVE_GEN, gen).apply();
        }}
        return generated;
    }}

    public static KeyResult rotateKey(Context context) {{
        return rotateKey(context, DEFAULT_PREFERRED_LEVEL, DEFAULT_FALLBACK_POLICY);
    }}

    public static KeyResult rotateKey(
            Context context,
            String preferredLevel,
            String fallbackPolicy) {{
        if (context == null) {{
            return new KeyResult(
                    false,
                    ERR_KEYSTORE_FAILED,
                    "",
                    0,
                    LEVEL_UNAVAILABLE,
                    false,
                    "Context must not be null.",
                    "Pass a valid Android Context.");
        }}
        SharedPreferences prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
        int currentGen = prefs.getInt(PREF_ACTIVE_GEN, 0);
        int nextGen = currentGen + 1;
        String nextAlias = aliasForGeneration(nextGen);
        KeyResult created = generateKeyWithPolicy(nextAlias, nextGen, preferredLevel, fallbackPolicy);
        if (!created.success) {{
            return created;
        }}
        prefs.edit().putInt(PREF_ACTIVE_GEN, nextGen).apply();
        pruneOldGenerations(nextGen);
        return created;
    }}

    public static boolean deleteKey(Context context, int generation) {{
        try {{
            KeyStore ks = KeyStore.getInstance(ANDROID_KEYSTORE);
            ks.load(null);
            String alias = aliasForGeneration(generation);
            if (ks.containsAlias(alias)) {{
                ks.deleteEntry(alias);
                return true;
            }}
            return false;
        }} catch (Exception e) {{
            return false;
        }}
    }}

    public static void deleteAllKeys(Context context) {{
        try {{
            KeyStore ks = KeyStore.getInstance(ANDROID_KEYSTORE);
            ks.load(null);
            java.util.Enumeration<String> aliases = ks.aliases();
            while (aliases.hasMoreElements()) {{
                String a = aliases.nextElement();
                if (a != null && a.startsWith(KEY_ALIAS_PREFIX + "_v")) {{
                    ks.deleteEntry(a);
                }}
            }}
        }} catch (Exception ignored) {{
        }}
        if (context != null) {{
            context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                    .edit()
                    .remove(PREF_ACTIVE_GEN)
                    .apply();
        }}
    }}

    public static int getActiveGeneration(Context context) {{
        if (context == null) {{
            return 0;
        }}
        return context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .getInt(PREF_ACTIVE_GEN, 0);
    }}

    public static CryptoResult encrypt(Context context, byte[] plaintext, byte[] aad) {{
        if (plaintext == null) {{
            return new CryptoResult(
                    false,
                    ERR_KEYSTORE_FAILED,
                    null,
                    0,
                    LEVEL_UNAVAILABLE,
                    "Plaintext must not be null.",
                    "Provide non-null plaintext bytes.");
        }}
        KeyResult keyRes = ensureKey(context);
        if (!keyRes.success) {{
            return new CryptoResult(
                    false,
                    keyRes.statusCode,
                    null,
                    keyRes.generation,
                    keyRes.securityLevel,
                    keyRes.message,
                    keyRes.recoveryHint);
        }}
        try {{
            KeyStore ks = KeyStore.getInstance(ANDROID_KEYSTORE);
            ks.load(null);
            SecretKey key = (SecretKey) ks.getKey(keyRes.alias, null);
            if (key == null) {{
                return new CryptoResult(
                        false,
                        ERR_KEY_MISSING,
                        null,
                        keyRes.generation,
                        LEVEL_UNAVAILABLE,
                        "Key missing from AndroidKeyStore.",
                        "Call ensureKey() or rotateKey() to generate a new device key.");
            }}
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, key);
            if (aad != null && aad.length > 0) {{
                cipher.updateAAD(aad);
            }}
            byte[] iv = cipher.getIV();
            byte[] ct = cipher.doFinal(plaintext);
            ByteArrayOutputStream baos = new ByteArrayOutputStream();
            baos.write(ENVELOPE_MAGIC);
            baos.write(ENVELOPE_VERSION);
            baos.write(ByteBuffer.allocate(4).putInt(keyRes.generation).array());
            baos.write((byte) (iv.length & 0xFF));
            baos.write(iv);
            baos.write(ct);
            return new CryptoResult(
                    true,
                    STATUS_OK,
                    baos.toByteArray(),
                    keyRes.generation,
                    keyRes.securityLevel,
                    "Encrypted with AndroidKeyStore AES-256-GCM.",
                    "");
        }} catch (KeyPermanentlyInvalidatedException e) {{
            return new CryptoResult(
                    false,
                    ERR_KEY_INVALIDATED,
                    null,
                    keyRes.generation,
                    LEVEL_UNAVAILABLE,
                    "Key permanently invalidated: " + e.getMessage(),
                    "Call rotateKey() to create a new key generation.");
        }} catch (Exception e) {{
            return new CryptoResult(
                    false,
                    ERR_KEYSTORE_FAILED,
                    null,
                    keyRes.generation,
                    keyRes.securityLevel,
                    "Encryption failed: " + e.getMessage(),
                    "Inspect device keystore state and retry.");
        }}
    }}

    public static CryptoResult decrypt(Context context, byte[] envelope, byte[] aad) {{
        if (context == null || envelope == null || envelope.length < 12) {{
            return new CryptoResult(
                    false,
                    ERR_DECRYPT_INTEGRITY,
                    null,
                    0,
                    LEVEL_UNAVAILABLE,
                    "Invalid context or truncated ciphertext envelope.",
                    "Verify the encrypted payload was produced by AppShieldKeystoreManager.");
        }}
        for (int i = 0; i < ENVELOPE_MAGIC.length; i++) {{
            if (envelope[i] != ENVELOPE_MAGIC[i]) {{
                return new CryptoResult(
                        false,
                        ERR_DECRYPT_INTEGRITY,
                        null,
                        0,
                        LEVEL_UNAVAILABLE,
                        "Invalid ciphertext envelope magic header.",
                        "Ensure data was encrypted by AppShieldKeystoreManager.");
            }}
        }}
        if (envelope[4] != ENVELOPE_VERSION) {{
            return new CryptoResult(
                    false,
                    ERR_DECRYPT_INTEGRITY,
                    null,
                    0,
                    LEVEL_UNAVAILABLE,
                    "Unsupported envelope version: " + envelope[4],
                    "Update AppShieldKeystoreManager or re-encrypt local data.");
        }}
        int gen = ByteBuffer.wrap(envelope, 5, 4).getInt();
        int ivLen = envelope[9] & 0xFF;
        if (ivLen < 12 || envelope.length < 10 + ivLen + 16) {{
            return new CryptoResult(
                    false,
                    ERR_DECRYPT_INTEGRITY,
                    null,
                    gen,
                    LEVEL_UNAVAILABLE,
                    "Malformed IV or truncated GCM tag.",
                    "Data is corrupted or incomplete.");
        }}
        byte[] iv = Arrays.copyOfRange(envelope, 10, 10 + ivLen);
        byte[] ct = Arrays.copyOfRange(envelope, 10 + ivLen, envelope.length);
        String alias = aliasForGeneration(gen);
        try {{
            KeyStore ks = KeyStore.getInstance(ANDROID_KEYSTORE);
            ks.load(null);
            if (!ks.containsAlias(alias)) {{
                return new CryptoResult(
                        false,
                        ERR_KEY_MISSING,
                        null,
                        gen,
                        LEVEL_UNAVAILABLE,
                        "Key alias '" + alias + "' is missing (app reinstalled, data cleared, or restored from backup without Keystore key).",
                        "Android Keystore keys are not backed up across reinstalls. Clear stale local ciphertext and re-create data with a new key.");
            }}
            SecretKey key = (SecretKey) ks.getKey(alias, null);
            if (key == null) {{
                return new CryptoResult(
                        false,
                        ERR_KEY_MISSING,
                        null,
                        gen,
                        LEVEL_UNAVAILABLE,
                        "Key alias '" + alias + "' returned null.",
                        "Clear stale local ciphertext and re-generate a device key.");
            }}
            String level = inspectSecurityLevel(key);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, iv));
            if (aad != null && aad.length > 0) {{
                cipher.updateAAD(aad);
            }}
            byte[] pt = cipher.doFinal(ct);
            return new CryptoResult(
                    true,
                    STATUS_OK,
                    pt,
                    gen,
                    level,
                    "Decrypted with AndroidKeyStore AES-256-GCM.",
                    "");
        }} catch (UnrecoverableKeyException | InvalidKeyException e) {{
            return new CryptoResult(
                    false,
                    ERR_KEY_INVALIDATED,
                    null,
                    gen,
                    LEVEL_UNAVAILABLE,
                    "Key '" + alias + "' invalidated or unrecoverable: " + e.getMessage(),
                    "Delete the invalidated key, generate a new key via rotateKey(), and re-provision local data.");
        }} catch (AEADBadTagException e) {{
            return new CryptoResult(
                    false,
                    ERR_DECRYPT_INTEGRITY,
                    null,
                    gen,
                    LEVEL_UNAVAILABLE,
                    "GCM authentication tag mismatch (tampered ciphertext or wrong AAD).",
                    "Reject tampered data and re-verify AAD binding.");
        }} catch (Exception e) {{
            return new CryptoResult(
                    false,
                    ERR_KEYSTORE_FAILED,
                    null,
                    gen,
                    LEVEL_UNAVAILABLE,
                    "Decryption failed: " + e.getMessage(),
                    "Inspect keystore state.");
        }}
    }}

    public static String encryptUtf8(Context context, String plaintext, String aad) {{
        byte[] pt = plaintext == null ? new byte[0] : plaintext.getBytes(StandardCharsets.UTF_8);
        byte[] aadBytes = aad == null ? null : aad.getBytes(StandardCharsets.UTF_8);
        CryptoResult res = encrypt(context, pt, aadBytes);
        if (!res.success || res.data == null) {{
            throw new IllegalStateException(res.statusCode + ": " + res.message);
        }}
        return android.util.Base64.encodeToString(res.data, android.util.Base64.NO_WRAP);
    }}

    public static String decryptUtf8(Context context, String b64Envelope, String aad) {{
        byte[] env = android.util.Base64.decode(b64Envelope, android.util.Base64.NO_WRAP);
        byte[] aadBytes = aad == null ? null : aad.getBytes(StandardCharsets.UTF_8);
        CryptoResult res = decrypt(context, env, aadBytes);
        if (!res.success || res.data == null) {{
            throw new IllegalStateException(res.statusCode + ": " + res.message);
        }}
        return new String(res.data, StandardCharsets.UTF_8);
    }}

    private static KeyResult generateKeyWithPolicy(
            String alias,
            int gen,
            String preferredLevel,
            String fallbackPolicy) {{
        if ("strongbox".equals(preferredLevel)) {{
            KeyResult sb = tryGenerateSingleKey(alias, gen, true);
            if (sb.success && LEVEL_STRONGBOX.equals(sb.securityLevel)) {{
                return sb;
            }}
            deleteAliasQuietly(alias);
            if ("fail_closed".equals(fallbackPolicy)) {{
                return new KeyResult(
                        false,
                        ERR_STRONGBOX_UNAVAILABLE,
                        alias,
                        gen,
                        sb.success ? sb.securityLevel : LEVEL_UNAVAILABLE,
                        false,
                        "StrongBox requested with fallback_policy=fail_closed, but StrongBox is unavailable: " + sb.message,
                        "Run on a device with StrongBox hardware, or configure fallback_policy='tee_only' or 'allow_software'.");
            }}
            if ("tee_only".equals(fallbackPolicy)) {{
                KeyResult tee = tryGenerateSingleKey(alias, gen, false);
                if (tee.success && (LEVEL_TEE.equals(tee.securityLevel) || LEVEL_STRONGBOX.equals(tee.securityLevel))) {{
                    return tee;
                }}
                deleteAliasQuietly(alias);
                return rejectDisallowedLevel(alias, gen, tee.securityLevel, preferredLevel, fallbackPolicy, true);
            }}
            KeyResult swOrTee = tryGenerateSingleKey(alias, gen, false);
            return swOrTee;
        }}

        KeyResult res = tryGenerateSingleKey(alias, gen, false);
        if (!res.success) {{
            return res;
        }}
        if (!policyAcceptsLevel(preferredLevel, fallbackPolicy, res.securityLevel)) {{
            deleteAliasQuietly(alias);
            return rejectDisallowedLevel(alias, gen, res.securityLevel, preferredLevel, fallbackPolicy, true);
        }}
        return res;
    }}

    private static KeyResult tryGenerateSingleKey(String alias, int gen, boolean requestStrongBox) {{
        try {{
            KeyGenerator kg = KeyGenerator.getInstance(
                    KeyProperties.KEY_ALGORITHM_AES,
                    ANDROID_KEYSTORE);
            KeyGenParameterSpec.Builder builder = new KeyGenParameterSpec.Builder(
                    alias,
                    KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setKeySize(256)
                    .setRandomizedEncryptionRequired(true);
            if (REQUIRE_USER_AUTH) {{
                builder.setUserAuthenticationRequired(true);
            }}
            if (Build.VERSION.SDK_INT >= 24 && INVALIDATED_BY_BIOMETRIC) {{
                builder.setInvalidatedByBiometricEnrollment(true);
            }}
            if (requestStrongBox) {{
                if (Build.VERSION.SDK_INT < 28) {{
                    return new KeyResult(
                            false,
                            ERR_STRONGBOX_UNAVAILABLE,
                            alias,
                            gen,
                            LEVEL_UNAVAILABLE,
                            false,
                            "StrongBox requires Android 9 (API 28+).",
                            "Use TEE or allow_software fallback on API < 28.");
                }}
                Method setSb = KeyGenParameterSpec.Builder.class.getMethod(
                        "setIsStrongBoxBacked", boolean.class);
                setSb.invoke(builder, Boolean.TRUE);
            }}
            kg.init(builder.build());
            SecretKey key = kg.generateKey();
            String level = inspectSecurityLevel(key);
            boolean nonExportable = (key.getEncoded() == null);
            return new KeyResult(
                    true,
                    STATUS_OK,
                    alias,
                    gen,
                    level,
                    nonExportable,
                    "Generated AndroidKeyStore AES-256-GCM key (" + level + ").",
                    "");
        }} catch (Exception e) {{
            String causeName = e.getCause() != null ? e.getCause().getClass().getName() : e.getClass().getName();
            if (causeName.contains("StrongBoxUnavailableException")) {{
                return new KeyResult(
                        false,
                        ERR_STRONGBOX_UNAVAILABLE,
                        alias,
                        gen,
                        LEVEL_UNAVAILABLE,
                        false,
                        "StrongBoxUnavailableException: device lacks StrongBox hardware.",
                        "Use fallback_policy='tee_only' or 'allow_software'.");
            }}
            return new KeyResult(
                    false,
                    ERR_KEYSTORE_FAILED,
                    alias,
                    gen,
                    LEVEL_UNAVAILABLE,
                    false,
                    "Key generation failed (" + causeName + "): " + e.getMessage(),
                    "Verify AndroidKeyStore hardware/OS support.");
        }}
    }}

    private static boolean policyAcceptsLevel(
            String preferredLevel,
            String fallbackPolicy,
            String observedLevel) {{
        if ("software".equals(preferredLevel) || "allow_software".equals(fallbackPolicy)) {{
            return LEVEL_STRONGBOX.equals(observedLevel)
                    || LEVEL_TEE.equals(observedLevel)
                    || LEVEL_SOFTWARE.equals(observedLevel);
        }}
        if ("strongbox".equals(preferredLevel) && "fail_closed".equals(fallbackPolicy)) {{
            return LEVEL_STRONGBOX.equals(observedLevel);
        }}
        return LEVEL_STRONGBOX.equals(observedLevel) || LEVEL_TEE.equals(observedLevel);
    }}

    private static KeyResult rejectDisallowedLevel(
            String alias,
            int gen,
            String observedLevel,
            String preferredLevel,
            String fallbackPolicy,
            boolean deleted) {{
        String code = "strongbox".equals(preferredLevel) && "fail_closed".equals(fallbackPolicy)
                ? ERR_STRONGBOX_UNAVAILABLE
                : ERR_HARDWARE_UNAVAILABLE;
        return new KeyResult(
                false,
                code,
                alias,
                gen,
                observedLevel,
                false,
                "Policy rejected key security level '" + observedLevel
                        + "' (preferred=" + preferredLevel + ", fallback=" + fallbackPolicy
                        + ", deleted=" + deleted + ").",
                "Run on hardware-backed TEE/StrongBox device or explicitly set fallback_policy='allow_software'.");
    }}

    public static String inspectSecurityLevel(SecretKey key) {{
        if (key == null || Build.VERSION.SDK_INT < 23) {{
            return LEVEL_UNAVAILABLE;
        }}
        try {{
            SecretKeyFactory factory = SecretKeyFactory.getInstance(key.getAlgorithm(), ANDROID_KEYSTORE);
            KeyInfo info = (KeyInfo) factory.getKeySpec(key, KeyInfo.class);
            if (Build.VERSION.SDK_INT >= 31) {{
                try {{
                    Method getSecLevel = KeyInfo.class.getMethod("getSecurityLevel");
                    int secLevel = ((Integer) getSecLevel.invoke(info)).intValue();
                    if (secLevel == 2) {{
                        return LEVEL_STRONGBOX;
                    }}
                    if (secLevel == 1 || secLevel == 102) {{
                        return LEVEL_TEE;
                    }}
                    if (secLevel == 0) {{
                        return LEVEL_SOFTWARE;
                    }}
                }} catch (Exception ignored) {{
                }}
            }}
            if (info.isInsideSecureHardware()) {{
                return LEVEL_TEE;
            }}
            return LEVEL_SOFTWARE;
        }} catch (Exception e) {{
            return LEVEL_UNKNOWN;
        }}
    }}

    private static void pruneOldGenerations(int activeGen) {{
        int minKeep = activeGen - RETAIN_PREVIOUS_GENS;
        if (minKeep <= 1) {{
            return;
        }}
        try {{
            KeyStore ks = KeyStore.getInstance(ANDROID_KEYSTORE);
            ks.load(null);
            for (int g = 1; g < minKeep; g++) {{
                String oldAlias = aliasForGeneration(g);
                if (ks.containsAlias(oldAlias)) {{
                    ks.deleteEntry(oldAlias);
                }}
            }}
        }} catch (Exception ignored) {{
        }}
    }}

    private static void deleteAliasQuietly(String alias) {{
        try {{
            KeyStore ks = KeyStore.getInstance(ANDROID_KEYSTORE);
            ks.load(null);
            if (ks.containsAlias(alias)) {{
                ks.deleteEntry(alias);
            }}
        }} catch (Exception ignored) {{
        }}
    }}
}}
"""


def _java_str_literal(value: str) -> str:
    escaped = (
        value.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\n", "\\n")
        .replace("\r", "\\r")
    )
    return f'"{escaped}"'


def stage_android_keystore(
    *,
    app_module_dir: Path,
    cfg: AndroidKeystoreConfig,
) -> dict[str, Any]:
    """
    Stage opt-in Android Keystore runtime manager (`AppShieldKeystoreManager.java`)
    and policy metadata (`appshield_keystore_config.json`) into an isolated
    Android staging module.
    """
    if not cfg.enabled:
        raise AndroidKeystoreError(
            "stage_android_keystore called while android_keystore.enabled is False."
        )

    java_dir = (
        app_module_dir / "src" / "main" / "java" / "com" / "appshield" / "keystore"
    )
    java_dir.mkdir(parents=True, exist_ok=True)
    java_file = java_dir / "AppShieldKeystoreManager.java"
    java_src = _KEYSTORE_MANAGER_JAVA_TEMPLATE.format(
        key_alias_prefix_lit=_java_str_literal(cfg.key_alias_prefix),
        preferred_level_lit=_java_str_literal(cfg.preferred_security_level),
        fallback_policy_lit=_java_str_literal(cfg.fallback_policy),
        require_user_auth_lit="true" if cfg.require_user_authentication else "false",
        invalidated_by_bio_lit="true"
        if cfg.invalidated_by_biometric_enrollment
        else "false",
        retain_prev_gens_lit=int(cfg.rotation_retain_previous_generations),
    )
    java_file.write_text(java_src, encoding="utf-8")

    assets_dir = app_module_dir / "src" / "main" / "assets"
    assets_dir.mkdir(parents=True, exist_ok=True)
    config_asset_path = assets_dir / KEYSTORE_CONFIG_ASSET
    config_payload = {
        "schema_version": "1.0",
        "enabled": True,
        "key_alias_prefix": cfg.key_alias_prefix,
        "preferred_security_level": cfg.preferred_security_level,
        "fallback_policy": cfg.fallback_policy,
        "require_user_authentication": cfg.require_user_authentication,
        "invalidated_by_biometric_enrollment": cfg.invalidated_by_biometric_enrollment,
        "allow_backup_of_encrypted_blobs": cfg.allow_backup_of_encrypted_blobs,
        "min_sdk_for_keystore": cfg.min_sdk_for_keystore,
        "rotation_retain_previous_generations": cfg.rotation_retain_previous_generations,
        "device_generated_keys_only": True,
        "hardware_attestation_verified": False,
        "backup_limitations": list(BACKUP_AND_RESTORE_LIMITATIONS),
    }
    config_asset_path.write_text(
        json.dumps(config_payload, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return {
        "java_path": str(java_file),
        "config_asset_path": str(config_asset_path),
        "key_alias_prefix": cfg.key_alias_prefix,
        "preferred_security_level": cfg.preferred_security_level,
        "fallback_policy": cfg.fallback_policy,
    }


def verify_android_keystore_artifact(
    *,
    apk_path: Path | None,
    dex_summary: ApkDexSummary | None,
    keystore_config: AndroidKeystoreConfig,
    observed_security_level: KeystoreStatus | None = None,
    runtime_executed: bool = False,
) -> tuple[bool, KeystoreStatus, list[str], dict[str, Any]]:
    """
    Verify staged Android Keystore artifacts (`AppShieldKeystoreManager` in DEX
    and `assets/appshield_keystore_config.json` in APK).
    """
    failures: list[str] = []
    details: dict[str, Any] = {
        "enabled": keystore_config.enabled,
        "preferred_security_level": keystore_config.preferred_security_level,
        "fallback_policy": keystore_config.fallback_policy,
        "hardware_attestation_verified": False,
        "runtime_executed": runtime_executed,
        "backup_limitations": list(BACKUP_AND_RESTORE_LIMITATIONS),
    }

    if not keystore_config.enabled:
        return True, "UNAVAILABLE", [], details

    if apk_path is None or not apk_path.is_file():
        failures.append("APK artifact missing for Android Keystore verification.")
        return False, "UNAVAILABLE", failures, details

    expected_descriptor = f"L{KEYSTORE_MANAGER_CLASS.replace('.', '/')};"
    class_present = bool(
        dex_summary is not None
        and expected_descriptor in (dex_summary.unique_class_descriptors or ())
    )
    details["keystore_manager_dex_present"] = class_present
    if not class_present:
        failures.append(f"Missing DEX class '{KEYSTORE_MANAGER_CLASS}'.")

    asset_entry = f"assets/{KEYSTORE_CONFIG_ASSET}"
    asset_present = False
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            if asset_entry in zf.namelist():
                raw = json.loads(zf.read(asset_entry).decode("utf-8"))
                asset_present = True
                details["staged_config_asset"] = raw
                if (
                    raw.get("preferred_security_level")
                    != keystore_config.preferred_security_level
                ):
                    failures.append(
                        "Packaged Keystore config asset preferred_security_level mismatch."
                    )
                if raw.get("fallback_policy") != keystore_config.fallback_policy:
                    failures.append(
                        "Packaged Keystore config asset fallback_policy mismatch."
                    )
    except (OSError, zipfile.BadZipFile, json.JSONDecodeError) as exc:
        failures.append(f"Failed to inspect '{asset_entry}': {exc}")

    details["config_asset_present"] = asset_present
    if not asset_present:
        failures.append(f"Missing '{asset_entry}' in APK.")

    report = build_keystore_status_report(
        keystore_config,
        observed_level=observed_security_level,
        runtime_verified=runtime_executed,
    )
    details["status_report"] = report.to_dict()

    if failures:
        return False, "UNAVAILABLE", failures, details

    return (
        True,
        observed_security_level or "RUNTIME_VERIFICATION_PENDING",
        [],
        details,
    )
