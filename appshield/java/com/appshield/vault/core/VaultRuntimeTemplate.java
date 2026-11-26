package com.appshield.vault.core;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Runtime String Vault Template compiled with Java 8 bytecode for universal Android API 24+
 * and JVM 17 compatibility. During generation, AppShield remaps this class name and replaces
 * the static payload accessor methods (`s0`, `s1`, `sb`, `chCount`, `tbLen`, `ch`).
 *
 * Security notes:
 *   - Uses standard AES-256-GCM (`AES/GCM/NoPadding`, 128-bit tag) and SHA-256 key derivation.
 *   - Binary AAD (`DOMAIN || salt || BE32(id) || entryTag`) prevents entry swap or bit-flipping.
 *   - Avoids descriptive error strings in `string_ids`; authentication failures throw
 *     `IllegalStateException` wrapping `GeneralSecurityException`.
 *   - Zeroizes intermediate key/master/AAD/plaintext buffers in `finally`.
 *   - Thread-safe: allocates per-call stack buffers and JCA instances without shared mutable state.
 */
public final class VaultRuntimeTemplate {
    private static final byte[] DOMAIN = new byte[]{0x41, 0x53, 0x56, 0x31, 0x00, 0x01};
    private static final byte[] S0 = s0();
    private static final byte[] S1 = s1();
    private static final byte[] SB = sb();
    private static final byte[] TB = initTable();

    private VaultRuntimeTemplate() {}

    // Populated by VaultClassGenerator via ASM
    private static byte[] s0() {
        return new byte[32];
    }

    private static byte[] s1() {
        return new byte[32];
    }

    private static byte[] sb() {
        return new byte[16];
    }

    private static int chCount() {
        return 0;
    }

    private static int tbLen() {
        return 0;
    }

    private static long[] ch(int idx) {
        return new long[0];
    }

    private static byte[] initTable() {
        int totalLen = tbLen();
        if (totalLen <= 0) {
            return new byte[0];
        }
        byte[] out = new byte[totalLen];
        int chunks = chCount();
        int outPos = 0;
        for (int c = 0; c < chunks && outPos < totalLen; c++) {
            long[] words = ch(c);
            for (int w = 0; w < words.length && outPos < totalLen; w++) {
                long v = words[w];
                for (int shift = 56; shift >= 0 && outPos < totalLen; shift -= 8) {
                    out[outPos++] = (byte) ((v >>> shift) & 0xFFL);
                }
            }
        }
        return out;
    }

    private static int readBe32(byte[] buf, int off) {
        return ((buf[off] & 0xFF) << 24)
                | ((buf[off + 1] & 0xFF) << 16)
                | ((buf[off + 2] & 0xFF) << 8)
                | (buf[off + 3] & 0xFF);
    }

    public static String d(int id) {
        byte[] tbl = TB;
        if (tbl == null || tbl.length < 4) {
            throw new IllegalStateException();
        }
        int count = readBe32(tbl, 0);
        if (id < 0 || id >= count) {
            throw new IllegalStateException();
        }
        int headerBytes = 4 + count * 8;
        if (headerBytes > tbl.length) {
            throw new IllegalStateException();
        }
        int metaOff = 4 + id * 8;
        int entryOff = readBe32(tbl, metaOff);
        int entryLen = readBe32(tbl, metaOff + 4);
        // Minimum record: 12B IV + 8B entryTag + 16B GCM auth tag = 36 bytes
        if (entryOff < headerBytes || entryLen < 36 || entryOff + entryLen > tbl.length) {
            throw new IllegalStateException();
        }

        byte[] master = null;
        byte[] key = null;
        byte[] aad = null;
        byte[] plain = null;
        try {
            byte[] share0 = S0;
            byte[] share1 = S1;
            if (share0 == null || share1 == null || share0.length != 32 || share1.length != 32) {
                throw new IllegalStateException();
            }
            master = new byte[32];
            for (int i = 0; i < 32; i++) {
                master[i] = (byte) (share0[i] ^ share1[i]);
            }

            byte[] salt = SB;
            if (salt == null || salt.length != 16) {
                throw new IllegalStateException();
            }

            MessageDigest md = MessageDigest.getInstance("SHA-256");
            md.update(master);
            md.update(salt);
            md.update((byte) (id >>> 24));
            md.update((byte) (id >>> 16));
            md.update((byte) (id >>> 8));
            md.update((byte) id);
            md.update(tbl, entryOff + 12, 8);
            key = md.digest();

            aad = new byte[34];
            System.arraycopy(DOMAIN, 0, aad, 0, 6);
            System.arraycopy(salt, 0, aad, 6, 16);
            aad[22] = (byte) (id >>> 24);
            aad[23] = (byte) (id >>> 16);
            aad[24] = (byte) (id >>> 8);
            aad[25] = (byte) id;
            System.arraycopy(tbl, entryOff + 12, aad, 26, 8);

            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(
                    Cipher.DECRYPT_MODE,
                    new SecretKeySpec(key, "AES"),
                    new GCMParameterSpec(128, tbl, entryOff, 12)
            );
            cipher.updateAAD(aad);
            plain = cipher.doFinal(tbl, entryOff + 20, entryLen - 20);
            return new String(plain, StandardCharsets.UTF_8);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException((String) null, e);
        } finally {
            if (master != null) {
                Arrays.fill(master, (byte) 0);
            }
            if (key != null) {
                Arrays.fill(key, (byte) 0);
            }
            if (aad != null) {
                Arrays.fill(aad, (byte) 0);
            }
            if (plain != null) {
                Arrays.fill(plain, (byte) 0);
            }
        }
    }
}
