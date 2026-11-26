package com.appshield.vault.core;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Standard AES-256-GCM Vault cryptography engine matching System B specification:
 *   - CSPRNG 256-bit per-build master key split into two XOR byte shares.
 *   - CSPRNG 128-bit per-build salt and 64-bit random entry tag per entry.
 *   - SHA-256 per-entry key derivation using binary inputs only (zero plaintext labels).
 *   - Unique 96-bit CSPRNG nonce (IV) per entry enforced against a seen-nonce set.
 *   - 128-bit GCM authentication tag bound with binary AAD (`DOMAIN || salt || BE32(id) || tag`).
 */
public final class VaultCryptoEngine {
    public static final int MASTER_KEY_BYTES = 32;
    public static final int BUILD_SALT_BYTES = 16;
    public static final int NONCE_BYTES = 12;
    public static final int ENTRY_TAG_BYTES = 8;
    public static final int GCM_TAG_BITS = 128;
    public static final byte[] DOMAIN_TAG_BYTES = new byte[]{0x41, 0x53, 0x56, 0x31, 0x00, 0x01};

    private final SecureRandom rng;
    private final byte[] share0;
    private final byte[] share1;
    private final byte[] buildSalt;
    private final Set<ByteBuffer> seenNonces = new HashSet<>();
    private final Map<String, Integer> dedupIndex = new HashMap<>();
    private final List<byte[]> encryptedRecords = new ArrayList<>();
    private final List<String> orderedStrings = new ArrayList<>();

    public VaultCryptoEngine() {
        this(new SecureRandom());
    }

    VaultCryptoEngine(SecureRandom rng) {
        this.rng = rng;
        byte[] master = new byte[MASTER_KEY_BYTES];
        this.share0 = new byte[MASTER_KEY_BYTES];
        this.share1 = new byte[MASTER_KEY_BYTES];
        this.buildSalt = new byte[BUILD_SALT_BYTES];
        try {
            rng.nextBytes(master);
            rng.nextBytes(this.share0);
            rng.nextBytes(this.buildSalt);
            for (int i = 0; i < MASTER_KEY_BYTES; i++) {
                this.share1[i] = (byte) (master[i] ^ this.share0[i]);
            }
        } finally {
            Arrays.fill(master, (byte) 0);
        }
    }

    /**
     * Encrypt or reuse deduplicated entry ID for `plaintext`.
     */
    public synchronized int registerString(String plaintext) {
        if (plaintext == null) {
            throw new IllegalArgumentException("Vault cannot encrypt null strings.");
        }
        Integer existing = dedupIndex.get(plaintext);
        if (existing != null) {
            return existing;
        }
        int entryId = encryptedRecords.size();
        byte[] utf8 = plaintext.getBytes(StandardCharsets.UTF_8);
        byte[] record = encryptEntry(entryId, utf8);
        Arrays.fill(utf8, (byte) 0);

        encryptedRecords.add(record);
        orderedStrings.add(plaintext);
        dedupIndex.put(plaintext, entryId);
        return entryId;
    }

    private byte[] encryptEntry(int entryId, byte[] utf8Plaintext) {
        byte[] iv = new byte[NONCE_BYTES];
        for (int attempt = 0; attempt < 16; attempt++) {
            rng.nextBytes(iv);
            ByteBuffer copy = ByteBuffer.wrap(iv.clone());
            if (seenNonces.add(copy)) {
                break;
            }
            if (attempt == 15) {
                throw new IllegalStateException("Failed to draw unique 96-bit GCM nonce.");
            }
        }

        byte[] entryTag = new byte[ENTRY_TAG_BYTES];
        rng.nextBytes(entryTag);

        byte[] master = new byte[MASTER_KEY_BYTES];
        byte[] derivedKey = null;
        byte[] aad = new byte[6 + BUILD_SALT_BYTES + 4 + ENTRY_TAG_BYTES];
        try {
            for (int i = 0; i < MASTER_KEY_BYTES; i++) {
                master[i] = (byte) (share0[i] ^ share1[i]);
            }
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            md.update(master);
            md.update(buildSalt);
            md.update((byte) (entryId >>> 24));
            md.update((byte) (entryId >>> 16));
            md.update((byte) (entryId >>> 8));
            md.update((byte) entryId);
            md.update(entryTag);
            derivedKey = md.digest();

            System.arraycopy(DOMAIN_TAG_BYTES, 0, aad, 0, 6);
            System.arraycopy(buildSalt, 0, aad, 6, BUILD_SALT_BYTES);
            aad[22] = (byte) (entryId >>> 24);
            aad[23] = (byte) (entryId >>> 16);
            aad[24] = (byte) (entryId >>> 8);
            aad[25] = (byte) entryId;
            System.arraycopy(entryTag, 0, aad, 26, ENTRY_TAG_BYTES);

            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(
                    Cipher.ENCRYPT_MODE,
                    new SecretKeySpec(derivedKey, "AES"),
                    new GCMParameterSpec(GCM_TAG_BITS, iv)
            );
            cipher.updateAAD(aad);
            byte[] cipherAndTag = cipher.doFinal(utf8Plaintext);

            byte[] record = new byte[NONCE_BYTES + ENTRY_TAG_BYTES + cipherAndTag.length];
            System.arraycopy(iv, 0, record, 0, NONCE_BYTES);
            System.arraycopy(entryTag, 0, record, NONCE_BYTES, ENTRY_TAG_BYTES);
            System.arraycopy(cipherAndTag, 0, record, NONCE_BYTES + ENTRY_TAG_BYTES, cipherAndTag.length);
            return record;
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("AES-256-GCM encryption failed.", e);
        } finally {
            Arrays.fill(master, (byte) 0);
            if (derivedKey != null) {
                Arrays.fill(derivedKey, (byte) 0);
            }
            Arrays.fill(aad, (byte) 0);
        }
    }

    public byte[] getShare0Copy() {
        return share0.clone();
    }

    public byte[] getShare1Copy() {
        return share1.clone();
    }

    public byte[] getBuildSaltCopy() {
        return buildSalt.clone();
    }

    public int getEntryCount() {
        return encryptedRecords.size();
    }

    public List<String> getOrderedPlaintexts() {
        return List.copyOf(orderedStrings);
    }

    /**
     * Build compact binary Vault container:
     *   [BE32 entryCount]
     *   [entryCount * (BE32 dataOffset, BE32 dataLength)]
     *   [concatenated record bytes]
     */
    public byte[] buildPackedTable() {
        int count = encryptedRecords.size();
        int headerBytes = 4 + count * 8;
        ByteArrayOutputStream out = new ByteArrayOutputStream(headerBytes + count * 64);
        writeBe32(out, count);
        int cursor = headerBytes;
        for (byte[] rec : encryptedRecords) {
            writeBe32(out, cursor);
            writeBe32(out, rec.length);
            cursor += rec.length;
        }
        for (byte[] rec : encryptedRecords) {
            out.write(rec, 0, rec.length);
        }
        return out.toByteArray();
    }

    private static void writeBe32(ByteArrayOutputStream out, int v) {
        out.write((v >>> 24) & 0xFF);
        out.write((v >>> 16) & 0xFF);
        out.write((v >>> 8) & 0xFF);
        out.write(v & 0xFF);
    }
}
