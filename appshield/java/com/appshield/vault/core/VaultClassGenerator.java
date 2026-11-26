package com.appshield.vault.core;

import java.io.IOException;
import java.io.InputStream;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Label;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.commons.ClassRemapper;
import org.objectweb.asm.commons.SimpleRemapper;

/**
 * Generates an obfuscation-ready, Java-8-compatible Vault `.class` directly from
 * `VaultRuntimeTemplate.class` using ASM `ClassRemapper` and chunked `long[]` static tables.
 * Chunking guarantees helper methods stay well within the JVM 64 KB method bytecode limit.
 */
public final class VaultClassGenerator {
    public static final String TEMPLATE_INTERNAL_NAME =
            "com/appshield/vault/core/VaultRuntimeTemplate";
    private static final int BYTES_PER_CHUNK = 12_000; // 1,500 longs (~16 KB bytecode/method)

    private VaultClassGenerator() {}

    public static byte[] generateVaultClassBytes(
            String targetInternalName,
            VaultCryptoEngine cryptoEngine
    ) throws IOException {
        byte[] templateBytes = loadTemplateClassBytes();
        byte[] share0 = cryptoEngine.getShare0Copy();
        byte[] share1 = cryptoEngine.getShare1Copy();
        byte[] salt = cryptoEngine.getBuildSaltCopy();
        byte[] packedTable = cryptoEngine.buildPackedTable();

        long[][] chunks = splitIntoLongChunks(packedTable, BYTES_PER_CHUNK);

        ClassReader cr = new ClassReader(templateBytes);
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);

        ClassVisitor populator = new ClassVisitor(Opcodes.ASM9, cw) {
            @Override
            public MethodVisitor visitMethod(
                    int access,
                    String name,
                    String descriptor,
                    String signature,
                    String[] exceptions
            ) {
                if ("s0".equals(name) && "()[B".equals(descriptor)) {
                    emitByteArrayMethod(access, name, descriptor, share0);
                    return null;
                }
                if ("s1".equals(name) && "()[B".equals(descriptor)) {
                    emitByteArrayMethod(access, name, descriptor, share1);
                    return null;
                }
                if ("sb".equals(name) && "()[B".equals(descriptor)) {
                    emitByteArrayMethod(access, name, descriptor, salt);
                    return null;
                }
                if ("chCount".equals(name) && "()I".equals(descriptor)) {
                    emitIntReturnMethod(access, name, descriptor, chunks.length);
                    return null;
                }
                if ("tbLen".equals(name) && "()I".equals(descriptor)) {
                    emitIntReturnMethod(access, name, descriptor, packedTable.length);
                    return null;
                }
                if ("ch".equals(name) && "(I)[J".equals(descriptor)) {
                    emitChunkDispatchMethod(access, name, descriptor, targetInternalName, chunks.length);
                    return null;
                }
                return super.visitMethod(access, name, descriptor, signature, exceptions);
            }

            @Override
            public void visitEnd() {
                for (int i = 0; i < chunks.length; i++) {
                    emitLongChunkMethod("c" + i, chunks[i]);
                }
                super.visitEnd();
            }

            private void emitByteArrayMethod(int access, String name, String desc, byte[] data) {
                MethodVisitor mv = cv.visitMethod(access, name, desc, null, null);
                mv.visitCode();
                pushInt(mv, data.length);
                mv.visitIntInsn(Opcodes.NEWARRAY, Opcodes.T_BYTE);
                for (int i = 0; i < data.length; i++) {
                    mv.visitInsn(Opcodes.DUP);
                    pushInt(mv, i);
                    pushInt(mv, data[i]);
                    mv.visitInsn(Opcodes.BASTORE);
                }
                mv.visitInsn(Opcodes.ARETURN);
                mv.visitMaxs(0, 0);
                mv.visitEnd();
            }

            private void emitIntReturnMethod(int access, String name, String desc, int value) {
                MethodVisitor mv = cv.visitMethod(access, name, desc, null, null);
                mv.visitCode();
                pushInt(mv, value);
                mv.visitInsn(Opcodes.IRETURN);
                mv.visitMaxs(0, 0);
                mv.visitEnd();
            }

            private void emitLongChunkMethod(String name, long[] words) {
                MethodVisitor mv = cv.visitMethod(
                        Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC,
                        name,
                        "()[J",
                        null,
                        null
                );
                mv.visitCode();
                pushInt(mv, words.length);
                mv.visitIntInsn(Opcodes.NEWARRAY, Opcodes.T_LONG);
                for (int w = 0; w < words.length; w++) {
                    mv.visitInsn(Opcodes.DUP);
                    pushInt(mv, w);
                    long v = words[w];
                    if (v == 0L) {
                        mv.visitInsn(Opcodes.LCONST_0);
                    } else if (v == 1L) {
                        mv.visitInsn(Opcodes.LCONST_1);
                    } else {
                        mv.visitLdcInsn(v);
                    }
                    mv.visitInsn(Opcodes.LASTORE);
                }
                mv.visitInsn(Opcodes.ARETURN);
                mv.visitMaxs(0, 0);
                mv.visitEnd();
            }

            private void emitChunkDispatchMethod(
                    int access,
                    String name,
                    String desc,
                    String vaultOwner,
                    int chunkCount
            ) {
                MethodVisitor mv = cv.visitMethod(access, name, desc, null, null);
                mv.visitCode();
                if (chunkCount <= 0) {
                    pushInt(mv, 0);
                    mv.visitIntInsn(Opcodes.NEWARRAY, Opcodes.T_LONG);
                    mv.visitInsn(Opcodes.ARETURN);
                } else if (chunkCount == 1) {
                    mv.visitMethodInsn(Opcodes.INVOKESTATIC, vaultOwner, "c0", "()[J", false);
                    mv.visitInsn(Opcodes.ARETURN);
                } else {
                    Label dflt = new Label();
                    Label[] labels = new Label[chunkCount];
                    for (int i = 0; i < chunkCount; i++) {
                        labels[i] = new Label();
                    }
                    mv.visitVarInsn(Opcodes.ILOAD, 0);
                    mv.visitTableSwitchInsn(0, chunkCount - 1, dflt, labels);
                    for (int i = 0; i < chunkCount; i++) {
                        mv.visitLabel(labels[i]);
                        mv.visitMethodInsn(Opcodes.INVOKESTATIC, vaultOwner, "c" + i, "()[J", false);
                        mv.visitInsn(Opcodes.ARETURN);
                    }
                    mv.visitLabel(dflt);
                    pushInt(mv, 0);
                    mv.visitIntInsn(Opcodes.NEWARRAY, Opcodes.T_LONG);
                    mv.visitInsn(Opcodes.ARETURN);
                }
                mv.visitMaxs(0, 0);
                mv.visitEnd();
            }
        };

        ClassRemapper remapper = new ClassRemapper(
                populator,
                new SimpleRemapper(TEMPLATE_INTERNAL_NAME, targetInternalName)
        );
        cr.accept(remapper, ClassReader.EXPAND_FRAMES);
        return cw.toByteArray();
    }

    static byte[] loadTemplateClassBytes() throws IOException {
        String resourcePath = "/" + TEMPLATE_INTERNAL_NAME + ".class";
        try (InputStream is = VaultClassGenerator.class.getResourceAsStream(resourcePath)) {
            if (is == null) {
                throw new IOException("Missing bundled template bytecode resource: " + resourcePath);
            }
            return is.readAllBytes();
        }
    }

    static long[][] splitIntoLongChunks(byte[] data, int maxBytesPerChunk) {
        if (data.length == 0) {
            return new long[0][0];
        }
        int alignedChunkBytes = Math.max(8, (maxBytesPerChunk / 8) * 8);
        int numChunks = (data.length + alignedChunkBytes - 1) / alignedChunkBytes;
        long[][] chunks = new long[numChunks][];
        for (int c = 0; c < numChunks; c++) {
            int start = c * alignedChunkBytes;
            int end = Math.min(data.length, start + alignedChunkBytes);
            int byteLen = end - start;
            int wordCount = (byteLen + 7) / 8;
            long[] words = new long[wordCount];
            for (int w = 0; w < wordCount; w++) {
                long acc = 0L;
                for (int b = 0; b < 8; b++) {
                    int idx = start + w * 8 + b;
                    long byteVal = idx < end ? (data[idx] & 0xFFL) : 0L;
                    acc = (acc << 8) | byteVal;
                }
                words[w] = acc;
            }
            chunks[c] = words;
        }
        return chunks;
    }

    public static void pushInt(MethodVisitor mv, int value) {
        if (value >= -1 && value <= 5) {
            mv.visitInsn(Opcodes.ICONST_0 + value);
        } else if (value >= Byte.MIN_VALUE && value <= Byte.MAX_VALUE) {
            mv.visitIntInsn(Opcodes.BIPUSH, value);
        } else if (value >= Short.MIN_VALUE && value <= Short.MAX_VALUE) {
            mv.visitIntInsn(Opcodes.SIPUSH, value);
        } else {
            mv.visitLdcInsn(Integer.valueOf(value));
        }
    }
}
