package com.appshield.vault.core;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Comparator;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.jar.JarOutputStream;
import java.util.regex.Pattern;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.ConstantDynamic;
import org.objectweb.asm.Handle;
import org.objectweb.asm.MethodTooLargeException;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.AnnotationNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldInsnNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.InvokeDynamicInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.LineNumberNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TypeInsnNode;
import org.objectweb.asm.tree.VarInsnNode;

/**
 * Real Pre-R8 OW2 ASM 9.2 JVM Bytecode Transformer for System B String & Constant Vault.
 *
 * Handles:
 *   - Deterministic package/class/external-dependency ownership boundaries.
 *   - Safe compatibility exclusions (reflection, annotations, Kotlin @Metadata,
 *     serialization contracts, generated classes, R.*, unsupported versions/patterns).
 *   - `LDC` / `LDC_W` string constants in methods, constructors `<init>`, static `<clinit>`,
 *     and lambdas.
 *   - `static final String` `ConstantValue` fields promoted safely into `<clinit>`.
 *   - Java 9+ / Kotlin `INVOKEDYNAMIC StringConcatFactory.makeConcatWithConstants` desugaring.
 *   - Vault class emission via `VaultClassGenerator` + AES-256-GCM encryption via `VaultCryptoEngine`.
 *   - Redacted diagnostic ledger generation (raw targets base64-encoded ONLY into ephemeral ledger).
 */
public final class AppShieldBytecodeEngine {
    public static final int MIN_SUPPORTED_CLASSFILE_MAJOR = 49;
    public static final int MAX_SUPPORTED_CLASSFILE_MAJOR = 65;

    private static final String[] ANDROID_PLATFORM_PREFIXES = {
            "android.", "androidx.", "java.", "javax.", "kotlin.", "kotlinx.",
            "dalvik.", "sun.", "com.android.", "org.jetbrains.", "org.intellij.",
            "org.json.", "org.xmlpull.", "org.w3c.", "org.xml.",
    };

    private static final String[] EXTERNAL_MAVEN_PREFIXES = {
            "com.google.", "com.squareup.", "okhttp3.", "okio.", "retrofit2.",
            "io.reactivex.", "io.ktor.", "org.apache.", "dagger.", "org.slf4j.",
            "ch.qos.", "com.fasterxml.", "org.bouncycastle.", "io.netty.", "io.grpc.",
            "org.junit.", "junit.", "org.mockito.",
    };

    private static final Set<String> SERIALIZATION_ANNOTATIONS = Set.of(
            "Lcom/google/gson/annotations/SerializedName;",
            "Lcom/squareup/moshi/Json;",
            "Lcom/fasterxml/jackson/annotation/JsonProperty;",
            "Lkotlinx/serialization/SerialName;",
            "Landroidx/room/ColumnInfo;",
            "Lretrofit2/http/Query;",
            "Lretrofit2/http/Path;",
            "Lretrofit2/http/Field;",
            "Lretrofit2/http/Header;"
    );

    private static final Set<String> GENERATED_SIMPLE_NAMES = Set.of(
            "R", "BR", "BuildConfig", "DataBinderMapperImpl"
    );

    public static final class PolicyConfig {
        public final String selectionMode;
        public final List<String> appPackages;
        public final List<String> includePackages;
        public final List<String> includeClasses;
        public final List<String> explicitTargets;
        public final List<String> includeThirdPartyPackages;
        public final List<String> excludePackages;
        public final List<String> excludeClasses;
        public final List<Pattern> excludePatterns;
        public final List<String> includedModules;
        public final Set<String> excludedModules;
        public final List<String> uncoveredModules;
        public final Map<String, String> excludedModuleDirs;
        public final Map<String, String> includedModuleDirs;
        public final Map<String, String> classToModule;
        public final Map<String, String> packageToModule;
        public final int maxStringLengthBytes;
        public final String concatMode;
        public final boolean failOnUnsupported;
        public final String vaultClassName;
        public final String vaultInternalName;

        public PolicyConfig(Map<String, Object> raw) {
            this.selectionMode = asString(raw.get("selection_mode"), "explicit");
            this.appPackages = asStringList(raw.get("app_packages"));
            this.includePackages = asStringList(raw.get("include_packages"));
            this.includeClasses = asStringList(raw.get("include_classes"));
            this.explicitTargets = asStringList(raw.get("explicit_targets"));
            this.includeThirdPartyPackages = asStringList(raw.get("include_third_party_packages"));
            this.excludePackages = asStringList(raw.get("exclude_packages"));
            this.excludeClasses = asStringList(raw.get("exclude_classes"));
            List<Pattern> patterns = new ArrayList<>();
            for (String p : asStringList(raw.get("exclude_patterns"))) {
                patterns.add(Pattern.compile(p));
            }
            this.excludePatterns = List.copyOf(patterns);
            this.includedModules = asStringList(raw.get("included_modules"));
            this.excludedModules = Set.copyOf(asStringList(raw.get("excluded_modules")));
            this.uncoveredModules = asStringList(raw.get("uncovered_modules"));
            Map<String, String> exclDirs = new LinkedHashMap<>();
            for (Map.Entry<String, String> e : asStringMap(raw.get("excluded_module_dirs")).entrySet()) {
                exclDirs.put(e.getKey(), normalizeDirPath(e.getValue()));
            }
            this.excludedModuleDirs = Map.copyOf(exclDirs);
            Map<String, String> inclDirs = new LinkedHashMap<>();
            for (Map.Entry<String, String> e : asStringMap(raw.get("included_module_dirs")).entrySet()) {
                inclDirs.put(e.getKey(), normalizeDirPath(e.getValue()));
            }
            this.includedModuleDirs = Map.copyOf(inclDirs);
            this.classToModule = asStringMap(raw.get("class_to_module"));
            this.packageToModule = asStringMap(raw.get("package_to_module"));
            Object maxLenObj = raw.get("max_string_length_bytes");
            this.maxStringLengthBytes = maxLenObj instanceof Number ? ((Number) maxLenObj).intValue() : 16384;
            this.concatMode = asString(raw.get("concat_mode"), "desugar");
            this.failOnUnsupported = Boolean.TRUE.equals(raw.get("fail_on_unsupported"));
            this.vaultClassName = asString(raw.get("vault_class_name"), "com.appshield.vault.generated.AppShieldVault");
            this.vaultInternalName = this.vaultClassName.replace('.', '/');
        }

        private static String normalizeDirPath(String raw) {
            String p = raw.replace('\\', '/');
            while (p.endsWith("/")) {
                p = p.substring(0, p.length() - 1);
            }
            return p;
        }

        private static Map<String, String> asStringMap(Object obj) {
            if (!(obj instanceof Map<?, ?>)) {
                return Map.of();
            }
            Map<String, String> res = new LinkedHashMap<>();
            for (Map.Entry<?, ?> e : ((Map<?, ?>) obj).entrySet()) {
                if (e.getKey() instanceof String && e.getValue() instanceof String) {
                    res.put((String) e.getKey(), (String) e.getValue());
                }
            }
            return Map.copyOf(res);
        }

        private static String asString(Object obj, String dflt) {
            return obj instanceof String ? ((String) obj) : dflt;
        }

        private static List<String> asStringList(Object obj) {
            if (!(obj instanceof List<?>)) {
                return List.of();
            }
            List<String> res = new ArrayList<>();
            for (Object item : (List<?>) obj) {
                if (item instanceof String) {
                    res.add((String) item);
                }
            }
            return List.copyOf(res);
        }
    }

    private static final class ClinitFieldInit {
        final String ownerInternal;
        final String fieldName;
        final int entryId;

        ClinitFieldInit(String ownerInternal, String fieldName, int entryId) {
            this.ownerInternal = ownerInternal;
            this.fieldName = fieldName;
            this.entryId = entryId;
        }
    }

    private final PolicyConfig policy;
    private final VaultCryptoEngine cryptoEngine = new VaultCryptoEngine();
    private final Map<String, Integer> countsByCategory = new LinkedHashMap<>();
    private final List<Map<String, Object>> diagnostics = new ArrayList<>();
    private final Set<String> concatFragments = new LinkedHashSet<>();
    private final Set<String> reflectionKeepHints = new LinkedHashSet<>();

    private int classesVisited = 0;
    private int classesTransformed = 0;
    private int transformedCallsCount = 0;
    private int platformSkippedCount = 0;
    private int thirdPartySkippedCount = 0;
    private int generatedSkippedCount = 0;
    private int unclassifiedSkippedCount = 0;
    private int moduleExcludedSkippedCount = 0;
    private int unsupportedCount = 0;
    private int diagCounter = 1;
    private final Set<String> transformedModules = new LinkedHashSet<>();
    private final Set<String> skippedModules = new LinkedHashSet<>();

    public AppShieldBytecodeEngine(PolicyConfig policy) {
        this.policy = policy;
    }

    public static void main(String[] args) throws Exception {
        File policyFile = null;
        File outJar = null;
        File ledgerFile = null;
        List<File> inDirs = new ArrayList<>();
        List<File> inJars = new ArrayList<>();

        for (int i = 0; i < args.length; i++) {
            switch (args[i]) {
                case "--policy": policyFile = new File(args[++i]); break;
                case "--out-jar": outJar = new File(args[++i]); break;
                case "--ledger": ledgerFile = new File(args[++i]); break;
                case "--in-dir": inDirs.add(new File(args[++i])); break;
                case "--in-jar": inJars.add(new File(args[++i])); break;
                default:
                    throw new IllegalArgumentException("Unknown argument: " + args[i]);
            }
        }
        if (policyFile == null || outJar == null || ledgerFile == null) {
            throw new IllegalArgumentException("Usage: --policy <json> --out-jar <jar> --ledger <json> [--in-dir <dir>] [--in-jar <jar>]");
        }
        String rawPolicy = Files.readString(policyFile.toPath(), StandardCharsets.UTF_8);
        PolicyConfig cfg = new PolicyConfig(MiniJson.parseObject(rawPolicy));
        AppShieldBytecodeEngine engine = new AppShieldBytecodeEngine(cfg);
        engine.transformToJar(inJars, inDirs, outJar, ledgerFile);
    }

    public void transformToJar(
            List<File> inputJars,
            List<File> inputDirectories,
            File outputJar,
            File ledgerFile
    ) throws IOException {
        if (outputJar.getParentFile() != null) {
            Files.createDirectories(outputJar.getParentFile().toPath());
        }
        if (ledgerFile.getParentFile() != null) {
            Files.createDirectories(ledgerFile.getParentFile().toPath());
        }

        // Deterministic sorted order across directories then JARs
        List<File> sortedDirs = new ArrayList<>(inputDirectories);
        sortedDirs.sort(Comparator.comparing(File::getAbsolutePath));
        List<File> sortedJars = new ArrayList<>(inputJars);
        sortedJars.sort(Comparator.comparing(File::getAbsolutePath));

        Set<String> seenEntries = new HashSet<>();
        byte[] vaultBytes;

        try (JarOutputStream jos = new JarOutputStream(Files.newOutputStream(outputJar.toPath()))) {
            // 1. Directory entries (module compiled classes)
            for (File dir : sortedDirs) {
                if (dir == null || !dir.isDirectory()) {
                    continue;
                }
                Path base = dir.toPath();
                List<Path> files = new ArrayList<>();
                try (var stream = Files.walk(base)) {
                    stream.filter(Files::isRegularFile).forEach(files::add);
                }
                files.sort(Comparator.comparing(p -> base.relativize(p).toString().replace('\\', '/')));
                for (Path p : files) {
                    String entryName = base.relativize(p).toString().replace('\\', '/');
                    if (!seenEntries.add(entryName)) {
                        continue;
                    }
                    byte[] raw = Files.readAllBytes(p);
                    String dirModule = resolveInputSourceModule(dir);
                    byte[] outBytes = entryName.endsWith(".class")
                            ? processClassBytes(entryName, raw, false, dirModule)
                            : raw;
                    writeJarEntry(jos, entryName, outBytes);
                }
            }

            // 2. Input JAR entries (subproject libraries and external Maven dependencies)
            for (File jarFile : sortedJars) {
                if (jarFile == null || !jarFile.isFile()) {
                    continue;
                }
                String jarModule = resolveInputSourceModule(jarFile);
                boolean isExternal = (jarModule == null) && isLikelyExternalJar(jarFile);
                try (JarFile jf = new JarFile(jarFile)) {
                    List<String> entryNames = new ArrayList<>();
                    Enumeration<JarEntry> en = jf.entries();
                    while (en.hasMoreElements()) {
                        JarEntry je = en.nextElement();
                        if (!je.isDirectory()) {
                            entryNames.add(je.getName());
                        }
                    }
                    entryNames.sort(String::compareTo);
                    for (String entryName : entryNames) {
                        if (!seenEntries.add(entryName)) {
                            continue;
                        }
                        byte[] raw;
                        try (InputStream is = jf.getInputStream(jf.getEntry(entryName))) {
                            raw = is.readAllBytes();
                        }
                        byte[] outBytes = entryName.endsWith(".class")
                                ? processClassBytes(entryName, raw, isExternal, jarModule)
                                : raw;
                        writeJarEntry(jos, entryName, outBytes);
                    }
                }
            }

            // 3. Emit single centralized encrypted Vault runtime `.class` if entries were encrypted
            if (cryptoEngine.getEntryCount() > 0) {
                String vaultEntryName = policy.vaultInternalName + ".class";
                if (seenEntries.contains(vaultEntryName)) {
                    throw new IllegalStateException("Vault class collision: " + vaultEntryName + " already exists.");
                }
                vaultBytes = VaultClassGenerator.generateVaultClassBytes(policy.vaultInternalName, cryptoEngine);
                writeJarEntry(jos, vaultEntryName, vaultBytes);
            }
        }

        writeLedger(ledgerFile);

        if (policy.failOnUnsupported && unsupportedCount > 0) {
            throw new IllegalStateException(
                    "System B bytecode protection blocked due to " + unsupportedCount
                            + " unsupported construct(s) with fail_on_unsupported=true."
            );
        }
    }

    private static void writeJarEntry(JarOutputStream jos, String name, byte[] bytes) throws IOException {
        JarEntry je = new JarEntry(name);
        je.setTime(0L); // deterministic zip timestamps
        jos.putNextEntry(je);
        jos.write(bytes);
        jos.closeEntry();
    }

    private String resolveInputSourceModule(File path) {
        if (path == null) {
            return null;
        }
        String norm = PolicyConfig.normalizeDirPath(path.getAbsolutePath());
        String bestMod = null;
        int bestLen = -1;
        for (Map.Entry<String, String> e : policy.excludedModuleDirs.entrySet()) {
            String dir = e.getValue();
            if (!dir.isEmpty() && (norm.equals(dir) || norm.startsWith(dir + "/build/") || norm.startsWith(dir + "/"))) {
                if (dir.length() > bestLen) {
                    bestLen = dir.length();
                    bestMod = e.getKey();
                }
            }
        }
        for (Map.Entry<String, String> e : policy.includedModuleDirs.entrySet()) {
            String dir = e.getValue();
            if (!dir.isEmpty() && (norm.equals(dir) || norm.startsWith(dir + "/build/") || norm.startsWith(dir + "/"))) {
                if (dir.length() > bestLen) {
                    bestLen = dir.length();
                    bestMod = e.getKey();
                }
            }
        }
        return bestMod;
    }

    private String resolveClassModule(String dottedName, String inputSourceModule) {
        if (inputSourceModule != null) {
            return inputSourceModule;
        }
        String directCls = policy.classToModule.get(dottedName);
        if (directCls != null) {
            return directCls;
        }
        int dollar = dottedName.indexOf('$');
        if (dollar > 0) {
            String outerCls = policy.classToModule.get(dottedName.substring(0, dollar));
            if (outerCls != null) {
                return outerCls;
            }
        }
        String bestMod = null;
        int bestPkgLen = -1;
        for (Map.Entry<String, String> e : policy.packageToModule.entrySet()) {
            String pkg = e.getKey();
            if (matchesPackageRule(dottedName, pkg) && pkg.length() > bestPkgLen) {
                bestPkgLen = pkg.length();
                bestMod = e.getValue();
            }
        }
        return bestMod;
    }

    private static boolean isLikelyExternalJar(File jarFile) {
        String p = jarFile.getAbsolutePath().replace('\\', '/').toLowerCase();
        // Gradle dependency caches hold third-party AAR/JAR artifacts; project libs live under /build/
        return p.contains("/.gradle/caches/") || p.contains("/transforms-");
    }

    private byte[] processClassBytes(String entryName, byte[] rawBytes, boolean fromExternalJar, String inputSourceModule) {
        if (rawBytes == null || rawBytes.length < 10) {
            return rawBytes;
        }
        classesVisited++;

        int major = ((rawBytes[6] & 0xFF) << 8) | (rawBytes[7] & 0xFF);
        ClassReader cr;
        try {
            cr = new ClassReader(rawBytes);
        } catch (RuntimeException ex) {
            String guess = entryName.endsWith(".class") ? entryName.substring(0, entryName.length() - 6).replace('/', '.') : entryName;
            addDiag("unsupported", "UNREADABLE_CLASSFILE", "error", guess, null,
                    "Failed to parse JVM classfile header/constant pool.", "Inspect classfile compiler target.", true, null, null);
            unsupportedCount++;
            return rawBytes;
        }

        String internalName = cr.getClassName();
        if (internalName.equals(policy.vaultInternalName)) {
            return rawBytes;
        }
        String dottedName = internalName.replace('/', '.');
        int access = cr.getAccess();

        if ((access & Opcodes.ACC_MODULE) != 0 || "module-info".equals(internalName)) {
            incCategory("out_of_scope");
            return rawBytes;
        }

        String resolvedModule = resolveClassModule(dottedName, inputSourceModule);
        String ownership = classifyOwnership(dottedName, fromExternalJar, resolvedModule);
        if ("android_platform".equals(ownership)) {
            platformSkippedCount++;
            incCategory("out_of_scope");
            return rawBytes;
        }
        if ("external_maven_dependency".equals(ownership)) {
            if (!isThirdPartyOptedIn(dottedName)) {
                thirdPartySkippedCount++;
                incCategory("out_of_scope");
                return rawBytes;
            }
        }
        if ("generated".equals(ownership) && !policy.includeClasses.contains(dottedName)) {
            generatedSkippedCount++;
            String shortBase = shortBaseName(dottedName);
            if ("R".equals(shortBase) || "BR".equals(shortBase)) {
                incCategory("resource_related");
            } else {
                incCategory("explicitly_excluded");
            }
            if (resolvedModule != null && policy.excludedModules.contains(resolvedModule)) {
                skippedModules.add(resolvedModule);
            }
            return rawBytes;
        }
        if ("module_excluded".equals(ownership)
                || (resolvedModule != null && policy.excludedModules.contains(resolvedModule))) {
            moduleExcludedSkippedCount++;
            if (resolvedModule != null) {
                skippedModules.add(resolvedModule);
            }
            incCategory("explicitly_excluded");
            addDiag("explicitly_excluded", "MODULE_EXCLUDED_BY_POLICY", "info",
                    dottedName, null,
                    "Skipped class owned by excluded module '" + (resolvedModule != null ? resolvedModule : "unknown") + "'.",
                    "Remove module from 'data_protection.exclude_modules' to instrument it.",
                    false, null, null);
            return rawBytes;
        }
        if ("unclassified".equals(ownership) && !isExplicitlyIncludedClassOrPkg(dottedName)) {
            unclassifiedSkippedCount++;
            incCategory("out_of_scope");
            return rawBytes;
        }

        if (isExplicitlyExcludedClass(dottedName)) {
            incCategory("explicitly_excluded");
            return rawBytes;
        }

        if ("explicit".equals(policy.selectionMode) && !classOrAnySymbolSelectedInExplicit(dottedName)) {
            incCategory("not_selected_by_policy");
            return rawBytes;
        }

        if ((access & Opcodes.ACC_ANNOTATION) != 0) {
            incCategory("annotation_sensitive");
            return rawBytes;
        }

        if (major < MIN_SUPPORTED_CLASSFILE_MAJOR || major > MAX_SUPPORTED_CLASSFILE_MAJOR) {
            unsupportedCount++;
            incCategory("unsupported");
            addDiag("unsupported", "UNSUPPORTED_CLASSFILE_VERSION", policy.failOnUnsupported ? "error" : "warning",
                    dottedName, null,
                    "Classfile major version " + major + " is outside supported range [" + MIN_SUPPORTED_CLASSFILE_MAJOR + ".." + MAX_SUPPORTED_CLASSFILE_MAJOR + "].",
                    "Target Java bytecode versions 5..21 (Java 17 recommended).", true, null, null);
            return rawBytes;
        }

        ClassNode cn = new ClassNode();
        cr.accept(cn, 0);

        if (hasKotlinMetadataAnnotation(cn)) {
            incCategory("kotlin_metadata_sensitive");
            addDiag("kotlin_metadata_sensitive", "KOTLIN_METADATA_SENSITIVE", "info",
                    dottedName, "@kotlin.Metadata",
                    "Preserved @kotlin.Metadata annotation attributes untouched.",
                    "No action required.", false, null, null);
        }

        boolean wholeClassSelected = !"explicit".equals(policy.selectionMode) || isExplicitlyIncludedClassOrPkg(dottedName);
        boolean modified = false;
        List<ClinitFieldInit> clinitInits = new ArrayList<>();

        // 1. Field ConstantValue promotion (static final String)
        if (cn.fields != null && (cn.access & Opcodes.ACC_ENUM) == 0) {
            for (FieldNode fn : cn.fields) {
                if ((fn.access & Opcodes.ACC_STATIC) == 0 || (fn.access & Opcodes.ACC_FINAL) == 0) {
                    continue;
                }
                if (!(fn.value instanceof String)) {
                    continue;
                }
                String strVal = (String) fn.value;
                String symRef = dottedName + "#" + fn.name;

                if (hasSerializationAnnotation(fn)) {
                    incCategory("serialization_sensitive");
                    addDiag("serialization_sensitive", "SERIALIZATION_CONTRACT_KEY", "info",
                            dottedName, fn.name,
                            "Preserved serialization-annotated constant field.",
                            "Keep wire contract field names unchanged.", false,
                            fingerprint(dottedName, fn.name, strVal), mutf8ByteLengthSafe(strVal));
                    continue;
                }
                if (isPatternExcluded(symRef)) {
                    incCategory("explicitly_excluded");
                    continue;
                }
                if (!wholeClassSelected && !policy.explicitTargets.contains(symRef)) {
                    incCategory("not_selected_by_policy");
                    continue;
                }
                int utf8Len = validateStringSupport(dottedName, fn.name, strVal);
                if (utf8Len < 0) {
                    continue;
                }
                int id = cryptoEngine.registerString(strVal);
                fn.value = null;
                clinitInits.add(new ClinitFieldInit(cn.name, fn.name, id));
                incCategory("eligible");
                transformedCallsCount++;
                addDiag("eligible", "ENCRYPTED_CONSTANT_FIELD", "info", dottedName, fn.name,
                        "Encrypted static final field ConstantValue into Vault.",
                        "Verified in CHK-VLT-01.", false, fingerprint(dottedName, fn.name, strVal), utf8Len);
                modified = true;
            }
        }

        // 2. Method instruction transforms (`LDC`, `makeConcatWithConstants`, reflection keep)
        if (cn.methods != null) {
            for (MethodNode mn : cn.methods) {
                if (mn.instructions == null || mn.instructions.size() == 0) {
                    continue;
                }
                String methRef = dottedName + "#" + mn.name;
                if (isPatternExcluded(methRef)) {
                    incCategory("explicitly_excluded");
                    continue;
                }
                if (transformMethod(cn, mn, dottedName, wholeClassSelected)) {
                    modified = true;
                }
            }
        }

        if (!clinitInits.isEmpty()) {
            injectClinitInitializers(cn, clinitInits);
            modified = true;
        }

        if (!modified) {
            return rawBytes;
        }

        try {
            ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS);
            cn.accept(cw);
            byte[] outBytes = cw.toByteArray();
            classesTransformed++;
            if (resolvedModule != null) {
                transformedModules.add(resolvedModule);
            } else if (!policy.includedModules.isEmpty()) {
                transformedModules.add(policy.includedModules.get(0));
            }
            return outBytes;
        } catch (MethodTooLargeException ex) {
            unsupportedCount++;
            incCategory("unsupported");
            addDiag("unsupported", "METHOD_BYTECODE_OVERFLOW", policy.failOnUnsupported ? "error" : "warning",
                    dottedName, ex.getMethodName(),
                    "Method exceeded JVM 64 KB bytecode limit after Vault injection; reverted class cleanly.",
                    "Split large constant tables or exclude heavy literal methods.", true, null, null);
            return rawBytes;
        }
    }

    private boolean transformMethod(
            ClassNode cn,
            MethodNode mn,
            String dottedName,
            boolean wholeClassSelected
    ) {
        boolean methodModified = false;
        AbstractInsnNode[] snapshot = mn.instructions.toArray();
        int nextFreeLocal = mn.maxLocals;

        for (int i = 0; i < snapshot.length; i++) {
            AbstractInsnNode insn = snapshot[i];

            if (insn instanceof LdcInsnNode) {
                LdcInsnNode ldc = (LdcInsnNode) insn;
                if (ldc.cst instanceof ConstantDynamic) {
                    if (wholeClassSelected || policy.explicitTargets.contains(dottedName + "#" + mn.name)) {
                        unsupportedCount++;
                        incCategory("unsupported");
                        addDiag("unsupported", "UNSUPPORTED_CONSTANT_DYNAMIC", policy.failOnUnsupported ? "error" : "warning",
                                dottedName, mn.name, "Unsupported JVM ConstantDynamic LDC entry.",
                                "Exclude or refactor dynamic constant expression.", true, null, null);
                    }
                    continue;
                }
                if (!(ldc.cst instanceof String)) {
                    continue;
                }
                String val = (String) ldc.cst;
                String targetField = detectImmediateFieldTarget(snapshot, i, cn.name);
                String symbolLabel = targetField != null ? targetField : mn.name;
                String symRef = dottedName + "#" + symbolLabel;

                if (isPatternExcluded(symRef) || isPatternExcluded(dottedName + "#" + mn.name)) {
                    incCategory("explicitly_excluded");
                    continue;
                }
                if (!wholeClassSelected && !policy.explicitTargets.contains(symRef)
                        && !policy.explicitTargets.contains(dottedName + "#" + mn.name)) {
                    incCategory("not_selected_by_policy");
                    continue;
                }

                String reflectionApi = detectReflectionConsumer(snapshot, i);
                if (reflectionApi != null) {
                    incCategory("reflection_sensitive");
                    reflectionKeepHints.add(val);
                    addDiag("reflection_sensitive", "REFLECTION_TARGET", "info", dottedName, symbolLabel,
                            "Preserved plaintext target consumed by " + reflectionApi + ".",
                            "Keep reflective identifier unencrypted.", false, fingerprint(dottedName, symbolLabel, val), mutf8ByteLengthSafe(val));
                    continue;
                }

                int utf8Len = validateStringSupport(dottedName, symbolLabel, val);
                if (utf8Len < 0) {
                    continue;
                }

                int entryId = cryptoEngine.registerString(val);
                InsnList rep = new InsnList();
                pushInt(rep, entryId);
                rep.add(new MethodInsnNode(
                        Opcodes.INVOKESTATIC,
                        policy.vaultInternalName,
                        "d",
                        "(I)Ljava/lang/String;",
                        false
                ));
                mn.instructions.insert(ldc, rep);
                mn.instructions.remove(ldc);

                incCategory("eligible");
                transformedCallsCount++;
                addDiag("eligible", "ENCRYPTED_LDC_STRING", "info", dottedName, symbolLabel,
                        "Replaced LDC string constant with Vault invocation.",
                        "Verified in CHK-VLT-01.", false, fingerprint(dottedName, symbolLabel, val), utf8Len);
                methodModified = true;
            } else if (insn instanceof InvokeDynamicInsnNode) {
                InvokeDynamicInsnNode indy = (InvokeDynamicInsnNode) insn;
                if (!isMakeConcatWithConstants(indy)) {
                    continue;
                }
                String methRef = dottedName + "#" + mn.name;
                if (!wholeClassSelected && !policy.explicitTargets.contains(methRef)) {
                    incCategory("not_selected_by_policy");
                    continue;
                }
                if ("exclude".equals(policy.concatMode)) {
                    incCategory("explicitly_excluded");
                    addDiag("explicitly_excluded", "CONCAT_EXCLUDED_BY_POLICY", "info",
                            dottedName, mn.name,
                            "Left makeConcatWithConstants intact per concat_mode=exclude.",
                            "Enable concat_mode='desugar' to hide static template chunks.", true, null, null);
                    continue;
                }
                if ("fail".equals(policy.concatMode)) {
                    unsupportedCount++;
                    incCategory("unsupported");
                    addDiag("unsupported", "UNSUPPORTED_INDY_CONCAT", policy.failOnUnsupported ? "error" : "warning",
                            dottedName, mn.name,
                            "makeConcatWithConstants encountered under concat_mode=fail.",
                            "Set concat_mode='desugar' or remove dynamic concatenation.", true, null, null);
                    continue;
                }
                DesugarOutcome outcome = tryDesugarMakeConcat(mn, indy, dottedName, nextFreeLocal);
                if (!outcome.success) {
                    unsupportedCount++;
                    incCategory("unsupported");
                    addDiag("unsupported", "UNSUPPORTED_INDY_CONCAT", policy.failOnUnsupported ? "error" : "warning",
                            dottedName, mn.name,
                            "Could not desugar makeConcatWithConstants recipe: " + outcome.errorReason,
                            "Isolate literals outside dynamic concat recipe.", true, null, null);
                    continue;
                }
                nextFreeLocal = outcome.nextFreeLocal;
                mn.maxLocals = Math.max(mn.maxLocals, nextFreeLocal);
                methodModified = true;
            }
        }
        return methodModified;
    }

    private static final class DesugarOutcome {
        final boolean success;
        final int nextFreeLocal;
        final String errorReason;

        DesugarOutcome(boolean success, int nextFreeLocal, String errorReason) {
            this.success = success;
            this.nextFreeLocal = nextFreeLocal;
            this.errorReason = errorReason;
        }
    }

    private DesugarOutcome tryDesugarMakeConcat(
            MethodNode mn,
            InvokeDynamicInsnNode indy,
            String dottedName,
            int nextFreeLocal
    ) {
        Object[] bsmArgs = indy.bsmArgs;
        if (bsmArgs == null || bsmArgs.length < 1 || !(bsmArgs[0] instanceof String)) {
            return new DesugarOutcome(false, nextFreeLocal, "Missing String recipe.");
        }
        String recipe = (String) bsmArgs[0];
        Type[] argTypes = Type.getArgumentTypes(indy.desc);
        int argCount = argTypes.length;

        // Validate recipe placeholders and bsm constant types before mutating instructions
        int dynIdxCheck = 0;
        int bsmConstIdxCheck = 1;
        List<String> recipeStaticParts = new ArrayList<>();
        StringBuilder literalBuf = new StringBuilder();

        for (int i = 0; i < recipe.length(); i++) {
            char c = recipe.charAt(i);
            if (c == '\u0001') {
                if (literalBuf.length() > 0) {
                    recipeStaticParts.add(literalBuf.toString());
                    literalBuf.setLength(0);
                }
                dynIdxCheck++;
            } else if (c == '\u0002') {
                if (literalBuf.length() > 0) {
                    recipeStaticParts.add(literalBuf.toString());
                    literalBuf.setLength(0);
                }
                if (bsmConstIdxCheck >= bsmArgs.length) {
                    return new DesugarOutcome(false, nextFreeLocal, "Out-of-bounds bsm constant reference.");
                }
                Object cst = bsmArgs[bsmConstIdxCheck++];
                if (!(cst instanceof String || cst instanceof Integer || cst instanceof Long
                        || cst instanceof Float || cst instanceof Double)) {
                    return new DesugarOutcome(false, nextFreeLocal, "Unsupported bsm constant type.");
                }
                if (cst instanceof String) {
                    recipeStaticParts.add((String) cst);
                }
            } else {
                literalBuf.append(c);
            }
        }
        if (literalBuf.length() > 0) {
            recipeStaticParts.add(literalBuf.toString());
        }
        if (dynIdxCheck != argCount) {
            return new DesugarOutcome(false, nextFreeLocal, "Dynamic arg count mismatch.");
        }

        // Validate static fragments fit bounds cleanly before mutating method
        for (String lit : recipeStaticParts) {
            if (lit.isEmpty()) {
                continue;
            }
            if (hasUnpairedSurrogate(lit) || mutf8ByteLengthSafe(lit) > policy.maxStringLengthBytes) {
                return new DesugarOutcome(false, nextFreeLocal, "Concat literal violates encoding or length limit.");
            }
        }

        // Allocate temporary local variable slots for each dynamic stack argument
        int[] argSlots = new int[argCount];
        int cursor = nextFreeLocal;
        for (int a = 0; a < argCount; a++) {
            argSlots[a] = cursor;
            cursor += argTypes[a].getSize();
        }

        InsnList out = new InsnList();
        // Pop stack args in reverse order (top of stack holds last argument)
        for (int a = argCount - 1; a >= 0; a--) {
            out.add(new VarInsnNode(argTypes[a].getOpcode(Opcodes.ISTORE), argSlots[a]));
        }

        out.add(new TypeInsnNode(Opcodes.NEW, "java/lang/StringBuilder"));
        out.add(new InsnNode(Opcodes.DUP));
        out.add(new MethodInsnNode(Opcodes.INVOKESPECIAL, "java/lang/StringBuilder", "<init>", "()V", false));

        int dynCursor = 0;
        int bsmCursor = 1;
        literalBuf.setLength(0);

        for (int i = 0; i < recipe.length(); i++) {
            char c = recipe.charAt(i);
            if (c == '\u0001') {
                emitEncryptedAppend(out, literalBuf, dottedName, mn.name);
                Type t = argTypes[dynCursor];
                out.add(new VarInsnNode(t.getOpcode(Opcodes.ILOAD), argSlots[dynCursor]));
                emitTypedAppend(out, t);
                dynCursor++;
            } else if (c == '\u0002') {
                emitEncryptedAppend(out, literalBuf, dottedName, mn.name);
                Object cst = bsmArgs[bsmCursor++];
                if (cst instanceof String) {
                    emitProtectedLiteral(out, (String) cst, dottedName, mn.name);
                    out.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "append", "(Ljava/lang/String;)Ljava/lang/StringBuilder;", false));
                } else {
                    out.add(new LdcInsnNode(cst));
                    Type cstType = Type.getType(cst.getClass());
                    if (cst instanceof Integer) cstType = Type.INT_TYPE;
                    else if (cst instanceof Long) cstType = Type.LONG_TYPE;
                    else if (cst instanceof Float) cstType = Type.FLOAT_TYPE;
                    else if (cst instanceof Double) cstType = Type.DOUBLE_TYPE;
                    emitTypedAppend(out, cstType);
                }
            } else {
                literalBuf.append(c);
            }
        }
        emitEncryptedAppend(out, literalBuf, dottedName, mn.name);
        out.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "toString", "()Ljava/lang/String;", false));

        mn.instructions.insert(indy, out);
        mn.instructions.remove(indy);
        return new DesugarOutcome(true, cursor, "");
    }

    private void emitEncryptedAppend(InsnList out, StringBuilder literalBuf, String dottedName, String methodName) {
        if (literalBuf.length() == 0) {
            return;
        }
        String lit = literalBuf.toString();
        literalBuf.setLength(0);
        emitProtectedLiteral(out, lit, dottedName, methodName);
        out.add(new MethodInsnNode(
                Opcodes.INVOKEVIRTUAL,
                "java/lang/StringBuilder",
                "append",
                "(Ljava/lang/String;)Ljava/lang/StringBuilder;",
                false
        ));
    }

    private void emitProtectedLiteral(InsnList out, String lit, String dottedName, String methodName) {
        int id = cryptoEngine.registerString(lit);
        pushInt(out, id);
        out.add(new MethodInsnNode(
                Opcodes.INVOKESTATIC,
                policy.vaultInternalName,
                "d",
                "(I)Ljava/lang/String;",
                false
        ));
        if (lit.getBytes(StandardCharsets.UTF_8).length >= 4) {
            concatFragments.add(lit);
        }
        incCategory("eligible");
        transformedCallsCount++;
        addDiag("eligible", "ENCRYPTED_CONCAT_FRAGMENT", "info", dottedName, methodName,
                "Desugared makeConcatWithConstants fragment into Vault call.",
                "Verified in CHK-VLT-01.", false,
                fingerprint(dottedName, methodName, lit), mutf8ByteLengthSafe(lit));
    }

    private static void emitTypedAppend(InsnList out, Type argType) {
        String desc;
        switch (argType.getSort()) {
            case Type.BOOLEAN: desc = "(Z)Ljava/lang/StringBuilder;"; break;
            case Type.CHAR: desc = "(C)Ljava/lang/StringBuilder;"; break;
            case Type.BYTE:
            case Type.SHORT:
            case Type.INT: desc = "(I)Ljava/lang/StringBuilder;"; break;
            case Type.LONG: desc = "(J)Ljava/lang/StringBuilder;"; break;
            case Type.FLOAT: desc = "(F)Ljava/lang/StringBuilder;"; break;
            case Type.DOUBLE: desc = "(D)Ljava/lang/StringBuilder;"; break;
            default:
                desc = "Ljava/lang/String;".equals(argType.getDescriptor())
                        ? "(Ljava/lang/String;)Ljava/lang/StringBuilder;"
                        : "(Ljava/lang/Object;)Ljava/lang/StringBuilder;";
                break;
        }
        out.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "append", desc, false));
    }

    private static boolean isMakeConcatWithConstants(InvokeDynamicInsnNode indy) {
        Handle bsm = indy.bsm;
        return bsm != null
                && "java/lang/invoke/StringConcatFactory".equals(bsm.getOwner())
                && "makeConcatWithConstants".equals(bsm.getName());
    }

    private int validateStringSupport(String dottedName, String sym, String str) {
        if (hasUnpairedSurrogate(str)) {
            unsupportedCount++;
            incCategory("unsupported");
            addDiag("unsupported", "UNSUPPORTED_STRING_ENCODING", policy.failOnUnsupported ? "error" : "warning",
                    dottedName, sym, "Unpaired UTF-16 surrogate in target string literal.",
                    "Normalize UTF-16 string literal encoding.", true, fingerprint(dottedName, sym, str), null);
            return -1;
        }
        int byteLen = mutf8ByteLengthSafe(str);
        if (byteLen > policy.maxStringLengthBytes) {
            unsupportedCount++;
            incCategory("unsupported");
            addDiag("unsupported", "OVERSIZED_STRING", policy.failOnUnsupported ? "error" : "warning",
                    dottedName, sym,
                    "Target exceeds max_string_length_bytes (" + byteLen + " > " + policy.maxStringLengthBytes + ").",
                    "Split string literal or increase max_string_length_bytes <= 65535.", true,
                    fingerprint(dottedName, sym, str), byteLen);
            return -1;
        }
        return byteLen;
    }

    private static boolean hasUnpairedSurrogate(String s) {
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (Character.isHighSurrogate(c)) {
                if (i + 1 >= s.length() || !Character.isLowSurrogate(s.charAt(i + 1))) {
                    return true;
                }
                i++;
            } else if (Character.isLowSurrogate(c)) {
                return true;
            }
        }
        return false;
    }

    private static int mutf8ByteLengthSafe(String s) {
        int total = 0;
        for (int i = 0; i < s.length(); i++) {
            int c = s.charAt(i);
            if (c == 0) {
                total += 2;
            } else if (c <= 0x7F) {
                total += 1;
            } else if (c <= 0x7FF) {
                total += 2;
            } else {
                total += 3;
            }
        }
        return total;
    }

    private static String detectImmediateFieldTarget(AbstractInsnNode[] insns, int ldcIdx, String ownerInternal) {
        for (int j = ldcIdx + 1; j < Math.min(insns.length, ldcIdx + 4); j++) {
            AbstractInsnNode nxt = insns[j];
            if (nxt instanceof LabelNode || nxt instanceof LineNumberNode) {
                continue;
            }
            if (nxt instanceof FieldInsnNode) {
                FieldInsnNode fin = (FieldInsnNode) nxt;
                if ((fin.getOpcode() == Opcodes.PUTSTATIC || fin.getOpcode() == Opcodes.PUTFIELD)
                        && ownerInternal.equals(fin.owner)) {
                    return fin.name;
                }
            }
            break;
        }
        return null;
    }

    private static String detectReflectionConsumer(AbstractInsnNode[] insns, int ldcIdx) {
        // Track pushed String depth conservatively across linear instructions inside the block
        int targetPosFromTop = 0; // 0 == top of stack right after LDC
        for (int j = ldcIdx + 1; j < Math.min(insns.length, ldcIdx + 8); j++) {
            AbstractInsnNode cur = insns[j];
            if (cur instanceof LabelNode || cur instanceof LineNumberNode) {
                continue;
            }
            if (cur.getType() == AbstractInsnNode.FRAME) {
                continue;
            }
            if (cur.getOpcode() >= Opcodes.IFEQ && cur.getOpcode() <= Opcodes.RETURN) {
                return null;
            }
            if (cur instanceof MethodInsnNode) {
                MethodInsnNode min = (MethodInsnNode) cur;
                Type[] args = Type.getArgumentTypes(min.desc);
                int popCount = args.length + (min.getOpcode() == Opcodes.INVOKESTATIC ? 0 : 1);
                if (targetPosFromTop < popCount) {
                    String api = min.owner + "." + min.name;
                    if (isReflectionApiCall(api)) {
                        return api.replace('/', '.');
                    }
                    return null;
                }
                int retSize = Type.getReturnType(min.desc).getSort() == Type.VOID ? 0 : 1;
                targetPosFromTop += retSize - popCount;
                continue;
            }
            if (cur instanceof FieldInsnNode) {
                FieldInsnNode fin = (FieldInsnNode) cur;
                int op = fin.getOpcode();
                if (op == Opcodes.PUTSTATIC) {
                    if (targetPosFromTop == 0) return null;
                    targetPosFromTop -= 1;
                } else if (op == Opcodes.PUTFIELD) {
                    if (targetPosFromTop <= 1) return null;
                    targetPosFromTop -= 2;
                } else if (op == Opcodes.GETSTATIC) {
                    targetPosFromTop += 1;
                }
                continue;
            }
            int op = cur.getOpcode();
            if (cur instanceof TypeInsnNode && op == Opcodes.ANEWARRAY) {
                // Varargs array creation (e.g. ICONST_0; ANEWARRAY java/lang/Class): pops count, pushes arrayref.
                // If target String is already below count (`targetPosFromTop >= 1`), depth stays unchanged.
                if (targetPosFromTop == 0) {
                    return null;
                }
                continue;
            }
            if (op == Opcodes.LDC || (op >= Opcodes.ACONST_NULL && op <= Opcodes.ALOAD)) {
                targetPosFromTop += 1;
            } else if (op == Opcodes.DUP) {
                targetPosFromTop += 1;
            } else if (op == Opcodes.AASTORE) {
                if (targetPosFromTop <= 2) {
                    return null;
                }
                targetPosFromTop -= 3;
            } else if (op == Opcodes.POP && targetPosFromTop == 0) {
                return null;
            } else {
                // Conservative bailout on complex stack rewrites
                return null;
            }
        }
        return null;
    }

    private static boolean isReflectionApiCall(String ownerSlashMethod) {
        return "java/lang/Class.forName".equals(ownerSlashMethod)
                || "java/lang/ClassLoader.loadClass".equals(ownerSlashMethod)
                || "java/lang/Class.getDeclaredField".equals(ownerSlashMethod)
                || "java/lang/Class.getField".equals(ownerSlashMethod)
                || "java/lang/Class.getDeclaredMethod".equals(ownerSlashMethod)
                || "java/lang/Class.getMethod".equals(ownerSlashMethod)
                || ownerSlashMethod.startsWith("java/lang/invoke/MethodHandles$Lookup.find")
                || "java/util/ServiceLoader.load".equals(ownerSlashMethod)
                || "java/util/concurrent/atomic/AtomicReferenceFieldUpdater.newUpdater".equals(ownerSlashMethod);
    }

    private void injectClinitInitializers(ClassNode cn, List<ClinitFieldInit> inits) {
        MethodNode clinit = null;
        if (cn.methods != null) {
            for (MethodNode mn : cn.methods) {
                if ("<clinit>".equals(mn.name) && "()V".equals(mn.desc)) {
                    clinit = mn;
                    break;
                }
            }
        } else {
            cn.methods = new ArrayList<>();
        }
        if (clinit == null) {
            clinit = new MethodNode(Opcodes.ACC_STATIC, "<clinit>", "()V", null, null);
            clinit.instructions.add(new InsnNode(Opcodes.RETURN));
            cn.methods.add(clinit);
        }

        InsnList prefix = new InsnList();
        for (ClinitFieldInit init : inits) {
            pushInt(prefix, init.entryId);
            prefix.add(new MethodInsnNode(
                    Opcodes.INVOKESTATIC,
                    policy.vaultInternalName,
                    "d",
                    "(I)Ljava/lang/String;",
                    false
            ));
            prefix.add(new FieldInsnNode(
                    Opcodes.PUTSTATIC,
                    init.ownerInternal,
                    init.fieldName,
                    "Ljava/lang/String;"
            ));
        }
        clinit.instructions.insert(prefix);
    }

    private String classifyOwnership(String dottedName, boolean fromExternalJar, String resolvedModule) {
        for (String prefix : ANDROID_PLATFORM_PREFIXES) {
            if (dottedName.startsWith(prefix)) {
                return "android_platform";
            }
        }
        if (isGeneratedClass(dottedName)) {
            return "generated";
        }
        for (String prefix : EXTERNAL_MAVEN_PREFIXES) {
            if (dottedName.startsWith(prefix)) {
                return "external_maven_dependency";
            }
        }
        if (resolvedModule != null && policy.excludedModules.contains(resolvedModule)) {
            return "module_excluded";
        }
        if (!policy.appPackages.isEmpty()) {
            for (String appPkg : policy.appPackages) {
                if (matchesPackageRule(dottedName, appPkg)) {
                    return "app_owned";
                }
            }
            if (resolvedModule != null && policy.includedModules.contains(resolvedModule)) {
                return "app_owned";
            }
            return fromExternalJar ? "external_maven_dependency" : "unclassified";
        }
        return fromExternalJar ? "external_maven_dependency" : "app_owned";
    }

    private static boolean isGeneratedClass(String dottedName) {
        String base = shortBaseName(dottedName);
        if (GENERATED_SIMPLE_NAMES.contains(base)) {
            return true;
        }
        if (base.startsWith("Hilt_") || base.startsWith("Dagger")) {
            return true;
        }
        return base.endsWith("_Factory")
                || base.endsWith("_MembersInjector")
                || base.endsWith("_Impl")
                || base.endsWith("_LifecycleAdapter");
    }

    private static String shortBaseName(String dottedName) {
        int lastDot = dottedName.lastIndexOf('.');
        String simple = lastDot >= 0 ? dottedName.substring(lastDot + 1) : dottedName;
        int dollar = simple.indexOf('$');
        return dollar >= 0 ? simple.substring(0, dollar) : simple;
    }

    private static boolean hasKotlinMetadataAnnotation(ClassNode cn) {
        return containsAnnotationDesc(cn.visibleAnnotations, "Lkotlin/Metadata;")
                || containsAnnotationDesc(cn.invisibleAnnotations, "Lkotlin/Metadata;");
    }

    private static boolean hasSerializationAnnotation(FieldNode fn) {
        for (String desc : SERIALIZATION_ANNOTATIONS) {
            if (containsAnnotationDesc(fn.visibleAnnotations, desc)
                    || containsAnnotationDesc(fn.invisibleAnnotations, desc)) {
                return true;
            }
        }
        return false;
    }

    private static boolean containsAnnotationDesc(List<AnnotationNode> anns, String targetDesc) {
        if (anns == null) {
            return false;
        }
        for (AnnotationNode an : anns) {
            if (targetDesc.equals(an.desc)) {
                return true;
            }
        }
        return false;
    }

    private boolean isThirdPartyOptedIn(String dottedName) {
        if (policy.includeClasses.contains(dottedName)) {
            return true;
        }
        for (String pkg : policy.includeThirdPartyPackages) {
            if (matchesPackageRule(dottedName, pkg)) {
                return true;
            }
        }
        return false;
    }

    private boolean isExplicitlyIncludedClassOrPkg(String dottedName) {
        if (policy.includeClasses.contains(dottedName)) {
            return true;
        }
        for (String pkg : policy.includePackages) {
            if (matchesPackageRule(dottedName, pkg)) {
                return true;
            }
        }
        for (String pkg : policy.includeThirdPartyPackages) {
            if (matchesPackageRule(dottedName, pkg)) {
                return true;
            }
        }
        return false;
    }

    private boolean classOrAnySymbolSelectedInExplicit(String dottedName) {
        if (isExplicitlyIncludedClassOrPkg(dottedName)) {
            return true;
        }
        for (String tgt : policy.explicitTargets) {
            if (tgt.equals(dottedName) || tgt.startsWith(dottedName + "#")) {
                return true;
            }
            if (tgt.endsWith(".*") && matchesPackageRule(dottedName, tgt)) {
                return true;
            }
        }
        return false;
    }

    private boolean isExplicitlyExcludedClass(String dottedName) {
        if (policy.excludeClasses.contains(dottedName)) {
            return true;
        }
        for (String pkg : policy.excludePackages) {
            if (matchesPackageRule(dottedName, pkg)) {
                return true;
            }
        }
        for (Pattern pat : policy.excludePatterns) {
            if (pat.matcher(dottedName).find()) {
                return true;
            }
        }
        return false;
    }

    private boolean isPatternExcluded(String targetRef) {
        for (Pattern pat : policy.excludePatterns) {
            if (pat.matcher(targetRef).find()) {
                return true;
            }
        }
        return false;
    }

    private static boolean matchesPackageRule(String className, String packageRule) {
        String clean = packageRule.trim();
        if (clean.endsWith(".*")) {
            clean = clean.substring(0, clean.length() - 2);
        }
        return className.equals(clean) || className.startsWith(clean + ".");
    }

    private static void pushInt(InsnList list, int value) {
        list.add(createIntInsn(value));
    }

    private static AbstractInsnNode createIntInsn(int value) {
        if (value >= -1 && value <= 5) {
            return new InsnNode(Opcodes.ICONST_0 + value);
        }
        if (value >= Byte.MIN_VALUE && value <= Byte.MAX_VALUE) {
            return new org.objectweb.asm.tree.IntInsnNode(Opcodes.BIPUSH, value);
        }
        if (value >= Short.MIN_VALUE && value <= Short.MAX_VALUE) {
            return new org.objectweb.asm.tree.IntInsnNode(Opcodes.SIPUSH, value);
        }
        return new LdcInsnNode(Integer.valueOf(value));
    }

    private void incCategory(String category) {
        countsByCategory.put(category, countsByCategory.getOrDefault(category, 0) + 1);
    }

    private void addDiag(
            String category,
            String reasonCode,
            String severity,
            String className,
            String symbolName,
            String reason,
            String remediation,
            boolean affectsCoverage,
            String fingerprint,
            Integer byteLen
    ) {
        Map<String, Object> d = new LinkedHashMap<>();
        d.put("diagnostic_id", String.format("ASM-%04d", diagCounter++));
        d.put("reason_code", reasonCode);
        d.put("category", category);
        d.put("severity", severity);
        d.put("module", ":bytecode");
        d.put("class_name", className);
        d.put("symbol_name", symbolName);
        d.put("reason", reason);
        d.put("remediation", remediation);
        d.put("affects_coverage", affectsCoverage);
        d.put("target_fingerprint", fingerprint);
        d.put("byte_length", byteLen);
        diagnostics.add(d);
    }

    private static String fingerprint(String cls, String sym, String val) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] dig = md.digest((cls + "|" + sym + "|" + val).getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder(12);
            for (int i = 0; i < 6; i++) {
                sb.append(String.format("%02x", dig[i] & 0xFF));
            }
            return sb.toString();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private void writeLedger(File ledgerFile) throws IOException {
        List<String> b64Targets = new ArrayList<>();
        for (String plain : cryptoEngine.getOrderedPlaintexts()) {
            b64Targets.add(Base64.getEncoder().encodeToString(plain.getBytes(StandardCharsets.UTF_8)));
        }
        List<String> b64ConcatFrags = new ArrayList<>();
        for (String frag : concatFragments) {
            b64ConcatFrags.add(Base64.getEncoder().encodeToString(frag.getBytes(StandardCharsets.UTF_8)));
        }
        List<String> b64ReflHints = new ArrayList<>();
        for (String hint : reflectionKeepHints) {
            b64ReflHints.add(Base64.getEncoder().encodeToString(hint.getBytes(StandardCharsets.UTF_8)));
        }

        Map<String, Object> ledger = new LinkedHashMap<>();
        ledger.put("vault_applied", true);
        ledger.put("vault_class", policy.vaultClassName);
        ledger.put("vault_descriptor", "L" + policy.vaultInternalName + ";");
        ledger.put("entries_count", cryptoEngine.getEntryCount());
        ledger.put("transformed_calls_count", transformedCallsCount);
        ledger.put("classes_visited_count", classesVisited);
        ledger.put("classes_transformed_count", classesTransformed);
        ledger.put("platform_skipped_count", platformSkippedCount);
        ledger.put("third_party_skipped_count", thirdPartySkippedCount);
        ledger.put("generated_skipped_count", generatedSkippedCount);
        ledger.put("unclassified_skipped_count", unclassifiedSkippedCount);
        ledger.put("module_excluded_skipped_count", moduleExcludedSkippedCount);
        ledger.put("unsupported_count", unsupportedCount);
        List<String> sortedIncluded = new ArrayList<>(policy.includedModules);
        sortedIncluded.sort(String::compareTo);
        List<String> sortedExcluded = new ArrayList<>(policy.excludedModules);
        sortedExcluded.sort(String::compareTo);
        List<String> sortedTransformedMods = new ArrayList<>(transformedModules);
        sortedTransformedMods.sort(String::compareTo);
        List<String> sortedSkippedMods = new ArrayList<>(skippedModules);
        sortedSkippedMods.sort(String::compareTo);
        List<String> sortedUncoveredMods = new ArrayList<>(policy.uncoveredModules);
        sortedUncoveredMods.sort(String::compareTo);
        ledger.put("included_modules", sortedIncluded);
        ledger.put("excluded_modules", sortedExcluded);
        ledger.put("transformed_modules", sortedTransformedMods);
        ledger.put("skipped_modules", sortedSkippedMods);
        ledger.put("uncovered_modules", sortedUncoveredMods);
        ledger.put("counts_by_category", countsByCategory);
        ledger.put("targets_base64", b64Targets);
        ledger.put("concat_fragments_base64", b64ConcatFrags);
        ledger.put("reflection_preserved_base64", b64ReflHints);
        ledger.put("diagnostics", diagnostics);

        Files.writeString(ledgerFile.toPath(), MiniJson.stringify(ledger), StandardCharsets.UTF_8);
    }
}
