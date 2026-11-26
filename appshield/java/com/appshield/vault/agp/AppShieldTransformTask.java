package com.appshield.vault.agp;

import com.appshield.vault.core.AppShieldBytecodeEngine;
import com.appshield.vault.core.MiniJson;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.List;
import org.gradle.api.DefaultTask;
import org.gradle.api.file.Directory;
import org.gradle.api.file.RegularFile;
import org.gradle.api.file.RegularFileProperty;
import org.gradle.api.provider.ListProperty;
import org.gradle.api.tasks.InputFile;
import org.gradle.api.tasks.InputFiles;
import org.gradle.api.tasks.OutputFile;
import org.gradle.api.tasks.PathSensitive;
import org.gradle.api.tasks.PathSensitivity;
import org.gradle.api.tasks.TaskAction;

/**
 * Gradle Configuration-Cache compatible AGP ScopedArtifacts task that runs
 * AppShieldBytecodeEngine pre-R8 across all scoped classes and libraries.
 */
public abstract class AppShieldTransformTask extends DefaultTask {

    @InputFiles
    @PathSensitive(PathSensitivity.RELATIVE)
    public abstract ListProperty<RegularFile> getInputJars();

    @InputFiles
    @PathSensitive(PathSensitivity.RELATIVE)
    public abstract ListProperty<Directory> getInputDirectories();

    @InputFile
    @PathSensitive(PathSensitivity.NONE)
    public abstract RegularFileProperty getPolicyFile();

    @OutputFile
    public abstract RegularFileProperty getOutputJar();

    @OutputFile
    public abstract RegularFileProperty getLedgerFile();

    @TaskAction
    public void executeTransform() throws Exception {
        File policyPath = getPolicyFile().get().getAsFile();
        String rawPolicy = Files.readString(policyPath.toPath(), StandardCharsets.UTF_8);
        AppShieldBytecodeEngine.PolicyConfig cfg =
                new AppShieldBytecodeEngine.PolicyConfig(MiniJson.parseObject(rawPolicy));

        List<File> jars = new ArrayList<>();
        for (RegularFile rf : getInputJars().get()) {
            jars.add(rf.getAsFile());
        }
        List<File> dirs = new ArrayList<>();
        for (Directory d : getInputDirectories().get()) {
            dirs.add(d.getAsFile());
        }

        File outJar = getOutputJar().get().getAsFile();
        File ledgerOut = getLedgerFile().get().getAsFile();

        AppShieldBytecodeEngine engine = new AppShieldBytecodeEngine(cfg);
        engine.transformToJar(jars, dirs, outJar, ledgerOut);
    }
}
