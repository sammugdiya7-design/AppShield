package com.appshield.vault.agp;

import com.android.build.api.artifact.ScopedArtifact;
import com.android.build.api.variant.AndroidComponentsExtension;
import com.android.build.api.variant.ScopedArtifacts;
import com.android.build.api.variant.Variant;
import com.android.build.api.variant.VariantBuilder;
import java.io.File;
import kotlin.Unit;
import org.gradle.api.Project;
import org.gradle.api.tasks.TaskProvider;

/**
 * Registers AppShield's ScopedArtifacts pre-R8 Vault transformer cleanly inside AGP 8.2+.
 */
public final class AppShieldInitRegistrar {
    private AppShieldInitRegistrar() {}

    @SuppressWarnings("unchecked")
    public static void register(
            Project project,
            Object androidComponentsObj,
            final String targetVariantLower,
            final String policyFilePath,
            final String ledgerOutPath,
            final boolean useAllScope
    ) {
        AndroidComponentsExtension<?, VariantBuilder, Variant> ext =
                (AndroidComponentsExtension<?, VariantBuilder, Variant>) androidComponentsObj;

        ext.onVariants(ext.selector().all(), variant -> {
            String variantName = variant.getName();
            if (targetVariantLower != null && !targetVariantLower.isEmpty()
                    && !variantName.equalsIgnoreCase(targetVariantLower)) {
                return Unit.INSTANCE;
            }
            String capVariant = Character.toUpperCase(variantName.charAt(0)) + variantName.substring(1);
            String taskName = "appshieldVaultTransform" + capVariant;

            TaskProvider<AppShieldTransformTask> taskProvider = project.getTasks().register(
                    taskName,
                    AppShieldTransformTask.class,
                    task -> {
                        task.getPolicyFile().set(new File(policyFilePath));
                        task.getLedgerFile().set(new File(ledgerOutPath));
                    }
            );

            ScopedArtifacts.Scope scope = useAllScope
                    ? ScopedArtifacts.Scope.ALL
                    : ScopedArtifacts.Scope.PROJECT;

            variant.getArtifacts()
                    .forScope(scope)
                    .use(taskProvider)
                    .toTransform(
                            ScopedArtifact.CLASSES.INSTANCE,
                            AppShieldTransformTask::getInputJars,
                            AppShieldTransformTask::getInputDirectories,
                            AppShieldTransformTask::getOutputJar
                    );

            return Unit.INSTANCE;
        });
    }
}
