package com.appshield.keystoretest;

public final class KeystoreDiagnosticHelper {
    private static volatile int callCount = 0;
    private final String prefix;

    public KeystoreDiagnosticHelper(String prefix) {
        this.prefix = prefix;
    }

    public String formatLabel(String value) {
        callCount = callCount + 1;
        return this.prefix + "=" + value + "#" + callCount;
    }
}
