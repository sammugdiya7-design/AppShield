package com.appshield.nativefixture;

/** Non-native helper class so R8 performs genuine symbol renaming alongside JNI preservation. */
public final class NativeSummaryFormatter {
    private static final Object FORMAT_LOCK = new Object();
    private final String prefix;

    public NativeSummaryFormatter(String prefix) {
        this.prefix = prefix;
    }

    public String formatResult(String ping, int value) {
        synchronized (FORMAT_LOCK) {
            if (ping == null || ping.isEmpty()) {
                return prefix + ":ERR:" + value;
            }
            return ping + ":" + value;
        }
    }

    @Override
    public String toString() {
        return "NativeSummaryFormatter(" + prefix + ")";
    }
}
