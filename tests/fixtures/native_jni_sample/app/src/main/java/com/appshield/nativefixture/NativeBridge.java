package com.appshield.nativefixture;

/**
 * Minimal JNI bridge exercising both static (Java_*) and dynamic (RegisterNatives)
 * native method bindings against libappshield_native_sample.so.
 */
public final class NativeBridge {
    static {
        System.loadLibrary("appshield_native_sample");
    }

    private NativeBridge() {}

    /** Statically bound JNI entry point (`Java_com_appshield_nativefixture_NativeBridge_nativePing`). */
    public static native String nativePing();

    /** Dynamically bound JNI entry point registered in `JNI_OnLoad`. */
    public static native int nativeCheck(int value);
}
