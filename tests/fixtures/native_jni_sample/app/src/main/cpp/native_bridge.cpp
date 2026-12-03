#include <jni.h>
#include <android/log.h>

namespace {

int internal_helper(int input) {
    return (input * 2) + 7;
}

jint jni_dynamic_check(JNIEnv* /* env */, jclass /* clazz */, jint value) {
    return static_cast<jint>(internal_helper(static_cast<int>(value)));
}

const JNINativeMethod kMethods[] = {
    {"nativeCheck", "(I)I", reinterpret_cast<void*>(jni_dynamic_check)},
};

}  // namespace

extern "C" JNIEXPORT jstring JNICALL
Java_com_appshield_nativefixture_NativeBridge_nativePing(
    JNIEnv* env,
    jclass /* clazz */
) {
    __android_log_print(ANDROID_LOG_INFO, "APPSHIELD_NAT", "nativePing invoked");
    return env->NewStringUTF("NATIVE_JNI_OK");
}

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM* vm, void* /* reserved */) {
    JNIEnv* env = nullptr;
    if (vm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6) != JNI_OK || env == nullptr) {
        return JNI_ERR;
    }
    jclass bridgeCls = env->FindClass("com/appshield/nativefixture/NativeBridge");
    if (bridgeCls == nullptr) {
        return JNI_ERR;
    }
    if (env->RegisterNatives(
            bridgeCls,
            kMethods,
            static_cast<jint>(sizeof(kMethods) / sizeof(kMethods[0]))) != JNI_OK) {
        return JNI_ERR;
    }
    return JNI_VERSION_1_6;
}
