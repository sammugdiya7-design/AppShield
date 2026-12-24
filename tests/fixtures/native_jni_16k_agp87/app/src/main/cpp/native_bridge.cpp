#include <jni.h>
#include <android/log.h>
#include <string>

int c3_internal_scoring_helper(int input) {
    return (input * 2) + 7;
}

namespace {

int internal_helper(int input) {
    return c3_internal_scoring_helper(input);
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

extern "C" JNIEXPORT jint JNICALL
Java_com_appshield_nativefixture_NativeBridge_nativeMix__I(
    JNIEnv* /* env */,
    jclass /* clazz */,
    jint a
) {
    return static_cast<jint>(internal_helper(static_cast<int>(a)) + 10);
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_appshield_nativefixture_NativeBridge_nativeMix__ILjava_lang_String_2(
    JNIEnv* env,
    jclass /* clazz */,
    jint a,
    jstring tag
) {
    const char* raw = tag != nullptr ? env->GetStringUTFChars(tag, nullptr) : "";
    std::string out = std::string(raw != nullptr ? raw : "") + ":" + std::to_string(static_cast<int>(a));
    if (tag != nullptr && raw != nullptr) {
        env->ReleaseStringUTFChars(tag, raw);
    }
    return env->NewStringUTF(out.c_str());
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_appshield_nativefixture_NativeBridge_native_1echo_1v1(
    JNIEnv* env,
    jclass /* clazz */,
    jstring msg
) {
    const char* raw = msg != nullptr ? env->GetStringUTFChars(msg, nullptr) : "";
    std::string out = std::string("ECHO:") + (raw != nullptr ? raw : "");
    if (msg != nullptr && raw != nullptr) {
        env->ReleaseStringUTFChars(msg, raw);
    }
    return env->NewStringUTF(out.c_str());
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
