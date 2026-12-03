# Minimal R8 rules for disposable JNI/CMake fixture
-keep public class com.appshield.nativefixture.MainActivity { *; }
-keepclasseswithmembernames class * {
    native <methods>;
}
