# Framework & Toolchain Compatibility Matrix

AppShield distinguishes **Android host protection** (R8, signing, ZIP alignment, ELF/JNI verification) from **framework-managed application logic** (Dart AOT snapshots, JavaScript, Hermes bytecode).

## Capability Boundaries

| Framework | Android Host Wrapper | Framework App Logic | Plugins / Native Modules | Bundled Assets |
| :--- | :--- | :--- | :--- | :--- |
| **Native Android (Java/Kotlin)** | Protected & Verified | Within R8 / Vault scope | Excluded/Preserved per policy | Asset Vault optional (`FR-023`) |
| **Flutter (Android)** | Protected & Verified (`FlutterAndroidAdapter`) | **Out of Scope** (`libapp.so` Dart AOT) | Preserved | Preserved (`flutter_assets/`) |
| **React Native (Android)** | Protected & Verified (`ReactNativeAndroidAdapter`) | **Out of Scope** (`index.android.bundle` / Hermes) | Preserved (autolinking) | Preserved |

## Verified vs. Configured Toolchain Matrix

| Toolchain / Framework | OS | JDK | Gradle | AGP | Kotlin | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Native Android Baseline** | Windows / Linux KVM | 17 | 8.2 | 8.2.2 | 1.9.22 | **Verified** (APK, AAB, `x86_64` runtime) |
| **Native Android Modern** | Windows | 17 | 8.9 | 8.7.3 | 2.0.21 | **Verified** (APK, AAB, Compose build, `x86_64` runtime) |
| **Flutter 3.44.6 (Dart 3.12.2)** | Windows | 25 (JBR) | 9.1.0 | 9.0.1 | 2.3.20 | **Adapter & Discovery Verified**; live offline Gradle build blocked by missing `gradle-9.1.0-all.zip`, `kotlin-dsl:6.2.0`, AGP `9.0.1`, and `io.flutter` Maven cache |
| **React Native 0.78+** | Windows | 17+ | 8.11.1+ | 8.7+ | 2.0+ | **Adapter & Discovery Verified**; live build blocked without `react-native` npm/Gradle cache |

## Developer Quick Start

Inspect any native Android, Flutter, or React Native project directory before running `protect`:

```bash
appshield doctor --project-dir path/to/project
```

The command reports the detected framework, capability boundaries, AGP/Gradle/JDK compatibility, and offline cache readiness.
