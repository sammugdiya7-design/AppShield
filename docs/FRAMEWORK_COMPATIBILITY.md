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
| **Native Android Modern** | Windows / Linux KVM | 17 | 8.9 | 8.7.3 | 2.0.21 | **Verified** (APK, AAB, Compose build, 16 KB `universal.apk` across `arm64-v8a` & `x86_64`, `emu64xa16k` runtime) |
| **Flutter 3.44.6 (Dart 3.12.2)** | Windows / Linux KVM | 21 / 25 | 9.1.0 | 9.0.1 | 2.3.20 | **Verified** (APK & AAB `appshield protect`, `bundletool 1.17.2`, UI Automator functional suite on API 34 `x86_64`) |
| **React Native 0.89.1 (Node 24)** | Linux KVM | 21 | 9.4.1 | RN Gradle Plugin | 2.3.21 | **Verified** (APK & AAB `appshield protect`, `bundletool 1.17.2`, UI Automator functional suite on API 34 `x86_64`) |

## Functional Framework Acceptance

Both Flutter (`3.44.6`) and React Native (`0.89.1`) CI workflows execute a deterministic UI Automator suite (`scripts/ci_ui_assert.py`) against **Original release APK**, **AppShield-protected APK**, and **AppShield-protected AAB-derived APKs**, asserting:

- Initial home screen & `Counter: 0`
- Bundled JSON asset loading (`APPSHIELD_ASSET_OK` / `RN_ASSET_OK`)
- Native bridge invocation (`MethodChannel` -> `FLUTTER_CHANNEL_OK:50`; `NativeModules.AppShieldBridge` -> `RN_NATIVE_MOD_OK:50`)
- Interactive counter increment (`Counter: 0` -> `Counter: 1`)
- Second-screen navigation (`Second Screen Ready`) and return navigation
- Force-stop restart (`Counter: 0`) with zero `FATAL EXCEPTION`

AppShield protects the Android host wrapper only; Dart AOT snapshots (`libapp.so`) and JavaScript/Hermes bundles (`index.android.bundle`) remain out of scope.

## Required Release Configuration & Limitations

- **React Native**: Set `def enableProguardInReleaseBuilds = true` in `android/app/build.gradle` and remove `signingConfig signingConfigs.debug` from the `release` block so Gradle produces an unsigned release artifact for AppShield signing (since `*.keystore` files are excluded from staging).
- **Flutter**: Default `dev.flutter.flutter-gradle-plugin` release builds enable R8 automatically; do not set `isMinifyEnabled = false`. Pin `ndkVersion` if the host SDK uses a newer side-by-side NDK revision than `flutter.ndkVersion`.
- **Dynamic-feature modules (`com.android.dynamic-feature`)**: Classified as **partial / R8-only** when paired with a base `:app` module under centralized root AGP. System B String Vault targets only the base `:app` module to avoid duplicate Vault classes; dynamic-feature DEX splits are not Vault-instrumented. Submodule-local AGP dynamic-feature layouts continue to report `DUPLICATE_VAULT_RISK`.

## Developer Quick Start

Inspect any native Android, Flutter, or React Native project directory before running `protect`:

```bash
appshield doctor --project-dir path/to/project
```

The command reports the detected framework, capability boundaries, AGP/Gradle/JDK compatibility, and offline cache readiness.
