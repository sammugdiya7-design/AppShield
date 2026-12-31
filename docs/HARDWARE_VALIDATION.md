# Hardware and 16 KB Page-Size Validation Runbook

This document records the current hardware validation status for AppShield v0.5.0 and provides reproducible commands for running validation on real hardware or a genuine 16 KB page-size emulator.

## Current Validation Status

| Target | Status | Notes |
| --- | --- | --- |
| Physical ARM64 device (`arm64-v8a`) | Not verified (hardware unavailable) | No physical device attached (`adb devices -l` empty). Physical TEE/StrongBox hardware-backed Android Keystore and remote key attestation also require a physical device. |
| 16 KB page-size runtime (`PAGE_SIZE=16384`) | **Verified in CI (`51397024877`)** | Real `google/sdk_gphone16k_x86_64/emu64xa16k:15` (`PAGE_SIZE=16384`, `API_LEVEL=35`). Protected APK (`zipalign -P 16` OK) and AAB-derived `universal.apk` both installed, launched, logged `JNI_RESULT=NATIVE_JNI_OK:49`, and restarted with zero app/linker errors. |
| 4 KB x86_64 emulator runtime (API 34) | Verified in CI | Protected APK/AAB, Flutter 3.44.6, React Native 0.89.1, and Android Keystore integration (`tests/fixtures/android_keystore_sample`, software-backed fallback policy) smoke tests run on Linux KVM runners. |

A 4 KB runtime pass never establishes 16 KB page-size compatibility.

## Physical ARM64 Validation

Connect an owner-authorized ARM64 Android device with USB debugging enabled and run:

```bash
bash scripts/validate_physical_arm64.sh \
  /path/to/app-release-protected.apk \
  com.example.app \
  .MainActivity
```

Optional fourth argument selects a specific `adb` serial. The script:

1. Verifies `ro.product.cpu.abi` is `arm64-v8a` and `ro.kernel.qemu` is not `1`.
2. Records model, Android version, API level, and `getconf PAGE_SIZE`.
3. Installs the APK, clears logcat, performs a cold start, checks process stability, restarts after `am force-stop`, and checks logcat for `FATAL EXCEPTION`.
4. Uninstalls only the disposable test package on exit.

It does not modify device security settings, bootloader state, or system partitions.

## 16 KB Page-Size Runtime Validation

On a booted 16 KB emulator or device, run:

```bash
bash scripts/validate_16k_runtime.sh \
  /path/to/native-release-protected.apk \
  com.example.nativejni \
  .MainActivity
```

The script checks `adb shell getconf PAGE_SIZE` and exits with code `3` (`BLOCKED`) unless it returns exactly `16384`. It also scans logcat for `dlopen failed` and `not 16 KB` linker errors in addition to `FATAL EXCEPTION`.

To run automatically on GitHub Actions Linux KVM runners, trigger the `16 KB Page-Size Runtime Validation` workflow (`workflow_dispatch`) in `.github/workflows/page-size-16k.yml`.
