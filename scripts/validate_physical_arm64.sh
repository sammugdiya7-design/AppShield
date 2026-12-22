#!/usr/bin/env bash
# Non-destructive physical ARM64 Android validation script for AppShield v0.5.0.
#
# Usage:
#   bash scripts/validate_physical_arm64.sh <apk-path> <package-name> [main-activity] [serial]
#
# Safety:
# - Never modifies device security settings, bootloader, or system partitions.
# - Only installs and removes the specified disposable test package.
# - Fails explicitly if no physical arm64-v8a device is attached.

set -euo pipefail

APK_PATH="${1:-}"
PACKAGE_NAME="${2:-}"
MAIN_ACTIVITY="${3:-.MainActivity}"
DEVICE_SERIAL="${4:-}"

if [[ -z "$APK_PATH" || -z "$PACKAGE_NAME" ]]; then
  echo "Usage: $0 <apk-path> <package-name> [main-activity] [serial]" >&2
  exit 2
fi

if [[ ! -f "$APK_PATH" ]]; then
  echo "ERROR: APK file not found: $APK_PATH" >&2
  exit 2
fi

ADB=(adb)
if [[ -n "$DEVICE_SERIAL" ]]; then
  ADB=(adb -s "$DEVICE_SERIAL")
fi

# Verify a connected device exists and is not an emulator.
DEV_STATE="$("${ADB[@]}" get-state 2>/dev/null || true)"
if [[ "$DEV_STATE" != "device" ]]; then
  echo "BLOCKED: No authorized Android device connected (state: '${DEV_STATE:-none}')." >&2
  exit 3
fi

CPU_ABI="$("${ADB[@]}" shell getprop ro.product.cpu.abi | tr -d '\r')"
MODEL="$("${ADB[@]}" shell getprop ro.product.model | tr -d '\r')"
ANDROID_VER="$("${ADB[@]}" shell getprop ro.build.version.release | tr -d '\r')"
API_LEVEL="$("${ADB[@]}" shell getprop ro.build.version.sdk | tr -d '\r')"
PAGE_SIZE="$("${ADB[@]}" shell getconf PAGE_SIZE 2>/dev/null | tr -d '\r' || echo unknown)"
QEMU_PROP="$("${ADB[@]}" shell getprop ro.kernel.qemu | tr -d '\r')"

echo "Device model : $MODEL"
echo "Android      : $ANDROID_VER (API $API_LEVEL)"
echo "Primary ABI  : $CPU_ABI"
echo "Page size    : $PAGE_SIZE"
echo "QEMU prop    : ${QEMU_PROP:-0}"

if [[ "$CPU_ABI" != "arm64-v8a" ]]; then
  echo "BLOCKED: Expected arm64-v8a device, got '$CPU_ABI'." >&2
  exit 3
fi

if [[ "$QEMU_PROP" == "1" ]]; then
  echo "BLOCKED: Target device reports ro.kernel.qemu=1 (emulator, not physical hardware)." >&2
  exit 3
fi

cleanup() {
  echo "Cleaning up disposable test package: $PACKAGE_NAME"
  "${ADB[@]}" uninstall "$PACKAGE_NAME" >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "[1/5] Installing APK: $APK_PATH"
"${ADB[@]}" install -r "$APK_PATH"

echo "[2/5] Clearing logcat and launching cold start"
"${ADB[@]}" logcat -c || true
START_OUTPUT="$("${ADB[@]}" shell am start -W -n "${PACKAGE_NAME}/${MAIN_ACTIVITY}" | tr -d '\r')"
echo "$START_OUTPUT"
echo "$START_OUTPUT" | grep -q "Status: ok"

echo "[3/5] Allowing initialization and checking process stability"
sleep 3
PID="$("${ADB[@]}" shell pidof "$PACKAGE_NAME" | tr -d '\r' || true)"
if [[ -z "$PID" ]]; then
  echo "FAIL: Application process not running after launch." >&2
  exit 1
fi
echo "Running PID: $PID"

echo "[4/5] Testing force-stop and restart"
"${ADB[@]}" shell am force-stop "$PACKAGE_NAME"
sleep 1
RESTART_OUTPUT="$("${ADB[@]}" shell am start -W -n "${PACKAGE_NAME}/${MAIN_ACTIVITY}" | tr -d '\r')"
echo "$RESTART_OUTPUT"
echo "$RESTART_OUTPUT" | grep -q "Status: ok"
sleep 2

echo "[5/5] Checking logcat for fatal exceptions"
CRASH_LOGS="$("${ADB[@]}" logcat -d | grep -E "FATAL EXCEPTION|AndroidRuntime.*E " || true)"
if [[ -n "$CRASH_LOGS" ]]; then
  echo "FAIL: Fatal exception detected in logcat:" >&2
  echo "$CRASH_LOGS" >&2
  exit 1
fi

echo "PASS: Physical ARM64 smoke validation completed for $PACKAGE_NAME on $MODEL (page size $PAGE_SIZE)."
