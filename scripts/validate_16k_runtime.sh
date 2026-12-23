#!/usr/bin/env bash
# Genuine 16 KB page-size runtime validation script for AppShield v0.5.0.
#
# Usage:
#   bash scripts/validate_16k_runtime.sh <apk-path> <package-name> [main-activity] [serial]
#
# Safety:
# - Queries `getconf PAGE_SIZE` directly on the target runtime.
# - Refuses to claim 16 KB verification if page size is 4096 or unreadable.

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

DEV_STATE="$("${ADB[@]}" get-state 2>/dev/null || true)"
if [[ "$DEV_STATE" != "device" ]]; then
  echo "BLOCKED: No Android runtime connected (state: '${DEV_STATE:-none}')." >&2
  exit 3
fi

PAGE_SIZE="$("${ADB[@]}" shell getconf PAGE_SIZE 2>/dev/null | tr -d '\r' || true)"
CPU_ABI="$("${ADB[@]}" shell getprop ro.product.cpu.abi | tr -d '\r')"
API_LEVEL="$("${ADB[@]}" shell getprop ro.build.version.sdk | tr -d '\r')"

echo "Target ABI : $CPU_ABI"
echo "Target API : $API_LEVEL"
echo "PAGE_SIZE  : ${PAGE_SIZE:-unknown}"

if [[ "$PAGE_SIZE" != "16384" ]]; then
  echo "BLOCKED: Runtime PAGE_SIZE is '${PAGE_SIZE:-unknown}', not 16384." >&2
  echo "Refusing to mark 16 KB page-size runtime validation as passed." >&2
  exit 3
fi

cleanup() {
  "${ADB[@]}" uninstall "$PACKAGE_NAME" >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "[1/4] Installing APK on 16 KB runtime: $APK_PATH"
"${ADB[@]}" install -r "$APK_PATH"

echo "[2/4] Cold start launch"
"${ADB[@]}" logcat -c || true
START_OUTPUT="$("${ADB[@]}" shell am start -W -n "${PACKAGE_NAME}/${MAIN_ACTIVITY}" | tr -d '\r')"
echo "$START_OUTPUT"
echo "$START_OUTPUT" | grep -q "Status: ok"
sleep 3

PID="$("${ADB[@]}" shell pidof "$PACKAGE_NAME" | tr -d '\r' || true)"
if [[ -z "$PID" ]]; then
  echo "FAIL: Application exited after launch on 16 KB runtime." >&2
  "${ADB[@]}" logcat -d | tail -n 80 >&2 || true
  exit 1
fi
echo "PID: $PID"
echo "TOTAL_TIME: $(echo "$START_OUTPUT" | grep -E 'TotalTime:' || true)"
echo "TOTAL_PSS: $("${ADB[@]}" shell dumpsys meminfo "$PACKAGE_NAME" | grep -E 'TOTAL PSS:|TOTAL:' | head -n 1 | tr -d '\r' || true)"

echo "[3/4] Force-stop and restart"
"${ADB[@]}" shell am force-stop "$PACKAGE_NAME"
sleep 1
RESTART_OUTPUT="$("${ADB[@]}" shell am start -W -n "${PACKAGE_NAME}/${MAIN_ACTIVITY}" | tr -d '\r')"
echo "$RESTART_OUTPUT"
echo "$RESTART_OUTPUT" | grep -q "Status: ok"
sleep 2

echo "[4/4] Checking logcat for fatal exceptions or linker alignment errors"
CRASH_LOGS="$("${ADB[@]}" logcat -d | grep -E "FATAL EXCEPTION|dlopen failed|not 16 KB|AndroidRuntime.*E " || true)"
if [[ -n "$CRASH_LOGS" ]]; then
  echo "FAIL: Runtime crash or linker error on 16 KB page-size device:" >&2
  echo "$CRASH_LOGS" >&2
  exit 1
fi

echo "PASS: 16 KB page-size runtime validation succeeded (PAGE_SIZE=16384) for $PACKAGE_NAME."
