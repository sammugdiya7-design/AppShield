#!/usr/bin/env bash
set -euo pipefail

VAL_ROOT="/tmp/appshield_16k_val"
DIAG="$VAL_ROOT/diagnostics.log"
PKG="com.appshield.nativefixture"
ACT=".MainActivity"

mkdir -p "$VAL_ROOT"

log_diag() {
  echo "$@" | tee -a "$DIAG"
}

check_app_errors() {
  local label="$1"
  local pid="$2"
  local log_dump
  log_dump="$(adb logcat -d | tr -d '\r')"

  # Scope linker and crash checks to our app package, native library, or PID
  # so unrelated preinstalled system apps (e.g., Velvet/AiAi) do not cause
  # false positives.
  local app_errors
  app_errors="$(echo "$log_dump" | grep -E "FATAL EXCEPTION|dlopen failed|not 16 KB" | grep -E "${PKG}|libappshield_native_sample|Process: ${PKG}| ${pid} " || true)"
  if [[ -n "$app_errors" ]]; then
    log_diag "FAIL: ${label} encountered fatal/linker error:"
    log_diag "$app_errors"
    exit 1
  fi
}

run_jni_and_runtime_check() {
  local label="$1"
  local apk_path="$2"

  log_diag "=== ${label}: install, launch, JNI, restart ==="
  adb install -r "$apk_path" 2>&1 | tee -a "$DIAG"
  sleep 2
  adb logcat -c || true

  local launch_out pid1=""
  for attempt in 1 2 3; do
    launch_out="$(adb shell am start -W -n "${PKG}/${ACT}" | tr -d '\r' || true)"
    log_diag "$launch_out"
    if echo "$launch_out" | grep -q "Status: ok"; then
      sleep 3
      pid1="$(adb shell pidof "$PKG" | tr -d '\r' || true)"
      if [[ -n "$pid1" ]]; then
        break
      fi
    fi
    log_diag "WARN: ${label} attempt ${attempt} not yet running (settling emulator); retrying..."
    sleep 3
  done
  log_diag "${label}_PID1=${pid1}"
  test -n "$pid1"

  local jni_log
  jni_log="$(adb logcat -d -s APPSHIELD_NAT:I AndroidRuntime:E | tr -d '\r')"
  log_diag "$jni_log"
  echo "$jni_log" | grep -q "JNI_RESULT=NATIVE_JNI_OK:49"
  check_app_errors "${label}_COLD" "$pid1"

  log_diag "${label}_TOTAL_TIME=$(echo "$launch_out" | grep -E 'TotalTime:' || true)"
  log_diag "${label}_TOTAL_PSS=$(adb shell dumpsys meminfo "$PKG" | grep -E 'TOTAL PSS:|TOTAL:' | head -n 1 | tr -d '\r' || true)"

  # Force-stop and restart check
  adb shell am force-stop "$PKG"
  sleep 1
  local restart_out
  restart_out="$(adb shell am start -W -n "${PKG}/${ACT}" | tr -d '\r')"
  log_diag "$restart_out"
  echo "$restart_out" | grep -q "Status: ok"
  sleep 2
  local pid2
  pid2="$(adb shell pidof "$PKG" | tr -d '\r' || true)"
  log_diag "${label}_PID2=${pid2}"
  test -n "$pid2"
  check_app_errors "${label}_RESTART" "$pid2"

  adb uninstall "$PKG" >/dev/null 2>&1 || true
  log_diag "PASS: ${label} verified on 16 KB runtime."
}

log_diag "=== Runtime environment ==="
adb devices -l 2>&1 | tee -a "$DIAG"
PAGE_SIZE="$(adb shell getconf PAGE_SIZE 2>/dev/null | tr -d '\r' || true)"
CPU_ABI="$(adb shell getprop ro.product.cpu.abi | tr -d '\r')"
API_LEVEL="$(adb shell getprop ro.build.version.sdk | tr -d '\r')"
FINGERPRINT="$(adb shell getprop ro.build.fingerprint | tr -d '\r')"

log_diag "PAGE_SIZE=${PAGE_SIZE}"
log_diag "CPU_ABI=${CPU_ABI}"
log_diag "API_LEVEL=${API_LEVEL}"
log_diag "FINGERPRINT=${FINGERPRINT}"

if [[ "$PAGE_SIZE" != "16384" ]]; then
  log_diag "FAIL: Expected PAGE_SIZE=16384, got '${PAGE_SIZE:-unknown}'."
  exit 3
fi

run_jni_and_runtime_check "NATIVE_16K_APK" "$VAL_ROOT/out_native_apk/Native16KCI-release-protected.apk"
run_jni_and_runtime_check "NATIVE_16K_AAB_UNIVERSAL" "$VAL_ROOT/out_native_aab/universal.apk"

log_diag "=== Verify fixture source-tree immutability ==="
git diff --exit-code tests/fixtures/
log_diag "ALL_16K_RUNTIME_CHECKS_PASSED=true"
