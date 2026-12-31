#!/usr/bin/env bash
set -euo pipefail

VAL_ROOT="/tmp/appshield_ks_ci"
PKG="com.appshield.keystoretest"
ACT="com.appshield.keystoretest/.MainActivity"
APK="$VAL_ROOT/out_ks_apk/KeystoreSampleCI-release-protected.apk"

wait_for_log() {
  local pattern="$1"
  local timeout_s="${2:-20}"
  local elapsed=0
  while [ "$elapsed" -lt "$timeout_s" ]; do
    if adb logcat -d -s APPSHIELD_KEYSTORE_TEST:I | grep -q "$pattern"; then
      return 0
    fi
    sleep 1
    elapsed=$((elapsed + 1))
  done
  echo "Timed out waiting for log pattern: $pattern"
  adb logcat -d -s APPSHIELD_KEYSTORE_TEST:I AndroidRuntime:E || true
  return 1
}

echo "=== 1. Install protected KeystoreSampleCI APK ==="
adb install -r "$APK"

echo "=== 2. Phase 0: Capability, Fail-Closed Policies, Round-Trip & AAD Tamper ==="
adb logcat -c
LAUNCH0=$(adb shell am start -W -n "$ACT")
echo "$LAUNCH0"
echo "$LAUNCH0" | grep -q "Status: ok"
wait_for_log "PHASE_0_COMPLETE=PASS" 20
LOG0=$(adb logcat -d -s APPSHIELD_KEYSTORE_TEST:I AndroidRuntime:E)
echo "$LOG0"
echo "$LOG0" | grep -q "CAPABILITY ks_available=true"
echo "$LOG0" | grep -q "hardware_attestation_verified=false"
echo "$LOG0" | grep -q "STRONGBOX_FAIL_CLOSED=PASS"
echo "$LOG0" | grep -qE "TEE_FAIL_CLOSED=(PASS_REJECTED|PASS_HARDWARE)"
echo "$LOG0" | grep -q "ENSURE_KEY=PASS"
echo "$LOG0" | grep -q "ENCRYPT_DECRYPT_ROUNDTRIP=PASS"
echo "$LOG0" | grep -q "AAD_TAMPER_REJECT=PASS"
if echo "$LOG0" | grep -q "FATAL EXCEPTION"; then
  exit 1
fi

echo "=== 3. Phase 1: Restart Persistence, Key Rotation, Missing-Key Handling ==="
adb shell am force-stop "$PKG"
adb logcat -c
LAUNCH1=$(adb shell am start -W -n "$ACT")
echo "$LAUNCH1"
echo "$LAUNCH1" | grep -q "Status: ok"
wait_for_log "PHASE_1_COMPLETE=PASS" 20
LOG1=$(adb logcat -d -s APPSHIELD_KEYSTORE_TEST:I AndroidRuntime:E)
echo "$LOG1"
echo "$LOG1" | grep -q "PERSISTENCE_AFTER_RESTART=PASS"
echo "$LOG1" | grep -q "KEY_ROTATION=PASS"
echo "$LOG1" | grep -q "MISSING_KEY_HANDLING=PASS"
if echo "$LOG1" | grep -q "FATAL EXCEPTION"; then
  exit 1
fi

echo "=== 4. Phase 2: Application Data Reset Recovery ==="
adb shell pm clear "$PKG"
adb logcat -c
LAUNCH2=$(adb shell am start -W -n "$ACT")
echo "$LAUNCH2"
echo "$LAUNCH2" | grep -q "Status: ok"
wait_for_log "PHASE_0_COMPLETE=PASS" 20
LOG2=$(adb logcat -d -s APPSHIELD_KEYSTORE_TEST:I AndroidRuntime:E)
echo "$LOG2"
echo "$LOG2" | grep -q "ENSURE_KEY=PASS"
if echo "$LOG2" | grep -q "FATAL EXCEPTION"; then
  exit 1
fi

echo "=== 5. Verify fixture source-tree immutability ==="
git diff --exit-code tests/fixtures/
