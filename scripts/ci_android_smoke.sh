#!/usr/bin/env bash
set -euo pipefail

VAL_ROOT="/tmp/appshield_ci_val"
BT_JAR="$HOME/.appshield_cache/bundletool/bundletool-all-1.17.2.jar"

echo "=== 1. Install and launch protected SampleV021CI APK ==="
adb install -r "$VAL_ROOT/out_sample_apk/SampleV021CI-release-protected.apk"
adb logcat -c
SAMPLE_LAUNCH=$(adb shell am start -W -n com.appshield.sample/.MainActivity)
echo "$SAMPLE_LAUNCH"
echo "$SAMPLE_LAUNCH" | grep -q "Status: ok"
sleep 2
SAMPLE_PID=$(adb shell pidof com.appshield.sample || true)
echo "SAMPLE_PID=$SAMPLE_PID"
test -n "$SAMPLE_PID"
if adb logcat -d | grep -q "FATAL EXCEPTION"; then
  adb logcat -d | tail -n 50
  exit 1
fi

echo "=== 2. Install and launch AAB-derived NativeJniV021CI APKs ==="
java -jar "$BT_JAR" install-apks --apks="$VAL_ROOT/native_universal.apks"
adb logcat -c
NATIVE_LAUNCH=$(adb shell am start -W -n com.appshield.nativefixture/.MainActivity)
echo "$NATIVE_LAUNCH"
echo "$NATIVE_LAUNCH" | grep -q "Status: ok"
sleep 2
NATIVE_PID=$(adb shell pidof com.appshield.nativefixture || true)
echo "NATIVE_PID=$NATIVE_PID"
test -n "$NATIVE_PID"
NATIVE_LOG=$(adb logcat -d -s APPSHIELD_NAT:I AndroidRuntime:E)
echo "$NATIVE_LOG"
echo "$NATIVE_LOG" | grep -q "JNI_RESULT="
if echo "$NATIVE_LOG" | grep -q "FATAL EXCEPTION"; then
  exit 1
fi

echo "=== 3. Verify fixture source-tree immutability ==="
git diff --exit-code tests/fixtures/
