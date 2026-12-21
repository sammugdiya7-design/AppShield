#!/usr/bin/env bash
set -euo pipefail

VAL_ROOT="/tmp/appshield_rn_ci"
BT_JAR="$HOME/.appshield_cache/bundletool/bundletool-all-1.17.2.jar"

echo "=== 1. Install and launch protected ReactNativeCI APK ==="
adb install -r "$VAL_ROOT/out_apk/ReactNativeCI-release-protected.apk"
adb logcat -c
LAUNCH_OUT=$(adb shell am start -W -n com.cirnsample/.MainActivity)
echo "$LAUNCH_OUT"
echo "$LAUNCH_OUT" | grep -q "Status: ok"
sleep 3
RN_PID=$(adb shell pidof com.cirnsample || true)
echo "RN_APK_PID=$RN_PID"
test -n "$RN_PID"
if adb logcat -d | grep -q "FATAL EXCEPTION"; then
  adb logcat -d | tail -n 50
  exit 1
fi

echo "=== 2. Install and launch AAB-derived ReactNativeCI APKs ==="
adb uninstall com.cirnsample
java -jar "$BT_JAR" install-apks --apks="$VAL_ROOT/rn_universal.apks"
adb logcat -c
LAUNCH_AAB=$(adb shell am start -W -n com.cirnsample/.MainActivity)
echo "$LAUNCH_AAB"
echo "$LAUNCH_AAB" | grep -q "Status: ok"
sleep 3
RN_AAB_PID=$(adb shell pidof com.cirnsample || true)
echo "RN_AAB_PID=$RN_AAB_PID"
test -n "$RN_AAB_PID"
if adb logcat -d | grep -q "FATAL EXCEPTION"; then
  adb logcat -d | tail -n 50
  exit 1
fi
rm -rf "$VAL_ROOT"
