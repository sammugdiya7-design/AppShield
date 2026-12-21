#!/usr/bin/env bash
set -euo pipefail

VAL_ROOT="/tmp/appshield_flutter_ci"
BT_JAR="$HOME/.appshield_cache/bundletool/bundletool-all-1.17.2.jar"

echo "=== 1. Install and launch protected FlutterCI APK ==="
adb install -r "$VAL_ROOT/out_apk/FlutterCI-release-protected.apk"
adb logcat -c
LAUNCH_OUT=$(adb shell am start -W -n com.appshield.fluttersample.ci_flutter_sample/.MainActivity)
echo "$LAUNCH_OUT"
echo "$LAUNCH_OUT" | grep -q "Status: ok"
sleep 3
FL_PID=$(adb shell pidof com.appshield.fluttersample.ci_flutter_sample || true)
echo "FLUTTER_APK_PID=$FL_PID"
test -n "$FL_PID"
if adb logcat -d | grep -q "FATAL EXCEPTION"; then
  adb logcat -d | tail -n 50
  exit 1
fi

echo "=== 2. Install and launch AAB-derived FlutterCI APKs ==="
adb uninstall com.appshield.fluttersample.ci_flutter_sample
java -jar "$BT_JAR" install-apks --apks="$VAL_ROOT/flutter_universal.apks"
adb logcat -c
LAUNCH_AAB=$(adb shell am start -W -n com.appshield.fluttersample.ci_flutter_sample/.MainActivity)
echo "$LAUNCH_AAB"
echo "$LAUNCH_AAB" | grep -q "Status: ok"
sleep 3
FL_AAB_PID=$(adb shell pidof com.appshield.fluttersample.ci_flutter_sample || true)
echo "FLUTTER_AAB_PID=$FL_AAB_PID"
test -n "$FL_AAB_PID"
if adb logcat -d | grep -q "FATAL EXCEPTION"; then
  adb logcat -d | tail -n 50
  exit 1
fi
rm -rf "$VAL_ROOT"
