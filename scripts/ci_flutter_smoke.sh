#!/usr/bin/env bash
set -euo pipefail

VAL_ROOT="/tmp/appshield_flutter_ci"
BT_JAR="$HOME/.appshield_cache/bundletool/bundletool-all-1.17.2.jar"
PKG="com.appshield.fluttersample.ci_flutter_sample"
ACT="${PKG}/.MainActivity"

verify_app() {
  local label="$1"
  adb logcat -c
  LAUNCH_OUT=$(adb shell am start -W -n "$ACT")
  echo "$LAUNCH_OUT"
  echo "$LAUNCH_OUT" | grep -q "Status: ok"
  sleep 3
  PID1=$(adb shell pidof "$PKG" || true)
  echo "${label}_PID1=$PID1"
  test -n "$PID1"
  adb shell dumpsys activity activities | grep -q "$PKG"
  echo "${label}_PAGE_SIZE=$(adb shell getconf PAGE_SIZE | tr -d '\r')"
  echo "${label}_TOTAL_TIME=$(echo "$LAUNCH_OUT" | grep -E 'TotalTime:' | tr -d '\r' || true)"
  echo "${label}_TOTAL_PSS=$(adb shell dumpsys meminfo "$PKG" | grep -E 'TOTAL PSS:|TOTAL:' | head -n 1 | tr -d '\r' || true)"

  # Representative UI interaction
  adb shell input keyevent KEYCODE_TAB || true
  adb shell input tap 540 1200 || true
  sleep 1
  PID_AFTER_INPUT=$(adb shell pidof "$PKG" || true)
  test -n "$PID_AFTER_INPUT"

  # Force-stop and restart
  adb shell am force-stop "$PKG"
  sleep 1
  RESTART_OUT=$(adb shell am start -W -n "$ACT")
  echo "$RESTART_OUT"
  echo "$RESTART_OUT" | grep -q "Status: ok"
  sleep 2
  PID2=$(adb shell pidof "$PKG" || true)
  echo "${label}_RESTART_PID=$PID2"
  test -n "$PID2"

  if adb logcat -d | grep -q "FATAL EXCEPTION"; then
    adb logcat -d | tail -n 50
    exit 1
  fi
}

echo "=== 1. Install, interact, and restart protected FlutterCI APK ==="
adb install -r "$VAL_ROOT/out_apk/FlutterCI-release-protected.apk"
verify_app "FLUTTER_APK"

echo "=== 2. Install, interact, and restart AAB-derived FlutterCI APKs ==="
adb uninstall "$PKG"
java -jar "$BT_JAR" install-apks --apks="$VAL_ROOT/flutter_universal.apks"
verify_app "FLUTTER_AAB"

echo "=== 3. Verify fixture source-tree immutability ==="
git diff --exit-code tests/fixtures/
rm -rf "$VAL_ROOT"
