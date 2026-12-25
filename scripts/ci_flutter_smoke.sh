#!/usr/bin/env bash
set -euo pipefail

VAL_ROOT="/tmp/appshield_flutter_ci"
BT_JAR="$HOME/.appshield_cache/bundletool/bundletool-all-1.17.2.jar"
PKG="com.appshield.fluttersample.ci_flutter_sample"
ACT="${PKG}/.MainActivity"

run_checks() {
  local label="$1"
  python3 scripts/ci_ui_assert.py \
    --pkg "$PKG" \
    --act "$ACT" \
    --label "$label" \
    --home-text "AppShield Flutter Home" \
    --asset-text "Asset: APPSHIELD_ASSET_OK" \
    --bridge-text "Channel: FLUTTER_CHANNEL_OK:50"
}

echo "=== 1. Original release FlutterCI APK ==="
adb uninstall "$PKG" >/dev/null 2>&1 || true
adb install -r "$VAL_ROOT/orig_release.apk"
run_checks "FLUTTER_ORIG_APK"

echo "=== 2. Protected FlutterCI APK ==="
adb uninstall "$PKG" >/dev/null 2>&1 || true
adb install -r "$VAL_ROOT/out_apk/FlutterCI-release-protected.apk"
run_checks "FLUTTER_PROT_APK"

echo "=== 3. Protected AAB-derived FlutterCI APKs ==="
adb uninstall "$PKG" >/dev/null 2>&1 || true
java -jar "$BT_JAR" install-apks --apks="$VAL_ROOT/flutter_universal.apks"
run_checks "FLUTTER_PROT_AAB"

echo "=== 4. Verify fixture source-tree immutability ==="
git diff --exit-code tests/fixtures/
rm -rf "$VAL_ROOT"
