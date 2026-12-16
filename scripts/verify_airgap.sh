#!/usr/bin/env bash
set -euo pipefail

echo "=== YataVault Air-Gap & Zero-Telemetry Verification ==="

FAIL=0

# 1. AndroidManifest must explicitly remove INTERNET and ACCESS_NETWORK_STATE and never grant them
for manifest in android/app/src/main/AndroidManifest.xml android/app/src/debug/AndroidManifest.xml android/app/src/profile/AndroidManifest.xml; do
  if [ -f "$manifest" ]; then
    if grep -E 'android\.permission\.(INTERNET|ACCESS_NETWORK_STATE)' "$manifest" | grep -vq 'tools:node="remove"'; then
      echo "FAIL: Unstripped network permission in $manifest"
      FAIL=1
    fi
  fi
done
if ! grep -q 'android.permission.INTERNET.*tools:node="remove"' android/app/src/main/AndroidManifest.xml; then
  echo "FAIL: Main AndroidManifest.xml missing tools:node=\"remove\" for INTERNET"
  FAIL=1
fi
if ! grep -q 'android.permission.ACCESS_NETWORK_STATE.*tools:node="remove"' android/app/src/main/AndroidManifest.xml; then
  echo "FAIL: Main AndroidManifest.xml missing tools:node=\"remove\" for ACCESS_NETWORK_STATE"
  FAIL=1
fi

# 2. Apple entitlements must keep App Sandbox true and network client/server false
for ent in ios/Runner/Runner.entitlements macos/Runner/DebugProfile.entitlements macos/Runner/Release.entitlements; do
  if [ ! -f "$ent" ]; then
    echo "FAIL: Missing entitlement file $ent"
    FAIL=1
  else
    if grep -A1 -E 'com\.apple\.security\.network\.(client|server)' "$ent" | grep -q '<true/>'; then
      echo "FAIL: Network entitlement enabled in $ent"
      FAIL=1
    fi
    if ! grep -A1 'com\.apple\.security\.app-sandbox' "$ent" | grep -q '<true/>'; then
      echo "FAIL: App Sandbox not enabled in $ent"
      FAIL=1
    fi
  fi
done

# 3. No HTTP/socket/telemetry packages in pubspec.yaml or rust/Cargo.toml
if grep -E '^\s*(http|dio|chopper|web_socket_channel|firebase_|sentry_|amplitude|mixpanel|onesignal|connectivity_plus):' pubspec.yaml; then
  echo "FAIL: Forbidden network/telemetry Dart dependency found in pubspec.yaml"
  FAIL=1
fi
if grep -E '^\s*(reqwest|hyper|ureq|surf|isahc|actix-web|warp|axum|tungstenite)\s*=' rust/Cargo.toml; then
  echo "FAIL: Forbidden network Rust crate found in rust/Cargo.toml"
  FAIL=1
fi

# 4. Windows runner must not link ws2_32 or winhttp/wininet
if grep -rniE '(ws2_32|winhttp|wininet|winsock)' windows/ ; then
  echo "FAIL: Forbidden Windows network library reference found in windows/"
  FAIL=1
fi

if [ "$FAIL" -ne 0 ]; then
  echo "AIR-GAP AUDIT FAILED"
  exit 1
fi

echo "PASS: All Android, iOS, macOS, Windows, Dart, and Rust air-gap checks succeeded."
