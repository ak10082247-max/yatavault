$ErrorActionPreference = "Stop"
Write-Output "=== YataVault Air-Gap & Zero-Telemetry Verification ==="
$fail = $false

# 1. Android manifests
$manifests = @(
  "android/app/src/main/AndroidManifest.xml",
  "android/app/src/debug/AndroidManifest.xml",
  "android/app/src/profile/AndroidManifest.xml"
)
foreach ($m in $manifests) {
  if (Test-Path $m) {
    $bad = Select-String -Path $m -Pattern 'android\.permission\.(INTERNET|ACCESS_NETWORK_STATE)' | Where-Object { $_.Line -notmatch 'tools:node="remove"' }
    if ($bad) {
      Write-Error "FAIL: Unstripped network permission in $m"
      $fail = $true
    }
  }
}
$mainManifest = Get-Content "android/app/src/main/AndroidManifest.xml" -Raw
if ($mainManifest -notmatch 'android\.permission\.INTERNET"[^>]*tools:node="remove"' -or
    $mainManifest -notmatch 'android\.permission\.ACCESS_NETWORK_STATE"[^>]*tools:node="remove"') {
  Write-Error "FAIL: Main AndroidManifest.xml must explicitly strip INTERNET and ACCESS_NETWORK_STATE via tools:node=remove"
  $fail = $true
}

# 2. Apple entitlements
$entitlements = @(
  "ios/Runner/Runner.entitlements",
  "macos/Runner/DebugProfile.entitlements",
  "macos/Runner/Release.entitlements"
)
foreach ($e in $entitlements) {
  if (-not (Test-Path $e)) {
    Write-Error "FAIL: Missing entitlement file $e"
    $fail = $true
    continue
  }
  $raw = Get-Content $e -Raw
  if ($raw -match 'com\.apple\.security\.network\.(client|server)</key>\s*<true/>') {
    Write-Error "FAIL: Network entitlement set to true in $e"
    $fail = $true
  }
  if ($raw -notmatch 'com\.apple\.security\.app-sandbox</key>\s*<true/>') {
    Write-Error "FAIL: App Sandbox not enabled in $e"
    $fail = $true
  }
}

# 3. Dart & Rust dependencies
if (Select-String -Path "pubspec.yaml" -Pattern '^\s*(http|dio|chopper|web_socket_channel|firebase_|sentry_|amplitude|mixpanel|onesignal|connectivity_plus):') {
  Write-Error "FAIL: Forbidden network/telemetry Dart dependency found in pubspec.yaml"
  $fail = $true
}
if (Select-String -Path "rust/Cargo.toml" -Pattern '^\s*(reqwest|hyper|ureq|surf|isahc|actix-web|warp|axum|tungstenite)\s*=') {
  Write-Error "FAIL: Forbidden network Rust crate found in rust/Cargo.toml"
  $fail = $true
}

# 4. Windows runner network libs
$winNet = Get-ChildItem -Path "windows" -Recurse -File | Select-String -Pattern '(ws2_32|winhttp|wininet|winsock)' -CaseSensitive:$false
if ($winNet) {
  Write-Error "FAIL: Forbidden Windows network library reference found"
  $fail = $true
}

if ($fail) { exit 1 }
Write-Output "PASS: All Android, iOS, macOS, Windows, Dart, and Rust air-gap checks succeeded."
