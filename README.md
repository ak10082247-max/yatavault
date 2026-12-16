# YataVault

YataVault is an offline, cross-platform encrypted vault (iOS, Android, macOS, Windows) paired with a physical Bluetooth Low Energy (BLE) proximity and panic keyfob. If your phone is snatched out of your hand or you walk away from your desk, the fob drops proximity or fires a signed panic packet that wipes the encryption key from volatile RAM in milliseconds.

Every cryptographic operation and secret buffer lives in Rust (`yatavault_core`), exposed to the Flutter UI over `flutter_rust_bridge`. The app requests zero network permissions on any platform and ships with ready-to-flash firmware for a ~GBP 4 ESP32-C3 SuperMini board with no soldering required.

| Unlocked Vault (Active RAM Key & BLE Tether) | Grace Warning / Cold Lock (RAM Purge Guard) |
| :---: | :---: |
| ![YataVault Unlocked](docs/screenshot_unlocked.png) | ![YataVault Locked](docs/screenshot_locked.png) |

## Why YataVault

Standard password managers and gallery vaults stay unlocked in memory if someone snatches an unlocked phone or accesses an unattended laptop. YataVault binds your active RAM key to two independent physical checks:

1. **Physical BLE Tether & Panic Button:** An ESP32-C3 or nRF52 keyfob exchanges HMAC-SHA256 challenge-response heartbeats every 3 seconds. Walking out of range or placing the device in a Faraday bag drops the heartbeat and starts a 15-30 second countdown before zeroing RAM. Pressing the fob panic trigger immediately purges RAM without waiting for the countdown. One keyfob supports up to 4 independent device slots (e.g., phone on slot 0, laptop on slot 1) with separate per-device secrets so walking away locks both machines at once.
2. **Dead-Man's Check-In Timer:** While unlocked, the app requires a 6-digit Session PIN at a configurable interval (default 60 minutes). Three wrong PINs or a missed countdown purge RAM into `COLD_LOCKED`, requiring the full 12- or 24-word BIP-39 phrase to re-derive the Master Key. An optional Authorized Sleep Mode pauses the hourly PIN prompt during sleep hours while keeping BLE proximity and panic triggers armed.

## Security Architecture

- **Air-Gap Enforcement:** Android `main`, `debug`, and `profile` manifests explicitly strip `INTERNET`, `ACCESS_NETWORK_STATE`, `ACCESS_WIFI_STATE`, `CHANGE_NETWORK_STATE`, and `CHANGE_WIFI_STATE` using `tools:node="remove"`. `MainActivity.kt` sets `FLAG_SECURE` and clears `onSaveInstanceState` bundles to block screenshots, app-switcher thumbnails, and serialized UI state. iOS disables secure state restoration (`AppDelegate.swift`, `SceneDelegate.swift`) and applies a privacy shield on backgrounding. macOS disables window state restoration (`applicationSupportsSecureRestorableState = false`, `isRestorable = false`, `sharingType = .none`). iOS and macOS entitlements enable App Sandbox and set `com.apple.security.network.client` and `com.apple.security.network.server` to `false`. Windows links zero socket or HTTP libraries. Zero analytics or cloud SDKs exist in `pubspec.yaml` or `rust/Cargo.toml`.
- **Key Derivation & Storage:** 12- or 24-word BIP-39 phrases (`OsRng`) feed Argon2id (`64 MiB`, `t=3`, `p=4`) with a random 256-bit vault salt stored in `vault_header.json`. Domain-separated HMAC-SHA256 subkeys encrypt `vault_index.enc` (original filenames, MIME types, tags, PIN salt/verifier, BLE pairing slots, policy) and individual files under `blobs/<uuid>.enc` using AES-256-GCM with fresh 96-bit nonces and vault/item AAD.
- **Non-Pageable RAM Pinning & Crash-Dump Suppression:** Active `MasterKeyGuard`, `VaultSubkeys`, and `BlePairingSecret` keys live inside dedicated page-aligned `PinnedSecret<32>` allocations locked in physical RAM via `VirtualLock` (Windows) or `mlock` + `madvise(MADV_DONTDUMP)` (Unix/macOS/Android), deterministically zeroized on `Drop` before unlocking. If OS `RLIMIT_MEMLOCK` quotas prevent pinning on a restricted sandbox, YataVault falls back gracefully and exposes a non-fatal `SWAP UNPINNED (OS QUOTA)` warning pill in the status bar. On startup, `init_yatavault()` suppresses OS core/crash dumps (`setrlimit(RLIMIT_CORE, 0)` + `prctl(PR_SET_DUMPABLE, 0)` on Unix/Linux/Android; `SetErrorMode` + `WerSetFlags` + `WerAddExcludedApplication` on Windows). On the Dart side, `VolatileMemoryRegistry` tracks every decrypted `Uint8List` handed to in-memory viewers and zero-fills all buffers plus clears Flutter's decoded `imageCache` on viewer disposal, app backgrounding, grace warning, or cold lock.
- **Isolated In-App Keyboards (Zero IME Caching):** All Session PIN entries (`SecurePinKeypad`, with optional `Random.secure()` layout randomization) and BIP-39 recovery phrase inputs (`Bip39WordKeyboard`, with local 2,048-word prefix autocomplete served by Rust FFI) bypass OS `TextField`/`EditableText` inputs so third-party mobile keyboards (Gboard, SwiftKey, iOS QuickType) never log or learn PINs or seed words.
- **Crash-Safe Atomic Writes:** Every index and blob write writes to `<filename>.yatatmp`, calls `sync_all()` (`fsync` / `FlushFileBuffers`) before renaming, and commits index updates before wiping deleted blobs so sudden battery loss at 0% cannot corrupt the vault manifest.
- **Offline Backups:** Export and restore authenticated `.aegis` archives directly over local USB-C storage using your BIP-39 recovery phrase.

For a function-by-function explanation of every cryptographic decision and audit fix, see [docs/ARCHITECTURE_WALKTHROUGH.md](docs/ARCHITECTURE_WALKTHROUGH.md).

## Hardware Fob & Built-In Simulator

You can test the full HMAC-SHA256 proximity heartbeat, Faraday drop, grace acknowledgment, spoof/replay rejection, and instant panic lock immediately using the built-in **BLE Token Simulator Mode** inside the app.

When you are ready for physical hardware, flash the included PlatformIO firmware onto an ESP32-C3 SuperMini (~GBP 4, USB-C, zero soldering) following [firmware/esp32_c3_fob/README.md](firmware/esp32_c3_fob/README.md). The full byte-level GATT protocol is documented in [SPEC_BLE_PROTOCOL.md](SPEC_BLE_PROTOCOL.md).

## Repository Layout

- `rust/` - Cryptographic core (`crypto.rs`, `ble_auth.rs`, `vault.rs`, `api/vault_api.rs`, `frb_generated.rs`)
- `lib/` - Flutter application (Riverpod state machine, `VolatileMemoryRegistry`, `flutter_blue_plus` + Simulator, dark UI)
- `firmware/esp32_c3_fob/` - Flashable PlatformIO/Arduino firmware for ESP32-C3 SuperMini
- `android/`, `ios/`, `macos/`, `windows/` - Air-gap hardened platform manifests and entitlements
- `test/` - Air-gap audit, dead-man's switch state machine, end-to-end widget, and live Rust FFI integration tests
- `scripts/` - Automated air-gap verification scripts (`verify_airgap.sh`, `verify_airgap.ps1`)
- `docs/` - Screenshots and [ARCHITECTURE_WALKTHROUGH.md](docs/ARCHITECTURE_WALKTHROUGH.md)

## Building & Testing

Prerequisites: Rust stable (`>= 1.80`), Flutter SDK (`>= 3.24`), and `flutter_rust_bridge_codegen` (`2.13.0` if regenerating FFI bindings).

```bash
# 1. Run Rust unit tests, formatting check, and Clippy
cd rust
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test -- --nocapture
cargo build --release
cd ..

# 2. Run Flutter analyzer, unit/widget/FFI tests, and air-gap verification
flutter pub get
dart analyze --fatal-warnings
flutter test
./scripts/verify_airgap.sh    # Linux / macOS
./scripts/verify_airgap.ps1   # Windows
```

### Regenerating FFI Bindings (After Editing `rust/src/api/`)

```bash
flutter_rust_bridge_codegen generate
```

### Platform Release Builds

```bash
# Android native libraries (requires cargo-ndk + Android NDK)
cd rust && cargo ndk -t arm64-v8a -t armeabi-v7a -o ../android/app/src/main/jniLibs build --release && cd ..
flutter build apk --release

# iOS / macOS (on macOS with Xcode)
cd rust && cargo build --release --target aarch64-apple-ios && cd ..
flutter build ios --release
flutter build macos --release

# Windows
flutter build windows --release
```

### Reproducible Build Verification

1. Pin exact toolchain versions and keep `rust/Cargo.lock` and `pubspec.lock` under version control.
2. Build offline with `cargo vendor` (`--offline`) and pre-populated `PUB_CACHE` (`flutter pub get --offline`), setting `SOURCE_DATE_EPOCH` and `--remap-path-prefix`.
3. Inspect final artifacts before trusting them:
   - Android: `aapt dump permissions build/app/outputs/flutter-apk/app-release.apk` must not list `INTERNET` or `ACCESS_NETWORK_STATE`.
   - macOS/iOS: `codesign -d --entitlements :- build/macos/Build/Products/Release/yatavault.app` must show `com.apple.security.app-sandbox = true` and no `com.apple.security.network.*` grants.

## Threat Model Summary

- **Defended:** Unlocked phone snatch (BLE panic / proximity drop -> RAM zeroization), unattended laptop (hourly PIN + multi-device walk-away lock), OS swap/pagefile & crash-dump key leakage (`PinnedSecret` via `VirtualLock`/`mlock` + `RLIMIT_CORE=0` / WER suppression + snapshot/state-restoration blocking), third-party keyboard/IME word & PIN logging (isolated `SecurePinKeypad` + `Bip39WordKeyboard`), offline forensic disk dump (ciphertext-only UUID blobs + encrypted index), silent exfiltration (stripped OS network permissions), BLE spoofing/replay/sequence-spam DoS (per-slot HMAC-SHA256 verified before counter updates), sudden battery pull (fsync + atomic rename).
- **Out of Scope:** Compromised OS kernel or hypervisor, physical cold-boot / JTAG RAM extraction while unlocked, direct visual shoulder surfing during BIP-39 display (though optional PIN randomization mitigates smudge/visual pattern attacks).

## License

YataVault is licensed under the **GNU General Public License v3.0 (GPL-3.0)**. See [LICENSE](LICENSE).
