# YataVault

> **Air-Gapped Cross-Platform Encrypted Vault with BLE Proximity Tether & Cryptographic Panic Lock**  
> Built with **Flutter** (iOS, Android, macOS, Windows) + **Rust** (`flutter_rust_bridge`) · **GNU AGPL-3.0**

YataVault is a zero-telemetry, strictly air-gapped personal vault for high-sensitivity notes, photos, videos, and documents. Every cryptographic primitive, key derivation step, BLE HMAC-SHA256 verification, and volatile RAM zeroization executes inside an audited Rust core (`yatavault_core`), while the Flutter UI provides a dark-mode-first tactical interface, hardware BLE integration (`flutter_blue_plus`), and a built-in cryptographic BLE Token Simulator.

---

## Security Highlights & Threat Model

### 1. Strict Air-Gap & Zero Telemetry
YataVault is architected to be **provably incapable of opening network sockets**:

| Platform | Air-Gap Enforcement |
| :--- | :--- |
| **Android** | `android.permission.INTERNET`, `ACCESS_NETWORK_STATE`, `ACCESS_WIFI_STATE`, `CHANGE_NETWORK_STATE`, and `CHANGE_WIFI_STATE` are absent from all manifests (`main`, `debug`, `profile`) and explicitly stripped from merged dependency manifests via `tools:node="remove"`. `allowBackup="false"`, `usesCleartextTraffic="false"`, and `WindowManager.LayoutParams.FLAG_SECURE` prevent cloud backups and OS app-switcher screenshots. |
| **iOS** | `ios/Runner/Runner.entitlements` enables App Sandbox and sets both `com.apple.security.network.client` and `com.apple.security.network.server` to `false`. `Info.plist` disables `UIFileSharingEnabled` and `LSSupportsOpeningDocumentsInPlace`. |
| **macOS** | Both `macos/Runner/DebugProfile.entitlements` and `macos/Runner/Release.entitlements` enforce `com.apple.security.app-sandbox = true` and explicitly set `com.apple.security.network.client = false` and `com.apple.security.network.server = false`. |
| **Windows** | Zero HTTP, socket, WinSock, or web-client libraries in `pubspec.yaml`, `rust/Cargo.toml`, or `windows/runner/CMakeLists.txt`. |
| **Dependencies** | Zero analytics, telemetry, crash-reporting, or cloud SDKs across Dart and Rust. Verified by `scripts/verify_airgap.sh` / `scripts/verify_airgap.ps1` and Dart unit tests. |

### 2. Cryptographic Architecture (`yatavault_core`)

```text
  12- or 24-word BIP-39 Seed Phrase (OS CSPRNG, never stored on disk)
                          │
                          ▼
              BIP-39 512-bit Seed (Zeroizing<[u8; 64]>)
                          │  + 256-bit random vault salt (vault_header.json)
                          ▼
         Argon2id (v0x13, m=64 MiB, t=3, p=4)
                          │
                          ▼
      256-bit Master Key MK in Volatile RAM (Zeroizing<[u8; 32]>)
          ├── HMAC-SHA256(MK, "YataVault-v1-IndexEncryptionKey")  ──► AES-256-GCM ──► vault_index.enc
          ├── HMAC-SHA256(MK, "YataVault-v1-FileEncryptionKey")   ──► AES-256-GCM ──► blobs/<uuid>.enc
          ├── HMAC-SHA256(MK, "YataVault-v1-ArchiveExportKey")    ──► AES-256-GCM ──► *.aegis USB-C backups
          └── HMAC-SHA256(MK, "YataVault-v1-KeyFingerprint")      ──► SHA-256[:8] ──► Display-only fingerprint
```

- **Deterministic Key Derivation:** Standard 12-word (128-bit) or 24-word (256-bit) BIP-39 English mnemonics (`bip39`) feed Argon2id (`argon2`, `64 MiB`, `t=3`, `p=4`) with a vault-unique 256-bit random salt.
- **Authenticated Encryption (AES-256-GCM):** Every file blob and index save uses a fresh 96-bit OS-CSPRNG nonce (`rand::rngs::OsRng`) and strict Associated Authenticated Data (AAD) binding the vault UUID and blob UUID to defeat ciphertext swapping and tampering.
- **Metadata Privacy:** Filenames, MIME types, sizes, tags, timestamps, PIN Argon2id verifiers, and paired BLE shared secrets live solely inside `vault_index.enc`. On-disk blobs are stored as opaque random UUIDs (`blobs/<uuid>.enc`).
- **Volatile RAM Zeroization:** `MasterKeyGuard`, subkeys, decrypted plaintexts, `VaultIndex`, and `BleAuthSession` use `Zeroizing<T>` / `#[derive(Zeroize, ZeroizeOnDrop)]`. Transitioning to `COLD_LOCKED` overwrites every key byte with `0x00` deterministically.
- **Zero-Disk-Cache Viewing:** Decrypted photos, notes, and documents are decrypted straight into volatile memory (`Image.memory(...)` / in-memory buffer) and zero-filled (`Uint8List.fillRange(0, len, 0)`) when the viewer closes.

### 3. Dual-Trigger Dead-Man's Switch State Machine

```text
                     ┌──────────────────────────────────────┐
                     │             COLD_LOCKED              │
                     │        (No MK in Volatile RAM)       │
                     └──────────────────┬───────────────────┘
                                        │ Full 12/24-word BIP-39 phrase
                                        │ (+ optional BLE check)
                                        ▼
                     ┌──────────────────────────────────────┐
         ┌──────────►│           ACTIVE_UNLOCKED            │◄──────────┐
         │           │      (MK in Rust Zeroizing RAM)      │           │
         │           └────────┬────────────────────┬────────┘           │
         │                    │                    │                    │
 Valid 6-digit PIN            │                    │ BLE Panic Button   │
 OR signed BLE                │ BLE heartbeat drop │ (signed LOCK_NOW)  │
 GRACE_ACK (0xA5)             │ OR hourly PIN      │ OR Manual Panic    │
                              │ timer expiry       │ OR App Background  │
                              ▼                    │ Timeout / 3x Bad   │
                     ┌──────────────────────┐      │ PIN                │
                     │    GRACE_WARNING     │      │                    │
                     │  (15–30s countdown + │──────┴───────────────────►┤
                     │   haptic & audio)    │   Countdown expires (0s)  │
                     └──────────────────────┘                           │
                                                                        ▼
                                                                [RAM PURGED]
                                                                COLD_LOCKED
```

- **Authorized Sleep Mode:** Pauses only the hourly Session PIN check-in prompt during the user-configured sleep window (including midnight-spanning windows such as `23:00–07:00`). **BLE proximity loss and BLE panic button triggers remain fully armed at all times.**

### 4. BLE Hardware Fob & Built-In Simulator Mode
- Uses `flutter_blue_plus` for cross-platform GATT central operations.
- Full byte-level GATT service/characteristic UUIDs, HMAC-SHA256 challenge-response packets, anti-replay sequence counters, and nRF52 / ESP32-C3 firmware C reference code are specified in [`SPEC_BLE_PROTOCOL.md`](SPEC_BLE_PROTOCOL.md).
- **BLE Token Simulator Mode** is built directly into the app and invokes the exact same Rust `ble_auth` HMAC-SHA256 signing & verification code, allowing immediate testing of proximity heartbeats, Faraday isolation drops, instant panic locks, grace acknowledgments, and replay/spoofing rejection before custom hardware is manufactured.

### 5. Threat Model Summary

| Threat | Mitigation |
| :--- | :--- |
| **Device seizure while unlocked** | BLE proximity drop / Faraday isolation enters `GRACE_WARNING` (15–30s) then purges RAM to `COLD_LOCKED`; physical BLE Panic Button (`LOCK_NOW`) purges RAM instantaneously. |
| **Coerced / unattended unlocked session** | Hourly 6-digit Session PIN dead-man's switch (3 failed PINs immediately purge RAM). |
| **Forensic disk extraction / backup dump** | Only ciphertext (`vault_index.enc`, `blobs/<uuid>.enc`) and non-secret KDF salts exist on disk. Seed phrase, MK, and plaintext files never touch persistent storage or OS cloud backups. |
| **Silent exfiltration / telemetry** | Zero network permissions on Android/iOS/macOS, zero HTTP/socket libraries in Dart & Rust. |
| **BLE replay or spoofing attack** | 128-bit host challenge nonces + strictly monotonic `u32` sequence counters + constant-time HMAC-SHA256 (`K_ble`). |
| **Offline backup corruption or loss** | Portable `.aegis` encrypted archives authenticated via outer AES-256-GCM envelope derived from `MK` + random archive salt for air-gapped USB-C drive storage. |
| **Out-of-scope threats** | Compromised OS kernel/hypervisor, hardware JTAG/cold-boot RAM extraction while actively unlocked, shoulder surfing during BIP-39 entry. |

---

## Repository Layout

```text
yatavault/
├── rust/                          # Audited Rust cryptographic engine & FRB FFI boundary
│   ├── Cargo.toml
│   └── src/
│       ├── lib.rs
│       ├── crypto.rs              # BIP-39, Argon2id, AES-256-GCM, Zeroizing<MasterKey>
│       ├── ble_auth.rs            # HMAC-SHA256 BLE challenge-response, anti-replay, panic auth
│       ├── vault.rs               # Encrypted index, UUID blob store, .aegis backup engine
│       ├── api/vault_api.rs       # flutter_rust_bridge FFI surface
│       └── frb_generated.rs       # Auto-generated FRB Rust glue
├── lib/                           # Flutter cross-platform application (MVVM + Riverpod)
│   ├── main.dart
│   ├── core/theme/                # Dark-mode tactical theme
│   ├── domain/models/             # Immutable state machine, policy, BLE & vault item models
│   ├── data/services/             # FRB bridge service, BLE hardware+simulator service, dead-man's switch controller
│   ├── src/rust/                  # Auto-generated FRB Dart bindings
│   └── ui/                        # Onboarding, Cold Lock, Grace Overlay, Vault Browser, Note Editor, Camera, Viewer, Settings
├── android/                       # Air-gapped AndroidManifest (tools:node="remove" on INTERNET) + FLAG_SECURE
├── ios/                           # Air-gapped Info.plist + Runner.entitlements (network client/server = false)
├── macos/                         # Air-gapped App Sandbox entitlements (network client/server = false)
├── windows/                       # Zero network dependencies desktop runner
├── test/                          # Flutter unit, state-machine, air-gap audit, and widget tests
├── scripts/                       # Automated air-gap policy verification scripts
├── flutter_rust_bridge.yaml       # FRB codegen configuration
├── SPEC_BLE_PROTOCOL.md           # Byte-level BLE hardware fob firmware specification
├── LICENSE                        # GNU AGPL-3.0
└── README.md
```

---

## Build & Verification Instructions

### Prerequisites
- **Rust** (stable toolchain, `>= 1.80`) + Cargo
- **Flutter SDK** (`>= 3.24`) + Dart SDK
- **`flutter_rust_bridge_codegen`** (`2.13.0`, matching `rust/Cargo.toml` and `pubspec.yaml`)
- Platform build toolchains as needed: Android NDK + `cargo-ndk` (Android), Xcode (iOS/macOS), Visual Studio C++ / LLVM (Windows)

### 1. Run Rust Unit Tests (Crypto, BIP-39, Zeroization, BLE Auth, Vault & `.aegis`)
```bash
cd rust
cargo test -- --nocapture
```

### 2. Regenerate `flutter_rust_bridge` Bindings (after editing `rust/src/api/`)
```bash
flutter_rust_bridge_codegen generate
```

### 3. Build Native Rust Shared Library
```bash
# Desktop (Windows / macOS / Linux)
cd rust && cargo build --release

# Android (requires cargo-ndk & Android NDK)
cargo ndk -t arm64-v8a -t armeabi-v7a -o ../android/app/src/main/jniLibs build --release

# iOS (on macOS with Xcode)
cargo build --release --target aarch64-apple-ios
```

### 4. Run Flutter Analyzer, Widget Tests & Air-Gap Audit
```bash
flutter pub get
dart analyze --fatal-warnings
flutter test
# Optional shell air-gap check:
./scripts/verify_airgap.sh       # macOS / Linux
./scripts/verify_airgap.ps1      # Windows
```

### 5. Build Platform Release Artifacts (Air-Gapped Offline Builds)
```bash
flutter build apk --release        # Android
flutter build ios --release        # iOS (macOS host)
flutter build macos --release      # macOS (macOS host)
flutter build windows --release    # Windows (Windows host)
```

---

## Reproducible Build Notes

To verify that released binaries match audited source code:
1. Pin exact toolchains (`rustc --version`, `flutter --version`, commit hash) and commit `rust/Cargo.lock` + `pubspec.lock`.
2. Build in an offline/air-gapped container using vendored dependencies (`cargo vendor` + `--offline` and pre-populated `PUB_CACHE` with `flutter pub get --offline`).
3. Set `SOURCE_DATE_EPOCH` and pass `--remap-path-prefix` in `RUSTFLAGS` to eliminate host filesystem paths from `libyatavault_core`.
4. Verify stripped network permissions on compiled artifacts:
   - **Android APK:** `aapt dump permissions build/app/outputs/flutter-apk/app-release.apk` MUST NOT list `android.permission.INTERNET` or `ACCESS_NETWORK_STATE`.
   - **macOS/iOS Binary:** `codesign -d --entitlements :- build/macos/Build/Products/Release/yatavault.app` MUST confirm `com.apple.security.app-sandbox = true` and zero `com.apple.security.network.*` true grants.

---

## License

YataVault is licensed under the **GNU Affero General Public License v3.0 (AGPL-3.0)**. See [`LICENSE`](LICENSE) for the full text.
