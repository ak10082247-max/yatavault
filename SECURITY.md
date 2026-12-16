# Security Policy & Cryptographic Reference

## Air-Gap Guarantee

YataVault is designed to have zero network capability at the OS permission and dependency layers:
- Android `main`, `debug`, and `profile` manifests omit and strip `INTERNET`, `ACCESS_NETWORK_STATE`, `ACCESS_WIFI_STATE`, `CHANGE_NETWORK_STATE`, and `CHANGE_WIFI_STATE` using `tools:node="remove"`, disable Android cloud backups, and enforce `FLAG_SECURE`.
- iOS and macOS Xcode entitlements enable `com.apple.security.app-sandbox = true` and explicitly set `com.apple.security.network.client = false` and `com.apple.security.network.server = false`.
- Windows builds include zero socket or HTTP libraries.
- Automated verification runs in CI via `scripts/verify_airgap.sh` and `test/airgap_compliance_test.dart`.

## Cryptographic Primitives (`rust/src/`)

| Function | Primitive | Parameters |
| :--- | :--- | :--- |
| Seed Generation | BIP-39 English Mnemonic (`bip39`) | 128-bit (12 words) or 256-bit (24 words) via `OsRng` |
| Master Key Derivation | Argon2id v0x13 (`argon2`) | 64 MiB (`m=65536`), `t=3`, `p=4`, 256-bit random salt |
| Session PIN Verification | Argon2id v0x13 + `subtle::ConstantTimeEq` | 32 MiB (`m=32768`), `t=3`, `p=2`, 3-strike RAM purge |
| File & Index Encryption | AES-256-GCM (`aes-gcm`) | Unique 96-bit `OsRng` nonce per save + vault/item AAD |
| Volatile RAM Scrubbing | `zeroize::Zeroizing` + `VolatileMemoryRegistry` | Deterministic `0x00` overwrite in Rust & Dart + `imageCache` eviction |
| BLE Authentication | HMAC-SHA256 (`hmac` + `sha2`) | v2 protocol, 4 independent device slots, 128-bit challenge, post-MAC monotonic `seq` |
| Crash Safety | `atomic_write` (`write_all` + `sync_all` + `rename`) | Durable flush before rename; single-file atomic PIN rotation |

## Reporting a Vulnerability

If you discover a cryptographic flaw, memory residue bug, air-gap regression, or BLE protocol vulnerability, please open a private GitHub Security Advisory on `ak10082247-max/yatavault` rather than posting exploit details in a public issue.
