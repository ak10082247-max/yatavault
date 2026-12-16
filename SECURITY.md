# Security Policy & Audit Guide

## Air-Gap Guarantee
YataVault is intentionally engineered to operate with **zero network access**:
- Android release, debug, and profile manifests explicitly omit and strip `android.permission.INTERNET` and `android.permission.ACCESS_NETWORK_STATE` using `tools:node="remove"`.
- iOS and macOS Xcode entitlements enforce `com.apple.security.app-sandbox = true` and explicitly deny `com.apple.security.network.client` and `com.apple.security.network.server`.
- Windows builds include zero HTTP/socket libraries or WinSock/WinHTTP links.

## Cryptographic Primitives (`rust/src/`)
| Function | Primitive | Parameters |
| :--- | :--- | :--- |
| Seed Generation | BIP-39 English Mnemonic (`bip39`) | 128-bit (12 words) or 256-bit (24 words) via `OsRng` |
| Master Key Derivation | Argon2id v0x13 (`argon2`) | 64 MiB (`m=65536`), `t=3`, `p=4`, 256-bit random salt |
| Session PIN Verification | Argon2id v0x13 + `subtle::ConstantTimeEq` | 32 MiB (`m=32768`), `t=3`, `p=2`, 3-strike RAM purge |
| File & Index Encryption | AES-256-GCM (`aes-gcm`) | Unique 96-bit `OsRng` nonce per save + vault/item AAD |
| Volatile RAM Scrubbing | `zeroize::Zeroizing` / `ZeroizeOnDrop` | Deterministic `0x00` overwrite on `COLD_LOCKED` / drop |
| BLE Authentication | HMAC-SHA256 (`hmac` + `sha2`) | 256-bit `K_ble`, 128-bit challenge nonce, monotonic `u32` seq |

## Reporting a Vulnerability
If you discover a cryptographic flaw, memory leak of secret material, air-gap bypass, or BLE protocol vulnerability, please open a private security advisory on GitHub (`ak10082247-max/yatavault`) rather than filing a public issue with exploit details.
