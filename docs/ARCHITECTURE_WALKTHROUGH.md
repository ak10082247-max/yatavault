# YataVault Architecture Walkthrough and Study Guide

This guide walks through YataVault's security engine line by line and function by function. It is written for an engineer with a digital forensics background who wants a clear mental model of how keys move through RAM, why every cryptographic primitive is parameterized the way it is, how the BLE protocol prevents spoofing and DoS desynchronization, and what issues were uncovered and fixed during the production security audit.

## System Mental Model: Where Data Lives

If you take a forensic image of a phone or laptop running YataVault while locked (`COLD_LOCKED`), here is every artifact on non-volatile storage:

- `<vault_dir>/vault_header.json`: Public parameters only. Contains `format_version`, random `vault_id` (UUID v4), 32-byte random `kdf_salt_hex`, initial `pin_salt_hex`, and Argon2id cost parameters. Zero secrets.
- `<vault_dir>/vault_index.enc`: AES-256-GCM ciphertext (`YVB1` format) encrypting the JSON manifest (`VaultIndex`): original filenames, MIME types, tags, file sizes, SHA-256 hashes, the active Session PIN salt + Argon2id verifier, paired BLE keyfob secret + device slot, and Dead-Man's Switch policy.
- `<vault_dir>/blobs/<uuid>.enc`: One AES-256-GCM ciphertext per stored item, named only by a random UUID v4 so directory listings leak no filenames or types.

Nothing secret is written to `SharedPreferences`, `UserDefaults`, SQLite, Android Backup, OS state-restoration archives, or temporary files. The 256-bit Master Key (`MK`), its derived `VaultSubkeys`, and the active `BlePairingSecret` live exclusively inside a Rust `RwLock<Option<ActiveSession>>` in dedicated, page-aligned `PinnedSecret<32>` allocations locked in physical RAM via `VirtualLock` (Windows) or `mlock` + `madvise(MADV_DONTDUMP)` (Unix/macOS/Android). The instant the vault enters `COLD_LOCKED`, Rust drops `ActiveSession`, deterministically overwriting every key and metadata byte with `0x00` using volatile writes *before* releasing the OS memory lock, while Dart's `VolatileMemoryRegistry` zero-fills every active `Uint8List` plaintext buffer and evicts Flutter's decoded `imageCache`.

## Part 1: Cryptographic & Forensics Rationale (The "Why")

### Why Argon2id Uses 64 MiB RAM (`m=65536 KiB, t=3, p=4`)

A 12-word BIP-39 phrase has 128 bits of entropy and a 24-word phrase has 256 bits, which is already computationally infeasible to brute-force when randomly generated. However, users occasionally import older or weaker phrases, or an attacker with a forensic disk dump of `vault_header.json` and `vault_index.enc` may run offline dictionary/partial-phrase attacks (for instance, if they photographed 18 of 24 words).

- **Why Argon2id instead of PBKDF2-HMAC-SHA256:** PBKDF2 uses almost zero RAM. Modern GPUs (thousands of parallel ALU cores) and Bitcoin-style ASICs can evaluate hundreds of millions of SHA-256 hashes per second because every thread fits in tiny on-chip registers.
- **Why 64 MiB memory-hard cost:** Argon2id fills a 64 MiB matrix in RAM and makes 3 data-dependent and data-independent passes across 4 parallel lanes. An attacker trying to run 10,000 guesses concurrently on a GPU would need 640 GiB of VRAM and massive memory bandwidth, collapsing cracking throughput by orders of magnitude while still taking well under a second on a user's phone or laptop during cold unlock.
- **Why `Argon2id` specifically (hybrid mode):** Argon2i resists side-channel cache-timing attacks during the first pass (memory access pattern does not depend on the secret), while Argon2d maximizes resistance against time-memory trade-off (TMTO) attacks in subsequent passes.
- **Why the 6-digit Session PIN uses a separate Argon2id cost (`32 MiB, t=3, p=2`):** The Session PIN has only 1,000,000 combinations (`000000`..`999999`). It is NEVER used to derive an encryption key. Its Argon2id verifier lives *inside* `vault_index.enc` (unreachable offline without `MK`), and online guesses are hard-capped at 3 consecutive failures before Rust deterministically purges `MK` from RAM.

### Why AES-256-GCM 96-Bit Nonces Must Never Repeat

AES-256-GCM combines AES-256 in Counter Mode (CTR) for confidentiality with GHASH (a polynomial MAC over `GF(2^128)`) for integrity. Both halves fail catastrophically if the same `(key, nonce)` pair encrypts two different messages `P1` and `P2`:

1. **Confidentiality collapse (two-time pad):** CTR mode computes `C1 = P1 XOR Keystream` and `C2 = P2 XOR Keystream`. XORing the two ciphertexts cancels the keystream (`C1 XOR C2 = P1 XOR P2`), letting an attacker recover plaintext directly via crib-dragging.
2. **Authenticity collapse (Forbidden Attack / GHASH key recovery):** Because GHASH evaluates a polynomial whose secret key is `H = AES_K(0^128)`, two messages sharing a nonce produce two equations with the same blinding mask `AES_K(Nonce || 1)`. Subtracting the tags cancels the mask and yields a polynomial equation in `H` over `GF(2^128)`, which can be factored to recover `H` and forge arbitrary valid ciphertexts under that key.

YataVault prevents nonce reuse through three layers:

1. Every call to `encrypt_aes256_gcm()` draws a fresh 96-bit (12-byte) nonce directly from the OS CSPRNG (`OsRng`), which gives a collision bound around `2^32` encryptions under a single key before reaching the `2^-32` birthday threshold.
2. Domain-separated subkeys isolate `index_key`, `file_key`, and `archive_key`, so index updates, file blobs, and `.aegis` backups never share a key space.
3. Each `.aegis` archive additionally mixes a fresh 256-bit `archive_salt` via HMAC-SHA256 to produce a unique per-export `archive_enc_key`.

### Why Associated Authenticated Data (AAD) Stops Ciphertext Swapping

Because encrypted blobs sit on disk as opaque UUID files (`blobs/<uuid>.enc`), an attacker with temporary filesystem access (for example, an evil-maid attack on a USB backup or unlocked OS account) could rename `blobs/<uuid-A>.enc` to `blobs/<uuid-B>.enc`, or copy `vault_index.enc` from a different vault or older version.

If AES-GCM only authenticated the ciphertext bytes, decrypting `<uuid-B>.enc` would silently succeed and return item A's content under item B's filename, MIME type, and context (a confused-deputy attack).

YataVault binds explicit context strings into the GCM AAD parameter:

- Vault index AAD: `YataVault-v1-Index:<vault_id>`
- Item blob AAD: `YataVault-v1-Blob:<vault_id>:<item_id>`
- `.aegis` archive AAD: `YATAAGIS || version_le || header_json || archive_salt`

AAD is not encrypted, but it is folded directly into the 128-bit GHASH authentication tag. If an attacker swaps two UUID files, replays a blob from another vault, or alters a single byte of `vault_header.json` inside an `.aegis` archive, GCM authentication fails immediately and `decrypt_aes256_gcm()` returns `CryptoError::DecryptionFailed` without exposing plaintext.

### Why NAND Flash Wear-Leveling Demands In-Memory Encryption Before Disk Writes

From a digital forensics perspective, writing a plaintext file to SSD/eMMC/UFS flash storage and then "securely deleting" or overwriting it afterward does not reliably destroy the plaintext:

- **Flash Translation Layer (FTL) & Wear-Leveling:** NAND flash cannot overwrite a single page in place; it must erase entire erase blocks (often 256 KiB to several MiB). When an OS issues an overwrite of a file at logical block address (LBA) `X`, the flash controller writes the new zeroes to a *fresh* physical page `P_new`, remaps `LBA X -> P_new`, and leaves the old physical page `P_old` containing the original plaintext sitting in unallocated over-provisioned flash until garbage collection eventually erases it. Chip-off or NAND extraction forensics can recover `P_old` weeks later.
- **Filesystem Journaling & Snapshots:** APFS, ext4, and NTFS record metadata and sometimes small inline file data in journals or copy-on-write snapshots.
- **OS Thumbnailers & Media Caches:** Writing a decrypted photo to `/tmp` or cache triggers OS preview daemons that persist thumbnails outside the app sandbox.

YataVault avoids creating plaintext flash artifacts in the first place:

1. **In-app camera capture & notes** keep raw plaintext bytes in volatile RAM and pass them straight to Rust's `encrypt_aes256_gcm()`. Only ciphertext touches disk.
2. **In-memory viewing** decrypts blobs into `Zeroizing<Vec<u8>>` in Rust, transfers the bytes into a Dart `Uint8List` tracked by `VolatileMemoryRegistry`, renders directly from memory (`Image.memory` / `Text`), and zeroes the buffer plus evicts `PaintingBinding.instance.imageCache` the instant the viewer closes, the app backgrounds, or the vault locks.
3. **File import caveat:** When importing an existing file from external OS storage, that source file already touched flash before YataVault saw it. YataVault therefore displays an explicit operational-security dialog reminding the user to delete the original and empty the OS Trash/Recycle Bin.
4. **Why `delete_item` still zeroes the ciphertext file:** Overwriting the `.enc` file before unlinking is defense-in-depth against metadata size leakage, while true confidentiality rests on never storing plaintext on flash and zeroizing `MK`.

### Why `atomic_write` Prevents Zero-Byte Manifest Corruption on Sudden Power Loss

If a vault writes directly over `vault_index.enc` via `fs::write()` and the phone battery dies at 0% mid-write (or the OS crashes before flushing dirty page-cache buffers), `vault_index.enc` can end up truncated or filled with zeroes after reboot. Because `vault_index.enc` holds every filename, tag, PIN verifier, and BLE pairing secret, losing it orphans all UUID blobs.

YataVault's `atomic_write()` prevents partial writes through POSIX/Windows rename semantics:

1. Write the complete ciphertext to `<filename>.yatatmp` in the same directory (same mount point/filesystem).
2. Call `file.sync_all()` (`fsync` on POSIX, `FlushFileBuffers` on Windows) so the bytes are flushed out of the OS page cache onto non-volatile storage *before* the rename.
3. Call `fs::rename(&tmp, path)`, which atomically swings the directory entry from the old inode to the fully flushed new inode.
4. On Unix, open the parent directory and call `sync_all()` so the directory entry rename itself is durable.
5. On `unlock_vault()`, `cleanup_orphan_temp_files()` removes any leftover `.yatatmp` files abandoned by a prior power cut.

### Why Non-Pageable Memory Pinning, Crash-Dump Suppression, and Input Isolation Close OS Side Channels

Even when an application never writes plaintext files to disk, desktop and mobile operating systems introduce three forensic side channels that can silently copy secrets out of RAM onto non-volatile storage:

1. **OS Swap / Pagefile / Hibernation (`PinnedSecret<N>` in `rust/src/crypto.rs`):**
   - Under memory pressure, the OS virtual-memory manager can evict anonymous heap pages from physical RAM to `pagefile.sys` (Windows) or `swapfile` / zram backing stores (Linux/macOS). Once a page holding `MK` hits disk, zeroizing RAM later does not erase the stale swap sector.
   - `PinnedSecret<const N: usize>` allocates each secret on its own **dedicated, OS page-aligned memory page** (`os_page_size()` via `sysconf(_SC_PAGESIZE)` on Unix or 4 KiB on Windows) using `alloc_zeroed(layout)`. Why a dedicated page? Because `mlock`/`munlock` and `VirtualLock`/`VirtualUnlock` are **not** reference-counted at sub-page granularity: if two 32-byte keys shared a single 4 KiB heap page, dropping one key and calling `munlock`/`VirtualUnlock` would silently unlock the entire page containing the surviving Master Key.
   - On allocation, `pin_memory()` calls `VirtualLock` on Windows or `mlock` (plus `madvise(MADV_DONTDUMP)` on Linux/Android) on Unix. Both `derive_master_key()` and `MasterKeyGuard::derive_subkey()` write derived key bytes directly into `PinnedSecret<32>` pages (`MasterKeyGuard` and `VaultSubkeys`), and `BlePairingSecret` uses `PinnedSecret<32>` as well.
   - On `Drop`, `PinnedSecret` calls `self.as_mut_bytes().zeroize()` *first* while the page is still pinned in physical RAM, and only calls `VirtualUnlock` / `munlock` and `dealloc` after every byte is overwritten with `0x00`.
   - On restricted mobile sandboxes where `RLIMIT_MEMLOCK` quotas reject `mlock`, `PinnedSecret` degrades gracefully (`pinned = false`) instead of crashing, and `VaultStatusDto.memory_pinned` surfaces a non-fatal amber `SWAP UNPINNED (OS QUOTA)` warning pill directly in `SecurityStatusBar`.

2. **Core Dumps, Crash Minidumps, and Window State Restoration (`rust/src/lib.rs` & Platform Runners):**
   - An unhandled panic or native fault can instruct the OS to dump process memory to `/var/crash`, `core.<pid>`, or Windows Error Reporting (`WER`) minidumps containing live RAM keys.
   - On startup, `init_yatavault()` (invoked idempotently by `init_app()` and `VaultManager::new()`) sets `setrlimit(RLIMIT_CORE, {0, 0})` on Unix/macOS/iOS/Android plus `prctl(PR_SET_DUMPABLE, 0, ...)` on Linux/Android (blocking both core dumps and non-root `ptrace` inspection). On Windows, it invokes `SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX)`, disables heap/snapshot capture via `WerSetFlags(WER_FAULT_REPORTING_FLAG_NOHEAP | WER_FAULT_REPORTING_FLAG_NO_HEAP_ON_QUEUE | WER_FAULT_REPORTING_NO_UI | WER_FAULT_REPORTING_DISABLE_SNAPSHOT_CRASH | WER_FAULT_REPORTING_DISABLE_SNAPSHOT_HANG)`, and dynamically resolves `WerAddExcludedApplication` from `wer.dll` to exclude the YataVault binary without requiring extra static link libraries on MinGW-GNU or MSVC.
   - At the OS UI layer, `MainActivity.kt` (Android) enforces `FLAG_SECURE`, passes `null` to `super.onCreate(null)`, and clears `outState` in `onSaveInstanceState`. `ios/Runner/AppDelegate.swift` and `SceneDelegate.swift` return `false`/`nil` for secure state restoration and cover the window with a solid privacy shield on resign-active before iOS captures an App Switcher screenshot. `macos/Runner/AppDelegate.swift` sets `applicationSupportsSecureRestorableState` to `false`, and `MainFlutterWindow.swift` sets `isRestorable = false` and `sharingType = .none` to block `~/Library/Saved Application State` archives and window content capture.

3. **Third-Party Mobile Keyboards & Predictive Text Caches (`SecurePinKeypad` & `Bip39WordKeyboard`):**
   - Even with `autocorrect: false` and `enableSuggestions: false`, mobile OS keyboards (Gboard, SwiftKey, OEM IMEs) treat those flags as advisory hints and may still buffer, learn, or telemetry-sync words typed into standard `TextField` / `EditableText` widgets.
   - `lib/ui/widgets/secure_pin_keypad.dart` (`SecurePinKeypad`) provides a pure in-app touch keypad with optional `Random.secure()` key-order randomization (`pin_shuffle_toggle`) for all 6-digit PIN prompts (`OnboardingScreen`, `GraceWarningOverlay`, Change PIN, and Break-Glass Export).
   - `lib/ui/widgets/bip39_word_keyboard.dart` (`Bip39WordKeyboard`) provides a pure in-app A-Z QWERTY selector with live local prefix autocomplete backed by Rust's canonical 2,048-word English BIP-39 wordlist (`bip39_suggest_words` over sync FFI). Because every English BIP-39 word has a unique 4-letter prefix, users can enter 12- or 24-word recovery phrases and onboarding quiz words with 3-4 taps per word while keeping `find.byType(EditableText)` completely empty on PIN and seed screens.

## Part 2: Function-by-Function Code Walkthrough

### 1. `rust/src/lib.rs` & `rust/src/crypto.rs` (Process Hardening, Memory Pinning, KDF, AEAD)

- **`init_yatavault()` (`rust/src/lib.rs`):** Idempotent `OnceLock`-backed startup guard disabling OS core dumps (`RLIMIT_CORE = 0`, `PR_SET_DUMPABLE = 0`) on Unix/Android/Apple and suppressing WER heap dumps and error dialogs (`SetErrorMode`, `WerSetFlags`, dynamic `WerAddExcludedApplication`) on Windows.
- **`PinnedSecret<const N: usize>` (`new_zeroed`, `new`, `from_zeroizing`, `as_bytes`, `as_mut_bytes`, `is_pinned`, `purge`, `Drop`):** Dedicated page-aligned non-pageable secret container calling `VirtualLock` / `mlock` (+ `MADV_DONTDUMP`) on allocation and `zeroize()` strictly *before* `VirtualUnlock` / `munlock` and `dealloc` on drop.
- **`VaultSubkeys` (`derive_from`, `is_all_pinned`, `purge`):** Bundles `index_key`, `file_key`, and `archive_key`, each in its own disjoint `PinnedSecret<32>` page.
- **`KdfParams` (`production_master`, `production_pin`, `fast_test`, `validate`):** Holds Argon2id `m_cost_kib`, `t_cost`, and `p_cost`. Stored in `vault_header.json` so future upgrades can raise KDF costs without breaking existing vaults. `validate()` rejects degenerate parameters (`m < 1024 KiB`, `t == 0`, or `p == 0`).
- **`MasterKeyGuard` (`new`, `from_pinned`, `as_bytes`, `is_pinned`, `derive_subkey`, `fingerprint_hex`, `purge`):** Wraps `PinnedSecret<32>` so the Master Key stays locked in physical RAM and is zeroized before unlocking on drop or `purge()`.
  - `derive_subkey(context)` computes `HMAC-SHA256(MK, context)` directly into a `PinnedSecret<32>` so `index_key`, `file_key`, and `archive_key` are cryptographically independent and individually pinned.
  - `fingerprint_hex()` computes `SHA-256(HMAC-SHA256(MK, "YataVault-v1-KeyFingerprint"))[0..8]` as uppercase hex using a zeroized transient buffer so frequent UI status polls never churn `mlock`/`VirtualLock` quotas.
  - `purge()` calls `self.key.purge()` immediately for explicit RAM wiping before drop.
- **`bip39_english_wordlist()` & `bip39_suggest_words(prefix, limit)`:** Exposes the compiled 2,048-word English BIP-39 dictionary over sync FFI to power `Bip39WordKeyboard` prefix autocomplete offline.
- **`random_bytes<const N: usize>()`:** Reads `N` cryptographically secure bytes from `OsRng` (getrandom/SecRandomCopyBytes/BCryptGenRandom).
- **`generate_mnemonic(word_count)`:** Validates `12` (16 bytes / 128 bits entropy) or `24` (32 bytes / 256 bits entropy), fills a `Zeroizing<[u8; 32]>` buffer from `OsRng`, encodes an English BIP-39 phrase with embedded checksum bits, and returns `Zeroizing<String>`.
- **`normalize_mnemonic(phrase)` & `validate_mnemonic(phrase)`:** Collapses whitespace and lowercases ASCII directly into a single `Zeroizing<String>` (zero unzeroized heap intermediates), parses and verifies the BIP-39 English checksum, checks word count is 12 or 24, and returns the canonical `Zeroizing<String>`.
- **`derive_master_key(phrase, vault_salt, kdf_params)`:** Validates KDF params, normalizes the phrase, expands it into a 64-byte `Zeroizing` BIP-39 seed (`mnemonic.to_seed("")`), runs Argon2id v0x13 with the 32-byte `vault_salt` directly into a `Zeroizing<[u8; 32]>`, and returns `MasterKeyGuard`.
- **`validate_pin_format(pin)` / `derive_pin_verifier(pin, pin_salt, params)` / `verify_pin_constant_time(...)`:** Enforces exactly 6 ASCII digits, runs Argon2id (`32 MiB, t=3, p=2`) to produce a 32-byte verifier, and compares candidate vs expected verifiers using `subtle::ConstantTimeEq` so verification timing does not leak matching prefix bytes.
- **`encrypt_aes256_gcm(key, plaintext, aad)`:** Generates a fresh 96-bit nonce via `random_bytes::<12>()`, encrypts with AES-256-GCM binding `aad`, and emits `[b"YVB1"(4) | nonce(12) | ciphertext + 16-byte GCM tag]`.
- **`decrypt_aes256_gcm(key, blob, aad)`:** Verifies minimum length (`4 + 12 + 16 = 32` bytes) and `YVB1` magic, extracts the 12-byte nonce, verifies the 128-bit GCM tag over ciphertext + `aad`, and wraps the returned plaintext `Vec<u8>` in `Zeroizing<Vec<u8>>`.
- **`sha256_hex(data)`:** Computes a plaintext SHA-256 hex digest stored inside the encrypted `VaultIndex` for forensic integrity verification.

### 2. `rust/src/ble_auth.rs` (Protocol v2 Multi-Device Challenge-Response)

Protocol v2 (`PROTOCOL_VERSION = 0x02`) supports up to 4 independent device slots (`0..=3`) on a single physical keyfob. Every device holds its own random 256-bit `BlePairingSecret`, so compromising one device's secret cannot spoof or silence another device, while a single physical panic button press locks all paired devices simultaneously.

- **`BlePairingSecret` (`generate`, `from_bytes`, `from_hex`, `as_bytes`, `to_hex_zeroizing`, `clone_secret`):** Wraps a 32-byte `Zeroizing<[u8; 32]>` shared key. `from_hex` wraps the temporary decoded `Vec<u8>` in `Zeroizing` so no hex-decoded key copy lingers on the heap.
- **`BleAuthSession` (`new`, `device_slot`, `last_rx_seq`, `issue_challenge`, `current_challenge`, `verify_heartbeat`, `verify_signed_event`):** Held inside `ActiveSession` in volatile RAM (`#[derive(Zeroize, ZeroizeOnDrop)]`).
  - `new(secret, device_slot)`: Rejects `device_slot >= 4`, initializes `next_tx_seq = 1` and `last_rx_seq = 0`.
  - `issue_challenge(cmd)`: Checks `next_tx_seq == u32::MAX` (returns `SequenceExhausted` rather than wrapping around), generates a fresh 16-byte `OsRng` challenge nonce, saves it as `active_challenge`, and builds the 23-byte `CHALLENGE_WRITE` frame: `[0x02 | cmd | slot | seq_le(4) | nonce(16)]`.
  - `verify_heartbeat(packet)`: Enforces active challenge, exact length `49`, version `0x02`, matching `device_slot`, `seq > last_rx_seq`, and `seq == active_challenge_seq`. Recomputes `HMAC-SHA256` with domain `YATA-BLE-HB-V2` over all 47 preimage bytes and compares tags in constant time (`ct_eq`). **Crucial anti-DoS rule:** `self.last_rx_seq = seq` executes ONLY after `ct_eq` succeeds.
  - `verify_signed_event(packet, expected_opcode)`: Validates 55-byte `LOCK_NOW` (`0xFF`) or `GRACE_ACK` (`0xA5`) packets. Verifies version, opcode, `device_slot`, `seq > last_rx_seq`, constant-time `echoed_challenge == active_challenge`, and domain-separated HMAC-SHA256 (`YATA-BLE-PANIC-V2` or `YATA-BLE-ACK-V2`). Only after MAC verification passes does it advance `last_rx_seq` (and `next_tx_seq` if needed so subsequent challenges stay strictly higher).
- **`fob_sign_heartbeat(...)` & `fob_sign_event(...)`:** Exact peripheral-side signing helpers used by the built-in BLE Token Simulator Mode and Rust parity tests. Their byte layout and domain strings match `firmware/esp32_c3_fob/src/main.cpp` byte-for-byte.
- **`compute_heartbeat_mac(...)` & `compute_event_mac(...)`:** Domain-separated HMAC-SHA256 builders preventing heartbeat tags from ever substituting for panic or grace-ack tags (or vice versa).

### 3. `rust/src/vault.rs` (Storage Engine, Session Lock, and `.aegis` Archives)

- **`VaultIndex` & `Drop` impl:** Holds the decrypted manifest in RAM while unlocked. Its manual `Drop` implementation explicitly zeroizes `pin_salt_hex`, `pin_verifier_hex`, `ble_pairing`, and every entry's `id`, `original_filename`, `mime_type`, `sha256_hex`, and `tags` when the session locks.
- **`ActiveSession` (`index_aad`, `blob_aad`, `blob_path`, `active_pin_salt_hex`, `persist_index`):** Encapsulates all live RAM state: `header`, `master_key`, derived subkeys (`index_key`, `file_key`, `archive_key`), `index`, optional `ble_session`, and `failed_pin_attempts`. `persist_index()` serializes `VaultIndex` into a `Zeroizing<Vec<u8>>`, encrypts it with `index_key` + `index_aad()`, and writes it via `atomic_write()`.
- **`VaultManager` (`RwLock<Option<ActiveSession>>`):** Thread-safe singleton exposed across FFI.
  - `create_vault(...)`: Creates `blobs/`, draws random 32-byte `kdf_salt` and `pin_salt`, derives `MK`, subkeys, and PIN verifier, atomically writes `vault_header.json` and `vault_index.enc`, and stores `ActiveSession` in RAM.
  - `unlock_vault(vault_dir, mnemonic)`: Cleans orphan `.yatatmp` files, reads `vault_header.json`, re-derives `MK` and subkeys from the user's BIP-39 phrase, decrypts and authenticates `vault_index.enc`, reconstructs `BleAuthSession` if paired, and activates the RAM session.
  - `lock_vault()`: Takes `Option<ActiveSession>` out of the `RwLock`, explicitly calls `purge()` / `zeroize()` on all 4 keys, and drops the session (triggering `VaultIndex::drop` and `BleAuthSession::drop`).
  - `verify_session_pin(pin)`: Decodes active PIN salt and verifier into `Zeroizing` buffers, runs `verify_pin_constant_time()`, resets `failed_pin_attempts` on match, or increments on mismatch. On the 3rd consecutive failure (`MAX_PIN_FAILURES_BEFORE_PURGE`), immediately takes and purges `ActiveSession` inside Rust before returning `Ok(false)`.
  - `update_session_pin(new_pin)`: Generates a fresh 32-byte salt and Argon2id verifier, updates `index.pin_salt_hex` and `index.pin_verifier_hex` together, and commits them in a single atomic `persist_index()` call (rolling back RAM fields if disk I/O fails).
  - `put_item(...)`: Generates a UUID v4 (or reuses `existing_id` on note edits), encrypts `plaintext_bytes` with `file_key` and `blob_aad(item_id)`, atomically writes `blobs/<uuid>.enc`, updates `VaultIndex`, and atomically commits `vault_index.enc`.
  - `read_item_in_memory(item_id)`: Confirms the item exists in the active index, reads `blobs/<uuid>.enc`, decrypts and verifies GCM tag + `blob_aad` straight into `Zeroizing<Vec<u8>>`, and returns it without creating any temporary files.
  - `delete_item(item_id)`: Removes the entry from `VaultIndex` and commits `persist_index()` FIRST (crash-safe ordering so power loss never leaves a dangling index entry pointing to a deleted blob), then overwrites the `.enc` file with zeroes and unlinks it.
  - `pair_ble_token(...)` / `unpair_ble_token()`: Validates `device_slot < 4`, generates (or parses) a 256-bit `BlePairingSecret`, stores `BlePairingRecord` inside encrypted `vault_index.enc`, instantiates `BleAuthSession`, and returns the hex secret once in `Zeroizing<String>` for out-of-band fob provisioning.
  - `ble_issue_challenge` / `ble_verify_heartbeat` / `ble_verify_and_execute_panic` / `ble_verify_grace_ack`: Delegates to `BleAuthSession`. Critically, `ble_verify_and_execute_panic()` synchronously purges `ActiveSession` inside the same `RwLock` write guard the instant the `LOCK_NOW` HMAC verifies, so RAM is wiped even before Flutter's UI loop processes the next frame.
  - `export_aegis_archive(output_path)` & `import_aegis_archive(archive_path, target_vault_dir, mnemonic)`: Bundles `VaultIndex` and all encrypted blobs inside a second AEAD envelope (`YATAAGIS`, version 1) encrypted under `HMAC-SHA256(archive_key, "YataVault-v1-AegisEnvelope" || archive_salt)` with the public header and salt bound into AAD. Import verifies the entire archive's AEAD tag *before* writing a single byte to `target_vault_dir`.

### 4. `lib/data/services/dead_mans_switch_controller.dart` & `volatile_memory_registry.dart`

- **`VolatileMemoryRegistry` (`lib/core/security/volatile_memory_registry.dart`):** Singleton registry tracking every live Dart `Uint8List` returned by `decryptItemInMemory()`.
  - `register(buffer)`: Tracks a buffer so no screen can leak it on unexpected lock.
  - `releaseAndZero(buffer)`: Zero-fills the buffer (`fillRange(0, length, 0)`) and removes it on viewer disposal.
  - `purgeAll()`: Zero-fills every tracked buffer across the entire app AND calls `PaintingBinding.instance.imageCache.clear()` + `clearLiveImages()` so decoded photos cannot linger in Flutter's global raster/image cache.
- **`VaultController` (`Notifier<VaultAppState>`):** Drives the 3-state security state machine (`COLD_LOCKED`, `ACTIVE_UNLOCKED`, `GRACE_WARNING`):
  - `build()`: Checks `bridge.vaultExists(vaultDir)` to choose `coldLocked` vs `uninitialized` and wires callbacks from `BleProximityService`.
  - `createVault(...)` / `coldUnlock(...)`: Calls Rust FFI over `flutter_rust_bridge`, loads policy + decrypted item metadata, starts the 1-second `_mainTickTimer`, and arms BLE hardware or simulator polling.
  - `triggerImmediateColdLock(reason)`: Immediately runs `VolatileMemoryRegistry.instance.purgeAll()`, cancels timers, stops BLE, calls `_bridge.lockVault()` (zeroing Rust RAM), and replaces `state` with a clean `VaultLockState.coldLocked` state containing zero items or key fingerprints.
  - `enterGraceWarning(reason)`: Immediately scrubs Dart buffers (`VolatileMemoryRegistry.instance.purgeAll()`), clamps countdown to `15..30` seconds, fires haptic + audio alert (`graceAlertProvider`), and raises the modal `GraceWarningOverlay`.
  - `submitGraceSessionPin(pin)`: Sends the 6-digit PIN to Rust Argon2id verification. On success, `_recoverFromGrace()` resets the hourly timer and returns to `ACTIVE_UNLOCKED`. If Rust purged RAM on the 3rd wrong attempt (`!runtime.isUnlocked`), immediately transitions UI state to `COLD_LOCKED`.
  - `onAppLifecycleChanged(lifecycleState)`: On `inactive`, `paused`, `hidden`, or `detached`, immediately calls `VolatileMemoryRegistry.instance.purgeAll()`. On `detached` (or `backgroundLockSeconds <= 0`), immediately purges Rust RAM; otherwise starts `_backgroundLockTimer` for `backgroundLockSeconds` (default 10s), cancelled only if `resumed` arrives before expiry.
  - `tickOneSecond()`: Runs every second (and is directly invocable in deterministic unit tests using an injected `clockProvider`).
    - When `ACTIVE_UNLOCKED`: Checks `policy.isInSleepWindow(_now)`. If inside Authorized Sleep Mode, pauses the hourly PIN countdown while leaving the BLE heartbeat watchdog and panic listener fully armed. Otherwise decrements `nextCheckInRemainingSeconds` and enters `GRACE_WARNING` at `0`.
    - When `GRACE_WARNING`: Decrements `graceRemainingSeconds`, re-fires alert feedback each second, and triggers `triggerImmediateColdLock()` at `0`.
  - `decryptItemInMemory(itemId)`: Calls Rust `readVaultItemInMemory` and registers the returned `Uint8List` with `VolatileMemoryRegistry` before handing it to `SecureViewerScreen`.
  - `_onVerifiedBleHeartbeat` / `_onVerifiedBlePanic` / `_onVerifiedBleGraceAck` / `_onBleProximityDropped`: Connects authenticated BLE callbacks to state transitions (`LOCK_NOW` immediately reflects Rust's already-completed RAM purge; `GRACE_ACK` cancels `GRACE_WARNING`; proximity loss starts `GRACE_WARNING`).

### 5. `firmware/esp32_c3_fob/src/main.cpp` (Hardware Keyfob Parity)

- Stores up to 4 independent 256-bit keys (`slot0`..`slot3`) in ESP32 NVS flash, provisioned out-of-band via USB-C Serial (`SET <slot> <64-hex>`) without ever echoing keys back.
- Uses a FreeRTOS mutex (`g_slotsMutex`) to protect slot state shared between the NimBLE host callback task and Arduino `loop()`.
- Keeps advertising while connected host count `< 4` so your phone and laptop stay paired concurrently.
- Sends single-peer GATT notifications (`ble_gattc_notify_custom`) bound to each slot's `connHandle` so Device A never sees Device B's traffic, and prevents another BLE peer from hijacking an already-connected slot.
- Zeroizes temporary key copies, preimages, HMAC buffers, and serial input lines using `mbedtls_platform_zeroize`.

## Part 3: Production Self-Audit Findings and Fixes

During the line-by-line security audit of `/rust/src/` and `/lib/`, seven concrete defects and hardening gaps were identified and fixed:

1. **Unzeroized FFI Secret Parameters in Rust (`rust/src/api/vault_api.rs`):**
   - *Finding:* Inbound `String` and `Vec<u8>` parameters (`mnemonic`, `session_pin`, `pin`, `new_pin`, `plaintext_bytes`, `custom_secret_hex`) crossed FFI as standard owned Rust heap buffers and were dropped without overwriting memory after use.
   - *Fix:* Every secret FFI parameter is wrapped in `Zeroizing::new(...)` immediately upon function entry so heap bytes are wiped deterministically on both normal return and error paths.

2. **Redundant Unzeroized Heap Clones on Outbound FFI Returns (`rust/src/api/vault_api.rs`):**
   - *Finding:* `read_vault_item_in_memory`, `generate_bip39_mnemonic`, and `pair_ble_token` returned `(*z).clone()`, allocating a duplicate unzeroized Rust heap copy of decrypted file bytes or seed phrases right before FFI serialization.
   - *Fix:* Replaced `.clone()` with `std::mem::take(&mut *z)`, moving the underlying buffer directly to the FRB serializer without creating a duplicate heap allocation.

3. **Unzeroized Intermediate Seed Strings During Normalization (`rust/src/crypto.rs`):**
   - *Finding:* `normalize_mnemonic()` previously built a `Vec<String>` of lowercased words and joined them into a plain `String` before wrapping the result in `Zeroizing`, leaving seed words on the heap.
   - *Fix:* Rewrote `normalize_mnemonic()` to stream normalized characters directly into a single `Zeroizing<String>`.

4. **Flutter `imageCache` Bitmap Residue and Missing Lifecycle Scrub (`lib/`):**
   - *Finding:* Even when `SecureViewerScreen` zero-filled its local `Uint8List` on `dispose()`, Flutter's global `PaintingBinding.instance.imageCache` could retain decoded bitmap pixels for viewed photos, and backgrounding the app did not immediately scrub active Dart buffers until `backgroundLockSeconds` elapsed.
   - *Fix:* Introduced `VolatileMemoryRegistry` to track every decrypted `Uint8List`, integrated `WidgetsBindingObserver` in `SecureViewerScreen`, and invoked `VolatileMemoryRegistry.instance.purgeAll()` (buffer zero-fill + `imageCache.clear()` + `clearLiveImages()`) on viewer close, app `inactive`/`paused`/`hidden`/`detached`, `GRACE_WARNING`, and `COLD_LOCKED`.

5. **Non-Durable `atomic_write`, Two-File PIN Rotation, and Deletion Order (`rust/src/vault.rs`):**
   - *Finding:* (a) `atomic_write()` used `fs::write()` + `fs::rename()` without `sync_all()`, leaving a window where a sudden 0% battery pull could produce a zero-byte `vault_index.enc`. (b) `update_session_pin()` updated `vault_header.json` and `vault_index.enc` as two separate file writes, risking salt/verifier desynchronization on crash between them. (c) `delete_item()` deleted the blob file before persisting `vault_index.enc`.
   - *Fix:* Upgraded `atomic_write()` to `OpenOptions` + `write_all` + `sync_all()` + `rename` (+ Unix parent directory `sync_all()`) plus `cleanup_orphan_temp_files()` on unlock. Added `pin_salt_hex` inside `VaultIndex` so PIN rotation commits salt and verifier together in a single atomic rename with in-memory rollback on I/O error. Reordered `delete_item()` to commit `vault_index.enc` before wiping and unlinking the blob.

6. **BLE Sequence Exhaustion Wraparound and Multi-Device Isolation (`rust/src/ble_auth.rs`):**
   - *Finding:* `wrapping_add(1)` on `next_tx_seq` at `u32::MAX` would wrap back to `1`, breaking monotonicity, and Protocol v1 only supported a single paired host per fob. Also needed explicit regression testing proving attacker packet spam cannot advance `last_rx_seq`.
   - *Fix:* Upgraded to Protocol v2 (`0x02`) adding `device_slot` (`0..=3`) bound inside every HMAC-SHA256 preimage, replaced wraparound with explicit `BleAuthError::SequenceExhausted`, confirmed `last_rx_seq` only advances post-MAC, and added Rust unit tests covering 1,000-packet spam DoS rejection, sequence exhaustion, and simultaneous multi-device panic fan-out.

7. **Missing `Material` Ancestor and Button Font Inheritance (`lib/main.dart`, `lib/core/theme/app_theme.dart`):**
   - *Finding:* Visual screenshot inspection revealed that `SecurityStatusBar` sat directly inside `MaterialApp.home`'s `Column` without a `Material` ancestor (causing debug yellow underlines under status text), and `FilledButtonThemeData` replaced `textStyle` without platform typography family inheritance.
   - *Fix:* Wrapped `MaterialApp.home` in `Material(color: YataColors.bgVoid, ...)` and derived `FilledButtonThemeData.textStyle` from `Typography.material2021(platform: defaultTargetPlatform).white.labelLarge`.
