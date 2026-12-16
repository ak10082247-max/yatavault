//! YataVault Cryptographic Core
//!
//! All secret material (BIP-39 phrases, seeds, master keys, subkeys, decrypted
//! plaintexts, and PIN inputs) is wrapped in [`PinnedSecret`], [`Zeroizing`], or
//! derives [`ZeroizeOnDrop`] so active cryptographic keys stay locked in
//! non-pageable physical RAM (`VirtualLock` on Windows, `mlock` + `MADV_DONTDUMP`
//! on Unix/macOS/Android) and are deterministically overwritten with zeroes
//! before unlocking the instant a vault locks or values leave scope.

use std::alloc::{alloc_zeroed, dealloc, handle_alloc_error, Layout};
use std::fmt;
use std::ops::Deref;
use std::ptr::NonNull;

use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use argon2::{Algorithm, Argon2, Params, Version};
use bip39::{Language, Mnemonic};
use hmac::{Hmac, Mac};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

type HmacSha256 = Hmac<Sha256>;

/// Wire magic prefix for every AES-256-GCM encrypted blob stored on disk.
pub const BLOB_MAGIC: [u8; 4] = *b"YVB1";
/// AES-256-GCM nonce length in bytes (96 bits).
pub const NONCE_LEN: usize = 12;
/// AES-256-GCM authentication tag length in bytes (128 bits).
pub const GCM_TAG_LEN: usize = 16;
/// Master key length in bytes (256 bits).
pub const MASTER_KEY_LEN: usize = 32;
/// Vault salt length in bytes (256 bits).
pub const SALT_LEN: usize = 32;

/// Production Argon2id defaults for BIP-39 Master Key derivation (64 MiB, 3 passes, 4 lanes).
pub const KDF_DEFAULT_M_COST_KIB: u32 = 65_536;
pub const KDF_DEFAULT_T_COST: u32 = 3;
pub const KDF_DEFAULT_P_COST: u32 = 4;

/// Production Argon2id defaults for 6-digit Session PIN verification (32 MiB, 3 passes, 2 lanes).
pub const PIN_KDF_M_COST_KIB: u32 = 32_768;
pub const PIN_KDF_T_COST: u32 = 3;
pub const PIN_KDF_P_COST: u32 = 2;

/// Domain-separation labels for subkey derivation via HMAC-SHA256.
pub const SUBKEY_CTX_INDEX: &[u8] = b"YataVault-v1-IndexEncryptionKey";
pub const SUBKEY_CTX_FILES: &[u8] = b"YataVault-v1-FileEncryptionKey";
pub const SUBKEY_CTX_ARCHIVE: &[u8] = b"YataVault-v1-ArchiveExportKey";
pub const SUBKEY_CTX_FINGERPRINT: &[u8] = b"YataVault-v1-KeyFingerprint";

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("invalid mnemonic word count: {0} (must be 12 or 24)")]
    InvalidWordCount(u8),
    #[error("invalid BIP-39 mnemonic seed phrase")]
    InvalidMnemonic,
    #[error("invalid Argon2id KDF parameters: {0}")]
    InvalidKdfParams(String),
    #[error("key derivation failed: {0}")]
    KdfFailed(String),
    #[error("AEAD encryption failed")]
    EncryptionFailed,
    #[error("AEAD decryption/authentication failed (wrong key or tampered ciphertext)")]
    DecryptionFailed,
    #[error("malformed encrypted blob header or truncated payload")]
    MalformedBlob,
    #[error("invalid session PIN: must be exactly 6 ASCII digits")]
    InvalidPinFormat,
}

/// Self-describing Argon2id cost parameters persisted in the public vault header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParams {
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl KdfParams {
    pub const fn production_master() -> Self {
        Self {
            m_cost_kib: KDF_DEFAULT_M_COST_KIB,
            t_cost: KDF_DEFAULT_T_COST,
            p_cost: KDF_DEFAULT_P_COST,
        }
    }

    pub const fn production_pin() -> Self {
        Self {
            m_cost_kib: PIN_KDF_M_COST_KIB,
            t_cost: PIN_KDF_T_COST,
            p_cost: PIN_KDF_P_COST,
        }
    }

    /// Lightweight Argon2id parameters strictly for unit tests that run many iterations.
    #[cfg(test)]
    pub const fn fast_test() -> Self {
        Self {
            m_cost_kib: 1024,
            t_cost: 1,
            p_cost: 1,
        }
    }

    pub fn validate(&self) -> Result<(), CryptoError> {
        if self.m_cost_kib < 1024 || self.t_cost == 0 || self.p_cost == 0 {
            return Err(CryptoError::InvalidKdfParams(format!(
                "m={} KiB, t={}, p={}",
                self.m_cost_kib, self.t_cost, self.p_cost
            )));
        }
        Ok(())
    }
}

/// Returns the host OS virtual-memory page size in bytes (always a power of two).
fn os_page_size() -> usize {
    #[cfg(unix)]
    {
        // SAFETY: `sysconf(_SC_PAGESIZE)` is thread-safe and has no pointer arguments.
        let sz = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        if sz > 0 && (sz as usize).is_power_of_two() {
            return sz as usize;
        }
        4096
    }
    #[cfg(not(unix))]
    {
        4096
    }
}

/// Requests the OS kernel to lock the dedicated memory page(s) in physical RAM
/// so they are never paged out to `pagefile.sys`, `swapfile`, or hibernation images.
fn pin_memory(ptr: *mut u8, len: usize) -> bool {
    #[cfg(windows)]
    {
        // SAFETY: `ptr` owns a dedicated page-aligned allocation of `len` bytes.
        unsafe { windows_sys::Win32::System::Memory::VirtualLock(ptr.cast(), len) != 0 }
    }
    #[cfg(unix)]
    {
        // SAFETY: `ptr` owns a dedicated page-aligned allocation of `len` bytes.
        let locked = unsafe { libc::mlock(ptr.cast(), len) == 0 };
        #[cfg(any(target_os = "linux", target_os = "android"))]
        unsafe {
            // Defense in depth: exclude this dedicated secret page from core dumps.
            let _ = libc::madvise(ptr.cast(), len, libc::MADV_DONTDUMP);
        }
        locked
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (ptr, len);
        false
    }
}

/// Releases the OS memory lock after the buffer has already been zeroized.
fn unpin_memory(ptr: *mut u8, len: usize) {
    #[cfg(windows)]
    {
        // SAFETY: Matches a prior successful `VirtualLock(ptr, len)` on this dedicated page.
        unsafe {
            let _ = windows_sys::Win32::System::Memory::VirtualUnlock(ptr.cast(), len);
        }
    }
    #[cfg(unix)]
    {
        // SAFETY: Matches a prior successful `mlock(ptr, len)` on this dedicated page.
        unsafe {
            let _ = libc::munlock(ptr.cast(), len);
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (ptr, len);
    }
}

/// Non-pageable fixed-size secret buffer backed by its own dedicated OS memory page(s).
///
/// Security invariants:
/// 1. Allocated on a dedicated, page-aligned heap page so moving `PinnedSecret` in Rust
///    never relocates the secret address, and dropping one secret never unlocks a shared
///    page belonging to another active key (`mlock`/`VirtualLock` are not ref-counted).
/// 2. Calls `VirtualLock` (Windows) or `mlock` (+ `MADV_DONTDUMP` on Linux/Android) on
///    allocation, gracefully recording `pinned = false` if OS `RLIMIT_MEMLOCK` quotas
///    disallow pinning on restricted mobile sandboxes.
/// 3. Deterministically overwrites every byte with zeroes using [`Zeroize`] in [`Drop`]
///    *before* calling `VirtualUnlock` / `munlock` and deallocating the page.
pub struct PinnedSecret<const N: usize> {
    ptr: NonNull<u8>,
    layout: Layout,
    alloc_size: usize,
    pinned: bool,
}

// SAFETY: `PinnedSecret<N>` uniquely owns its heap allocation, identical to `Box<[u8; N]>`.
unsafe impl<const N: usize> Send for PinnedSecret<N> {}
// SAFETY: Shared references only allow immutable reads of the owned `[u8; N]` bytes.
unsafe impl<const N: usize> Sync for PinnedSecret<N> {}

impl<const N: usize> PinnedSecret<N> {
    /// Allocates a dedicated, zero-initialized, OS-pinned buffer of `N` secret bytes.
    pub fn new_zeroed() -> Self {
        assert!(N > 0, "PinnedSecret size must be non-zero");
        let page = os_page_size();
        let alloc_size = N.div_ceil(page) * page;
        let layout = Layout::from_size_align(alloc_size, page)
            .expect("valid page-aligned layout for PinnedSecret");
        // SAFETY: `layout` has non-zero size and power-of-two page alignment.
        let raw_ptr = unsafe { alloc_zeroed(layout) };
        let Some(ptr) = NonNull::new(raw_ptr) else {
            handle_alloc_error(layout);
        };
        let pinned = pin_memory(ptr.as_ptr(), alloc_size);
        Self {
            ptr,
            layout,
            alloc_size,
            pinned,
        }
    }

    /// Moves `raw` bytes into a pinned memory page and immediately zeroizes `raw`.
    pub fn new(mut raw: [u8; N]) -> Self {
        let mut secret = Self::new_zeroed();
        secret.as_mut_bytes().copy_from_slice(&raw);
        raw.zeroize();
        secret
    }

    /// Copies from a [`Zeroizing<[u8; N]>`] buffer into a pinned page and immediately zeroizes it.
    pub fn from_zeroizing(mut raw: Zeroizing<[u8; N]>) -> Self {
        let mut secret = Self::new_zeroed();
        secret.as_mut_bytes().copy_from_slice(&*raw);
        raw.zeroize();
        secret
    }

    pub fn as_bytes(&self) -> &[u8; N] {
        // SAFETY: `self.ptr` points to at least `N` initialized bytes owned exclusively by `self`.
        unsafe { &*self.ptr.as_ptr().cast::<[u8; N]>() }
    }

    pub fn as_mut_bytes(&mut self) -> &mut [u8; N] {
        // SAFETY: `self.ptr` points to at least `N` initialized bytes owned exclusively by `self`.
        unsafe { &mut *self.ptr.as_ptr().cast::<[u8; N]>() }
    }

    /// Returns `true` if the OS kernel pinned this secret's page in non-pageable RAM.
    pub fn is_pinned(&self) -> bool {
        self.pinned
    }

    /// Overwrites the secret bytes with zeroes immediately using volatile writes.
    pub fn purge(&mut self) {
        self.as_mut_bytes().zeroize();
    }
}

impl<const N: usize> Deref for PinnedSecret<N> {
    type Target = [u8; N];

    fn deref(&self) -> &Self::Target {
        self.as_bytes()
    }
}

impl<const N: usize> Zeroize for PinnedSecret<N> {
    fn zeroize(&mut self) {
        self.purge();
    }
}

impl<const N: usize> fmt::Debug for PinnedSecret<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PinnedSecret")
            .field("len", &N)
            .field("pinned", &self.pinned)
            .finish()
    }
}

impl<const N: usize> Drop for PinnedSecret<N> {
    fn drop(&mut self) {
        // 1. Overwrite every byte in physical RAM FIRST while the page is still locked.
        self.as_mut_bytes().zeroize();
        // 2. Release OS page lock only after zeroization has completed.
        if self.pinned {
            unpin_memory(self.ptr.as_ptr(), self.alloc_size);
            self.pinned = false;
        }
        // 3. Return the zeroed page to the allocator.
        // SAFETY: `self.ptr` was allocated with `self.layout` in `new_zeroed()`.
        unsafe {
            dealloc(self.ptr.as_ptr(), self.layout);
        }
    }
}

/// Domain-separated vault subkeys derived from the Master Key, each held in its
/// own non-pageable [`PinnedSecret<32>`] page.
pub struct VaultSubkeys {
    pub index_key: PinnedSecret<MASTER_KEY_LEN>,
    pub file_key: PinnedSecret<MASTER_KEY_LEN>,
    pub archive_key: PinnedSecret<MASTER_KEY_LEN>,
}

impl VaultSubkeys {
    pub fn derive_from(master_key: &MasterKeyGuard) -> Self {
        Self {
            index_key: master_key.derive_subkey(SUBKEY_CTX_INDEX),
            file_key: master_key.derive_subkey(SUBKEY_CTX_FILES),
            archive_key: master_key.derive_subkey(SUBKEY_CTX_ARCHIVE),
        }
    }

    pub fn is_all_pinned(&self) -> bool {
        self.index_key.is_pinned() && self.file_key.is_pinned() && self.archive_key.is_pinned()
    }

    pub fn purge(&mut self) {
        self.index_key.purge();
        self.file_key.purge();
        self.archive_key.purge();
    }
}

/// Volatile-RAM Master Key container backed by non-pageable [`PinnedSecret<32>`].
///
/// Dropping this guard or invoking [`MasterKeyGuard::purge`] deterministically
/// zeroes the 32-byte Master Key buffer in physical RAM before releasing the OS
/// memory lock.
pub struct MasterKeyGuard {
    key: PinnedSecret<MASTER_KEY_LEN>,
}

impl MasterKeyGuard {
    pub fn new(raw: Zeroizing<[u8; MASTER_KEY_LEN]>) -> Self {
        Self {
            key: PinnedSecret::from_zeroizing(raw),
        }
    }

    pub fn from_pinned(key: PinnedSecret<MASTER_KEY_LEN>) -> Self {
        Self { key }
    }

    pub fn as_bytes(&self) -> &[u8; MASTER_KEY_LEN] {
        self.key.as_bytes()
    }

    /// Returns `true` if the Master Key page is locked in non-pageable RAM.
    pub fn is_pinned(&self) -> bool {
        self.key.is_pinned()
    }

    /// Derives a domain-separated 256-bit subkey via HMAC-SHA256(MK, context)
    /// directly into a dedicated [`PinnedSecret<32>`] page.
    pub fn derive_subkey(&self, context: &[u8]) -> PinnedSecret<MASTER_KEY_LEN> {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&self.key.as_bytes()[..])
            .expect("HMAC accepts 32-byte key");
        mac.update(context);
        let mut tag = mac.finalize().into_bytes();
        let mut out = PinnedSecret::<MASTER_KEY_LEN>::new_zeroed();
        out.as_mut_bytes().copy_from_slice(&tag[..]);
        tag.as_mut_slice().zeroize();
        out
    }

    /// Non-reversible 16-hex-char fingerprint suitable for UI audit display.
    /// Uses a transient zeroized stack buffer so frequent status checks never
    /// churn OS `mlock`/`VirtualLock` quotas.
    pub fn fingerprint_hex(&self) -> String {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&self.key.as_bytes()[..])
            .expect("HMAC accepts 32-byte key");
        mac.update(SUBKEY_CTX_FINGERPRINT);
        let mut tag = mac.finalize().into_bytes();
        let digest = Sha256::digest(&tag[..]);
        tag.as_mut_slice().zeroize();
        hex::encode(&digest[..8]).to_uppercase()
    }

    /// Explicitly overwrites key material in physical RAM immediately.
    pub fn purge(&mut self) {
        self.key.purge();
    }
}

/// Returns the canonical 2,048-word English BIP-39 wordlist compiled into `bip39`.
pub fn bip39_english_wordlist() -> &'static [&'static str] {
    Language::English.word_list()
}

/// Performs fast offline prefix autocomplete against the 2,048-word English BIP-39 wordlist
/// for YataVault's isolated in-app word-selector keyboard (zero third-party IME caching).
pub fn bip39_suggest_words(prefix: &str, limit: usize) -> Vec<String> {
    let trimmed = prefix.trim().to_ascii_lowercase();
    if trimmed.is_empty() || limit == 0 || !trimmed.bytes().all(|b| b.is_ascii_lowercase()) {
        return Vec::new();
    }
    Language::English
        .word_list()
        .iter()
        .filter(|w| w.starts_with(trimmed.as_str()))
        .take(limit)
        .map(|w| (*w).to_string())
        .collect()
}

/// Generate cryptographically secure random bytes using the OS CSPRNG.
pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut buf = [0u8; N];
    OsRng.fill_bytes(&mut buf);
    buf
}

/// Generate a standard 12-word (128-bit) or 24-word (256-bit) English BIP-39 mnemonic.
pub fn generate_mnemonic(word_count: u8) -> Result<Zeroizing<String>, CryptoError> {
    let entropy_len = match word_count {
        12 => 16usize,
        24 => 32usize,
        other => return Err(CryptoError::InvalidWordCount(other)),
    };
    let mut entropy = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut entropy[..entropy_len]);
    let mnemonic = Mnemonic::from_entropy_in(Language::English, &entropy[..entropy_len])
        .map_err(|_| CryptoError::InvalidMnemonic)?;
    Ok(Zeroizing::new(mnemonic.to_string()))
}

/// Validate a BIP-39 mnemonic phrase (checksum, wordlist, and word count 12 or 24).
pub fn validate_mnemonic(phrase: &str) -> bool {
    normalize_mnemonic(phrase).is_ok()
}

/// Normalize whitespace/casing and verify BIP-39 English checksum.
/// All intermediate normalized buffers are wrapped in [`Zeroizing`] to avoid
/// leaving unzeroized seed words on the heap.
pub fn normalize_mnemonic(phrase: &str) -> Result<Zeroizing<String>, CryptoError> {
    let mut normalized = Zeroizing::new(String::with_capacity(phrase.len()));
    for (idx, word) in phrase.split_whitespace().enumerate() {
        if idx > 0 {
            normalized.push(' ');
        }
        for ch in word.chars() {
            normalized.push(ch.to_ascii_lowercase());
        }
    }
    let mnemonic = Mnemonic::parse_in_normalized(Language::English, &normalized)
        .map_err(|_| CryptoError::InvalidMnemonic)?;
    let count = mnemonic.word_count();
    if count != 12 && count != 24 {
        return Err(CryptoError::InvalidWordCount(count as u8));
    }
    Ok(Zeroizing::new(mnemonic.to_string()))
}

/// Deterministically derive a 256-bit Master Encryption Key from a BIP-39 mnemonic
/// using BIP-39 seed expansion followed by Argon2id with a vault-specific 32-byte salt.
pub fn derive_master_key(
    phrase: &str,
    vault_salt: &[u8; SALT_LEN],
    kdf_params: &KdfParams,
) -> Result<MasterKeyGuard, CryptoError> {
    kdf_params.validate()?;
    let normalized = normalize_mnemonic(phrase)?;
    let mnemonic = Mnemonic::parse_in_normalized(Language::English, &normalized)
        .map_err(|_| CryptoError::InvalidMnemonic)?;

    let seed = Zeroizing::new(mnemonic.to_seed(""));
    let params = Params::new(
        kdf_params.m_cost_kib,
        kdf_params.t_cost,
        kdf_params.p_cost,
        Some(MASTER_KEY_LEN),
    )
    .map_err(|e| CryptoError::InvalidKdfParams(e.to_string()))?;

    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut mk = PinnedSecret::<MASTER_KEY_LEN>::new_zeroed();
    argon2
        .hash_password_into(&seed[..], vault_salt, mk.as_mut_bytes())
        .map_err(|e| CryptoError::KdfFailed(e.to_string()))?;

    Ok(MasterKeyGuard::from_pinned(mk))
}

/// Validate a 6-digit Session PIN string.
pub fn validate_pin_format(pin: &str) -> Result<(), CryptoError> {
    if pin.len() == 6 && pin.bytes().all(|b| b.is_ascii_digit()) {
        Ok(())
    } else {
        Err(CryptoError::InvalidPinFormat)
    }
}

/// Derive a 32-byte Argon2id verifier for a 6-digit Session PIN (never stores plaintext PIN).
pub fn derive_pin_verifier(
    pin: &str,
    pin_salt: &[u8; SALT_LEN],
    params: &KdfParams,
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    validate_pin_format(pin)?;
    params.validate()?;
    let argon_params = Params::new(params.m_cost_kib, params.t_cost, params.p_cost, Some(32))
        .map_err(|e| CryptoError::InvalidKdfParams(e.to_string()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
    let mut out = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(pin.as_bytes(), pin_salt, &mut *out)
        .map_err(|e| CryptoError::KdfFailed(e.to_string()))?;
    Ok(out)
}

/// Constant-time Session PIN verification against an Argon2id verifier.
pub fn verify_pin_constant_time(
    pin: &str,
    pin_salt: &[u8; SALT_LEN],
    expected_verifier: &[u8; 32],
    params: &KdfParams,
) -> Result<bool, CryptoError> {
    if validate_pin_format(pin).is_err() {
        return Ok(false);
    }
    let candidate = derive_pin_verifier(pin, pin_salt, params)?;
    Ok(bool::from(candidate.ct_eq(expected_verifier)))
}

/// Encrypt arbitrary bytes with AES-256-GCM using a fresh 96-bit OS-CSPRNG nonce
/// and Associated Authenticated Data (`aad`).
///
/// Output format: `[MAGIC "YVB1" (4) | NONCE (12) | CIPHERTEXT + GCM_TAG (16)]`.
pub fn encrypt_aes256_gcm(
    key: &[u8; MASTER_KEY_LEN],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| CryptoError::EncryptionFailed)?;
    let nonce_bytes = random_bytes::<NONCE_LEN>();
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::EncryptionFailed)?;

    let mut out = Vec::with_capacity(BLOB_MAGIC.len() + NONCE_LEN + ciphertext.len());
    out.extend_from_slice(&BLOB_MAGIC);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Decrypt and authenticate a `YVB1` AES-256-GCM blob directly into a [`Zeroizing<Vec<u8>>`]
/// volatile memory buffer.
pub fn decrypt_aes256_gcm(
    key: &[u8; MASTER_KEY_LEN],
    blob: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let min_len = BLOB_MAGIC.len() + NONCE_LEN + GCM_TAG_LEN;
    if blob.len() < min_len || blob[..4] != BLOB_MAGIC {
        return Err(CryptoError::MalformedBlob);
    }
    let nonce = Nonce::from_slice(&blob[4..4 + NONCE_LEN]);
    let ciphertext = &blob[4 + NONCE_LEN..];
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| CryptoError::DecryptionFailed)?;
    let plaintext = cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| CryptoError::DecryptionFailed)?;
    Ok(Zeroizing::new(plaintext))
}

/// Compute SHA-256 hex digest of plaintext bytes for vault metadata integrity auditing.
pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_and_validates_12_and_24_word_bip39_mnemonics() {
        let m12 = generate_mnemonic(12).expect("12-word mnemonic");
        assert_eq!(m12.split_whitespace().count(), 12);
        assert!(validate_mnemonic(&m12));

        let m24 = generate_mnemonic(24).expect("24-word mnemonic");
        assert_eq!(m24.split_whitespace().count(), 24);
        assert!(validate_mnemonic(&m24));

        assert!(!validate_mnemonic(
            "invalid word list that should never pass"
        ));
        assert!(matches!(
            generate_mnemonic(18),
            Err(CryptoError::InvalidWordCount(18))
        ));
    }

    #[test]
    fn deterministic_argon2id_master_key_derivation_production_params() {
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let salt = [0x42u8; SALT_LEN];
        let params = KdfParams::production_master();

        let mk1 = derive_master_key(phrase, &salt, &params).expect("derive mk1");
        let mk2 = derive_master_key(&phrase.to_uppercase(), &salt, &params).expect("derive mk2");
        assert_eq!(mk1.as_bytes(), mk2.as_bytes());
        assert_eq!(mk1.fingerprint_hex(), mk2.fingerprint_hex());

        let mut other_salt = salt;
        other_salt[0] ^= 0x01;
        let mk3 = derive_master_key(phrase, &other_salt, &params).expect("derive mk3");
        assert_ne!(mk1.as_bytes(), mk3.as_bytes());
    }

    #[test]
    fn aes256_gcm_roundtrip_unique_nonces_and_tamper_detection() {
        let key = Zeroizing::new([0xA5u8; MASTER_KEY_LEN]);
        let plaintext = b"Top secret air-gapped seed backup note";
        let aad = b"YataVault-v1-Blob:vault-1:item-1";

        let ct1 = encrypt_aes256_gcm(&key, plaintext, aad).expect("encrypt 1");
        let ct2 = encrypt_aes256_gcm(&key, plaintext, aad).expect("encrypt 2");

        // Fresh 96-bit random nonces per encryption ensure distinct ciphertexts
        assert_ne!(&ct1[4..16], &ct2[4..16]);
        assert_ne!(ct1, ct2);

        let pt1 = decrypt_aes256_gcm(&key, &ct1, aad).expect("decrypt 1");
        assert_eq!(&pt1[..], plaintext);

        // Wrong AAD must fail authentication
        assert!(matches!(
            decrypt_aes256_gcm(&key, &ct1, b"wrong-aad"),
            Err(CryptoError::DecryptionFailed)
        ));

        // Single bit flip in ciphertext must fail authentication
        let mut tampered = ct1.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(matches!(
            decrypt_aes256_gcm(&key, &tampered, aad),
            Err(CryptoError::DecryptionFailed)
        ));
    }

    #[test]
    fn master_key_guard_deterministically_zeroizes_ram_on_purge() {
        let mut raw = Zeroizing::new([0u8; MASTER_KEY_LEN]);
        for (i, b) in raw.iter_mut().enumerate() {
            *b = (i as u8).wrapping_add(1);
        }
        let mut guard = MasterKeyGuard::new(raw);
        assert!(guard.as_bytes().iter().any(|&b| b != 0));

        guard.purge();
        assert!(
            guard.as_bytes().iter().all(|&b| b == 0),
            "MasterKeyGuard must overwrite every byte with 0x00 on purge"
        );
    }

    #[test]
    fn zeroize_overwrites_raw_buffer_deterministically() {
        let mut key_buf = [0xDEu8; MASTER_KEY_LEN];
        key_buf.zeroize();
        // Volatile read verifies compiler did not optimize away zeroization
        for byte in &key_buf {
            let val = unsafe { std::ptr::read_volatile(byte) };
            assert_eq!(val, 0u8);
        }
    }

    #[test]
    fn session_pin_verifier_constant_time_check() {
        let salt = random_bytes::<SALT_LEN>();
        let params = KdfParams::fast_test();
        let verifier = derive_pin_verifier("482910", &salt, &params).expect("pin verifier");

        assert!(verify_pin_constant_time("482910", &salt, &verifier, &params).unwrap());
        assert!(!verify_pin_constant_time("482911", &salt, &verifier, &params).unwrap());
        assert!(!verify_pin_constant_time("short", &salt, &verifier, &params).unwrap());
        assert!(matches!(
            derive_pin_verifier("12ab56", &salt, &params),
            Err(CryptoError::InvalidPinFormat)
        ));
    }

    #[test]
    fn pinned_secret_pins_ram_and_zeroizes_on_purge() {
        let raw = [0x5Au8; MASTER_KEY_LEN];
        let mut pinned = PinnedSecret::new(raw);
        assert_eq!(pinned.as_bytes(), &[0x5Au8; MASTER_KEY_LEN]);
        assert!(
            pinned.is_pinned(),
            "PinnedSecret should pin dedicated RAM page on standard desktop/CI hosts"
        );
        // Debug formatting must never leak raw secret bytes.
        let dbg = format!("{pinned:?}");
        assert!(!dbg.contains("90") && !dbg.contains("5a"));

        pinned.purge();
        assert!(pinned.as_bytes().iter().all(|&b| b == 0));

        // Dropping one PinnedSecret must never affect another PinnedSecret's page.
        let mk = MasterKeyGuard::new(Zeroizing::new([0x3Cu8; MASTER_KEY_LEN]));
        let mut subkeys = VaultSubkeys::derive_from(&mk);
        assert!(mk.is_pinned());
        assert!(subkeys.is_all_pinned());
        drop(pinned);
        assert_eq!(mk.as_bytes(), &[0x3Cu8; MASTER_KEY_LEN]);
        subkeys.purge();
        assert!(subkeys.index_key.as_bytes().iter().all(|&b| b == 0));
        assert!(subkeys.file_key.as_bytes().iter().all(|&b| b == 0));
        assert!(subkeys.archive_key.as_bytes().iter().all(|&b| b == 0));
    }

    #[test]
    fn bip39_prefix_autocomplete_uses_canonical_2048_wordlist() {
        assert_eq!(bip39_english_wordlist().len(), 2048);
        let matches = bip39_suggest_words("aban", 8);
        assert_eq!(matches, vec!["abandon".to_string()]);
        let capped = bip39_suggest_words("a", 5);
        assert_eq!(capped.len(), 5);
        assert!(capped.iter().all(|w| w.starts_with('a')));
        assert!(bip39_suggest_words("123", 8).is_empty());
        assert!(bip39_suggest_words("", 8).is_empty());
    }
}
