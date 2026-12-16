//! YataVault Cryptographic Core
//!
//! All secret material (BIP-39 phrases, seeds, master keys, subkeys, decrypted
//! plaintexts, and PIN inputs) is wrapped in [`Zeroizing`] or derives
//! [`ZeroizeOnDrop`] so volatile RAM is deterministically overwritten with
//! zeroes the instant a vault locks or values leave scope.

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
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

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

/// Volatile-RAM Master Key container backed by `Zeroizing<[u8; 32]>`.
///
/// Dropping this guard or invoking [`MasterKeyGuard::purge`] deterministically
/// zeroes the 32-byte Master Key buffer in memory.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MasterKeyGuard {
    key: Zeroizing<[u8; MASTER_KEY_LEN]>,
}

impl MasterKeyGuard {
    pub fn new(raw: Zeroizing<[u8; MASTER_KEY_LEN]>) -> Self {
        Self { key: raw }
    }

    pub fn as_bytes(&self) -> &[u8; MASTER_KEY_LEN] {
        &self.key
    }

    /// Derives a domain-separated 256-bit subkey via HMAC-SHA256(MK, context).
    pub fn derive_subkey(&self, context: &[u8]) -> Zeroizing<[u8; MASTER_KEY_LEN]> {
        let mut mac =
            <HmacSha256 as Mac>::new_from_slice(&self.key[..]).expect("HMAC accepts 32-byte key");
        mac.update(context);
        let bytes = mac.finalize().into_bytes();
        let mut out = Zeroizing::new([0u8; MASTER_KEY_LEN]);
        out.copy_from_slice(&bytes);
        out
    }

    /// Non-reversible 16-hex-char fingerprint suitable for UI audit display.
    pub fn fingerprint_hex(&self) -> String {
        let sub = self.derive_subkey(SUBKEY_CTX_FINGERPRINT);
        let digest = Sha256::digest(&sub[..]);
        hex::encode(&digest[..8]).to_uppercase()
    }

    /// Explicitly overwrites key material in RAM immediately.
    pub fn purge(&mut self) {
        self.key.zeroize();
    }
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
    let mut mk = Zeroizing::new([0u8; MASTER_KEY_LEN]);
    argon2
        .hash_password_into(&seed[..], vault_salt, &mut *mk)
        .map_err(|e| CryptoError::KdfFailed(e.to_string()))?;

    Ok(MasterKeyGuard::new(mk))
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
}
