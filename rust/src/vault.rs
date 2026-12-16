//! YataVault Encrypted Storage Engine & Volatile RAM Session Manager
//!
//! Disk layout inside `<vault_dir>`:
//! - `vault_header.json`: Public KDF salt, Argon2id params, and vault UUID (zero secrets).
//! - `vault_index.enc`: AES-256-GCM encrypted metadata manifest (filenames, MIME types,
//!   PIN salt + Argon2id verifier, paired BLE fob secret & device slot, dead-man's switch policy).
//! - `blobs/<uuid>.enc`: AES-256-GCM encrypted item payloads with unique 96-bit random
//!   nonces and item-bound AAD. Disk filenames are strictly random UUIDs.
//!
//! Crash safety:
//! - Every write uses `atomic_write()`: write to `<filename>.yatatmp`, call `sync_all()`
//!   to flush OS page cache to non-volatile storage, close handle, and atomically rename.
//! - PIN rotation updates both `pin_salt_hex` and `pin_verifier_hex` inside a single
//!   atomic write of `vault_index.enc` (never leaving salt and verifier out of sync).
//! - Item deletion commits `vault_index.enc` first before wiping and unlinking the blob.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::RwLock;
use std::time::{SystemTime, UNIX_EPOCH};

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use thiserror::Error;
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::ble_auth::{
    fob_sign_event, fob_sign_heartbeat, BleAuthError, BleAuthSession, BlePairingSecret,
    VerifiedFobEvent, VerifiedHeartbeat, CMD_HEARTBEAT_CHALLENGE, FLAG_PROXIMITY_OK,
    MAX_DEVICE_SLOTS, OPCODE_GRACE_ACK, OPCODE_PANIC_LOCK_NOW,
};
use crate::crypto::{
    decrypt_aes256_gcm, derive_master_key, derive_pin_verifier, encrypt_aes256_gcm, random_bytes,
    sha256_hex, verify_pin_constant_time, CryptoError, KdfParams, MasterKeyGuard, VaultSubkeys,
    MASTER_KEY_LEN, SALT_LEN,
};

type HmacSha256 = Hmac<Sha256>;

pub const VAULT_FORMAT_VERSION: u16 = 1;
pub const HEADER_FILE_NAME: &str = "vault_header.json";
pub const INDEX_FILE_NAME: &str = "vault_index.enc";
pub const BLOBS_DIR_NAME: &str = "blobs";
pub const AEGIS_MAGIC: [u8; 8] = *b"YATAAGIS";
pub const AEGIS_VERSION: u16 = 1;
pub const MAX_PIN_FAILURES_BEFORE_PURGE: u8 = 3;

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("vault is COLD_LOCKED (no Master Key in RAM)")]
    VaultLocked,
    #[error("vault already exists at {0}")]
    VaultAlreadyExists(String),
    #[error("vault not found at {0}")]
    VaultNotFound(String),
    #[error("invalid seed phrase or corrupted vault index")]
    InvalidCredentials,
    #[error("vault item not found: {0}")]
    ItemNotFound(String),
    #[error("no BLE token paired with this vault")]
    BleNotPaired,
    #[error("invalid .aegis archive: {0}")]
    InvalidArchive(String),
    #[error("cryptographic error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("BLE authentication error: {0}")]
    BleAuth(#[from] BleAuthError),
    #[error("filesystem error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("internal lock poisoned")]
    LockPoisoned,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum VaultItemType {
    Note,
    Photo,
    Video,
    Document,
}

/// Public unencrypted vault header containing only non-secret KDF parameters and initial salts.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultHeader {
    pub format_version: u16,
    pub vault_id: String,
    pub kdf_salt_hex: String,
    pub pin_salt_hex: String,
    pub master_kdf: KdfParams,
    pub pin_kdf: KdfParams,
    pub created_at_ms: i64,
}

/// Decrypted metadata for a single file or secure note (stored ONLY inside `vault_index.enc`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultItemMeta {
    pub id: String,
    pub original_filename: String,
    pub mime_type: String,
    pub item_type: VaultItemType,
    pub size_bytes: u64,
    pub sha256_hex: String,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
    pub tags: Vec<String>,
}

/// Dead-Man's Switch and BLE policy persisted inside `vault_index.enc`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultSecurityPolicy {
    pub checkin_interval_minutes: u32,
    pub grace_period_seconds: u32,
    pub background_lock_seconds: u32,
    pub ble_heartbeat_timeout_seconds: u32,
    pub require_ble_on_unlock: bool,
    pub sleep_mode_enabled: bool,
    pub sleep_start_hour: u8,
    pub sleep_start_minute: u8,
    pub sleep_end_hour: u8,
    pub sleep_end_minute: u8,
}

impl Default for VaultSecurityPolicy {
    fn default() -> Self {
        Self {
            checkin_interval_minutes: 60,
            grace_period_seconds: 20,
            background_lock_seconds: 10,
            ble_heartbeat_timeout_seconds: 15,
            require_ble_on_unlock: false,
            sleep_mode_enabled: false,
            sleep_start_hour: 23,
            sleep_start_minute: 0,
            sleep_end_hour: 7,
            sleep_end_minute: 0,
        }
    }
}

/// Paired BLE fob metadata persisted inside `vault_index.enc`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct BlePairingRecord {
    pub device_id: String,
    pub device_name: String,
    pub simulator_mode: bool,
    #[serde(default)]
    pub device_slot: u8,
    pub shared_secret_hex: String,
}

/// Complete decrypted vault manifest (never written plaintext to disk; zeroized on lock/drop).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultIndex {
    pub format_version: u16,
    #[serde(default)]
    pub pin_salt_hex: Option<String>,
    pub pin_verifier_hex: String,
    pub ble_pairing: Option<BlePairingRecord>,
    pub policy: VaultSecurityPolicy,
    pub entries: Vec<VaultItemMeta>,
}

impl Drop for VaultIndex {
    fn drop(&mut self) {
        if let Some(ref mut salt) = self.pin_salt_hex {
            salt.zeroize();
        }
        self.pin_verifier_hex.zeroize();
        if let Some(ref mut ble) = self.ble_pairing {
            ble.zeroize();
        }
        for entry in &mut self.entries {
            entry.id.zeroize();
            entry.original_filename.zeroize();
            entry.mime_type.zeroize();
            entry.sha256_hex.zeroize();
            for tag in &mut entry.tags {
                tag.zeroize();
            }
        }
    }
}

/// Volatile RAM session active only while vault is `ACTIVE_UNLOCKED` or `GRACE_WARNING`.
struct ActiveSession {
    vault_dir: PathBuf,
    header: VaultHeader,
    master_key: MasterKeyGuard,
    subkeys: VaultSubkeys,
    index: VaultIndex,
    ble_session: Option<BleAuthSession>,
    failed_pin_attempts: u8,
}

impl ActiveSession {
    fn index_aad(&self) -> Vec<u8> {
        format!("YataVault-v1-Index:{}", self.header.vault_id).into_bytes()
    }

    fn blob_aad(&self, item_id: &str) -> Vec<u8> {
        format!("YataVault-v1-Blob:{}:{}", self.header.vault_id, item_id).into_bytes()
    }

    fn blob_path(&self, item_id: &str) -> PathBuf {
        self.vault_dir
            .join(BLOBS_DIR_NAME)
            .join(format!("{item_id}.enc"))
    }

    fn active_pin_salt_hex(&self) -> &str {
        self.index
            .pin_salt_hex
            .as_deref()
            .unwrap_or(&self.header.pin_salt_hex)
    }

    fn persist_index(&self) -> Result<(), VaultError> {
        let json_bytes = Zeroizing::new(serde_json::to_vec(&self.index)?);
        let encrypted = encrypt_aes256_gcm(
            self.subkeys.index_key.as_bytes(),
            &json_bytes,
            &self.index_aad(),
        )?;
        atomic_write(&self.vault_dir.join(INDEX_FILE_NAME), &encrypted)?;
        Ok(())
    }

    fn is_memory_pinned(&self) -> bool {
        let ble_pinned = self
            .ble_session
            .as_ref()
            .map(BleAuthSession::is_secret_pinned)
            .unwrap_or(true);
        self.master_key.is_pinned() && self.subkeys.is_all_pinned() && ble_pinned
    }

    fn purge_keys(&mut self) {
        self.master_key.purge();
        self.subkeys.purge();
    }
}

/// Serializable inner payload of an `.aegis` encrypted backup archive.
#[derive(Serialize, Deserialize)]
struct AegisInnerPayload {
    index: VaultIndex,
    blobs: Vec<AegisBlobEntry>,
}

#[derive(Serialize, Deserialize)]
struct AegisBlobEntry {
    id: String,
    encrypted_blob_bytes: Vec<u8>,
}

/// Summary status returned to Flutter (never exposes key material or secrets).
#[derive(Debug, Clone)]
pub struct VaultRuntimeStatus {
    pub is_unlocked: bool,
    pub vault_id: Option<String>,
    pub key_fingerprint: Option<String>,
    pub item_count: u32,
    pub ble_paired: bool,
    pub ble_simulator_mode: bool,
    pub ble_device_slot: u8,
    pub ble_device_name: Option<String>,
    pub failed_pin_attempts: u8,
    pub memory_pinned: bool,
    pub core_dumps_disabled: bool,
}

/// Thread-safe volatile vault controller backing the FFI boundary.
pub struct VaultManager {
    session: RwLock<Option<ActiveSession>>,
}

impl Default for VaultManager {
    fn default() -> Self {
        Self::new()
    }
}

impl VaultManager {
    pub fn new() -> Self {
        let _ = crate::init_yatavault();
        Self {
            session: RwLock::new(None),
        }
    }

    pub fn vault_exists(vault_dir: &Path) -> bool {
        vault_dir.join(HEADER_FILE_NAME).is_file() && vault_dir.join(INDEX_FILE_NAME).is_file()
    }

    pub fn is_unlocked(&self) -> bool {
        self.session.read().map(|g| g.is_some()).unwrap_or(false)
    }

    pub fn status(&self) -> VaultRuntimeStatus {
        let hardening = crate::init_yatavault();
        let guard = match self.session.read() {
            Ok(g) => g,
            Err(_) => return Self::locked_status(hardening.core_dumps_disabled),
        };
        match guard.as_ref() {
            None => Self::locked_status(hardening.core_dumps_disabled),
            Some(s) => VaultRuntimeStatus {
                is_unlocked: true,
                vault_id: Some(s.header.vault_id.clone()),
                key_fingerprint: Some(s.master_key.fingerprint_hex()),
                item_count: s.index.entries.len() as u32,
                ble_paired: s.index.ble_pairing.is_some(),
                ble_simulator_mode: s
                    .index
                    .ble_pairing
                    .as_ref()
                    .map(|b| b.simulator_mode)
                    .unwrap_or(false),
                ble_device_slot: s
                    .index
                    .ble_pairing
                    .as_ref()
                    .map(|b| b.device_slot)
                    .unwrap_or(0),
                ble_device_name: s.index.ble_pairing.as_ref().map(|b| b.device_name.clone()),
                failed_pin_attempts: s.failed_pin_attempts,
                memory_pinned: s.is_memory_pinned(),
                core_dumps_disabled: hardening.core_dumps_disabled,
            },
        }
    }

    fn locked_status(core_dumps_disabled: bool) -> VaultRuntimeStatus {
        VaultRuntimeStatus {
            is_unlocked: false,
            vault_id: None,
            key_fingerprint: None,
            item_count: 0,
            ble_paired: false,
            ble_simulator_mode: false,
            ble_device_slot: 0,
            ble_device_name: None,
            failed_pin_attempts: 0,
            memory_pinned: false,
            core_dumps_disabled,
        }
    }

    /// Create a brand-new air-gapped vault on disk using a BIP-39 seed phrase and 6-digit PIN.
    pub fn create_vault(
        &self,
        vault_dir: &Path,
        mnemonic: &str,
        session_pin: &str,
        policy: VaultSecurityPolicy,
        master_kdf: KdfParams,
        pin_kdf: KdfParams,
    ) -> Result<VaultRuntimeStatus, VaultError> {
        if Self::vault_exists(vault_dir) {
            return Err(VaultError::VaultAlreadyExists(
                vault_dir.display().to_string(),
            ));
        }
        fs::create_dir_all(vault_dir.join(BLOBS_DIR_NAME))?;

        let kdf_salt = random_bytes::<SALT_LEN>();
        let pin_salt = random_bytes::<SALT_LEN>();
        let master_key = derive_master_key(mnemonic, &kdf_salt, &master_kdf)?;
        let pin_verifier = derive_pin_verifier(session_pin, &pin_salt, &pin_kdf)?;
        let subkeys = VaultSubkeys::derive_from(&master_key);

        let pin_salt_hex = hex::encode(pin_salt);
        let vault_id = Uuid::new_v4().to_string();
        let header = VaultHeader {
            format_version: VAULT_FORMAT_VERSION,
            vault_id,
            kdf_salt_hex: hex::encode(kdf_salt),
            pin_salt_hex: pin_salt_hex.clone(),
            master_kdf,
            pin_kdf,
            created_at_ms: now_ms(),
        };

        let index = VaultIndex {
            format_version: VAULT_FORMAT_VERSION,
            pin_salt_hex: Some(pin_salt_hex),
            pin_verifier_hex: hex::encode(&pin_verifier[..]),
            ble_pairing: None,
            policy,
            entries: Vec::new(),
        };

        let header_json = serde_json::to_vec_pretty(&header)?;
        atomic_write(&vault_dir.join(HEADER_FILE_NAME), &header_json)?;

        let active = ActiveSession {
            vault_dir: vault_dir.to_path_buf(),
            header,
            master_key,
            subkeys,
            index,
            ble_session: None,
            failed_pin_attempts: 0,
        };
        active.persist_index()?;

        let mut guard = self.session.write().map_err(|_| VaultError::LockPoisoned)?;
        *guard = Some(active);
        drop(guard);
        Ok(self.status())
    }

    /// Cold-unlock an existing vault by re-deriving `MK` from the user's BIP-39 phrase into RAM.
    pub fn unlock_vault(
        &self,
        vault_dir: &Path,
        mnemonic: &str,
    ) -> Result<VaultRuntimeStatus, VaultError> {
        if !Self::vault_exists(vault_dir) {
            return Err(VaultError::VaultNotFound(vault_dir.display().to_string()));
        }
        cleanup_orphan_temp_files(vault_dir);

        let header_bytes = fs::read(vault_dir.join(HEADER_FILE_NAME))?;
        let header: VaultHeader = serde_json::from_slice(&header_bytes)?;

        let salt_vec =
            hex::decode(&header.kdf_salt_hex).map_err(|_| VaultError::InvalidCredentials)?;
        if salt_vec.len() != SALT_LEN {
            return Err(VaultError::InvalidCredentials);
        }
        let mut salt = [0u8; SALT_LEN];
        salt.copy_from_slice(&salt_vec);

        let master_key = derive_master_key(mnemonic, &salt, &header.master_kdf)?;
        let subkeys = VaultSubkeys::derive_from(&master_key);

        let index_enc = fs::read(vault_dir.join(INDEX_FILE_NAME))?;
        let aad = format!("YataVault-v1-Index:{}", header.vault_id).into_bytes();
        let index_plain = decrypt_aes256_gcm(subkeys.index_key.as_bytes(), &index_enc, &aad)
            .map_err(|_| VaultError::InvalidCredentials)?;
        let index: VaultIndex = serde_json::from_slice(&index_plain)?;

        let ble_session = match &index.ble_pairing {
            Some(rec) => Some(BleAuthSession::new(
                BlePairingSecret::from_hex(&rec.shared_secret_hex)?,
                rec.device_slot,
            )?),
            None => None,
        };

        let active = ActiveSession {
            vault_dir: vault_dir.to_path_buf(),
            header,
            master_key,
            subkeys,
            index,
            ble_session,
            failed_pin_attempts: 0,
        };

        let mut guard = self.session.write().map_err(|_| VaultError::LockPoisoned)?;
        *guard = Some(active);
        drop(guard);
        Ok(self.status())
    }

    /// Immediately transition to `COLD_LOCKED`, dropping and zeroizing all RAM keys & secrets.
    pub fn lock_vault(&self) -> Result<(), VaultError> {
        let mut guard = self.session.write().map_err(|_| VaultError::LockPoisoned)?;
        if let Some(mut session) = guard.take() {
            session.purge_keys();
            // `session` drops here, zeroizing VaultIndex, BleAuthSession, and unlocking pinned pages.
        }
        Ok(())
    }

    /// Verify the 6-digit Session PIN during `GRACE_WARNING` or hourly check-in.
    /// Automatically purges RAM (`COLD_LOCKED`) after 3 consecutive failed attempts.
    pub fn verify_session_pin(&self, pin: &str) -> Result<bool, VaultError> {
        let mut guard = self.session.write().map_err(|_| VaultError::LockPoisoned)?;
        let session = guard.as_mut().ok_or(VaultError::VaultLocked)?;

        let pin_salt_vec = Zeroizing::new(
            hex::decode(session.active_pin_salt_hex())
                .map_err(|_| VaultError::InvalidCredentials)?,
        );
        let verifier_vec = Zeroizing::new(
            hex::decode(&session.index.pin_verifier_hex)
                .map_err(|_| VaultError::InvalidCredentials)?,
        );
        if pin_salt_vec.len() != SALT_LEN || verifier_vec.len() != 32 {
            return Err(VaultError::InvalidCredentials);
        }
        let mut pin_salt = Zeroizing::new([0u8; SALT_LEN]);
        pin_salt.copy_from_slice(&pin_salt_vec);
        let mut expected = Zeroizing::new([0u8; 32]);
        expected.copy_from_slice(&verifier_vec);

        let valid = verify_pin_constant_time(pin, &pin_salt, &expected, &session.header.pin_kdf)?;
        if valid {
            session.failed_pin_attempts = 0;
            Ok(true)
        } else {
            session.failed_pin_attempts = session.failed_pin_attempts.saturating_add(1);
            if session.failed_pin_attempts >= MAX_PIN_FAILURES_BEFORE_PURGE {
                if let Some(mut purged) = guard.take() {
                    purged.purge_keys();
                }
            }
            Ok(false)
        }
    }

    /// Atomically update the 6-digit Session PIN inside `vault_index.enc`.
    /// Both the fresh random salt and Argon2id verifier commit in a single atomic file rename.
    pub fn update_session_pin(&self, new_pin: &str) -> Result<(), VaultError> {
        let mut guard = self.session.write().map_err(|_| VaultError::LockPoisoned)?;
        let session = guard.as_mut().ok_or(VaultError::VaultLocked)?;

        let pin_salt = random_bytes::<SALT_LEN>();
        let verifier = derive_pin_verifier(new_pin, &pin_salt, &session.header.pin_kdf)?;
        let new_salt_hex = hex::encode(pin_salt);
        let new_verifier_hex = hex::encode(&verifier[..]);

        let old_salt = session.index.pin_salt_hex.replace(new_salt_hex);
        let old_verifier = std::mem::replace(&mut session.index.pin_verifier_hex, new_verifier_hex);

        if let Err(err) = session.persist_index() {
            // Roll back in-memory index on I/O failure so RAM matches disk.
            session.index.pin_salt_hex = old_salt;
            session.index.pin_verifier_hex = old_verifier;
            return Err(err);
        }
        Ok(())
    }

    /// Read current security policy from RAM.
    pub fn get_policy(&self) -> Result<VaultSecurityPolicy, VaultError> {
        let guard = self.session.read().map_err(|_| VaultError::LockPoisoned)?;
        let session = guard.as_ref().ok_or(VaultError::VaultLocked)?;
        Ok(session.index.policy.clone())
    }

    /// Update security policy (check-in timer, grace countdown 15-30s, sleep mode) in encrypted index.
    pub fn update_policy(
        &self,
        mut policy: VaultSecurityPolicy,
    ) -> Result<VaultSecurityPolicy, VaultError> {
        policy.grace_period_seconds = policy.grace_period_seconds.clamp(15, 30);
        policy.checkin_interval_minutes = policy.checkin_interval_minutes.clamp(1, 1440);
        policy.ble_heartbeat_timeout_seconds = policy.ble_heartbeat_timeout_seconds.clamp(5, 120);

        let mut guard = self.session.write().map_err(|_| VaultError::LockPoisoned)?;
        let session = guard.as_mut().ok_or(VaultError::VaultLocked)?;
        session.index.policy = policy.clone();
        session.persist_index()?;
        Ok(policy)
    }

    /// List all decrypted metadata entries from the in-memory vault index.
    pub fn list_items(&self) -> Result<Vec<VaultItemMeta>, VaultError> {
        let guard = self.session.read().map_err(|_| VaultError::LockPoisoned)?;
        let session = guard.as_ref().ok_or(VaultError::VaultLocked)?;
        let mut entries = session.index.entries.clone();
        entries.sort_by_key(|a| std::cmp::Reverse(a.updated_at_ms));
        Ok(entries)
    }

    /// Encrypt raw bytes in RAM with AES-256-GCM (fresh 96-bit nonce) and store at `blobs/<uuid>.enc`.
    pub fn put_item(
        &self,
        existing_id: Option<String>,
        original_filename: String,
        mime_type: String,
        item_type: VaultItemType,
        plaintext_bytes: &[u8],
        tags: Vec<String>,
    ) -> Result<VaultItemMeta, VaultError> {
        let mut guard = self.session.write().map_err(|_| VaultError::LockPoisoned)?;
        let session = guard.as_mut().ok_or(VaultError::VaultLocked)?;

        let now = now_ms();
        let item_id = existing_id.unwrap_or_else(|| Uuid::new_v4().to_string());
        let aad = session.blob_aad(&item_id);
        let encrypted_blob =
            encrypt_aes256_gcm(session.subkeys.file_key.as_bytes(), plaintext_bytes, &aad)?;
        atomic_write(&session.blob_path(&item_id), &encrypted_blob)?;

        let digest = sha256_hex(plaintext_bytes);
        let created_at_ms = session
            .index
            .entries
            .iter()
            .find(|e| e.id == item_id)
            .map(|e| e.created_at_ms)
            .unwrap_or(now);

        let meta = VaultItemMeta {
            id: item_id.clone(),
            original_filename,
            mime_type,
            item_type,
            size_bytes: plaintext_bytes.len() as u64,
            sha256_hex: digest,
            created_at_ms,
            updated_at_ms: now,
            tags,
        };

        session.index.entries.retain(|e| e.id != item_id);
        session.index.entries.push(meta.clone());
        session.persist_index()?;
        Ok(meta)
    }

    /// Decrypt an item on-the-fly strictly into volatile RAM without writing any temp files.
    pub fn read_item_in_memory(&self, item_id: &str) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        let guard = self.session.read().map_err(|_| VaultError::LockPoisoned)?;
        let session = guard.as_ref().ok_or(VaultError::VaultLocked)?;

        if !session.index.entries.iter().any(|e| e.id == item_id) {
            return Err(VaultError::ItemNotFound(item_id.to_string()));
        }
        let blob_bytes = fs::read(session.blob_path(item_id))?;
        let aad = session.blob_aad(item_id);
        let plaintext = decrypt_aes256_gcm(session.subkeys.file_key.as_bytes(), &blob_bytes, &aad)?;
        Ok(plaintext)
    }

    /// Decrypt and parse a rich document (`.docx`, `.rtf`, `.xlsx`, `.pptx`, `.pdf`)
    /// strictly inside volatile RAM using ArtCraft `craft-libs` & `hayro`.
    pub fn render_item_document_in_memory(
        &self,
        item_id: &str,
    ) -> Result<crate::doc_viewer::RenderedDocument, VaultError> {
        let guard = self.session.read().map_err(|_| VaultError::LockPoisoned)?;
        let session = guard.as_ref().ok_or(VaultError::VaultLocked)?;
        let meta = session
            .index
            .entries
            .iter()
            .find(|e| e.id == item_id)
            .ok_or_else(|| VaultError::ItemNotFound(item_id.to_string()))?;

        let blob_bytes = fs::read(session.blob_path(item_id))?;
        let aad = session.blob_aad(item_id);
        let plaintext = decrypt_aes256_gcm(session.subkeys.file_key.as_bytes(), &blob_bytes, &aad)?;
        crate::doc_viewer::render_document_in_memory(
            &meta.original_filename,
            &meta.mime_type,
            &plaintext,
        )
        .map_err(VaultError::InvalidArchive)
    }

    /// Decrypt and rasterize a single 0-based PDF page strictly inside volatile RAM.
    pub fn render_item_pdf_page_in_memory(
        &self,
        item_id: &str,
        page_index: u32,
        scale: f32,
    ) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        let plaintext = self.read_item_in_memory(item_id)?;
        let png_bytes = crate::doc_viewer::render_pdf_page_png(&plaintext, page_index, scale)
            .map_err(VaultError::InvalidArchive)?;
        Ok(Zeroizing::new(png_bytes))
    }

    /// Create or update an encrypted `.docx` or `.rtf` document strictly in volatile RAM.
    /// Existing `.docx` styles, headers, footers, and embedded media are preserved on update.
    pub fn save_word_document_in_memory(
        &self,
        existing_id: Option<String>,
        filename: String,
        format: &str,
        blocks: &[crate::doc_viewer::DocBlock],
        tags: Vec<String>,
    ) -> Result<VaultItemMeta, VaultError> {
        let is_rtf =
            format.eq_ignore_ascii_case("rtf") || filename.to_ascii_lowercase().ends_with(".rtf");
        let final_name = if is_rtf {
            if filename.to_ascii_lowercase().ends_with(".rtf") {
                filename
            } else {
                format!("{filename}.rtf")
            }
        } else if filename.to_ascii_lowercase().ends_with(".docx") {
            filename
        } else {
            format!("{filename}.docx")
        };

        let encoded = if is_rtf {
            Zeroizing::new(crate::doc_viewer::encode_rtf_in_memory(blocks))
        } else {
            let existing_bytes = match existing_id.as_deref() {
                Some(id) => Some(self.read_item_in_memory(id)?),
                None => None,
            };
            let raw = crate::doc_viewer::encode_docx_in_memory(
                existing_bytes.as_deref().map(Vec::as_slice),
                &final_name,
                blocks,
            )
            .map_err(VaultError::InvalidArchive)?;
            Zeroizing::new(raw)
        };

        let mime = if is_rtf {
            "application/rtf"
        } else {
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
        };
        self.put_item(
            existing_id,
            final_name,
            mime.to_string(),
            VaultItemType::Document,
            &encoded,
            tags,
        )
    }

    /// Create or update an encrypted `.xlsx` workbook strictly in volatile RAM.
    pub fn save_spreadsheet_in_memory(
        &self,
        existing_id: Option<String>,
        filename: String,
        sheets: &[crate::doc_viewer::SpreadsheetSheet],
        tags: Vec<String>,
    ) -> Result<VaultItemMeta, VaultError> {
        let final_name = if filename.to_ascii_lowercase().ends_with(".xlsx")
            || filename.to_ascii_lowercase().ends_with(".xlsm")
        {
            filename
        } else {
            format!("{filename}.xlsx")
        };

        let existing_bytes = match existing_id.as_deref() {
            Some(id) => Some(self.read_item_in_memory(id)?),
            None => None,
        };
        let encoded = Zeroizing::new(
            crate::doc_viewer::encode_xlsx_in_memory(
                existing_bytes.as_deref().map(Vec::as_slice),
                sheets,
            )
            .map_err(VaultError::InvalidArchive)?,
        );

        self.put_item(
            existing_id,
            final_name,
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet".to_string(),
            VaultItemType::Document,
            &encoded,
            tags,
        )
    }

    /// Update slide text boxes and speaker notes inside an encrypted `.pptx` strictly in RAM.
    pub fn save_presentation_in_memory(
        &self,
        item_id: String,
        edits: &[crate::doc_viewer::SlideEditPayload],
    ) -> Result<VaultItemMeta, VaultError> {
        let (filename, mime_type, tags) = {
            let guard = self.session.read().map_err(|_| VaultError::LockPoisoned)?;
            let session = guard.as_ref().ok_or(VaultError::VaultLocked)?;
            let meta = session
                .index
                .entries
                .iter()
                .find(|e| e.id == item_id)
                .ok_or_else(|| VaultError::ItemNotFound(item_id.clone()))?;
            (
                meta.original_filename.clone(),
                meta.mime_type.clone(),
                meta.tags.clone(),
            )
        };

        let existing = self.read_item_in_memory(&item_id)?;
        let encoded = Zeroizing::new(
            crate::doc_viewer::update_pptx_in_memory(&existing, edits)
                .map_err(VaultError::InvalidArchive)?,
        );

        self.put_item(
            Some(item_id),
            filename,
            mime_type,
            VaultItemType::Document,
            &encoded,
            tags,
        )
    }

    /// Break-glass plaintext export gated by mandatory 6-digit Session PIN re-verification.
    /// Decrypts directly inside Rust into a `Zeroizing<Vec<u8>>`, writes atomically to the
    /// user-chosen destination path, and immediately zeroizes the RAM buffer without creating
    /// any Dart heap copy.
    pub fn export_item_plaintext(
        &self,
        item_id: &str,
        session_pin: &str,
        destination_path: &Path,
    ) -> Result<u64, VaultError> {
        let pin_ok = self.verify_session_pin(session_pin)?;
        if !pin_ok {
            return Err(VaultError::InvalidCredentials);
        }
        let plaintext = self.read_item_in_memory(item_id)?;
        atomic_write(destination_path, &plaintext)?;
        Ok(plaintext.len() as u64)
    }

    /// Atomically remove item from `vault_index.enc` FIRST, then wipe and unlink the blob file.
    /// Ordering index commit before blob deletion guarantees crash consistency on power loss.
    pub fn delete_item(&self, item_id: &str) -> Result<(), VaultError> {
        let mut guard = self.session.write().map_err(|_| VaultError::LockPoisoned)?;
        let session = guard.as_mut().ok_or(VaultError::VaultLocked)?;

        let before = session.index.entries.len();
        session.index.entries.retain(|e| e.id != item_id);
        if session.index.entries.len() == before {
            return Err(VaultError::ItemNotFound(item_id.to_string()));
        }
        session.persist_index()?;

        let path = session.blob_path(item_id);
        if path.exists() {
            if let Ok(meta) = fs::metadata(&path) {
                let zeros = vec![0u8; meta.len().min(4 * 1024 * 1024) as usize];
                let _ = fs::write(&path, &zeros);
            }
            let _ = fs::remove_file(&path);
        }
        Ok(())
    }

    /// Pair a hardware BLE fob (for a chosen multi-device slot `0..=3`) or enable Simulator Mode.
    /// Returns the hex-encoded 256-bit shared secret once for out-of-band fob provisioning.
    pub fn pair_ble_token(
        &self,
        device_id: String,
        device_name: String,
        simulator_mode: bool,
        device_slot: u8,
        custom_secret_hex: Option<String>,
    ) -> Result<Zeroizing<String>, VaultError> {
        if device_slot >= MAX_DEVICE_SLOTS {
            return Err(VaultError::BleAuth(BleAuthError::InvalidDeviceSlot(
                device_slot,
            )));
        }
        let mut guard = self.session.write().map_err(|_| VaultError::LockPoisoned)?;
        let session = guard.as_mut().ok_or(VaultError::VaultLocked)?;

        let secret = match custom_secret_hex.map(Zeroizing::new) {
            Some(hex_str) if !hex_str.trim().is_empty() => {
                BlePairingSecret::from_hex(hex_str.trim())?
            }
            _ => BlePairingSecret::generate(),
        };
        let secret_hex = secret.to_hex_zeroizing();

        session.index.ble_pairing = Some(BlePairingRecord {
            device_id,
            device_name,
            simulator_mode,
            device_slot,
            shared_secret_hex: (*secret_hex).clone(),
        });
        session.ble_session = Some(BleAuthSession::new(secret, device_slot)?);
        session.persist_index()?;
        Ok(secret_hex)
    }

    /// Unpair the BLE fob from the encrypted vault index.
    pub fn unpair_ble_token(&self) -> Result<(), VaultError> {
        let mut guard = self.session.write().map_err(|_| VaultError::LockPoisoned)?;
        let session = guard.as_mut().ok_or(VaultError::VaultLocked)?;
        session.index.ble_pairing = None;
        session.ble_session = None;
        session.persist_index()?;
        Ok(())
    }

    /// Issue a fresh 23-byte BLE HMAC challenge to write to the fob's `CHALLENGE` characteristic.
    pub fn ble_issue_challenge(&self) -> Result<Vec<u8>, VaultError> {
        let mut guard = self.session.write().map_err(|_| VaultError::LockPoisoned)?;
        let session = guard.as_mut().ok_or(VaultError::VaultLocked)?;
        let ble = session
            .ble_session
            .as_mut()
            .ok_or(VaultError::BleNotPaired)?;
        Ok(ble.issue_challenge(CMD_HEARTBEAT_CHALLENGE)?.to_vec())
    }

    /// Verify a 49-byte BLE heartbeat notification packet from hardware or simulator fob.
    pub fn ble_verify_heartbeat(&self, packet: &[u8]) -> Result<VerifiedHeartbeat, VaultError> {
        let mut guard = self.session.write().map_err(|_| VaultError::LockPoisoned)?;
        let session = guard.as_mut().ok_or(VaultError::VaultLocked)?;
        let ble = session
            .ble_session
            .as_mut()
            .ok_or(VaultError::BleNotPaired)?;
        Ok(ble.verify_heartbeat(packet)?)
    }

    /// Verify a signed 55-byte BLE `LOCK_NOW` panic packet.
    /// Upon cryptographic authentication, **immediately purges Master Key from Rust RAM**.
    pub fn ble_verify_and_execute_panic(
        &self,
        packet: &[u8],
    ) -> Result<VerifiedFobEvent, VaultError> {
        let mut guard = self.session.write().map_err(|_| VaultError::LockPoisoned)?;
        let session = guard.as_mut().ok_or(VaultError::VaultLocked)?;
        let ble = session
            .ble_session
            .as_mut()
            .ok_or(VaultError::BleNotPaired)?;
        let event = ble.verify_signed_event(packet, OPCODE_PANIC_LOCK_NOW)?;

        // Authenticated LOCK_NOW received -> deterministic immediate RAM purge!
        if let Some(mut purged) = guard.take() {
            purged.purge_keys();
        }
        Ok(event)
    }

    /// Verify a signed 55-byte BLE `GRACE_ACK` fob tap packet to cancel a grace warning.
    pub fn ble_verify_grace_ack(&self, packet: &[u8]) -> Result<VerifiedFobEvent, VaultError> {
        let mut guard = self.session.write().map_err(|_| VaultError::LockPoisoned)?;
        let session = guard.as_mut().ok_or(VaultError::VaultLocked)?;
        let ble = session
            .ble_session
            .as_mut()
            .ok_or(VaultError::BleNotPaired)?;
        Ok(ble.verify_signed_event(packet, OPCODE_GRACE_ACK)?)
    }

    /// Simulator helper: compute an authentic fob-signed heartbeat response using the paired secret.
    pub fn ble_simulator_respond_heartbeat(
        &self,
        challenge_packet: &[u8],
        battery_pct: u8,
        rssi_dbm: i8,
    ) -> Result<Vec<u8>, VaultError> {
        let guard = self.session.read().map_err(|_| VaultError::LockPoisoned)?;
        let session = guard.as_ref().ok_or(VaultError::VaultLocked)?;
        let pairing = session
            .index
            .ble_pairing
            .as_ref()
            .ok_or(VaultError::BleNotPaired)?;
        let secret = BlePairingSecret::from_hex(&pairing.shared_secret_hex)?;
        let resp = fob_sign_heartbeat(
            secret.as_bytes(),
            challenge_packet,
            FLAG_PROXIMITY_OK,
            battery_pct,
            rssi_dbm,
        )?;
        Ok(resp.to_vec())
    }

    /// Simulator helper: generate an authentic fob-signed `LOCK_NOW` or `GRACE_ACK` packet
    /// echoed against the active session challenge (with monotonic sequence number).
    pub fn ble_simulator_sign_event(&self, opcode: u8) -> Result<Vec<u8>, VaultError> {
        let guard = self.session.read().map_err(|_| VaultError::LockPoisoned)?;
        let session = guard.as_ref().ok_or(VaultError::VaultLocked)?;
        let pairing = session
            .index
            .ble_pairing
            .as_ref()
            .ok_or(VaultError::BleNotPaired)?;
        let ble = session
            .ble_session
            .as_ref()
            .ok_or(VaultError::BleNotPaired)?;
        let (slot, active_seq, nonce) = ble
            .current_challenge()
            .ok_or(BleAuthError::NoActiveChallenge)?;
        let next_seq = ble.last_rx_seq().max(active_seq).saturating_add(1);
        let secret = BlePairingSecret::from_hex(&pairing.shared_secret_hex)?;
        let packet = fob_sign_event(secret.as_bytes(), opcode, slot, next_seq, &nonce)?;
        Ok(packet.to_vec())
    }

    /// Export the entire encrypted vault into a portable, offline `.aegis` archive file
    /// suitable for USB-C local drive backup.
    pub fn export_aegis_archive(&self, output_path: &Path) -> Result<u64, VaultError> {
        let guard = self.session.read().map_err(|_| VaultError::LockPoisoned)?;
        let session = guard.as_ref().ok_or(VaultError::VaultLocked)?;

        let mut blobs = Vec::with_capacity(session.index.entries.len());
        for entry in &session.index.entries {
            let encrypted_blob_bytes = fs::read(session.blob_path(&entry.id))?;
            blobs.push(AegisBlobEntry {
                id: entry.id.clone(),
                encrypted_blob_bytes,
            });
        }

        let inner = AegisInnerPayload {
            index: session.index.clone(),
            blobs,
        };
        let inner_json = Zeroizing::new(serde_json::to_vec(&inner)?);
        let header_json = serde_json::to_vec(&session.header)?;
        let archive_salt = random_bytes::<SALT_LEN>();
        let archive_enc_key =
            derive_archive_envelope_key(session.subkeys.archive_key.as_bytes(), &archive_salt);

        let mut aad = Vec::with_capacity(8 + 2 + header_json.len() + SALT_LEN);
        aad.extend_from_slice(&AEGIS_MAGIC);
        aad.extend_from_slice(&AEGIS_VERSION.to_le_bytes());
        aad.extend_from_slice(&header_json);
        aad.extend_from_slice(&archive_salt);

        let encrypted_payload = encrypt_aes256_gcm(&archive_enc_key, &inner_json, &aad)?;

        let mut out =
            Vec::with_capacity(8 + 2 + 4 + header_json.len() + SALT_LEN + encrypted_payload.len());
        out.extend_from_slice(&AEGIS_MAGIC);
        out.extend_from_slice(&AEGIS_VERSION.to_le_bytes());
        out.extend_from_slice(&(header_json.len() as u32).to_le_bytes());
        out.extend_from_slice(&header_json);
        out.extend_from_slice(&archive_salt);
        out.extend_from_slice(&encrypted_payload);

        atomic_write(output_path, &out)?;
        Ok(out.len() as u64)
    }

    /// Import an offline `.aegis` encrypted archive into `target_vault_dir` using the user's
    /// BIP-39 mnemonic seed phrase, verifying outer AEAD integrity before writing any files.
    pub fn import_aegis_archive(
        &self,
        archive_path: &Path,
        target_vault_dir: &Path,
        mnemonic: &str,
    ) -> Result<VaultRuntimeStatus, VaultError> {
        let raw = fs::read(archive_path)?;
        if raw.len() < 14 + SALT_LEN {
            return Err(VaultError::InvalidArchive("archive truncated".into()));
        }
        if raw[..8] != AEGIS_MAGIC {
            return Err(VaultError::InvalidArchive("invalid YATAAGIS magic".into()));
        }
        let version = u16::from_le_bytes([raw[8], raw[9]]);
        if version != AEGIS_VERSION {
            return Err(VaultError::InvalidArchive(format!(
                "unsupported archive version {version}"
            )));
        }
        let header_len = u32::from_le_bytes([raw[10], raw[11], raw[12], raw[13]]) as usize;
        let header_end = 14usize
            .checked_add(header_len)
            .ok_or_else(|| VaultError::InvalidArchive("header length overflow".into()))?;
        let salt_end = header_end
            .checked_add(SALT_LEN)
            .ok_or_else(|| VaultError::InvalidArchive("salt offset overflow".into()))?;
        if raw.len() <= salt_end {
            return Err(VaultError::InvalidArchive("missing archive payload".into()));
        }

        let header_json = &raw[14..header_end];
        let header: VaultHeader = serde_json::from_slice(header_json)
            .map_err(|e| VaultError::InvalidArchive(e.to_string()))?;

        let mut archive_salt = [0u8; SALT_LEN];
        archive_salt.copy_from_slice(&raw[header_end..salt_end]);
        let encrypted_payload = &raw[salt_end..];

        let salt_vec = hex::decode(&header.kdf_salt_hex)
            .map_err(|_| VaultError::InvalidArchive("corrupt header salt".into()))?;
        if salt_vec.len() != SALT_LEN {
            return Err(VaultError::InvalidArchive(
                "invalid header salt length".into(),
            ));
        }
        let mut vault_salt = [0u8; SALT_LEN];
        vault_salt.copy_from_slice(&salt_vec);

        let master_key = derive_master_key(mnemonic, &vault_salt, &header.master_kdf)?;
        let subkeys = VaultSubkeys::derive_from(&master_key);
        let archive_enc_key =
            derive_archive_envelope_key(subkeys.archive_key.as_bytes(), &archive_salt);

        let mut aad = Vec::with_capacity(8 + 2 + header_json.len() + SALT_LEN);
        aad.extend_from_slice(&AEGIS_MAGIC);
        aad.extend_from_slice(&version.to_le_bytes());
        aad.extend_from_slice(header_json);
        aad.extend_from_slice(&archive_salt);

        let inner_plain = decrypt_aes256_gcm(&archive_enc_key, encrypted_payload, &aad)
            .map_err(|_| VaultError::InvalidCredentials)?;
        let inner: AegisInnerPayload = serde_json::from_slice(&inner_plain)?;

        fs::create_dir_all(target_vault_dir.join(BLOBS_DIR_NAME))?;
        atomic_write(
            &target_vault_dir.join(HEADER_FILE_NAME),
            &serde_json::to_vec_pretty(&header)?,
        )?;
        for blob in &inner.blobs {
            let dest = target_vault_dir
                .join(BLOBS_DIR_NAME)
                .join(format!("{}.enc", blob.id));
            atomic_write(&dest, &blob.encrypted_blob_bytes)?;
        }

        let ble_session = match &inner.index.ble_pairing {
            Some(rec) => Some(BleAuthSession::new(
                BlePairingSecret::from_hex(&rec.shared_secret_hex)?,
                rec.device_slot,
            )?),
            None => None,
        };

        let active = ActiveSession {
            vault_dir: target_vault_dir.to_path_buf(),
            header,
            master_key,
            subkeys,
            index: inner.index,
            ble_session,
            failed_pin_attempts: 0,
        };
        active.persist_index()?;

        let mut guard = self.session.write().map_err(|_| VaultError::LockPoisoned)?;
        *guard = Some(active);
        drop(guard);
        Ok(self.status())
    }
}

fn derive_archive_envelope_key(
    archive_subkey: &[u8; MASTER_KEY_LEN],
    archive_salt: &[u8; SALT_LEN],
) -> Zeroizing<[u8; MASTER_KEY_LEN]> {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(archive_subkey).expect("HMAC key");
    mac.update(b"YataVault-v1-AegisEnvelope");
    mac.update(archive_salt);
    let mut key = Zeroizing::new([0u8; MASTER_KEY_LEN]);
    key.copy_from_slice(&mac.finalize().into_bytes());
    key
}

/// Power-loss-safe atomic file write:
/// 1. Writes complete ciphertext to `<filename>.yatatmp` in the same directory.
/// 2. Calls `sync_all()` (`fsync` / `FlushFileBuffers`) so data hits flash before rename.
/// 3. Atomically renames temp file over `path`.
/// 4. On Unix, fsyncs the parent directory so the rename entry is durable across battery loss.
fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), std::io::Error> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let tmp = temp_path_for(path);
    {
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    #[cfg(unix)]
    if let Some(parent) = path.parent() {
        if let Ok(dir) = fs::File::open(parent) {
            let _ = dir.sync_all();
        }
    }
    Ok(())
}

fn temp_path_for(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(".yatatmp");
    PathBuf::from(os)
}

fn cleanup_orphan_temp_files(vault_dir: &Path) {
    for dir in [vault_dir.to_path_buf(), vault_dir.join(BLOBS_DIR_NAME)] {
        if let Ok(entries) = fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.extension().and_then(|e| e.to_str()) == Some("yatatmp") {
                    let _ = fs::remove_file(p);
                }
            }
        }
    }
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::generate_mnemonic;
    use tempfile::TempDir;

    #[test]
    fn full_vault_lifecycle_zero_plaintext_leak_and_cold_lock() {
        let dir = TempDir::new().unwrap();
        let manager = VaultManager::new();
        let phrase = generate_mnemonic(24).unwrap();

        let status = manager
            .create_vault(
                dir.path(),
                &phrase,
                "135790",
                VaultSecurityPolicy::default(),
                KdfParams::fast_test(),
                KdfParams::fast_test(),
            )
            .expect("create vault");
        assert!(status.is_unlocked);
        assert!(status.key_fingerprint.is_some());
        assert!(status.memory_pinned);
        assert!(status.core_dumps_disabled);

        let secret_note = b"Nuclear launch codes & cold-wallet recovery instructions";
        let meta = manager
            .put_item(
                None,
                "secret-recovery-note.md".into(),
                "text/markdown".into(),
                VaultItemType::Note,
                secret_note,
                vec!["critical".into()],
            )
            .expect("put note");

        // Verify disk filenames are strictly random UUIDs and zero plaintext/metadata leaks to disk
        let blob_entries: Vec<_> = fs::read_dir(dir.path().join(BLOBS_DIR_NAME))
            .unwrap()
            .filter_map(|e| e.ok())
            .collect();
        assert_eq!(blob_entries.len(), 1);
        let disk_name = blob_entries[0].file_name().to_string_lossy().to_string();
        assert_eq!(disk_name, format!("{}.enc", meta.id));
        assert!(!disk_name.contains("secret-recovery-note"));

        // Verify no orphan .yatatmp files remain after atomic_write
        assert!(!dir.path().join("vault_index.enc.yatatmp").exists());

        let raw_blob = fs::read(blob_entries[0].path()).unwrap();
        assert!(!raw_blob.windows(7).any(|w| w == b"Nuclear"));
        let raw_index = fs::read(dir.path().join(INDEX_FILE_NAME)).unwrap();
        assert!(!raw_index.windows(6).any(|w| w == b"secret"));
        let raw_header = fs::read_to_string(dir.path().join(HEADER_FILE_NAME)).unwrap();
        assert!(!raw_header.contains("secret-recovery-note"));
        assert!(!raw_header.contains("135790"));

        // On-the-fly in-memory decryption works
        let decrypted = manager.read_item_in_memory(&meta.id).expect("decrypt note");
        assert_eq!(&decrypted[..], secret_note);

        // Lock vault -> COLD_LOCKED purges RAM
        manager.lock_vault().expect("lock");
        assert!(!manager.is_unlocked());
        let locked_status = manager.status();
        assert!(!locked_status.memory_pinned);
        assert!(locked_status.core_dumps_disabled);
        assert!(matches!(
            manager.read_item_in_memory(&meta.id),
            Err(VaultError::VaultLocked)
        ));

        // Wrong mnemonic fails
        let wrong_phrase = generate_mnemonic(12).unwrap();
        assert!(matches!(
            manager.unlock_vault(dir.path(), &wrong_phrase),
            Err(VaultError::InvalidCredentials)
        ));

        // Correct mnemonic unlocks and restores all items
        let unlocked = manager.unlock_vault(dir.path(), &phrase).expect("unlock");
        assert!(unlocked.is_unlocked);
        assert_eq!(unlocked.item_count, 1);
        let decrypted2 = manager.read_item_in_memory(&meta.id).unwrap();
        assert_eq!(&decrypted2[..], secret_note);
    }

    #[test]
    fn atomic_pin_rotation_survives_lock_and_unlock() {
        let dir = TempDir::new().unwrap();
        let manager = VaultManager::new();
        let phrase = generate_mnemonic(12).unwrap();

        manager
            .create_vault(
                dir.path(),
                &phrase,
                "111111",
                VaultSecurityPolicy::default(),
                KdfParams::fast_test(),
                KdfParams::fast_test(),
            )
            .unwrap();

        assert!(manager.verify_session_pin("111111").unwrap());
        manager.update_session_pin("222222").unwrap();
        assert!(!manager.verify_session_pin("111111").unwrap());
        assert!(manager.verify_session_pin("222222").unwrap());

        // Simulate power-off and cold unlock; rotated PIN + salt in vault_index.enc must persist
        manager.lock_vault().unwrap();
        manager.unlock_vault(dir.path(), &phrase).unwrap();
        assert!(manager.verify_session_pin("222222").unwrap());
    }

    #[test]
    fn three_wrong_session_pins_auto_purge_ram_to_cold_locked() {
        let dir = TempDir::new().unwrap();
        let manager = VaultManager::new();
        let phrase = generate_mnemonic(12).unwrap();

        manager
            .create_vault(
                dir.path(),
                &phrase,
                "654321",
                VaultSecurityPolicy::default(),
                KdfParams::fast_test(),
                KdfParams::fast_test(),
            )
            .unwrap();

        assert!(manager.verify_session_pin("654321").unwrap());
        assert!(!manager.verify_session_pin("000001").unwrap());
        assert!(manager.is_unlocked());
        assert!(!manager.verify_session_pin("000002").unwrap());
        assert!(manager.is_unlocked());
        assert!(!manager.verify_session_pin("000003").unwrap());
        // Third consecutive failure must deterministically purge RAM
        assert!(!manager.is_unlocked());
    }

    #[test]
    fn ble_authenticated_panic_packet_immediately_purges_master_key() {
        let dir = TempDir::new().unwrap();
        let manager = VaultManager::new();
        let phrase = generate_mnemonic(24).unwrap();

        manager
            .create_vault(
                dir.path(),
                &phrase,
                "246810",
                VaultSecurityPolicy::default(),
                KdfParams::fast_test(),
                KdfParams::fast_test(),
            )
            .unwrap();

        manager
            .pair_ble_token("sim-fob-01".into(), "YataFob Sim".into(), true, 1, None)
            .expect("pair ble slot 1");

        let challenge = manager.ble_issue_challenge().unwrap();
        let hb = manager
            .ble_simulator_respond_heartbeat(&challenge, 97, -45)
            .unwrap();
        let verified_hb = manager.ble_verify_heartbeat(&hb).unwrap();
        assert_eq!(verified_hb.device_slot, 1);
        assert_eq!(verified_hb.battery_pct, 97);

        let panic_packet = manager
            .ble_simulator_sign_event(OPCODE_PANIC_LOCK_NOW)
            .unwrap();
        let ev = manager
            .ble_verify_and_execute_panic(&panic_packet)
            .expect("panic verified");
        assert_eq!(ev.opcode, OPCODE_PANIC_LOCK_NOW);
        assert_eq!(ev.device_slot, 1);
        assert!(
            !manager.is_unlocked(),
            "Authenticated BLE LOCK_NOW must immediately purge RAM to COLD_LOCKED"
        );
    }

    #[test]
    fn aegis_offline_archive_export_and_import_roundtrip() {
        let src_dir = TempDir::new().unwrap();
        let dst_dir = TempDir::new().unwrap();
        let backup_dir = TempDir::new().unwrap();
        let archive_path = backup_dir.path().join("yatavault_backup.aegis");

        let manager = VaultManager::new();
        let phrase = generate_mnemonic(24).unwrap();

        manager
            .create_vault(
                src_dir.path(),
                &phrase,
                "998877",
                VaultSecurityPolicy::default(),
                KdfParams::fast_test(),
                KdfParams::fast_test(),
            )
            .unwrap();

        let photo_bytes = vec![0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0xAA, 0xBB];
        let item = manager
            .put_item(
                None,
                "passport_scan.png".into(),
                "image/png".into(),
                VaultItemType::Photo,
                &photo_bytes,
                vec!["identity".into()],
            )
            .unwrap();

        let written = manager.export_aegis_archive(&archive_path).expect("export");
        assert!(written > 64);

        // Lock and import onto a clean device directory
        manager.lock_vault().unwrap();
        let imported = manager
            .import_aegis_archive(&archive_path, dst_dir.path(), &phrase)
            .expect("import aegis");
        assert!(imported.is_unlocked);
        assert_eq!(imported.item_count, 1);

        let restored = manager.read_item_in_memory(&item.id).unwrap();
        assert_eq!(&restored[..], &photo_bytes[..]);

        // Tampered .aegis archive must be rejected
        let mut tampered = fs::read(&archive_path).unwrap();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xFF;
        let bad_archive = backup_dir.path().join("tampered.aegis");
        fs::write(&bad_archive, tampered).unwrap();
        let dst2 = TempDir::new().unwrap();
        assert!(matches!(
            manager.import_aegis_archive(&bad_archive, dst2.path(), &phrase),
            Err(VaultError::InvalidCredentials)
        ));
    }
}
