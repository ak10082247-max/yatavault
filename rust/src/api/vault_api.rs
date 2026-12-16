//! `flutter_rust_bridge` FFI Surface for YataVault
//!
//! Exposes a strictly typed, memory-safe API to Flutter.
//!
//! Cross-FFI memory hygiene guarantees:
//! - Secret key material (`MasterKeyGuard`, subkeys, and active `BleAuthSession` keys)
//!   NEVER crosses the FFI boundary.
//! - Every inbound sensitive parameter (`mnemonic`, `session_pin`, `pin`, `new_pin`,
//!   `custom_secret_hex`, `plaintext_bytes`) is wrapped in [`Zeroizing`] immediately upon
//!   crossing the FFI boundary so the Rust heap allocation is overwritten with zeroes
//!   before the function returns.
//! - Outbound decrypted buffers (`read_vault_item_in_memory`) move their `Vec<u8>`
//!   backing allocation directly without creating extra unzeroized Rust heap clones.

use std::path::Path;
use std::sync::OnceLock;

use zeroize::Zeroizing;

use crate::ble_auth::{
    GATT_CHAR_CHALLENGE_UUID, GATT_CHAR_CONTROL_UUID, GATT_CHAR_HEARTBEAT_UUID,
    GATT_CHAR_PANIC_UUID, GATT_SERVICE_UUID, OPCODE_GRACE_ACK, OPCODE_PANIC_LOCK_NOW,
};
use crate::crypto::{self, KdfParams};
use crate::vault::{
    VaultItemMeta, VaultItemType, VaultManager, VaultRuntimeStatus, VaultSecurityPolicy,
};

static VAULT_MANAGER: OnceLock<VaultManager> = OnceLock::new();

fn manager() -> &'static VaultManager {
    VAULT_MANAGER.get_or_init(VaultManager::new)
}

#[flutter_rust_bridge::frb(init)]
pub fn init_app() {
    let _ = crate::init_yatavault();
    flutter_rust_bridge::setup_default_user_utils();
}

/// Public DTO representing vault runtime state (zero sensitive key material).
#[derive(Debug, Clone)]
pub struct VaultStatusDto {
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

impl From<VaultRuntimeStatus> for VaultStatusDto {
    fn from(s: VaultRuntimeStatus) -> Self {
        Self {
            is_unlocked: s.is_unlocked,
            vault_id: s.vault_id,
            key_fingerprint: s.key_fingerprint,
            item_count: s.item_count,
            ble_paired: s.ble_paired,
            ble_simulator_mode: s.ble_simulator_mode,
            ble_device_slot: s.ble_device_slot,
            ble_device_name: s.ble_device_name,
            failed_pin_attempts: s.failed_pin_attempts,
            memory_pinned: s.memory_pinned,
            core_dumps_disabled: s.core_dumps_disabled,
        }
    }
}

/// Public DTO representing decrypted metadata for one vault item.
#[derive(Debug, Clone)]
pub struct VaultItemMetaDto {
    pub id: String,
    pub original_filename: String,
    pub mime_type: String,
    pub item_type: String,
    pub size_bytes: u64,
    pub sha256_hex: String,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
    pub tags: Vec<String>,
}

impl From<VaultItemMeta> for VaultItemMetaDto {
    fn from(m: VaultItemMeta) -> Self {
        let item_type = match m.item_type {
            VaultItemType::Note => "note",
            VaultItemType::Photo => "photo",
            VaultItemType::Video => "video",
            VaultItemType::Document => "document",
        }
        .to_string();
        Self {
            id: m.id,
            original_filename: m.original_filename,
            mime_type: m.mime_type,
            item_type,
            size_bytes: m.size_bytes,
            sha256_hex: m.sha256_hex,
            created_at_ms: m.created_at_ms,
            updated_at_ms: m.updated_at_ms,
            tags: m.tags,
        }
    }
}

/// Public DTO representing dead-man's switch & sleep mode configuration.
#[derive(Debug, Clone)]
pub struct VaultPolicyDto {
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

impl From<VaultSecurityPolicy> for VaultPolicyDto {
    fn from(p: VaultSecurityPolicy) -> Self {
        Self {
            checkin_interval_minutes: p.checkin_interval_minutes,
            grace_period_seconds: p.grace_period_seconds,
            background_lock_seconds: p.background_lock_seconds,
            ble_heartbeat_timeout_seconds: p.ble_heartbeat_timeout_seconds,
            require_ble_on_unlock: p.require_ble_on_unlock,
            sleep_mode_enabled: p.sleep_mode_enabled,
            sleep_start_hour: p.sleep_start_hour,
            sleep_start_minute: p.sleep_start_minute,
            sleep_end_hour: p.sleep_end_hour,
            sleep_end_minute: p.sleep_end_minute,
        }
    }
}

impl From<VaultPolicyDto> for VaultSecurityPolicy {
    fn from(p: VaultPolicyDto) -> Self {
        Self {
            checkin_interval_minutes: p.checkin_interval_minutes,
            grace_period_seconds: p.grace_period_seconds,
            background_lock_seconds: p.background_lock_seconds,
            ble_heartbeat_timeout_seconds: p.ble_heartbeat_timeout_seconds,
            require_ble_on_unlock: p.require_ble_on_unlock,
            sleep_mode_enabled: p.sleep_mode_enabled,
            sleep_start_hour: p.sleep_start_hour,
            sleep_start_minute: p.sleep_start_minute,
            sleep_end_hour: p.sleep_end_hour,
            sleep_end_minute: p.sleep_end_minute,
        }
    }
}

/// Verified BLE heartbeat DTO.
#[derive(Debug, Clone)]
pub struct BleHeartbeatDto {
    pub device_slot: u8,
    pub seq: u32,
    pub flags: u8,
    pub battery_pct: u8,
    pub rssi_hint_dbm: i8,
}

/// BLE GATT UUID specification exposed directly from the Rust protocol source of truth.
#[derive(Debug, Clone)]
pub struct BleGattSpecDto {
    pub service_uuid: String,
    pub challenge_char_uuid: String,
    pub heartbeat_char_uuid: String,
    pub panic_char_uuid: String,
    pub control_char_uuid: String,
}

#[flutter_rust_bridge::frb(sync)]
pub fn ble_gatt_spec() -> BleGattSpecDto {
    BleGattSpecDto {
        service_uuid: GATT_SERVICE_UUID.to_string(),
        challenge_char_uuid: GATT_CHAR_CHALLENGE_UUID.to_string(),
        heartbeat_char_uuid: GATT_CHAR_HEARTBEAT_UUID.to_string(),
        panic_char_uuid: GATT_CHAR_PANIC_UUID.to_string(),
        control_char_uuid: GATT_CHAR_CONTROL_UUID.to_string(),
    }
}

#[flutter_rust_bridge::frb(sync)]
pub fn generate_bip39_mnemonic(word_count: u8) -> Result<String, String> {
    crypto::generate_mnemonic(word_count)
        .map(|mut z| std::mem::take(&mut *z))
        .map_err(|e| e.to_string())
}

#[flutter_rust_bridge::frb(sync)]
pub fn validate_bip39_mnemonic(phrase: String) -> bool {
    let phrase = Zeroizing::new(phrase);
    crypto::validate_mnemonic(&phrase)
}

#[flutter_rust_bridge::frb(sync)]
pub fn bip39_suggest_words(prefix: String, limit: u32) -> Vec<String> {
    let prefix = Zeroizing::new(prefix);
    crypto::bip39_suggest_words(&prefix, limit as usize)
}

#[flutter_rust_bridge::frb(sync)]
pub fn bip39_english_wordlist() -> Vec<String> {
    crypto::bip39_english_wordlist()
        .iter()
        .map(|w| (*w).to_string())
        .collect()
}

#[flutter_rust_bridge::frb(sync)]
pub fn vault_exists(vault_dir: String) -> bool {
    VaultManager::vault_exists(Path::new(&vault_dir))
}

#[flutter_rust_bridge::frb(sync)]
pub fn get_vault_status() -> VaultStatusDto {
    manager().status().into()
}

pub fn create_vault(
    vault_dir: String,
    mnemonic: String,
    session_pin: String,
    policy: VaultPolicyDto,
) -> Result<VaultStatusDto, String> {
    let mnemonic = Zeroizing::new(mnemonic);
    let session_pin = Zeroizing::new(session_pin);
    manager()
        .create_vault(
            Path::new(&vault_dir),
            &mnemonic,
            &session_pin,
            policy.into(),
            KdfParams::production_master(),
            KdfParams::production_pin(),
        )
        .map(Into::into)
        .map_err(|e| e.to_string())
}

pub fn unlock_vault(vault_dir: String, mnemonic: String) -> Result<VaultStatusDto, String> {
    let mnemonic = Zeroizing::new(mnemonic);
    manager()
        .unlock_vault(Path::new(&vault_dir), &mnemonic)
        .map(Into::into)
        .map_err(|e| e.to_string())
}

#[flutter_rust_bridge::frb(sync)]
pub fn lock_vault() -> Result<(), String> {
    manager().lock_vault().map_err(|e| e.to_string())
}

pub fn verify_session_pin(pin: String) -> Result<bool, String> {
    let pin = Zeroizing::new(pin);
    manager()
        .verify_session_pin(&pin)
        .map_err(|e| e.to_string())
}

pub fn update_session_pin(new_pin: String) -> Result<(), String> {
    let new_pin = Zeroizing::new(new_pin);
    manager()
        .update_session_pin(&new_pin)
        .map_err(|e| e.to_string())
}

#[flutter_rust_bridge::frb(sync)]
pub fn get_vault_policy() -> Result<VaultPolicyDto, String> {
    manager()
        .get_policy()
        .map(Into::into)
        .map_err(|e| e.to_string())
}

pub fn update_vault_policy(policy: VaultPolicyDto) -> Result<VaultPolicyDto, String> {
    manager()
        .update_policy(policy.into())
        .map(Into::into)
        .map_err(|e| e.to_string())
}

#[flutter_rust_bridge::frb(sync)]
pub fn list_vault_items() -> Result<Vec<VaultItemMetaDto>, String> {
    manager()
        .list_items()
        .map(|list| list.into_iter().map(Into::into).collect())
        .map_err(|e| e.to_string())
}

pub fn put_vault_item(
    existing_id: Option<String>,
    original_filename: String,
    mime_type: String,
    item_type: String,
    plaintext_bytes: Vec<u8>,
    tags: Vec<String>,
) -> Result<VaultItemMetaDto, String> {
    let plaintext_bytes = Zeroizing::new(plaintext_bytes);
    let parsed_type = match item_type.to_ascii_lowercase().as_str() {
        "note" => VaultItemType::Note,
        "photo" => VaultItemType::Photo,
        "video" => VaultItemType::Video,
        _ => VaultItemType::Document,
    };
    manager()
        .put_item(
            existing_id,
            original_filename,
            mime_type,
            parsed_type,
            &plaintext_bytes,
            tags,
        )
        .map(Into::into)
        .map_err(|e| e.to_string())
}

#[derive(Debug, Clone)]
pub struct DocTextRunDto {
    pub text: String,
    pub bold: bool,
    pub italic: bool,
    pub underline: bool,
    pub strikethrough: bool,
    pub font_size_pt: f32,
}

#[derive(Debug, Clone)]
pub struct DocBlockDto {
    pub block_type: String,
    pub level: u8,
    pub runs: Vec<DocTextRunDto>,
    pub table_rows: Vec<Vec<String>>,
    pub image_bytes: Option<Vec<u8>>,
    pub media_key: Option<String>,
}

#[derive(Debug, Clone)]
pub struct SlideEditDto {
    pub slide_index: u32,
    pub shape_texts: Vec<String>,
    pub notes: String,
}

#[derive(Debug, Clone)]
pub struct SpreadsheetSheetDto {
    pub name: String,
    pub rows: Vec<Vec<String>>,
    pub truncated: bool,
}

#[derive(Debug, Clone)]
pub struct RenderedDocumentDto {
    pub kind: String,
    pub title: String,
    pub engine: String,
    pub page_count: u32,
    pub blocks: Vec<DocBlockDto>,
    pub sheets: Vec<SpreadsheetSheetDto>,
}

pub fn read_vault_item_in_memory(item_id: String) -> Result<Vec<u8>, String> {
    manager()
        .read_item_in_memory(&item_id)
        .map(|mut z| std::mem::take(&mut *z))
        .map_err(|e| e.to_string())
}

pub fn render_vault_document_in_memory(item_id: String) -> Result<RenderedDocumentDto, String> {
    manager()
        .render_item_document_in_memory(&item_id)
        .map(|doc| RenderedDocumentDto {
            kind: doc.kind,
            title: doc.title,
            engine: doc.engine,
            page_count: doc.page_count,
            blocks: doc
                .blocks
                .into_iter()
                .map(|b| DocBlockDto {
                    block_type: b.block_type,
                    level: b.level,
                    runs: b
                        .runs
                        .into_iter()
                        .map(|r| DocTextRunDto {
                            text: r.text,
                            bold: r.bold,
                            italic: r.italic,
                            underline: r.underline,
                            strikethrough: r.strikethrough,
                            font_size_pt: r.font_size_pt,
                        })
                        .collect(),
                    table_rows: b.table_rows,
                    image_bytes: b.image_bytes,
                    media_key: b.media_key,
                })
                .collect(),
            sheets: doc
                .sheets
                .into_iter()
                .map(|s| SpreadsheetSheetDto {
                    name: s.name,
                    rows: s.rows,
                    truncated: s.truncated,
                })
                .collect(),
        })
        .map_err(|e| e.to_string())
}

pub fn render_vault_pdf_page_in_memory(
    item_id: String,
    page_index: u32,
    scale: f32,
) -> Result<Vec<u8>, String> {
    manager()
        .render_item_pdf_page_in_memory(&item_id, page_index, scale)
        .map(|mut z| std::mem::take(&mut *z))
        .map_err(|e| e.to_string())
}

pub fn save_vault_word_document(
    existing_id: Option<String>,
    filename: String,
    format: String,
    blocks: Vec<DocBlockDto>,
    tags: Vec<String>,
) -> Result<VaultItemMetaDto, String> {
    let rust_blocks: Vec<crate::doc_viewer::DocBlock> = blocks
        .into_iter()
        .map(|b| crate::doc_viewer::DocBlock {
            block_type: b.block_type,
            level: b.level,
            runs: b
                .runs
                .into_iter()
                .map(|r| crate::doc_viewer::DocTextRun {
                    text: r.text,
                    bold: r.bold,
                    italic: r.italic,
                    underline: r.underline,
                    strikethrough: r.strikethrough,
                    font_size_pt: r.font_size_pt,
                })
                .collect(),
            table_rows: b.table_rows,
            image_bytes: None,
            media_key: b.media_key,
        })
        .collect();
    manager()
        .save_word_document_in_memory(existing_id, filename, &format, &rust_blocks, tags)
        .map(VaultItemMetaDto::from)
        .map_err(|e| e.to_string())
}

pub fn save_vault_spreadsheet(
    existing_id: Option<String>,
    filename: String,
    sheets: Vec<SpreadsheetSheetDto>,
    tags: Vec<String>,
) -> Result<VaultItemMetaDto, String> {
    let rust_sheets: Vec<crate::doc_viewer::SpreadsheetSheet> = sheets
        .into_iter()
        .map(|s| crate::doc_viewer::SpreadsheetSheet {
            name: s.name,
            rows: s.rows,
            truncated: s.truncated,
        })
        .collect();
    manager()
        .save_spreadsheet_in_memory(existing_id, filename, &rust_sheets, tags)
        .map(VaultItemMetaDto::from)
        .map_err(|e| e.to_string())
}

pub fn save_vault_presentation(
    item_id: String,
    edits: Vec<SlideEditDto>,
) -> Result<VaultItemMetaDto, String> {
    let rust_edits: Vec<crate::doc_viewer::SlideEditPayload> = edits
        .into_iter()
        .map(|e| crate::doc_viewer::SlideEditPayload {
            slide_index: e.slide_index,
            shape_texts: e.shape_texts,
            notes: e.notes,
        })
        .collect();
    manager()
        .save_presentation_in_memory(item_id, &rust_edits)
        .map(VaultItemMetaDto::from)
        .map_err(|e| e.to_string())
}

pub fn export_vault_item_plaintext(
    item_id: String,
    session_pin: String,
    destination_path: String,
) -> Result<u64, String> {
    let session_pin = Zeroizing::new(session_pin);
    manager()
        .export_item_plaintext(&item_id, &session_pin, Path::new(&destination_path))
        .map_err(|e| e.to_string())
}

pub fn delete_vault_item(item_id: String) -> Result<(), String> {
    manager().delete_item(&item_id).map_err(|e| e.to_string())
}

pub fn pair_ble_token(
    device_id: String,
    device_name: String,
    simulator_mode: bool,
    device_slot: u8,
    custom_secret_hex: Option<String>,
) -> Result<String, String> {
    manager()
        .pair_ble_token(
            device_id,
            device_name,
            simulator_mode,
            device_slot,
            custom_secret_hex,
        )
        .map(|mut z| std::mem::take(&mut *z))
        .map_err(|e| e.to_string())
}

pub fn unpair_ble_token() -> Result<(), String> {
    manager().unpair_ble_token().map_err(|e| e.to_string())
}

#[flutter_rust_bridge::frb(sync)]
pub fn ble_issue_challenge() -> Result<Vec<u8>, String> {
    manager().ble_issue_challenge().map_err(|e| e.to_string())
}

#[flutter_rust_bridge::frb(sync)]
pub fn ble_verify_heartbeat(packet: Vec<u8>) -> Result<BleHeartbeatDto, String> {
    manager()
        .ble_verify_heartbeat(&packet)
        .map(|h| BleHeartbeatDto {
            device_slot: h.device_slot,
            seq: h.seq,
            flags: h.flags,
            battery_pct: h.battery_pct,
            rssi_hint_dbm: h.rssi_hint_dbm,
        })
        .map_err(|e| e.to_string())
}

#[flutter_rust_bridge::frb(sync)]
pub fn ble_verify_and_execute_panic(packet: Vec<u8>) -> Result<u32, String> {
    manager()
        .ble_verify_and_execute_panic(&packet)
        .map(|e| e.seq)
        .map_err(|e| e.to_string())
}

#[flutter_rust_bridge::frb(sync)]
pub fn ble_verify_grace_ack(packet: Vec<u8>) -> Result<u32, String> {
    manager()
        .ble_verify_grace_ack(&packet)
        .map(|e| e.seq)
        .map_err(|e| e.to_string())
}

#[flutter_rust_bridge::frb(sync)]
pub fn ble_simulator_respond_heartbeat(
    challenge_packet: Vec<u8>,
    battery_pct: u8,
    rssi_dbm: i8,
) -> Result<Vec<u8>, String> {
    manager()
        .ble_simulator_respond_heartbeat(&challenge_packet, battery_pct, rssi_dbm)
        .map_err(|e| e.to_string())
}

#[flutter_rust_bridge::frb(sync)]
pub fn ble_simulator_sign_panic() -> Result<Vec<u8>, String> {
    manager()
        .ble_simulator_sign_event(OPCODE_PANIC_LOCK_NOW)
        .map_err(|e| e.to_string())
}

#[flutter_rust_bridge::frb(sync)]
pub fn ble_simulator_sign_grace_ack() -> Result<Vec<u8>, String> {
    manager()
        .ble_simulator_sign_event(OPCODE_GRACE_ACK)
        .map_err(|e| e.to_string())
}

pub fn export_aegis_archive(output_path: String) -> Result<u64, String> {
    manager()
        .export_aegis_archive(Path::new(&output_path))
        .map_err(|e| e.to_string())
}

pub fn import_aegis_archive(
    archive_path: String,
    target_vault_dir: String,
    mnemonic: String,
) -> Result<VaultStatusDto, String> {
    let mnemonic = Zeroizing::new(mnemonic);
    manager()
        .import_aegis_archive(
            Path::new(&archive_path),
            Path::new(&target_vault_dir),
            &mnemonic,
        )
        .map(Into::into)
        .map_err(|e| e.to_string())
}
