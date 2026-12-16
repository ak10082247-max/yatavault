//! YataVault BLE Proximity & Panic Button Cryptographic Protocol (v2 Multi-Device)
//!
//! Implements the exact byte-level GATT protocol specified in `SPEC_BLE_PROTOCOL.md`:
//! - Multi-device pairing slots (`0..=3`) allowing a single ESP32-C3 / nRF52 keyfob
//!   to protect up to 4 devices simultaneously with independent per-device 256-bit secrets.
//! - HMAC-SHA256 authenticated challenge-response proximity heartbeats.
//! - Signed challenge-response `LOCK_NOW` (`0xFF`) panic trigger packets.
//! - Signed challenge-response `GRACE_ACK` (`0xA5`) fob acknowledgment packets.
//! - Monotonic sequence counters mutated ONLY after HMAC-SHA256 verification succeeds,
//!   preventing unauthenticated packet-spam desynchronization DoS.
//! - Constant-time MAC and challenge verification via [`subtle::ConstantTimeEq`].

use hmac::{Hmac, Mac};
use rand::{rngs::OsRng, RngCore};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::crypto::PinnedSecret;

type HmacSha256 = Hmac<Sha256>;

/// GATT Service and Characteristic UUIDs for YataVault BLE Fob.
pub const GATT_SERVICE_UUID: &str = "7a8f0001-4b6c-4e1a-9d2b-596174615631";
pub const GATT_CHAR_CHALLENGE_UUID: &str = "7a8f0002-4b6c-4e1a-9d2b-596174615631";
pub const GATT_CHAR_HEARTBEAT_UUID: &str = "7a8f0003-4b6c-4e1a-9d2b-596174615631";
pub const GATT_CHAR_PANIC_UUID: &str = "7a8f0004-4b6c-4e1a-9d2b-596174615631";
pub const GATT_CHAR_CONTROL_UUID: &str = "7a8f0005-4b6c-4e1a-9d2b-596174615631";

/// Protocol v2 adds an explicit `device_slot` (0..=3) bound inside every HMAC preimage.
pub const PROTOCOL_VERSION: u8 = 0x02;
pub const MAX_DEVICE_SLOTS: u8 = 4;

pub const CMD_HEARTBEAT_CHALLENGE: u8 = 0x01;
pub const CMD_PANIC_ARM_CHALLENGE: u8 = 0x02;

pub const OPCODE_PANIC_LOCK_NOW: u8 = 0xFF;
pub const OPCODE_GRACE_ACK: u8 = 0xA5;

pub const FLAG_PROXIMITY_OK: u8 = 0x01;
pub const FLAG_BUTTON_HELD: u8 = 0x02;
pub const FLAG_LOW_BATTERY: u8 = 0x04;

pub const CHALLENGE_PACKET_LEN: usize = 23;
pub const HEARTBEAT_PACKET_LEN: usize = 49;
pub const EVENT_PACKET_LEN: usize = 55;
pub const PAIRING_SECRET_LEN: usize = 32;
pub const CHALLENGE_NONCE_LEN: usize = 16;
pub const FOB_NONCE_LEN: usize = 8;

const DOMAIN_HEARTBEAT: &[u8] = b"YATA-BLE-HB-V2";
const DOMAIN_PANIC: &[u8] = b"YATA-BLE-PANIC-V2";
const DOMAIN_GRACE_ACK: &[u8] = b"YATA-BLE-ACK-V2";

#[derive(Debug, Error, PartialEq, Eq)]
pub enum BleAuthError {
    #[error("malformed BLE packet length: expected {expected}, got {actual}")]
    InvalidLength { expected: usize, actual: usize },
    #[error("unsupported BLE protocol version: 0x{0:02x}")]
    UnsupportedVersion(u8),
    #[error("invalid device slot: {0} (must be 0..3)")]
    InvalidDeviceSlot(u8),
    #[error("device slot mismatch: expected slot {expected}, got slot {actual}")]
    DeviceSlotMismatch { expected: u8, actual: u8 },
    #[error("unexpected opcode: 0x{0:02x}")]
    UnexpectedOpcode(u8),
    #[error("replay or out-of-order sequence detected (seq={seq}, last_rx={last_rx})")]
    ReplayDetected { seq: u32, last_rx: u32 },
    #[error("sequence counter exhausted (u32::MAX reached); reconnect or re-pair session")]
    SequenceExhausted,
    #[error("challenge mismatch (response does not match active challenge)")]
    ChallengeMismatch,
    #[error("HMAC-SHA256 authentication failed (possible spoofing attempt)")]
    InvalidMac,
    #[error("no active BLE challenge has been issued yet")]
    NoActiveChallenge,
}

/// 256-bit shared secret between one YataVault host device slot and the companion BLE fob.
/// Held in a dedicated non-pageable [`PinnedSecret`] page and deterministically zeroized on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct BlePairingSecret {
    secret: PinnedSecret<PAIRING_SECRET_LEN>,
}

impl BlePairingSecret {
    pub fn generate() -> Self {
        let mut secret = PinnedSecret::<PAIRING_SECRET_LEN>::new_zeroed();
        OsRng.fill_bytes(secret.as_mut_bytes());
        Self { secret }
    }

    pub fn from_bytes(raw: [u8; PAIRING_SECRET_LEN]) -> Self {
        Self {
            secret: PinnedSecret::new(raw),
        }
    }

    pub fn from_hex(s: &str) -> Result<Self, BleAuthError> {
        let decoded = Zeroizing::new(hex::decode(s).map_err(|_| BleAuthError::InvalidLength {
            expected: PAIRING_SECRET_LEN,
            actual: 0,
        })?);
        if decoded.len() != PAIRING_SECRET_LEN {
            return Err(BleAuthError::InvalidLength {
                expected: PAIRING_SECRET_LEN,
                actual: decoded.len(),
            });
        }
        let mut secret = PinnedSecret::<PAIRING_SECRET_LEN>::new_zeroed();
        secret.as_mut_bytes().copy_from_slice(&decoded);
        Ok(Self { secret })
    }

    pub fn as_bytes(&self) -> &[u8; PAIRING_SECRET_LEN] {
        self.secret.as_bytes()
    }

    pub fn is_pinned(&self) -> bool {
        self.secret.is_pinned()
    }

    pub fn to_hex_zeroizing(&self) -> Zeroizing<String> {
        Zeroizing::new(hex::encode(&self.secret.as_bytes()[..]))
    }

    pub fn clone_secret(&self) -> Self {
        let mut copy = PinnedSecret::<PAIRING_SECRET_LEN>::new_zeroed();
        copy.as_mut_bytes().copy_from_slice(self.secret.as_bytes());
        Self { secret: copy }
    }
}

/// Verified heartbeat metadata returned to the state machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedHeartbeat {
    pub device_slot: u8,
    pub seq: u32,
    pub flags: u8,
    pub battery_pct: u8,
    pub rssi_hint_dbm: i8,
}

/// Verified panic or grace-ack event packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedFobEvent {
    pub device_slot: u8,
    pub opcode: u8,
    pub seq: u32,
}

/// Central-side authenticated BLE session state (held strictly in volatile RAM).
///
/// Security invariant: `last_rx_seq` and `next_tx_seq` are NEVER modified during
/// inbound packet validation until AFTER constant-time HMAC-SHA256 verification
/// succeeds. An attacker spamming malformed or spoofed packets cannot advance
/// or desynchronize the sequence counter.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct BleAuthSession {
    secret: BlePairingSecret,
    device_slot: u8,
    next_tx_seq: u32,
    last_rx_seq: u32,
    active_challenge: [u8; CHALLENGE_NONCE_LEN],
    active_challenge_seq: u32,
    has_active_challenge: bool,
}

impl BleAuthSession {
    pub fn new(secret: BlePairingSecret, device_slot: u8) -> Result<Self, BleAuthError> {
        if device_slot >= MAX_DEVICE_SLOTS {
            return Err(BleAuthError::InvalidDeviceSlot(device_slot));
        }
        Ok(Self {
            secret,
            device_slot,
            next_tx_seq: 1,
            last_rx_seq: 0,
            active_challenge: [0u8; CHALLENGE_NONCE_LEN],
            active_challenge_seq: 0,
            has_active_challenge: false,
        })
    }

    pub fn device_slot(&self) -> u8 {
        self.device_slot
    }

    pub fn is_secret_pinned(&self) -> bool {
        self.secret.is_pinned()
    }

    pub fn last_rx_seq(&self) -> u32 {
        self.last_rx_seq
    }

    /// Issue a fresh 23-byte challenge packet to write to `GATT_CHAR_CHALLENGE_UUID`.
    ///
    /// Format: `[version(1)=0x02 | cmd(1) | device_slot(1) | seq(4 LE) | challenge_nonce(16)]`.
    pub fn issue_challenge(&mut self, cmd: u8) -> Result<[u8; CHALLENGE_PACKET_LEN], BleAuthError> {
        if self.next_tx_seq == u32::MAX {
            return Err(BleAuthError::SequenceExhausted);
        }
        let seq = self.next_tx_seq;
        self.next_tx_seq = seq.saturating_add(1);

        let mut nonce = [0u8; CHALLENGE_NONCE_LEN];
        OsRng.fill_bytes(&mut nonce);

        self.active_challenge = nonce;
        self.active_challenge_seq = seq;
        self.has_active_challenge = true;

        let mut packet = [0u8; CHALLENGE_PACKET_LEN];
        packet[0] = PROTOCOL_VERSION;
        packet[1] = cmd;
        packet[2] = self.device_slot;
        packet[3..7].copy_from_slice(&seq.to_le_bytes());
        packet[7..23].copy_from_slice(&nonce);
        Ok(packet)
    }

    /// Return the currently armed `(device_slot, seq, challenge_nonce)` for fob event verification.
    pub fn current_challenge(&self) -> Option<(u8, u32, [u8; CHALLENGE_NONCE_LEN])> {
        if self.has_active_challenge {
            Some((
                self.device_slot,
                self.active_challenge_seq,
                self.active_challenge,
            ))
        } else {
            None
        }
    }

    /// Verify an incoming 49-byte heartbeat notification from `GATT_CHAR_HEARTBEAT_UUID`.
    ///
    /// Format: `[version(1) | flags(1) | device_slot(1) | seq(4 LE) | fob_nonce(8) | battery(1) | rssi(1) | hmac(32)]`.
    pub fn verify_heartbeat(&mut self, packet: &[u8]) -> Result<VerifiedHeartbeat, BleAuthError> {
        if !self.has_active_challenge {
            return Err(BleAuthError::NoActiveChallenge);
        }
        if packet.len() != HEARTBEAT_PACKET_LEN {
            return Err(BleAuthError::InvalidLength {
                expected: HEARTBEAT_PACKET_LEN,
                actual: packet.len(),
            });
        }
        let version = packet[0];
        if version != PROTOCOL_VERSION {
            return Err(BleAuthError::UnsupportedVersion(version));
        }
        let flags = packet[1];
        let slot = packet[2];
        if slot != self.device_slot {
            return Err(BleAuthError::DeviceSlotMismatch {
                expected: self.device_slot,
                actual: slot,
            });
        }
        let seq = u32::from_le_bytes([packet[3], packet[4], packet[5], packet[6]]);
        if seq <= self.last_rx_seq {
            return Err(BleAuthError::ReplayDetected {
                seq,
                last_rx: self.last_rx_seq,
            });
        }
        if seq != self.active_challenge_seq {
            return Err(BleAuthError::ChallengeMismatch);
        }

        let fob_nonce: [u8; FOB_NONCE_LEN] = packet[7..15].try_into().unwrap();
        let battery_pct = packet[15];
        let rssi_hint_raw = packet[16];
        let provided_mac = &packet[17..49];

        let expected_mac = compute_heartbeat_mac(
            self.secret.as_bytes(),
            version,
            flags,
            slot,
            seq,
            &self.active_challenge,
            &fob_nonce,
            battery_pct,
            rssi_hint_raw,
        );

        // Constant-time MAC verification MUST succeed before advancing sequence state.
        if !bool::from(expected_mac.ct_eq(provided_mac)) {
            return Err(BleAuthError::InvalidMac);
        }

        self.last_rx_seq = seq;
        Ok(VerifiedHeartbeat {
            device_slot: slot,
            seq,
            flags,
            battery_pct,
            rssi_hint_dbm: rssi_hint_raw as i8,
        })
    }

    /// Verify a signed 55-byte `LOCK_NOW` panic packet from `GATT_CHAR_PANIC_UUID`
    /// or a `GRACE_ACK` packet from `GATT_CHAR_CONTROL_UUID`.
    ///
    /// Format: `[version(1) | opcode(1) | device_slot(1) | seq(4 LE) | challenge_echo(16) | hmac(32)]`.
    pub fn verify_signed_event(
        &mut self,
        packet: &[u8],
        expected_opcode: u8,
    ) -> Result<VerifiedFobEvent, BleAuthError> {
        if !self.has_active_challenge {
            return Err(BleAuthError::NoActiveChallenge);
        }
        if packet.len() != EVENT_PACKET_LEN {
            return Err(BleAuthError::InvalidLength {
                expected: EVENT_PACKET_LEN,
                actual: packet.len(),
            });
        }
        let version = packet[0];
        if version != PROTOCOL_VERSION {
            return Err(BleAuthError::UnsupportedVersion(version));
        }
        let opcode = packet[1];
        if opcode != expected_opcode {
            return Err(BleAuthError::UnexpectedOpcode(opcode));
        }
        let slot = packet[2];
        if slot != self.device_slot {
            return Err(BleAuthError::DeviceSlotMismatch {
                expected: self.device_slot,
                actual: slot,
            });
        }
        let seq = u32::from_le_bytes([packet[3], packet[4], packet[5], packet[6]]);
        if seq <= self.last_rx_seq {
            return Err(BleAuthError::ReplayDetected {
                seq,
                last_rx: self.last_rx_seq,
            });
        }
        let echoed_challenge: [u8; CHALLENGE_NONCE_LEN] = packet[7..23].try_into().unwrap();
        if !bool::from(echoed_challenge.ct_eq(&self.active_challenge)) {
            return Err(BleAuthError::ChallengeMismatch);
        }
        let provided_mac = &packet[23..55];
        let domain = match opcode {
            OPCODE_PANIC_LOCK_NOW => DOMAIN_PANIC,
            OPCODE_GRACE_ACK => DOMAIN_GRACE_ACK,
            other => return Err(BleAuthError::UnexpectedOpcode(other)),
        };

        let expected_mac = compute_event_mac(
            self.secret.as_bytes(),
            domain,
            version,
            opcode,
            slot,
            seq,
            &echoed_challenge,
        );

        // Constant-time MAC verification MUST succeed before advancing sequence state.
        if !bool::from(expected_mac.ct_eq(provided_mac)) {
            return Err(BleAuthError::InvalidMac);
        }

        self.last_rx_seq = seq;
        if self.next_tx_seq <= seq {
            self.next_tx_seq = seq.saturating_add(1);
        }
        Ok(VerifiedFobEvent {
            device_slot: slot,
            opcode,
            seq,
        })
    }
}

/// Fob-side helper (used by the built-in BLE Token Simulator Mode & firmware parity tests)
/// to construct a cryptographically valid 49-byte heartbeat response for a 23-byte challenge.
pub fn fob_sign_heartbeat(
    secret: &[u8; PAIRING_SECRET_LEN],
    challenge_packet: &[u8],
    flags: u8,
    battery_pct: u8,
    rssi_hint_dbm: i8,
) -> Result<[u8; HEARTBEAT_PACKET_LEN], BleAuthError> {
    if challenge_packet.len() != CHALLENGE_PACKET_LEN {
        return Err(BleAuthError::InvalidLength {
            expected: CHALLENGE_PACKET_LEN,
            actual: challenge_packet.len(),
        });
    }
    let version = challenge_packet[0];
    if version != PROTOCOL_VERSION {
        return Err(BleAuthError::UnsupportedVersion(version));
    }
    let slot = challenge_packet[2];
    if slot >= MAX_DEVICE_SLOTS {
        return Err(BleAuthError::InvalidDeviceSlot(slot));
    }
    let seq = u32::from_le_bytes([
        challenge_packet[3],
        challenge_packet[4],
        challenge_packet[5],
        challenge_packet[6],
    ]);
    let challenge_nonce: [u8; CHALLENGE_NONCE_LEN] = challenge_packet[7..23].try_into().unwrap();
    let mut fob_nonce = [0u8; FOB_NONCE_LEN];
    OsRng.fill_bytes(&mut fob_nonce);
    let rssi_raw = rssi_hint_dbm as u8;

    let mac = compute_heartbeat_mac(
        secret,
        version,
        flags,
        slot,
        seq,
        &challenge_nonce,
        &fob_nonce,
        battery_pct,
        rssi_raw,
    );

    let mut packet = [0u8; HEARTBEAT_PACKET_LEN];
    packet[0] = version;
    packet[1] = flags;
    packet[2] = slot;
    packet[3..7].copy_from_slice(&seq.to_le_bytes());
    packet[7..15].copy_from_slice(&fob_nonce);
    packet[15] = battery_pct;
    packet[16] = rssi_raw;
    packet[17..49].copy_from_slice(&mac);
    Ok(packet)
}

/// Fob-side helper to sign an immediate `LOCK_NOW` panic packet (`0xFF`) or `GRACE_ACK` (`0xA5`).
pub fn fob_sign_event(
    secret: &[u8; PAIRING_SECRET_LEN],
    opcode: u8,
    device_slot: u8,
    seq: u32,
    challenge_nonce: &[u8; CHALLENGE_NONCE_LEN],
) -> Result<[u8; EVENT_PACKET_LEN], BleAuthError> {
    if device_slot >= MAX_DEVICE_SLOTS {
        return Err(BleAuthError::InvalidDeviceSlot(device_slot));
    }
    let domain = match opcode {
        OPCODE_PANIC_LOCK_NOW => DOMAIN_PANIC,
        OPCODE_GRACE_ACK => DOMAIN_GRACE_ACK,
        other => return Err(BleAuthError::UnexpectedOpcode(other)),
    };
    let mac = compute_event_mac(
        secret,
        domain,
        PROTOCOL_VERSION,
        opcode,
        device_slot,
        seq,
        challenge_nonce,
    );
    let mut packet = [0u8; EVENT_PACKET_LEN];
    packet[0] = PROTOCOL_VERSION;
    packet[1] = opcode;
    packet[2] = device_slot;
    packet[3..7].copy_from_slice(&seq.to_le_bytes());
    packet[7..23].copy_from_slice(challenge_nonce);
    packet[23..55].copy_from_slice(&mac);
    Ok(packet)
}

#[allow(clippy::too_many_arguments)]
fn compute_heartbeat_mac(
    secret: &[u8; PAIRING_SECRET_LEN],
    version: u8,
    flags: u8,
    device_slot: u8,
    seq: u32,
    challenge_nonce: &[u8; CHALLENGE_NONCE_LEN],
    fob_nonce: &[u8; FOB_NONCE_LEN],
    battery_pct: u8,
    rssi_raw: u8,
) -> [u8; 32] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(secret).expect("HMAC key");
    mac.update(DOMAIN_HEARTBEAT);
    mac.update(&[version, flags, device_slot]);
    mac.update(&seq.to_le_bytes());
    mac.update(challenge_nonce);
    mac.update(fob_nonce);
    mac.update(&[battery_pct, rssi_raw]);
    mac.finalize().into_bytes().into()
}

fn compute_event_mac(
    secret: &[u8; PAIRING_SECRET_LEN],
    domain: &[u8],
    version: u8,
    opcode: u8,
    device_slot: u8,
    seq: u32,
    challenge_nonce: &[u8; CHALLENGE_NONCE_LEN],
) -> [u8; 32] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(secret).expect("HMAC key");
    mac.update(domain);
    mac.update(&[version, opcode, device_slot]);
    mac.update(&seq.to_le_bytes());
    mac.update(challenge_nonce);
    mac.finalize().into_bytes().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn heartbeat_challenge_response_succeeds_and_blocks_replay() {
        let secret = BlePairingSecret::generate();
        let secret_copy = *secret.as_bytes();
        let mut session = BleAuthSession::new(secret, 0).unwrap();

        let challenge = session.issue_challenge(CMD_HEARTBEAT_CHALLENGE).unwrap();
        let resp =
            fob_sign_heartbeat(&secret_copy, &challenge, FLAG_PROXIMITY_OK, 94, -52).unwrap();

        let verified = session.verify_heartbeat(&resp).expect("valid heartbeat");
        assert_eq!(verified.device_slot, 0);
        assert_eq!(verified.seq, 1);
        assert_eq!(verified.battery_pct, 94);
        assert_eq!(verified.rssi_hint_dbm, -52);

        // Exact replay must be rejected
        assert!(matches!(
            session.verify_heartbeat(&resp),
            Err(BleAuthError::ReplayDetected { seq: 1, last_rx: 1 })
        ));
    }

    #[test]
    fn spoofed_mac_heartbeat_and_panic_are_rejected() {
        let real_secret = BlePairingSecret::generate();
        let attacker_secret = [0x99u8; PAIRING_SECRET_LEN];
        let mut session = BleAuthSession::new(real_secret, 0).unwrap();

        let challenge = session.issue_challenge(CMD_HEARTBEAT_CHALLENGE).unwrap();
        let spoofed_hb =
            fob_sign_heartbeat(&attacker_secret, &challenge, FLAG_PROXIMITY_OK, 80, -40).unwrap();
        assert_eq!(
            session.verify_heartbeat(&spoofed_hb),
            Err(BleAuthError::InvalidMac)
        );

        let (slot, seq, nonce) = session.current_challenge().unwrap();
        let spoofed_panic = fob_sign_event(
            &attacker_secret,
            OPCODE_PANIC_LOCK_NOW,
            slot,
            seq + 1,
            &nonce,
        )
        .unwrap();
        assert_eq!(
            session.verify_signed_event(&spoofed_panic, OPCODE_PANIC_LOCK_NOW),
            Err(BleAuthError::InvalidMac)
        );
    }

    #[test]
    fn spamming_invalid_packets_cannot_desync_sequence_counter() {
        let secret = BlePairingSecret::generate();
        let raw = *secret.as_bytes();
        let attacker_secret = [0x33u8; PAIRING_SECRET_LEN];
        let mut session = BleAuthSession::new(secret, 1).unwrap();

        let challenge = session.issue_challenge(CMD_HEARTBEAT_CHALLENGE).unwrap();
        let (slot, active_seq, nonce) = session.current_challenge().unwrap();

        // Attacker spams 500 invalid/spoofed packets attempting high-seq DoS desync
        for i in 0..500u32 {
            let spoof_seq = u32::MAX - i;
            let bogus_panic = fob_sign_event(
                &attacker_secret,
                OPCODE_PANIC_LOCK_NOW,
                slot,
                spoof_seq,
                &nonce,
            )
            .unwrap();
            assert_eq!(
                session.verify_signed_event(&bogus_panic, OPCODE_PANIC_LOCK_NOW),
                Err(BleAuthError::InvalidMac)
            );

            let mut bogus_hb =
                fob_sign_heartbeat(&attacker_secret, &challenge, FLAG_PROXIMITY_OK, 50, -70)
                    .unwrap();
            bogus_hb[3..7].copy_from_slice(&active_seq.to_le_bytes());
            assert_eq!(
                session.verify_heartbeat(&bogus_hb),
                Err(BleAuthError::InvalidMac)
            );
        }

        // Sequence counter MUST remain untouched (0) after 1,000 rejected attacker frames
        assert_eq!(session.last_rx_seq(), 0);

        // Legitimate fob response still authenticates cleanly
        let valid_hb = fob_sign_heartbeat(&raw, &challenge, FLAG_PROXIMITY_OK, 91, -49).unwrap();
        let ok = session
            .verify_heartbeat(&valid_hb)
            .expect("valid hb after spam");
        assert_eq!(ok.seq, 1);
        assert_eq!(session.last_rx_seq(), 1);
    }

    #[test]
    fn multi_device_independent_slots_isolate_keys_and_broadcast_panic() {
        // One physical keyfob stores independent secrets for Phone (slot 0) and Laptop (slot 1)
        let phone_secret = BlePairingSecret::generate();
        let laptop_secret = BlePairingSecret::generate();
        let phone_raw = *phone_secret.as_bytes();
        let laptop_raw = *laptop_secret.as_bytes();

        let mut phone_session = BleAuthSession::new(phone_secret, 0).unwrap();
        let mut laptop_session = BleAuthSession::new(laptop_secret, 1).unwrap();

        let phone_ch = phone_session
            .issue_challenge(CMD_HEARTBEAT_CHALLENGE)
            .unwrap();
        let laptop_ch = laptop_session
            .issue_challenge(CMD_HEARTBEAT_CHALLENGE)
            .unwrap();

        let phone_hb =
            fob_sign_heartbeat(&phone_raw, &phone_ch, FLAG_PROXIMITY_OK, 89, -55).unwrap();
        let laptop_hb =
            fob_sign_heartbeat(&laptop_raw, &laptop_ch, FLAG_PROXIMITY_OK, 89, -46).unwrap();

        // Cross-device packet injection must fail cleanly
        assert!(matches!(
            laptop_session.verify_heartbeat(&phone_hb),
            Err(BleAuthError::DeviceSlotMismatch {
                expected: 1,
                actual: 0
            })
        ));

        assert_eq!(
            phone_session
                .verify_heartbeat(&phone_hb)
                .unwrap()
                .device_slot,
            0
        );
        assert_eq!(
            laptop_session
                .verify_heartbeat(&laptop_hb)
                .unwrap()
                .device_slot,
            1
        );

        // Single physical panic press generates per-slot signed LOCK_NOW frames for BOTH devices
        let (p_slot, p_seq, p_nonce) = phone_session.current_challenge().unwrap();
        let (l_slot, l_seq, l_nonce) = laptop_session.current_challenge().unwrap();
        let phone_panic = fob_sign_event(
            &phone_raw,
            OPCODE_PANIC_LOCK_NOW,
            p_slot,
            p_seq + 1,
            &p_nonce,
        )
        .unwrap();
        let laptop_panic = fob_sign_event(
            &laptop_raw,
            OPCODE_PANIC_LOCK_NOW,
            l_slot,
            l_seq + 1,
            &l_nonce,
        )
        .unwrap();

        assert_eq!(
            phone_session
                .verify_signed_event(&phone_panic, OPCODE_PANIC_LOCK_NOW)
                .unwrap()
                .opcode,
            OPCODE_PANIC_LOCK_NOW
        );
        assert_eq!(
            laptop_session
                .verify_signed_event(&laptop_panic, OPCODE_PANIC_LOCK_NOW)
                .unwrap()
                .opcode,
            OPCODE_PANIC_LOCK_NOW
        );
    }

    #[test]
    fn signed_panic_and_grace_ack_packets_verify_cleanly() {
        let secret = BlePairingSecret::generate();
        let raw = *secret.as_bytes();
        let mut session = BleAuthSession::new(secret, 2).unwrap();

        let challenge = session.issue_challenge(CMD_HEARTBEAT_CHALLENGE).unwrap();
        let hb = fob_sign_heartbeat(&raw, &challenge, FLAG_PROXIMITY_OK, 88, -60).unwrap();
        session.verify_heartbeat(&hb).unwrap();

        let (slot, active_seq, nonce) = session.current_challenge().unwrap();
        let ack_pkt = fob_sign_event(&raw, OPCODE_GRACE_ACK, slot, active_seq + 1, &nonce).unwrap();
        let ack = session
            .verify_signed_event(&ack_pkt, OPCODE_GRACE_ACK)
            .expect("valid grace ack");
        assert_eq!(ack.opcode, OPCODE_GRACE_ACK);
        assert_eq!(ack.device_slot, 2);

        let panic_pkt =
            fob_sign_event(&raw, OPCODE_PANIC_LOCK_NOW, slot, active_seq + 2, &nonce).unwrap();
        let panic_ev = session
            .verify_signed_event(&panic_pkt, OPCODE_PANIC_LOCK_NOW)
            .expect("valid panic");
        assert_eq!(panic_ev.opcode, OPCODE_PANIC_LOCK_NOW);

        // Replay of panic packet is rejected
        assert!(matches!(
            session.verify_signed_event(&panic_pkt, OPCODE_PANIC_LOCK_NOW),
            Err(BleAuthError::ReplayDetected { .. })
        ));
    }

    #[test]
    fn sequence_exhaustion_rejected_without_wraparound() {
        let secret = BlePairingSecret::generate();
        let mut session = BleAuthSession::new(secret, 0).unwrap();
        session.next_tx_seq = u32::MAX;
        assert_eq!(
            session.issue_challenge(CMD_HEARTBEAT_CHALLENGE),
            Err(BleAuthError::SequenceExhausted)
        );
    }
}
