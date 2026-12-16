//! YataVault BLE Proximity & Panic Button Cryptographic Protocol
//!
//! Implements the exact byte-level GATT protocol specified in `SPEC_BLE_PROTOCOL.md`:
//! - HMAC-SHA256 authenticated challenge-response proximity heartbeats
//! - Signed challenge-response `LOCK_NOW` panic trigger packets
//! - Signed challenge-response `GRACE_ACK` fob acknowledgment packets
//! - Monotonic sequence counters & challenge nonces to block replay/spoofing attacks
//! - Constant-time MAC verification via [`subtle::ConstantTimeEq`]

use hmac::{Hmac, Mac};
use rand::{rngs::OsRng, RngCore};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

type HmacSha256 = Hmac<Sha256>;

/// GATT Service and Characteristic UUIDs for YataVault BLE Fob v1.
pub const GATT_SERVICE_UUID: &str = "7a8f0001-4b6c-4e1a-9d2b-596174615631";
pub const GATT_CHAR_CHALLENGE_UUID: &str = "7a8f0002-4b6c-4e1a-9d2b-596174615631";
pub const GATT_CHAR_HEARTBEAT_UUID: &str = "7a8f0003-4b6c-4e1a-9d2b-596174615631";
pub const GATT_CHAR_PANIC_UUID: &str = "7a8f0004-4b6c-4e1a-9d2b-596174615631";
pub const GATT_CHAR_CONTROL_UUID: &str = "7a8f0005-4b6c-4e1a-9d2b-596174615631";

pub const PROTOCOL_VERSION: u8 = 0x01;
pub const CMD_HEARTBEAT_CHALLENGE: u8 = 0x01;
pub const CMD_PANIC_ARM_CHALLENGE: u8 = 0x02;

pub const OPCODE_PANIC_LOCK_NOW: u8 = 0xFF;
pub const OPCODE_GRACE_ACK: u8 = 0xA5;

pub const FLAG_PROXIMITY_OK: u8 = 0x01;
pub const FLAG_BUTTON_HELD: u8 = 0x02;
pub const FLAG_LOW_BATTERY: u8 = 0x04;

pub const CHALLENGE_PACKET_LEN: usize = 22;
pub const HEARTBEAT_PACKET_LEN: usize = 48;
pub const EVENT_PACKET_LEN: usize = 54;
pub const PAIRING_SECRET_LEN: usize = 32;
pub const CHALLENGE_NONCE_LEN: usize = 16;
pub const FOB_NONCE_LEN: usize = 8;

const DOMAIN_HEARTBEAT: &[u8] = b"YATA-BLE-HB-V1";
const DOMAIN_PANIC: &[u8] = b"YATA-BLE-PANIC-V1";
const DOMAIN_GRACE_ACK: &[u8] = b"YATA-BLE-ACK-V1";

#[derive(Debug, Error, PartialEq, Eq)]
pub enum BleAuthError {
    #[error("malformed BLE packet length: expected {expected}, got {actual}")]
    InvalidLength { expected: usize, actual: usize },
    #[error("unsupported BLE protocol version: 0x{0:02x}")]
    UnsupportedVersion(u8),
    #[error("unexpected opcode: 0x{0:02x}")]
    UnexpectedOpcode(u8),
    #[error("replay or out-of-order sequence detected (seq={seq}, last_rx={last_rx})")]
    ReplayDetected { seq: u32, last_rx: u32 },
    #[error("challenge mismatch (response does not match active challenge)")]
    ChallengeMismatch,
    #[error("HMAC-SHA256 authentication failed (possible spoofing attempt)")]
    InvalidMac,
    #[error("no active BLE challenge has been issued yet")]
    NoActiveChallenge,
}

/// 256-bit shared secret between YataVault Central and the companion BLE Fob.
/// Deterministically zeroized when dropped.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct BlePairingSecret {
    secret: Zeroizing<[u8; PAIRING_SECRET_LEN]>,
}

impl BlePairingSecret {
    pub fn generate() -> Self {
        let mut bytes = Zeroizing::new([0u8; PAIRING_SECRET_LEN]);
        OsRng.fill_bytes(&mut *bytes);
        Self { secret: bytes }
    }

    pub fn from_bytes(raw: [u8; PAIRING_SECRET_LEN]) -> Self {
        Self {
            secret: Zeroizing::new(raw),
        }
    }

    pub fn from_hex(s: &str) -> Result<Self, BleAuthError> {
        let decoded = hex::decode(s).map_err(|_| BleAuthError::InvalidLength {
            expected: PAIRING_SECRET_LEN,
            actual: 0,
        })?;
        if decoded.len() != PAIRING_SECRET_LEN {
            return Err(BleAuthError::InvalidLength {
                expected: PAIRING_SECRET_LEN,
                actual: decoded.len(),
            });
        }
        let mut arr = Zeroizing::new([0u8; PAIRING_SECRET_LEN]);
        arr.copy_from_slice(&decoded);
        Ok(Self { secret: arr })
    }

    pub fn as_bytes(&self) -> &[u8; PAIRING_SECRET_LEN] {
        &self.secret
    }

    pub fn to_hex_zeroizing(&self) -> Zeroizing<String> {
        Zeroizing::new(hex::encode(&self.secret[..]))
    }

    pub fn clone_secret(&self) -> Self {
        Self {
            secret: self.secret.clone(),
        }
    }
}

/// Verified heartbeat metadata returned to the state machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedHeartbeat {
    pub seq: u32,
    pub flags: u8,
    pub battery_pct: u8,
    pub rssi_hint_dbm: i8,
}

/// Verified panic or grace-ack event packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedFobEvent {
    pub opcode: u8,
    pub seq: u32,
}

/// Central-side authenticated BLE session state (held strictly in volatile RAM).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct BleAuthSession {
    secret: BlePairingSecret,
    next_tx_seq: u32,
    last_rx_seq: u32,
    active_challenge: [u8; CHALLENGE_NONCE_LEN],
    active_challenge_seq: u32,
    has_active_challenge: bool,
}

impl BleAuthSession {
    pub fn new(secret: BlePairingSecret) -> Self {
        Self {
            secret,
            next_tx_seq: 1,
            last_rx_seq: 0,
            active_challenge: [0u8; CHALLENGE_NONCE_LEN],
            active_challenge_seq: 0,
            has_active_challenge: false,
        }
    }

    /// Issue a fresh 22-byte challenge packet to write to `GATT_CHAR_CHALLENGE_UUID`.
    ///
    /// Format: `[version(1)=0x01 | cmd(1) | seq(4 LE) | challenge_nonce(16)]`.
    pub fn issue_challenge(&mut self, cmd: u8) -> [u8; CHALLENGE_PACKET_LEN] {
        let seq = self.next_tx_seq;
        self.next_tx_seq = self.next_tx_seq.wrapping_add(1).max(1);

        let mut nonce = [0u8; CHALLENGE_NONCE_LEN];
        OsRng.fill_bytes(&mut nonce);

        self.active_challenge = nonce;
        self.active_challenge_seq = seq;
        self.has_active_challenge = true;

        let mut packet = [0u8; CHALLENGE_PACKET_LEN];
        packet[0] = PROTOCOL_VERSION;
        packet[1] = cmd;
        packet[2..6].copy_from_slice(&seq.to_le_bytes());
        packet[6..22].copy_from_slice(&nonce);
        packet
    }

    /// Return the currently armed challenge nonce and sequence for fob panic/ack verification.
    pub fn current_challenge(&self) -> Option<(u32, [u8; CHALLENGE_NONCE_LEN])> {
        if self.has_active_challenge {
            Some((self.active_challenge_seq, self.active_challenge))
        } else {
            None
        }
    }

    /// Verify an incoming 48-byte heartbeat notification from `GATT_CHAR_HEARTBEAT_UUID`.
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
        let seq = u32::from_le_bytes([packet[2], packet[3], packet[4], packet[5]]);
        if seq <= self.last_rx_seq {
            return Err(BleAuthError::ReplayDetected {
                seq,
                last_rx: self.last_rx_seq,
            });
        }
        if seq != self.active_challenge_seq {
            return Err(BleAuthError::ChallengeMismatch);
        }

        let fob_nonce: [u8; FOB_NONCE_LEN] = packet[6..14].try_into().unwrap();
        let battery_pct = packet[14];
        let rssi_hint_raw = packet[15];
        let provided_mac = &packet[16..48];

        let expected_mac = compute_heartbeat_mac(
            self.secret.as_bytes(),
            version,
            flags,
            seq,
            &self.active_challenge,
            &fob_nonce,
            battery_pct,
            rssi_hint_raw,
        );

        if !bool::from(expected_mac.ct_eq(provided_mac)) {
            return Err(BleAuthError::InvalidMac);
        }

        self.last_rx_seq = seq;
        Ok(VerifiedHeartbeat {
            seq,
            flags,
            battery_pct,
            rssi_hint_dbm: rssi_hint_raw as i8,
        })
    }

    /// Verify a signed 54-byte `LOCK_NOW` panic packet from `GATT_CHAR_PANIC_UUID`
    /// or a `GRACE_ACK` packet from `GATT_CHAR_CONTROL_UUID`.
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
        let seq = u32::from_le_bytes([packet[2], packet[3], packet[4], packet[5]]);
        if seq <= self.last_rx_seq {
            return Err(BleAuthError::ReplayDetected {
                seq,
                last_rx: self.last_rx_seq,
            });
        }
        let echoed_challenge: [u8; CHALLENGE_NONCE_LEN] = packet[6..22].try_into().unwrap();
        if !bool::from(echoed_challenge.ct_eq(&self.active_challenge)) {
            return Err(BleAuthError::ChallengeMismatch);
        }
        let provided_mac = &packet[22..54];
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
            seq,
            &echoed_challenge,
        );
        if !bool::from(expected_mac.ct_eq(provided_mac)) {
            return Err(BleAuthError::InvalidMac);
        }

        self.last_rx_seq = seq;
        // Advance tx sequence past any async fob event seq so subsequent challenges stay monotonic
        if self.next_tx_seq <= seq {
            self.next_tx_seq = seq.wrapping_add(1);
        }
        Ok(VerifiedFobEvent { opcode, seq })
    }
}

/// Fob-side helper (used by the built-in BLE Token Simulator Mode & reference firmware tests)
/// to construct a cryptographically valid 48-byte heartbeat response for a received 22-byte challenge.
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
    let seq = u32::from_le_bytes([
        challenge_packet[2],
        challenge_packet[3],
        challenge_packet[4],
        challenge_packet[5],
    ]);
    let challenge_nonce: [u8; CHALLENGE_NONCE_LEN] = challenge_packet[6..22].try_into().unwrap();
    let mut fob_nonce = [0u8; FOB_NONCE_LEN];
    OsRng.fill_bytes(&mut fob_nonce);
    let rssi_raw = rssi_hint_dbm as u8;

    let mac = compute_heartbeat_mac(
        secret,
        version,
        flags,
        seq,
        &challenge_nonce,
        &fob_nonce,
        battery_pct,
        rssi_raw,
    );

    let mut packet = [0u8; HEARTBEAT_PACKET_LEN];
    packet[0] = version;
    packet[1] = flags;
    packet[2..6].copy_from_slice(&seq.to_le_bytes());
    packet[6..14].copy_from_slice(&fob_nonce);
    packet[14] = battery_pct;
    packet[15] = rssi_raw;
    packet[16..48].copy_from_slice(&mac);
    Ok(packet)
}

/// Fob-side helper to sign an immediate `LOCK_NOW` panic packet (`0xFF`) or `GRACE_ACK` (`0xA5`).
pub fn fob_sign_event(
    secret: &[u8; PAIRING_SECRET_LEN],
    opcode: u8,
    seq: u32,
    challenge_nonce: &[u8; CHALLENGE_NONCE_LEN],
) -> Result<[u8; EVENT_PACKET_LEN], BleAuthError> {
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
        seq,
        challenge_nonce,
    );
    let mut packet = [0u8; EVENT_PACKET_LEN];
    packet[0] = PROTOCOL_VERSION;
    packet[1] = opcode;
    packet[2..6].copy_from_slice(&seq.to_le_bytes());
    packet[6..22].copy_from_slice(challenge_nonce);
    packet[22..54].copy_from_slice(&mac);
    Ok(packet)
}

#[allow(clippy::too_many_arguments)]
fn compute_heartbeat_mac(
    secret: &[u8; PAIRING_SECRET_LEN],
    version: u8,
    flags: u8,
    seq: u32,
    challenge_nonce: &[u8; CHALLENGE_NONCE_LEN],
    fob_nonce: &[u8; FOB_NONCE_LEN],
    battery_pct: u8,
    rssi_raw: u8,
) -> [u8; 32] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(secret).expect("HMAC key");
    mac.update(DOMAIN_HEARTBEAT);
    mac.update(&[version, flags]);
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
    seq: u32,
    challenge_nonce: &[u8; CHALLENGE_NONCE_LEN],
) -> [u8; 32] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(secret).expect("HMAC key");
    mac.update(domain);
    mac.update(&[version, opcode]);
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
        let mut session = BleAuthSession::new(secret);

        let challenge = session.issue_challenge(CMD_HEARTBEAT_CHALLENGE);
        let resp =
            fob_sign_heartbeat(&secret_copy, &challenge, FLAG_PROXIMITY_OK, 94, -52).unwrap();

        let verified = session.verify_heartbeat(&resp).expect("valid heartbeat");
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
        let mut session = BleAuthSession::new(real_secret);

        let challenge = session.issue_challenge(CMD_HEARTBEAT_CHALLENGE);
        let spoofed_hb =
            fob_sign_heartbeat(&attacker_secret, &challenge, FLAG_PROXIMITY_OK, 80, -40).unwrap();
        assert_eq!(
            session.verify_heartbeat(&spoofed_hb),
            Err(BleAuthError::InvalidMac)
        );

        let (seq, nonce) = session.current_challenge().unwrap();
        let spoofed_panic =
            fob_sign_event(&attacker_secret, OPCODE_PANIC_LOCK_NOW, seq + 1, &nonce).unwrap();
        assert_eq!(
            session.verify_signed_event(&spoofed_panic, OPCODE_PANIC_LOCK_NOW),
            Err(BleAuthError::InvalidMac)
        );
    }

    #[test]
    fn signed_panic_and_grace_ack_packets_verify_cleanly() {
        let secret = BlePairingSecret::generate();
        let raw = *secret.as_bytes();
        let mut session = BleAuthSession::new(secret);

        let challenge = session.issue_challenge(CMD_HEARTBEAT_CHALLENGE);
        let hb = fob_sign_heartbeat(&raw, &challenge, FLAG_PROXIMITY_OK, 88, -60).unwrap();
        session.verify_heartbeat(&hb).unwrap();

        // Fob triggers GRACE_ACK with seq = last_rx + 1 echoing active challenge
        let (active_seq, nonce) = session.current_challenge().unwrap();
        let ack_pkt = fob_sign_event(&raw, OPCODE_GRACE_ACK, active_seq + 1, &nonce).unwrap();
        let ack = session
            .verify_signed_event(&ack_pkt, OPCODE_GRACE_ACK)
            .expect("valid grace ack");
        assert_eq!(ack.opcode, OPCODE_GRACE_ACK);

        // Fob triggers LOCK_NOW panic with next monotonic seq
        let panic_pkt =
            fob_sign_event(&raw, OPCODE_PANIC_LOCK_NOW, active_seq + 2, &nonce).unwrap();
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
}
