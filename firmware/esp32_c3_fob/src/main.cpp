// YataVault Hardware Keyfob Firmware (ESP32-C3 SuperMini)
// License: GNU GPL-3.0-only (see repository LICENSE)
//
// Implements YataVault BLE Proximity & Panic Protocol v2 (SPEC_BLE_PROTOCOL.md):
// - Up to 4 simultaneously paired devices (slots 0..3) with independent 256-bit
//   shared secrets stored in ESP32 NVS flash.
// - Zero soldering on ESP32-C3 SuperMini:
//     * GPIO 9 (built-in BOOT button, active-LOW) -> Short tap = GRACE_ACK (0xA5)
//                                                 -> Hold >= 500ms or double-tap = PANIC LOCK_NOW (0xFF)
//     * GPIO 8 (onboard LED, active-LOW)          -> Visual feedback for heartbeats / ACK / panic
// - Out-of-band USB-C serial provisioning (115200 baud) so pairing secrets never
//   cross the BLE air interface in plaintext.

#include <Arduino.h>
#include <NimBLEDevice.h>
#include <Preferences.h>
#include <esp_random.h>
#include <mbedtls/md.h>
#include <mbedtls/platform_util.h>
#include <stdint.h>
#include <string.h>

// ---------------------------------------------------------------------------
// Hardware Pinout (ESP32-C3 SuperMini)
// ---------------------------------------------------------------------------
static constexpr uint8_t PIN_BUTTON = 9;  // Built-in tactile button (active-LOW)
static constexpr uint8_t PIN_LED = 8;     // Onboard blue LED (active-LOW)

static constexpr uint32_t DEBOUNCE_MS = 35;
static constexpr uint32_t PANIC_HOLD_MS = 500;
static constexpr uint32_t DOUBLE_TAP_WINDOW_MS = 400;

// ---------------------------------------------------------------------------
// Protocol v2 Constants (must match rust/src/ble_auth.rs byte-for-byte)
// ---------------------------------------------------------------------------
static const char* GATT_SERVICE_UUID        = "7a8f0001-4b6c-4e1a-9d2b-596174615631";
static const char* GATT_CHAR_CHALLENGE_UUID = "7a8f0002-4b6c-4e1a-9d2b-596174615631";
static const char* GATT_CHAR_HEARTBEAT_UUID = "7a8f0003-4b6c-4e1a-9d2b-596174615631";
static const char* GATT_CHAR_PANIC_UUID     = "7a8f0004-4b6c-4e1a-9d2b-596174615631";
static const char* GATT_CHAR_CONTROL_UUID   = "7a8f0005-4b6c-4e1a-9d2b-596174615631";

static constexpr uint8_t PROTOCOL_VERSION = 0x02;
static constexpr uint8_t MAX_DEVICE_SLOTS = 4;

static constexpr uint8_t CMD_HEARTBEAT_CHALLENGE = 0x01;
static constexpr uint8_t CMD_PANIC_ARM_CHALLENGE = 0x02;

static constexpr uint8_t OPCODE_PANIC_LOCK_NOW = 0xFF;
static constexpr uint8_t OPCODE_GRACE_ACK = 0xA5;

static constexpr uint8_t FLAG_PROXIMITY_OK = 0x01;
static constexpr uint8_t FLAG_BUTTON_HELD = 0x02;
static constexpr uint8_t FLAG_LOW_BATTERY = 0x04;

static constexpr size_t CHALLENGE_PACKET_LEN = 23;
static constexpr size_t HEARTBEAT_PACKET_LEN = 49;
static constexpr size_t EVENT_PACKET_LEN = 55;
static constexpr size_t PAIRING_SECRET_LEN = 32;
static constexpr size_t CHALLENGE_NONCE_LEN = 16;
static constexpr size_t FOB_NONCE_LEN = 8;

static constexpr uint8_t DOMAIN_HEARTBEAT[] = "YATA-BLE-HB-V2";
static constexpr size_t DOMAIN_HEARTBEAT_LEN = sizeof(DOMAIN_HEARTBEAT) - 1;  // 14
static constexpr uint8_t DOMAIN_PANIC[] = "YATA-BLE-PANIC-V2";
static constexpr size_t DOMAIN_PANIC_LEN = sizeof(DOMAIN_PANIC) - 1;          // 17
static constexpr uint8_t DOMAIN_GRACE_ACK[] = "YATA-BLE-ACK-V2";
static constexpr size_t DOMAIN_GRACE_ACK_LEN = sizeof(DOMAIN_GRACE_ACK) - 1;  // 15

static constexpr uint16_t INVALID_CONN_HANDLE = 0xFFFF;
static const char* NVS_NAMESPACE = "yatavault";

// ---------------------------------------------------------------------------
// Per-Device Slot State
// ---------------------------------------------------------------------------
struct DeviceSlotState {
  bool provisioned = false;
  uint8_t secret[PAIRING_SECRET_LEN] = {0};

  // Volatile connection & challenge state (cleared on disconnect)
  bool connected = false;
  uint16_t connHandle = INVALID_CONN_HANDLE;
  bool armed = false;
  uint32_t activeChallengeSeq = 0;
  uint32_t nextEventSeq = 1;
  uint8_t activeChallengeNonce[CHALLENGE_NONCE_LEN] = {0};

  // Deferred heartbeat response processed on the main Arduino task
  bool heartbeatPending = false;
  uint32_t pendingSeq = 0;
  uint8_t pendingNonce[CHALLENGE_NONCE_LEN] = {0};
};

static DeviceSlotState g_slots[MAX_DEVICE_SLOTS];
static SemaphoreHandle_t g_slotsMutex = nullptr;
static Preferences g_prefs;

static NimBLEServer* g_server = nullptr;
static NimBLECharacteristic* g_challengeChar = nullptr;
static NimBLECharacteristic* g_heartbeatChar = nullptr;
static NimBLECharacteristic* g_panicChar = nullptr;
static NimBLECharacteristic* g_controlChar = nullptr;

// ---------------------------------------------------------------------------
// LED Feedback Helpers (active-LOW on ESP32-C3 SuperMini)
// ---------------------------------------------------------------------------
static inline void setLed(bool on) {
  digitalWrite(PIN_LED, on ? LOW : HIGH);
}

static void blinkLed(uint8_t count, uint32_t onMs, uint32_t offMs) {
  for (uint8_t i = 0; i < count; ++i) {
    setLed(true);
    delay(onMs);
    setLed(false);
    if (i + 1 < count) {
      delay(offMs);
    }
  }
}

// ---------------------------------------------------------------------------
// Little-Endian Encoding & Constant-Time Helpers
// ---------------------------------------------------------------------------
static inline uint32_t readLeU32(const uint8_t* p) {
  return static_cast<uint32_t>(p[0]) |
         (static_cast<uint32_t>(p[1]) << 8) |
         (static_cast<uint32_t>(p[2]) << 16) |
         (static_cast<uint32_t>(p[3]) << 24);
}

static inline void writeLeU32(uint8_t* p, uint32_t v) {
  p[0] = static_cast<uint8_t>(v & 0xFFu);
  p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
  p[2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
  p[3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
}

static bool computeHmacSha256(
    const uint8_t* key,
    size_t keyLen,
    const uint8_t* msg,
    size_t msgLen,
    uint8_t outMac[32]) {
  const mbedtls_md_info_t* mdInfo = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
  if (mdInfo == nullptr) {
    return false;
  }
  return mbedtls_md_hmac(mdInfo, key, keyLen, msg, msgLen, outMac) == 0;
}

static bool buildHeartbeatPacket(
    const uint8_t secret[PAIRING_SECRET_LEN],
    uint8_t deviceSlot,
    uint32_t seq,
    const uint8_t challengeNonce[CHALLENGE_NONCE_LEN],
    uint8_t flags,
    uint8_t batteryPct,
    int8_t rssiDbm,
    uint8_t outPacket[HEARTBEAT_PACKET_LEN]) {
  uint8_t fobNonce[FOB_NONCE_LEN];
  esp_fill_random(fobNonce, sizeof(fobNonce));

  const uint8_t rssiRaw = static_cast<uint8_t>(rssiDbm);

  // Preimage (47 bytes):
  // "YATA-BLE-HB-V2"(14) || version(1) || flags(1) || slot(1) || seq_le(4) ||
  // challenge_nonce(16) || fob_nonce(8) || battery_pct(1) || rssi_raw(1)
  uint8_t preimage[47];
  size_t off = 0;
  memcpy(preimage + off, DOMAIN_HEARTBEAT, DOMAIN_HEARTBEAT_LEN);
  off += DOMAIN_HEARTBEAT_LEN;
  preimage[off++] = PROTOCOL_VERSION;
  preimage[off++] = flags;
  preimage[off++] = deviceSlot;
  writeLeU32(preimage + off, seq);
  off += 4;
  memcpy(preimage + off, challengeNonce, CHALLENGE_NONCE_LEN);
  off += CHALLENGE_NONCE_LEN;
  memcpy(preimage + off, fobNonce, FOB_NONCE_LEN);
  off += FOB_NONCE_LEN;
  preimage[off++] = batteryPct;
  preimage[off++] = rssiRaw;

  uint8_t mac[32];
  const bool ok = computeHmacSha256(secret, PAIRING_SECRET_LEN, preimage, off, mac);
  mbedtls_platform_zeroize(preimage, sizeof(preimage));
  if (!ok) {
    mbedtls_platform_zeroize(mac, sizeof(mac));
    return false;
  }

  // Packet (49 bytes):
  // [version(1) | flags(1) | slot(1) | seq_le(4) | fob_nonce(8) | battery(1) | rssi(1) | mac(32)]
  outPacket[0] = PROTOCOL_VERSION;
  outPacket[1] = flags;
  outPacket[2] = deviceSlot;
  writeLeU32(outPacket + 3, seq);
  memcpy(outPacket + 7, fobNonce, FOB_NONCE_LEN);
  outPacket[15] = batteryPct;
  outPacket[16] = rssiRaw;
  memcpy(outPacket + 17, mac, 32);

  mbedtls_platform_zeroize(mac, sizeof(mac));
  return true;
}

static bool buildEventPacket(
    const uint8_t secret[PAIRING_SECRET_LEN],
    uint8_t opcode,
    uint8_t deviceSlot,
    uint32_t seq,
    const uint8_t challengeNonce[CHALLENGE_NONCE_LEN],
    uint8_t outPacket[EVENT_PACKET_LEN]) {
  const uint8_t* domain = nullptr;
  size_t domainLen = 0;
  if (opcode == OPCODE_PANIC_LOCK_NOW) {
    domain = DOMAIN_PANIC;
    domainLen = DOMAIN_PANIC_LEN;
  } else if (opcode == OPCODE_GRACE_ACK) {
    domain = DOMAIN_GRACE_ACK;
    domainLen = DOMAIN_GRACE_ACK_LEN;
  } else {
    return false;
  }

  // Preimage (40B for PANIC, 38B for GRACE_ACK):
  // domain || version(1) || opcode(1) || slot(1) || seq_le(4) || challenge_nonce(16)
  uint8_t preimage[40];
  size_t off = 0;
  memcpy(preimage + off, domain, domainLen);
  off += domainLen;
  preimage[off++] = PROTOCOL_VERSION;
  preimage[off++] = opcode;
  preimage[off++] = deviceSlot;
  writeLeU32(preimage + off, seq);
  off += 4;
  memcpy(preimage + off, challengeNonce, CHALLENGE_NONCE_LEN);
  off += CHALLENGE_NONCE_LEN;

  uint8_t mac[32];
  const bool ok = computeHmacSha256(secret, PAIRING_SECRET_LEN, preimage, off, mac);
  mbedtls_platform_zeroize(preimage, sizeof(preimage));
  if (!ok) {
    mbedtls_platform_zeroize(mac, sizeof(mac));
    return false;
  }

  // Packet (55 bytes):
  // [version(1) | opcode(1) | slot(1) | seq_le(4) | challenge_echo(16) | mac(32)]
  outPacket[0] = PROTOCOL_VERSION;
  outPacket[1] = opcode;
  outPacket[2] = deviceSlot;
  writeLeU32(outPacket + 3, seq);
  memcpy(outPacket + 7, challengeNonce, CHALLENGE_NONCE_LEN);
  memcpy(outPacket + 23, mac, 32);

  mbedtls_platform_zeroize(mac, sizeof(mac));
  return true;
}

// ---------------------------------------------------------------------------
// Direct Single-Peer GATT Notification (isolates slots across devices)
// ---------------------------------------------------------------------------
static bool notifySpecificPeer(
    NimBLECharacteristic* chr,
    uint16_t connHandle,
    const uint8_t* data,
    size_t len) {
  if (chr == nullptr || connHandle == INVALID_CONN_HANDLE) {
    return false;
  }
  struct os_mbuf* om = ble_hs_mbuf_from_flat(data, static_cast<uint16_t>(len));
  if (om == nullptr) {
    return false;
  }
  const int rc = ble_gattc_notify_custom(connHandle, chr->getHandle(), om);
  return rc == 0;
}

// ---------------------------------------------------------------------------
// NVS Secret Storage (Slots 0..3)
// ---------------------------------------------------------------------------
static void nvsKeyForSlot(uint8_t slot, char outKey[8]) {
  snprintf(outKey, 8, "slot%u", static_cast<unsigned>(slot));
}

static void resetSlotConnectionState(DeviceSlotState& s) {
  s.connected = false;
  s.connHandle = INVALID_CONN_HANDLE;
  s.armed = false;
  s.activeChallengeSeq = 0;
  s.nextEventSeq = 1;
  s.heartbeatPending = false;
  s.pendingSeq = 0;
  mbedtls_platform_zeroize(s.activeChallengeNonce, sizeof(s.activeChallengeNonce));
  mbedtls_platform_zeroize(s.pendingNonce, sizeof(s.pendingNonce));
}

static void loadSlotsFromNvs() {
  g_prefs.begin(NVS_NAMESPACE, true);
  for (uint8_t s = 0; s < MAX_DEVICE_SLOTS; ++s) {
    char key[8];
    nvsKeyForSlot(s, key);
    if (g_prefs.isKey(key) && g_prefs.getBytesLength(key) == PAIRING_SECRET_LEN) {
      g_prefs.getBytes(key, g_slots[s].secret, PAIRING_SECRET_LEN);
      g_slots[s].provisioned = true;
    } else {
      g_slots[s].provisioned = false;
      mbedtls_platform_zeroize(g_slots[s].secret, PAIRING_SECRET_LEN);
    }
    resetSlotConnectionState(g_slots[s]);
  }
  g_prefs.end();
}

static bool saveSlotToNvs(uint8_t slot, const uint8_t secret[PAIRING_SECRET_LEN]) {
  if (slot >= MAX_DEVICE_SLOTS) {
    return false;
  }
  char key[8];
  nvsKeyForSlot(slot, key);
  g_prefs.begin(NVS_NAMESPACE, false);
  const size_t written = g_prefs.putBytes(key, secret, PAIRING_SECRET_LEN);
  g_prefs.end();
  if (written != PAIRING_SECRET_LEN) {
    return false;
  }

  xSemaphoreTake(g_slotsMutex, portMAX_DELAY);
  memcpy(g_slots[slot].secret, secret, PAIRING_SECRET_LEN);
  g_slots[slot].provisioned = true;
  resetSlotConnectionState(g_slots[slot]);
  xSemaphoreGive(g_slotsMutex);
  return true;
}

static void clearSlotFromNvs(uint8_t slot) {
  if (slot >= MAX_DEVICE_SLOTS) {
    return;
  }
  char key[8];
  nvsKeyForSlot(slot, key);
  g_prefs.begin(NVS_NAMESPACE, false);
  g_prefs.remove(key);
  g_prefs.end();

  xSemaphoreTake(g_slotsMutex, portMAX_DELAY);
  g_slots[slot].provisioned = false;
  mbedtls_platform_zeroize(g_slots[slot].secret, PAIRING_SECRET_LEN);
  resetSlotConnectionState(g_slots[slot]);
  xSemaphoreGive(g_slotsMutex);
}

// ---------------------------------------------------------------------------
// NimBLE Callbacks
// ---------------------------------------------------------------------------
class YataServerCallbacks : public NimBLEServerCallbacks {
  void onConnect(NimBLEServer* pServer, ble_gap_conn_desc* desc) override {
    Serial.printf("[BLE] Host connected (conn_handle=%u, total=%u)\n",
                  static_cast<unsigned>(desc->conn_handle),
                  static_cast<unsigned>(pServer->getConnectedCount()));
    // Keep advertising so additional paired devices (up to 4) can connect simultaneously.
    if (pServer->getConnectedCount() < MAX_DEVICE_SLOTS) {
      NimBLEDevice::startAdvertising();
    }
  }

  void onDisconnect(NimBLEServer* pServer, ble_gap_conn_desc* desc) override {
    xSemaphoreTake(g_slotsMutex, portMAX_DELAY);
    for (uint8_t s = 0; s < MAX_DEVICE_SLOTS; ++s) {
      if (g_slots[s].connected && g_slots[s].connHandle == desc->conn_handle) {
        Serial.printf("[BLE] Slot %u disconnected (conn_handle=%u)\n",
                      static_cast<unsigned>(s),
                      static_cast<unsigned>(desc->conn_handle));
        resetSlotConnectionState(g_slots[s]);
      }
    }
    xSemaphoreGive(g_slotsMutex);

    if (pServer->getConnectedCount() < MAX_DEVICE_SLOTS) {
      NimBLEDevice::startAdvertising();
    }
  }
};

class YataChallengeCallbacks : public NimBLECharacteristicCallbacks {
  void onWrite(NimBLECharacteristic* pCharacteristic, ble_gap_conn_desc* desc) override {
    const std::string raw = pCharacteristic->getValue();
    if (raw.size() != CHALLENGE_PACKET_LEN) {
      return;
    }
    const auto* buf = reinterpret_cast<const uint8_t*>(raw.data());
    const uint8_t version = buf[0];
    const uint8_t cmd = buf[1];
    const uint8_t slotIdx = buf[2];

    if (version != PROTOCOL_VERSION || slotIdx >= MAX_DEVICE_SLOTS) {
      return;
    }
    if (cmd != CMD_HEARTBEAT_CHALLENGE && cmd != CMD_PANIC_ARM_CHALLENGE) {
      return;
    }

    const uint32_t seq = readLeU32(buf + 3);
    if (seq == 0 || seq == UINT32_MAX) {
      return;
    }

    xSemaphoreTake(g_slotsMutex, portMAX_DELAY);
    DeviceSlotState& slot = g_slots[slotIdx];
    if (!slot.provisioned) {
      xSemaphoreGive(g_slotsMutex);
      return;
    }

    // Prevent a different peer from hijacking an already active slot connection.
    if (slot.connected && slot.connHandle != desc->conn_handle) {
      xSemaphoreGive(g_slotsMutex);
      return;
    }

    // Enforce monotonic challenge sequence per active connection.
    if (slot.armed && seq <= slot.activeChallengeSeq) {
      xSemaphoreGive(g_slotsMutex);
      return;
    }

    slot.connected = true;
    slot.connHandle = desc->conn_handle;
    slot.armed = true;
    slot.activeChallengeSeq = seq;
    if (slot.nextEventSeq <= seq) {
      slot.nextEventSeq = seq + 1;
    }
    memcpy(slot.activeChallengeNonce, buf + 7, CHALLENGE_NONCE_LEN);

    slot.pendingSeq = seq;
    memcpy(slot.pendingNonce, buf + 7, CHALLENGE_NONCE_LEN);
    slot.heartbeatPending = true;
    xSemaphoreGive(g_slotsMutex);
  }
};

static YataServerCallbacks g_serverCallbacks;
static YataChallengeCallbacks g_challengeCallbacks;

// ---------------------------------------------------------------------------
// Multi-Device Event Broadcast (PANIC LOCK_NOW or GRACE_ACK)
// ---------------------------------------------------------------------------
static void broadcastSignedEvent(uint8_t opcode) {
  const char* label = (opcode == OPCODE_PANIC_LOCK_NOW) ? "LOCK_NOW" : "GRACE_ACK";
  NimBLECharacteristic* targetChar =
      (opcode == OPCODE_PANIC_LOCK_NOW) ? g_panicChar : g_controlChar;

  uint8_t sentCount = 0;

  for (uint8_t s = 0; s < MAX_DEVICE_SLOTS; ++s) {
    uint8_t secretCopy[PAIRING_SECRET_LEN];
    uint8_t nonceCopy[CHALLENGE_NONCE_LEN];
    uint16_t connHandle = INVALID_CONN_HANDLE;
    uint32_t evSeq = 0;
    bool ready = false;

    xSemaphoreTake(g_slotsMutex, portMAX_DELAY);
    DeviceSlotState& slot = g_slots[s];
    if (slot.provisioned && slot.connected && slot.armed &&
        slot.nextEventSeq < UINT32_MAX) {
      memcpy(secretCopy, slot.secret, PAIRING_SECRET_LEN);
      memcpy(nonceCopy, slot.activeChallengeNonce, CHALLENGE_NONCE_LEN);
      connHandle = slot.connHandle;
      evSeq = slot.nextEventSeq;
      slot.nextEventSeq = evSeq + 1;
      ready = true;
    }
    xSemaphoreGive(g_slotsMutex);

    if (!ready) {
      continue;
    }

    uint8_t packet[EVENT_PACKET_LEN];
    const bool built =
        buildEventPacket(secretCopy, opcode, s, evSeq, nonceCopy, packet);
    mbedtls_platform_zeroize(secretCopy, sizeof(secretCopy));
    mbedtls_platform_zeroize(nonceCopy, sizeof(nonceCopy));

    if (built && notifySpecificPeer(targetChar, connHandle, packet, sizeof(packet))) {
      sentCount++;
      Serial.printf("[EVENT] Sent signed %s to slot %u (seq=%lu)\n",
                    label,
                    static_cast<unsigned>(s),
                    static_cast<unsigned long>(evSeq));
    }
    mbedtls_platform_zeroize(packet, sizeof(packet));
  }

  if (opcode == OPCODE_PANIC_LOCK_NOW) {
    Serial.printf("[PANIC] Broadcast complete (%u host(s) locked)\n",
                  static_cast<unsigned>(sentCount));
    blinkLed(5, 55, 55);
  } else {
    Serial.printf("[ACK] GRACE_ACK sent to %u host(s)\n",
                  static_cast<unsigned>(sentCount));
    blinkLed(2, 80, 80);
  }
}

static void processPendingHeartbeats() {
  const bool buttonHeld = (digitalRead(PIN_BUTTON) == LOW);
  const uint8_t flags =
      static_cast<uint8_t>(FLAG_PROXIMITY_OK | (buttonHeld ? FLAG_BUTTON_HELD : 0));
  // USB/LiPo battery gauge placeholder (100% on USB power; hook up ADC divider if LiPo fitted).
  const uint8_t batteryPct = 100;

  for (uint8_t s = 0; s < MAX_DEVICE_SLOTS; ++s) {
    uint8_t secretCopy[PAIRING_SECRET_LEN];
    uint8_t nonceCopy[CHALLENGE_NONCE_LEN];
    uint16_t connHandle = INVALID_CONN_HANDLE;
    uint32_t seq = 0;
    bool pending = false;

    xSemaphoreTake(g_slotsMutex, portMAX_DELAY);
    DeviceSlotState& slot = g_slots[s];
    if (slot.provisioned && slot.connected && slot.heartbeatPending) {
      memcpy(secretCopy, slot.secret, PAIRING_SECRET_LEN);
      memcpy(nonceCopy, slot.pendingNonce, CHALLENGE_NONCE_LEN);
      connHandle = slot.connHandle;
      seq = slot.pendingSeq;
      slot.heartbeatPending = false;
      pending = true;
    }
    xSemaphoreGive(g_slotsMutex);

    if (!pending) {
      continue;
    }

    int8_t rssi = -50;
    ble_gap_conn_rssi(connHandle, &rssi);

    uint8_t packet[HEARTBEAT_PACKET_LEN];
    const bool built = buildHeartbeatPacket(
        secretCopy, s, seq, nonceCopy, flags, batteryPct, rssi, packet);
    mbedtls_platform_zeroize(secretCopy, sizeof(secretCopy));
    mbedtls_platform_zeroize(nonceCopy, sizeof(nonceCopy));

    if (built) {
      notifySpecificPeer(g_heartbeatChar, connHandle, packet, sizeof(packet));
      setLed(true);
      delay(15);
      setLed(false);
    }
    mbedtls_platform_zeroize(packet, sizeof(packet));
  }
}

// ---------------------------------------------------------------------------
// Built-in Button Handler (GPIO 9, Active-LOW, Zero Soldering)
// - Hold >= 500ms OR double-tap < 400ms -> PANIC LOCK_NOW (0xFF)
// - Single short tap                    -> GRACE_ACK (0xA5)
// ---------------------------------------------------------------------------
static void pollButton() {
  static bool lastRaw = true;
  static bool debouncedPressed = false;
  static uint32_t lastBounceMs = 0;
  static uint32_t pressStartMs = 0;
  static bool holdPanicFired = false;
  static uint8_t tapCount = 0;
  static uint32_t lastReleaseMs = 0;

  const uint32_t now = millis();
  const bool rawPressed = (digitalRead(PIN_BUTTON) == LOW);

  if (rawPressed != lastRaw) {
    lastRaw = rawPressed;
    lastBounceMs = now;
  }

  if ((now - lastBounceMs) >= DEBOUNCE_MS && rawPressed != debouncedPressed) {
    debouncedPressed = rawPressed;
    if (debouncedPressed) {
      pressStartMs = now;
      holdPanicFired = false;
    } else {
      // Button released
      if (!holdPanicFired) {
        tapCount++;
        lastReleaseMs = now;
        if (tapCount >= 2) {
          tapCount = 0;
          broadcastSignedEvent(OPCODE_PANIC_LOCK_NOW);
        }
      }
    }
  }

  // Long hold triggers PANIC immediately without waiting for release
  if (debouncedPressed && !holdPanicFired && (now - pressStartMs) >= PANIC_HOLD_MS) {
    holdPanicFired = true;
    tapCount = 0;
    broadcastSignedEvent(OPCODE_PANIC_LOCK_NOW);
  }

  // Single short tap resolves to GRACE_ACK after double-tap window elapses
  if (!debouncedPressed && tapCount == 1 &&
      (now - lastReleaseMs) >= DOUBLE_TAP_WINDOW_MS) {
    tapCount = 0;
    broadcastSignedEvent(OPCODE_GRACE_ACK);
  }
}

// ---------------------------------------------------------------------------
// Out-of-Band USB-C Serial Provisioning CLI
// ---------------------------------------------------------------------------
static int hexNibble(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

static bool decodeHex32(const char* hexStr, uint8_t out[PAIRING_SECRET_LEN]) {
  if (strlen(hexStr) != PAIRING_SECRET_LEN * 2) {
    return false;
  }
  for (size_t i = 0; i < PAIRING_SECRET_LEN; ++i) {
    const int hi = hexNibble(hexStr[i * 2]);
    const int lo = hexNibble(hexStr[i * 2 + 1]);
    if (hi < 0 || lo < 0) {
      mbedtls_platform_zeroize(out, PAIRING_SECRET_LEN);
      return false;
    }
    out[i] = static_cast<uint8_t>((hi << 4) | lo);
  }
  return true;
}

static void printCliHelp() {
  Serial.println("YataVault ESP32-C3 Fob CLI (Protocol v2, 4 Multi-Device Slots):");
  Serial.println("  SET <slot 0-3> <64-hex>  Provision 256-bit slot pairing key to NVS");
  Serial.println("  LIST                     Show slot provisioning & connection state");
  Serial.println("  CLEAR <slot 0-3>         Wipe a single slot secret from NVS & RAM");
  Serial.println("  WIPE                     Wipe all 4 slots from NVS & RAM");
  Serial.println("  TEST_PANIC               Send signed LOCK_NOW to all armed hosts");
  Serial.println("  HELP                     Show this help message");
}

static void handleSerialLine(char* line) {
  // Trim trailing whitespace
  size_t len = strlen(line);
  while (len > 0 && (line[len - 1] == '\r' || line[len - 1] == '\n' ||
                     line[len - 1] == ' ' || line[len - 1] == '\t')) {
    line[--len] = '\0';
  }
  if (len == 0) {
    return;
  }

  if (strncmp(line, "SET ", 4) == 0) {
    const char* args = line + 4;
    if (args[0] < '0' || args[0] > '3' || args[1] != ' ') {
      Serial.println("ERR: Usage: SET <slot 0-3> <64-hex-chars>");
      return;
    }
    const uint8_t slot = static_cast<uint8_t>(args[0] - '0');
    const char* hexKey = args + 2;
    uint8_t rawKey[PAIRING_SECRET_LEN];
    if (!decodeHex32(hexKey, rawKey)) {
      Serial.println("ERR: Secret must be exactly 64 hex characters (32 bytes)");
      return;
    }
    const bool saved = saveSlotToNvs(slot, rawKey);
    mbedtls_platform_zeroize(rawKey, sizeof(rawKey));
    if (saved) {
      Serial.printf("OK: Slot %u provisioned to NVS flash (key not echoed)\n",
                    static_cast<unsigned>(slot));
      blinkLed(2, 60, 60);
    } else {
      Serial.println("ERR: Failed writing key to NVS flash");
    }
    return;
  }

  if (strcmp(line, "LIST") == 0) {
    xSemaphoreTake(g_slotsMutex, portMAX_DELAY);
    for (uint8_t s = 0; s < MAX_DEVICE_SLOTS; ++s) {
      const DeviceSlotState& st = g_slots[s];
      Serial.printf("  Slot %u: %s | %s | armed=%s | last_seq=%lu\n",
                    static_cast<unsigned>(s),
                    st.provisioned ? "PROVISIONED" : "EMPTY      ",
                    st.connected ? "CONNECTED   " : "DISCONNECTED",
                    st.armed ? "yes" : "no ",
                    static_cast<unsigned long>(st.activeChallengeSeq));
    }
    xSemaphoreGive(g_slotsMutex);
    return;
  }

  if (strncmp(line, "CLEAR ", 6) == 0) {
    const char c = line[6];
    if (c < '0' || c > '3' || line[7] != '\0') {
      Serial.println("ERR: Usage: CLEAR <slot 0-3>");
      return;
    }
    const uint8_t slot = static_cast<uint8_t>(c - '0');
    clearSlotFromNvs(slot);
    Serial.printf("OK: Slot %u wiped from NVS & RAM\n", static_cast<unsigned>(slot));
    return;
  }

  if (strcmp(line, "WIPE") == 0) {
    for (uint8_t s = 0; s < MAX_DEVICE_SLOTS; ++s) {
      clearSlotFromNvs(s);
    }
    Serial.println("OK: All 4 slots wiped from NVS & RAM");
    return;
  }

  if (strcmp(line, "TEST_PANIC") == 0) {
    broadcastSignedEvent(OPCODE_PANIC_LOCK_NOW);
    return;
  }

  if (strcmp(line, "HELP") == 0) {
    printCliHelp();
    return;
  }

  Serial.println("ERR: Unknown command. Type HELP.");
}

static void pollSerialCli() {
  static char lineBuf[128];
  static size_t pos = 0;

  while (Serial.available() > 0) {
    const int ch = Serial.read();
    if (ch < 0) break;

    if (ch == '\n' || ch == '\r') {
      if (pos > 0) {
        lineBuf[pos] = '\0';
        handleSerialLine(lineBuf);
        mbedtls_platform_zeroize(lineBuf, sizeof(lineBuf));
        pos = 0;
      }
    } else if (pos + 1 < sizeof(lineBuf)) {
      lineBuf[pos++] = static_cast<char>(ch);
    } else {
      // Overflow guard: wipe and reset line buffer
      mbedtls_platform_zeroize(lineBuf, sizeof(lineBuf));
      pos = 0;
    }
  }
}

// ---------------------------------------------------------------------------
// Arduino Setup & Loop
// ---------------------------------------------------------------------------
void setup() {
  pinMode(PIN_BUTTON, INPUT_PULLUP);
  pinMode(PIN_LED, OUTPUT);
  setLed(false);

  Serial.begin(115200);
  delay(400);

  g_slotsMutex = xSemaphoreCreateMutex();
  loadSlotsFromNvs();

  NimBLEDevice::init("YataFob-C3");
  NimBLEDevice::setMTU(247);
  NimBLEDevice::setPower(ESP_PWR_LVL_P3);

  g_server = NimBLEDevice::createServer();
  g_server->setCallbacks(&g_serverCallbacks);

  NimBLEService* service = g_server->createService(GATT_SERVICE_UUID);

  g_challengeChar = service->createCharacteristic(
      GATT_CHAR_CHALLENGE_UUID,
      NIMBLE_PROPERTY::WRITE | NIMBLE_PROPERTY::WRITE_NR);
  g_challengeChar->setCallbacks(&g_challengeCallbacks);

  g_heartbeatChar = service->createCharacteristic(
      GATT_CHAR_HEARTBEAT_UUID,
      NIMBLE_PROPERTY::NOTIFY);

  g_panicChar = service->createCharacteristic(
      GATT_CHAR_PANIC_UUID,
      NIMBLE_PROPERTY::NOTIFY);

  g_controlChar = service->createCharacteristic(
      GATT_CHAR_CONTROL_UUID,
      NIMBLE_PROPERTY::NOTIFY);

  service->start();

  NimBLEAdvertising* adv = NimBLEDevice::getAdvertising();
  adv->addServiceUUID(GATT_SERVICE_UUID);
  adv->setScanResponse(true);
  adv->setMinPreferred(0x06);
  adv->setMaxPreferred(0x12);
  NimBLEDevice::startAdvertising();

  Serial.println("[BOOT] YataVault ESP32-C3 SuperMini Fob ready (Protocol v2)");
  printCliHelp();
  blinkLed(3, 45, 45);
}

void loop() {
  pollButton();
  processPendingHeartbeats();
  pollSerialCli();
  delay(5);
}
