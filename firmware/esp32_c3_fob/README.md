# YataVault ESP32-C3 SuperMini Keyfob Firmware

Flashable PlatformIO / Arduino firmware turning an off-the-shelf ESP32-C3 SuperMini (~GBP 4) into a multi-device YataVault BLE proximity and panic keyfob with zero soldering.

## Hardware Mapping (Zero Soldering)

- Board: ESP32-C3 SuperMini (USB-C, 4 MB flash, onboard BLE 5.0 antenna)
- Built-in button (`GPIO 9`, active-LOW):
  - Single short tap (< 500 ms): sends signed `GRACE_ACK` (`0xA5`) to connected hosts.
  - Hold >= 500 ms OR double-tap (< 400 ms): broadcasts signed `LOCK_NOW` (`0xFF`) to every armed device slot simultaneously.
- Onboard LED (`GPIO 8`, active-LOW):
  - 3 blinks on boot.
  - Short 15 ms pulse on each authenticated heartbeat response.
  - 2 blinks on `GRACE_ACK` or key provisioning.
  - 5 rapid blinks on `LOCK_NOW` panic broadcast.

## 3-Step USB-C Flash and Provisioning Guide

### Step 1: Install PlatformIO and Connect the Board

Install PlatformIO CLI (`pip install platformio`) or the PlatformIO VS Code extension. Plug the ESP32-C3 SuperMini into your computer over USB-C.

If the board does not expose a serial port immediately, hold the `BOOT` (`GPIO 9`) button, tap `RST`, and release `BOOT` to enter USB download mode.

### Step 2: Build and Flash Over USB-C

```bash
cd firmware/esp32_c3_fob
pio run --target upload
```

### Step 3: Provision Up to 4 Device Pairing Keys

Open the USB-C serial monitor at 115200 baud:

```bash
pio device monitor --baud 115200
```

In YataVault on each device you want this fob to protect (for example, slot `0` on your phone and slot `1` on your laptop), open **BLE & Sim**, select the device slot (`0`..`3`), and pair the fob to display the 64-character hex pairing secret once. Provision each slot over USB-C:

```text
SET 0 <64-hex-secret-from-phone>
SET 1 <64-hex-secret-from-laptop>
LIST
```

Keys are written directly to the ESP32 NVS flash (`yatavault` namespace) and never echoed back over serial or sent over BLE. Unplug USB-C, power the board from a USB battery bank or coin/LiPo power pack, and YataVault will maintain continuous HMAC-SHA256 heartbeats across all paired devices.

## Serial CLI Commands

- `SET <slot 0-3> <64-hex>`: Store a 256-bit shared secret for device slot `0..3`.
- `LIST`: Print slot provisioning state, active connection status, and last challenge sequence.
- `CLEAR <slot 0-3>`: Wipe one slot secret from NVS flash and RAM.
- `WIPE`: Wipe all 4 slots from NVS flash and RAM.
- `TEST_PANIC`: Trigger a signed multi-device `LOCK_NOW` broadcast from the serial console.
- `HELP`: Print command summary.

## Protocol Parity

This firmware implements the exact Protocol v2 framing, UUIDs, little-endian sequence counters, and domain-separated HMAC-SHA256 preimages documented in [SPEC_BLE_PROTOCOL.md](../../SPEC_BLE_PROTOCOL.md) and verified by `rust/src/ble_auth.rs`.
