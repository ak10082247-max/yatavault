import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_blue_plus/flutter_blue_plus.dart';
import 'package:yatavault/data/services/vault_bridge_service.dart';
import 'package:yatavault/domain/models/vault_models.dart';

/// Discovered BLE hardware fob advertisement candidate.
class DiscoveredBleFob {
  const DiscoveredBleFob({
    required this.deviceId,
    required this.name,
    required this.rssi,
  });

  final String deviceId;
  final String name;
  final int rssi;
}

/// Cross-platform BLE Central & Built-In Cryptographic Token Simulator service.
///
/// - On Android, iOS, and macOS: uses `flutter_blue_plus` to scan for and connect
///   to YataVault hardware fobs advertising [BleGattSpecification.serviceUuid].
/// - On all platforms (including Windows desktop & hardware-free testing): supports
///   **BLE Token Simulator Mode**, running the exact Rust HMAC-SHA256 challenge-response
///   heartbeat, Faraday isolation drop, panic `LOCK_NOW`, and `GRACE_ACK` protocol.
class BleProximityService {
  BleProximityService({
    required this.bridge,
    required this.onVerifiedHeartbeat,
    required this.onVerifiedPanicLock,
    required this.onVerifiedGraceAck,
    required this.onProximityDropped,
    required this.onAuditEvent,
  });

  final VaultCryptoBridge bridge;
  final void Function(BridgeHeartbeat heartbeat) onVerifiedHeartbeat;
  final void Function(int seq) onVerifiedPanicLock;
  final void Function(int seq) onVerifiedGraceAck;
  final void Function(String reason) onProximityDropped;
  final void Function(String logLine) onAuditEvent;

  BluetoothDevice? _connectedDevice;
  BluetoothCharacteristic? _challengeChar;
  StreamSubscription<List<int>>? _hbSub;
  StreamSubscription<List<int>>? _panicSub;
  StreamSubscription<List<int>>? _ackSub;
  StreamSubscription<BluetoothConnectionState>? _connSub;

  Timer? _heartbeatTimer;
  Timer? _watchdogTimer;
  DateTime? _lastValidHeartbeatAt;

  bool _simulatorActive = false;
  bool _faradayIsolated = false;
  int _simBatteryPct = 96;
  int _simRssiDbm = -48;
  int _heartbeatTimeoutSeconds = 15;

  bool get isSimulatorActive => _simulatorActive;
  bool get isFaradayIsolated => _faradayIsolated;

  BleGattSpecification get gattSpec => bridge.bleGattSpec();

  bool get isNativeBleSupported {
    return Platform.isAndroid ||
        Platform.isIOS ||
        Platform.isMacOS ||
        Platform.isWindows;
  }

  /// Scans nearby peripherals advertising the YataVault GATT Service UUID.
  Future<List<DiscoveredBleFob>> scanForHardwareFobs({
    Duration timeout = const Duration(seconds: 5),
  }) async {
    if (!isNativeBleSupported) {
      onAuditEvent('Native BLE central scan unavailable on this host OS; use Simulator Mode.');
      return const <DiscoveredBleFob>[];
    }

    final found = <String, DiscoveredBleFob>{};
    final spec = gattSpec;
    final sub = FlutterBluePlus.scanResults.listen((results) {
      for (final r in results) {
        final name = r.device.platformName.isNotEmpty
            ? r.device.platformName
            : (r.advertisementData.advName.isNotEmpty
                ? r.advertisementData.advName
                : 'YataFob-${r.device.remoteId.str.substring(0, 4)}');
        found[r.device.remoteId.str] = DiscoveredBleFob(
          deviceId: r.device.remoteId.str,
          name: name,
          rssi: r.rssi,
        );
      }
    });

    try {
      await FlutterBluePlus.startScan(
        withServices: <Guid>[Guid(spec.serviceUuid)],
        timeout: timeout,
      );
      await Future<void>.delayed(timeout);
    } catch (e) {
      onAuditEvent('BLE scan error: $e');
    } finally {
      await FlutterBluePlus.stopScan();
      await sub.cancel();
    }

    return found.values.toList()..sort((a, b) => b.rssi.compareTo(a.rssi));
  }

  /// Connects to a real YataVault BLE hardware fob via `flutter_blue_plus`.
  Future<bool> connectHardwareFob({
    required String deviceId,
    required int heartbeatTimeoutSeconds,
  }) async {
    await stop();
    _heartbeatTimeoutSeconds = heartbeatTimeoutSeconds;
    _simulatorActive = false;
    _faradayIsolated = false;

    if (!isNativeBleSupported) {
      onAuditEvent('Hardware BLE GATT connection unsupported on ${Platform.operatingSystem}.');
      return false;
    }

    try {
      final device = BluetoothDevice.fromId(deviceId);
      await device.connect(
        license: License.nonprofit,
        timeout: const Duration(seconds: 10),
        autoConnect: false,
      );
      _connectedDevice = device;

      try {
        await device.requestMtu(247);
      } catch (_) {
        // iOS/macOS negotiates MTU automatically.
      }

      final spec = gattSpec;
      final services = await device.discoverServices();
      BluetoothService? yataService;
      for (final s in services) {
        if (s.uuid == Guid(spec.serviceUuid)) {
          yataService = s;
          break;
        }
      }
      if (yataService == null) {
        onAuditEvent('GATT service ${spec.serviceUuid} not found on device $deviceId');
        await device.disconnect();
        return false;
      }

      BluetoothCharacteristic? hbChar;
      BluetoothCharacteristic? panicChar;
      BluetoothCharacteristic? ackChar;
      for (final c in yataService.characteristics) {
        if (c.uuid == Guid(spec.challengeCharUuid)) _challengeChar = c;
        if (c.uuid == Guid(spec.heartbeatCharUuid)) hbChar = c;
        if (c.uuid == Guid(spec.panicCharUuid)) panicChar = c;
        if (c.uuid == Guid(spec.controlCharUuid)) ackChar = c;
      }

      if (_challengeChar == null || hbChar == null || panicChar == null) {
        onAuditEvent('Incomplete YataVault GATT characteristics on $deviceId');
        await device.disconnect();
        return false;
      }

      await hbChar.setNotifyValue(true);
      await panicChar.setNotifyValue(true);
      if (ackChar != null) {
        await ackChar.setNotifyValue(true);
        _ackSub = ackChar.onValueReceived.listen(_handleIncomingGraceAck);
      }
      _hbSub = hbChar.onValueReceived.listen(_handleIncomingHeartbeat);
      _panicSub = panicChar.onValueReceived.listen(_handleIncomingPanic);

      _connSub = device.connectionState.listen((state) {
        if (state == BluetoothConnectionState.disconnected) {
          onAuditEvent('Hardware BLE GATT link disconnected');
          onProximityDropped('BLE link dropped (Faraday or out of range)');
        }
      });

      _lastValidHeartbeatAt = DateTime.now();
      _startPollingLoops();
      onAuditEvent('Hardware BLE fob connected ($deviceId); HMAC heartbeat armed');
      return true;
    } catch (e) {
      onAuditEvent('Hardware BLE connect failed: $e');
      return false;
    }
  }

  /// Starts Built-In BLE Token Simulator Mode executing real Rust HMAC-SHA256 packets.
  void startSimulator({
    required int heartbeatTimeoutSeconds,
    Duration tickInterval = const Duration(seconds: 3),
  }) {
    unawaited(stop());
    _heartbeatTimeoutSeconds = heartbeatTimeoutSeconds;
    _simulatorActive = true;
    _faradayIsolated = false;
    _lastValidHeartbeatAt = DateTime.now();
    onAuditEvent('BLE Token Simulator active (HMAC-SHA256 challenge-response)');
    _sendChallengeTick();
    _startPollingLoops(tickInterval: tickInterval);
  }

  /// Toggles Faraday Isolation / Proximity Drop in Simulator Mode.
  void setSimulatedFaradayIsolation(bool isolated) {
    _faradayIsolated = isolated;
    if (isolated) {
      onAuditEvent('SIMULATOR: Faraday pouch enabled — heartbeat responses silenced');
    } else {
      onAuditEvent('SIMULATOR: Faraday pouch removed — resuming HMAC heartbeats');
      _lastValidHeartbeatAt = DateTime.now();
      _sendChallengeTick();
    }
  }

  /// Updates simulated fob telemetry (battery %, RSSI dBm).
  void setSimulatedTelemetry({int? batteryPct, int? rssiDbm}) {
    if (batteryPct != null) _simBatteryPct = batteryPct.clamp(0, 100);
    if (rssiDbm != null) _simRssiDbm = rssiDbm.clamp(-110, -20);
  }

  /// Triggers an authentic Rust-signed `LOCK_NOW` panic packet from the simulated fob.
  void triggerSimulatedPanicButton() {
    try {
      final packet = bridge.bleSimulatorSignPanic();
      onAuditEvent(
        'SIMULATOR: Fob PANIC pressed (55B v2 signed LOCK_NOW, HMAC-SHA256)',
      );
      _handleIncomingPanic(packet);
    } catch (e) {
      onAuditEvent('SIMULATOR: Panic sign failed: $e');
    }
  }

  /// Triggers an authentic Rust-signed `GRACE_ACK` button tap from the simulated fob.
  void triggerSimulatedGraceAck() {
    try {
      final packet = bridge.bleSimulatorSignGraceAck();
      onAuditEvent('SIMULATOR: Fob GRACE_ACK tapped (55B v2 signed 0xA5)');
      _handleIncomingGraceAck(packet);
    } catch (e) {
      onAuditEvent('SIMULATOR: GRACE_ACK failed: $e');
    }
  }

  /// Demonstrates anti-spoofing & anti-replay rejection inside Rust `ble_auth`.
  String runSpoofAndReplaySelfTest() {
    try {
      final challenge = bridge.bleIssueChallenge();
      final validResp = bridge.bleSimulatorRespondHeartbeat(
        challengePacket: challenge,
        batteryPct: _simBatteryPct,
        rssiDbm: _simRssiDbm,
      );

      // 1. Tamper last byte of HMAC-SHA256 tag
      final spoofed = Uint8List.fromList(validResp);
      spoofed[spoofed.length - 1] ^= 0xFF;
      String spoofResult;
      try {
        bridge.bleVerifyHeartbeat(spoofed);
        spoofResult = 'UNEXPECTED PASS';
      } catch (e) {
        spoofResult = 'REJECTED ($e)';
      }

      // 2. Accept valid packet once, then replay the exact same frame
      final ok = bridge.bleVerifyHeartbeat(validResp);
      String replayResult;
      try {
        bridge.bleVerifyHeartbeat(validResp);
        replayResult = 'UNEXPECTED PASS';
      } catch (e) {
        replayResult = 'REJECTED ($e)';
      }

      final summary =
          'Self-test seq=${ok.seq}: Spoofed MAC -> $spoofResult | Replayed Frame -> $replayResult';
      onAuditEvent(summary);
      return summary;
    } catch (e) {
      final msg = 'Self-test error: $e';
      onAuditEvent(msg);
      return msg;
    }
  }

  void _startPollingLoops({Duration tickInterval = const Duration(seconds: 3)}) {
    _heartbeatTimer?.cancel();
    _watchdogTimer?.cancel();

    _heartbeatTimer = Timer.periodic(tickInterval, (_) => _sendChallengeTick());
    _watchdogTimer = Timer.periodic(const Duration(seconds: 1), (_) {
      final last = _lastValidHeartbeatAt;
      if (last == null) return;
      final elapsed = DateTime.now().difference(last).inSeconds;
      if (elapsed >= _heartbeatTimeoutSeconds) {
        _lastValidHeartbeatAt = null;
        onAuditEvent(
          'BLE heartbeat timeout (${elapsed}s >= ${_heartbeatTimeoutSeconds}s)',
        );
        onProximityDropped('BLE heartbeat lost (${elapsed}s without valid HMAC)');
      }
    });
  }

  void _sendChallengeTick() {
    try {
      final challenge = bridge.bleIssueChallenge();
      if (_simulatorActive) {
        if (_faradayIsolated) {
          return; // Silence responses to trigger authentic watchdog timeout
        }
        final response = bridge.bleSimulatorRespondHeartbeat(
          challengePacket: challenge,
          batteryPct: _simBatteryPct,
          rssiDbm: _simRssiDbm,
        );
        _handleIncomingHeartbeat(response);
      } else if (_challengeChar != null) {
        unawaited(
          _challengeChar!.write(challenge, withoutResponse: false).catchError((Object e) {
            onAuditEvent('GATT CHALLENGE_WRITE error: $e');
          }),
        );
      }
    } catch (_) {
      // Vault may have just locked; timers will be stopped by controller.
    }
  }

  void _handleIncomingHeartbeat(List<int> raw) {
    try {
      final verified = bridge.bleVerifyHeartbeat(Uint8List.fromList(raw));
      _lastValidHeartbeatAt = DateTime.now();
      onVerifiedHeartbeat(verified);
    } catch (e) {
      onAuditEvent('Heartbeat rejected: $e');
    }
  }

  void _handleIncomingPanic(List<int> raw) {
    try {
      final seq = bridge.bleVerifyAndExecutePanic(Uint8List.fromList(raw));
      onAuditEvent('AUTHENTICATED BLE PANIC (seq=$seq) — RAM PURGED');
      onVerifiedPanicLock(seq);
    } catch (e) {
      onAuditEvent('Unauthenticated PANIC frame ignored: $e');
    }
  }

  void _handleIncomingGraceAck(List<int> raw) {
    try {
      final seq = bridge.bleVerifyGraceAck(Uint8List.fromList(raw));
      onAuditEvent('AUTHENTICATED BLE GRACE_ACK (seq=$seq)');
      onVerifiedGraceAck(seq);
    } catch (e) {
      onAuditEvent('Invalid GRACE_ACK ignored: $e');
    }
  }

  Future<void> stop() async {
    _heartbeatTimer?.cancel();
    _heartbeatTimer = null;
    _watchdogTimer?.cancel();
    _watchdogTimer = null;
    _lastValidHeartbeatAt = null;
    _simulatorActive = false;
    _faradayIsolated = false;

    await _hbSub?.cancel();
    await _panicSub?.cancel();
    await _ackSub?.cancel();
    await _connSub?.cancel();
    _hbSub = null;
    _panicSub = null;
    _ackSub = null;
    _connSub = null;
    _challengeChar = null;

    if (_connectedDevice != null) {
      try {
        await _connectedDevice!.disconnect();
      } catch (_) {}
      _connectedDevice = null;
    }
  }
}
