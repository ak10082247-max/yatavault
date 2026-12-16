import 'package:flutter/foundation.dart';

/// Core YataVault state machine states.
enum VaultLockState {
  /// No vault exists yet on disk; onboarding wizard is active.
  uninitialized,

  /// No Master Key in RAM. Requires full 12/24-word BIP-39 phrase to unlock.
  coldLocked,

  /// Master Key resides in Rust volatile `Zeroizing<[u8; 32]>` RAM.
  activeUnlocked,

  /// BLE heartbeat dropped or hourly PIN check-in expired.
  /// 15–30s countdown before deterministic RAM purge -> `coldLocked`.
  graceWarning,
}

/// Cause for entering [VaultLockState.graceWarning].
enum GraceTriggerReason {
  bleProximityDrop,
  hourlyPinTimeout,
  manualCheckIn,
}

/// BLE companion hardware / simulator link state.
enum BleLinkState {
  unpaired,
  disconnected,
  scanning,
  connecting,
  connectedHardware,
  connectedSimulator,
  faradayIsolated,
}

/// Vault item categories stored inside `vault_index.enc`.
enum VaultItemCategory {
  note,
  photo,
  video,
  document;

  static VaultItemCategory fromWire(String raw) {
    return switch (raw.toLowerCase()) {
      'note' => VaultItemCategory.note,
      'photo' => VaultItemCategory.photo,
      'video' => VaultItemCategory.video,
      _ => VaultItemCategory.document,
    };
  }

  String get wireValue => name;

  String get label => switch (this) {
        VaultItemCategory.note => 'Note',
        VaultItemCategory.photo => 'Photo',
        VaultItemCategory.video => 'Video',
        VaultItemCategory.document => 'Document',
      };
}

/// Decrypted item metadata loaded from `vault_index.enc` into RAM.
@immutable
class VaultItem {
  const VaultItem({
    required this.id,
    required this.originalFilename,
    required this.mimeType,
    required this.category,
    required this.sizeBytes,
    required this.sha256Hex,
    required this.createdAtMs,
    required this.updatedAtMs,
    this.tags = const <String>[],
  });

  final String id;
  final String originalFilename;
  final String mimeType;
  final VaultItemCategory category;
  final int sizeBytes;
  final String sha256Hex;
  final int createdAtMs;
  final int updatedAtMs;
  final List<String> tags;

  String get formattedSize {
    if (sizeBytes < 1024) return '$sizeBytes B';
    if (sizeBytes < 1024 * 1024) {
      return '${(sizeBytes / 1024).toStringAsFixed(1)} KB';
    }
    return '${(sizeBytes / (1024 * 1024)).toStringAsFixed(2)} MB';
  }
}

/// Dead-Man's Switch and Authorized Sleep Mode policy.
@immutable
class SecurityPolicy {
  const SecurityPolicy({
    this.checkinIntervalMinutes = 60,
    this.gracePeriodSeconds = 20,
    this.backgroundLockSeconds = 10,
    this.bleHeartbeatTimeoutSeconds = 15,
    this.requireBleOnUnlock = false,
    this.sleepModeEnabled = false,
    this.sleepStartHour = 23,
    this.sleepStartMinute = 0,
    this.sleepEndHour = 7,
    this.sleepEndMinute = 0,
  });

  final int checkinIntervalMinutes;
  final int gracePeriodSeconds;
  final int backgroundLockSeconds;
  final int bleHeartbeatTimeoutSeconds;
  final bool requireBleOnUnlock;
  final bool sleepModeEnabled;
  final int sleepStartHour;
  final int sleepStartMinute;
  final int sleepEndHour;
  final int sleepEndMinute;

  /// Evaluates whether [now] falls inside the Authorized Sleep Mode window.
  /// Handles both same-day (e.g. 01:00–06:00) and overnight (23:00–07:00) windows.
  bool isInSleepWindow(DateTime now) {
    if (!sleepModeEnabled) return false;
    final currentMin = now.hour * 60 + now.minute;
    final startMin = sleepStartHour * 60 + sleepStartMinute;
    final endMin = sleepEndHour * 60 + sleepEndMinute;
    if (startMin == endMin) return true; // 24-hour explicit pause until toggled off
    if (startMin < endMin) {
      return currentMin >= startMin && currentMin < endMin;
    }
    return currentMin >= startMin || currentMin < endMin;
  }

  String get sleepWindowLabel {
    String fmt(int h, int m) =>
        '${h.toString().padLeft(2, '0')}:${m.toString().padLeft(2, '0')}';
    return '${fmt(sleepStartHour, sleepStartMinute)}–${fmt(sleepEndHour, sleepEndMinute)}';
  }

  SecurityPolicy copyWith({
    int? checkinIntervalMinutes,
    int? gracePeriodSeconds,
    int? backgroundLockSeconds,
    int? bleHeartbeatTimeoutSeconds,
    bool? requireBleOnUnlock,
    bool? sleepModeEnabled,
    int? sleepStartHour,
    int? sleepStartMinute,
    int? sleepEndHour,
    int? sleepEndMinute,
  }) {
    return SecurityPolicy(
      checkinIntervalMinutes:
          checkinIntervalMinutes ?? this.checkinIntervalMinutes,
      gracePeriodSeconds: gracePeriodSeconds ?? this.gracePeriodSeconds,
      backgroundLockSeconds:
          backgroundLockSeconds ?? this.backgroundLockSeconds,
      bleHeartbeatTimeoutSeconds:
          bleHeartbeatTimeoutSeconds ?? this.bleHeartbeatTimeoutSeconds,
      requireBleOnUnlock: requireBleOnUnlock ?? this.requireBleOnUnlock,
      sleepModeEnabled: sleepModeEnabled ?? this.sleepModeEnabled,
      sleepStartHour: sleepStartHour ?? this.sleepStartHour,
      sleepStartMinute: sleepStartMinute ?? this.sleepStartMinute,
      sleepEndHour: sleepEndHour ?? this.sleepEndHour,
      sleepEndMinute: sleepEndMinute ?? this.sleepEndMinute,
    );
  }
}

/// BLE telemetry & protocol audit record (strictly in-memory).
@immutable
class BleTelemetry {
  const BleTelemetry({
    this.linkState = BleLinkState.unpaired,
    this.deviceName,
    this.deviceSlot = 0,
    this.simulatorMode = false,
    this.faradaySimulated = false,
    this.lastSeq = 0,
    this.batteryPct,
    this.rssiDbm,
    this.lastHeartbeatAt,
    this.auditLog = const <String>[],
  });

  final BleLinkState linkState;
  final String? deviceName;
  final int deviceSlot;
  final bool simulatorMode;
  final bool faradaySimulated;
  final int lastSeq;
  final int? batteryPct;
  final int? rssiDbm;
  final DateTime? lastHeartbeatAt;
  final List<String> auditLog;

  bool get isConnected =>
      linkState == BleLinkState.connectedHardware ||
      linkState == BleLinkState.connectedSimulator;

  BleTelemetry copyWith({
    BleLinkState? linkState,
    String? deviceName,
    bool clearDeviceName = false,
    int? deviceSlot,
    bool? simulatorMode,
    bool? faradaySimulated,
    int? lastSeq,
    int? batteryPct,
    int? rssiDbm,
    DateTime? lastHeartbeatAt,
    bool clearLastHeartbeat = false,
    List<String>? auditLog,
  }) {
    return BleTelemetry(
      linkState: linkState ?? this.linkState,
      deviceName: clearDeviceName ? null : (deviceName ?? this.deviceName),
      deviceSlot: deviceSlot ?? this.deviceSlot,
      simulatorMode: simulatorMode ?? this.simulatorMode,
      faradaySimulated: faradaySimulated ?? this.faradaySimulated,
      lastSeq: lastSeq ?? this.lastSeq,
      batteryPct: batteryPct ?? this.batteryPct,
      rssiDbm: rssiDbm ?? this.rssiDbm,
      lastHeartbeatAt: clearLastHeartbeat
          ? null
          : (lastHeartbeatAt ?? this.lastHeartbeatAt),
      auditLog: auditLog ?? this.auditLog,
    );
  }
}

/// Complete immutable application state for YataVault.
@immutable
class VaultAppState {
  const VaultAppState({
    required this.lockState,
    required this.vaultDir,
    this.vaultId,
    this.keyFingerprint,
    this.policy = const SecurityPolicy(),
    this.items = const <VaultItem>[],
    this.ble = const BleTelemetry(),
    this.nextCheckInRemainingSeconds = 3600,
    this.graceRemainingSeconds = 0,
    this.graceReason,
    this.sleepWindowActiveNow = false,
    this.failedPinAttempts = 0,
    this.memoryPinned = true,
    this.coreDumpsDisabled = true,
    this.isBusy = false,
    this.lastStatusMessage,
    this.errorMessage,
  });

  final VaultLockState lockState;
  final String vaultDir;
  final String? vaultId;
  final String? keyFingerprint;
  final SecurityPolicy policy;
  final List<VaultItem> items;
  final BleTelemetry ble;
  final int nextCheckInRemainingSeconds;
  final int graceRemainingSeconds;
  final GraceTriggerReason? graceReason;
  final bool sleepWindowActiveNow;
  final int failedPinAttempts;
  final bool memoryPinned;
  final bool coreDumpsDisabled;
  final bool isBusy;
  final String? lastStatusMessage;
  final String? errorMessage;

  VaultAppState copyWith({
    VaultLockState? lockState,
    String? vaultDir,
    String? vaultId,
    bool clearVaultId = false,
    String? keyFingerprint,
    bool clearKeyFingerprint = false,
    SecurityPolicy? policy,
    List<VaultItem>? items,
    BleTelemetry? ble,
    int? nextCheckInRemainingSeconds,
    int? graceRemainingSeconds,
    GraceTriggerReason? graceReason,
    bool clearGraceReason = false,
    bool? sleepWindowActiveNow,
    int? failedPinAttempts,
    bool? memoryPinned,
    bool? coreDumpsDisabled,
    bool? isBusy,
    String? lastStatusMessage,
    bool clearStatusMessage = false,
    String? errorMessage,
    bool clearErrorMessage = false,
  }) {
    return VaultAppState(
      lockState: lockState ?? this.lockState,
      vaultDir: vaultDir ?? this.vaultDir,
      vaultId: clearVaultId ? null : (vaultId ?? this.vaultId),
      keyFingerprint: clearKeyFingerprint
          ? null
          : (keyFingerprint ?? this.keyFingerprint),
      policy: policy ?? this.policy,
      items: items ?? this.items,
      ble: ble ?? this.ble,
      nextCheckInRemainingSeconds:
          nextCheckInRemainingSeconds ?? this.nextCheckInRemainingSeconds,
      graceRemainingSeconds:
          graceRemainingSeconds ?? this.graceRemainingSeconds,
      graceReason:
          clearGraceReason ? null : (graceReason ?? this.graceReason),
      sleepWindowActiveNow: sleepWindowActiveNow ?? this.sleepWindowActiveNow,
      failedPinAttempts: failedPinAttempts ?? this.failedPinAttempts,
      memoryPinned: memoryPinned ?? this.memoryPinned,
      coreDumpsDisabled: coreDumpsDisabled ?? this.coreDumpsDisabled,
      isBusy: isBusy ?? this.isBusy,
      lastStatusMessage: clearStatusMessage
          ? null
          : (lastStatusMessage ?? this.lastStatusMessage),
      errorMessage: clearErrorMessage
          ? null
          : (errorMessage ?? this.errorMessage),
    );
  }
}

/// Runtime status returned across the Rust FFI bridge.
@immutable
class BridgeVaultStatus {
  const BridgeVaultStatus({
    required this.isUnlocked,
    this.vaultId,
    this.keyFingerprint,
    this.itemCount = 0,
    this.blePaired = false,
    this.bleSimulatorMode = false,
    this.bleDeviceSlot = 0,
    this.bleDeviceName,
    this.failedPinAttempts = 0,
    this.memoryPinned = true,
    this.coreDumpsDisabled = true,
  });

  final bool isUnlocked;
  final String? vaultId;
  final String? keyFingerprint;
  final int itemCount;
  final bool blePaired;
  final bool bleSimulatorMode;
  final int bleDeviceSlot;
  final String? bleDeviceName;
  final int failedPinAttempts;
  final bool memoryPinned;
  final bool coreDumpsDisabled;
}

/// Verified BLE heartbeat returned by Rust `ble_auth`.
@immutable
class BridgeHeartbeat {
  const BridgeHeartbeat({
    this.deviceSlot = 0,
    required this.seq,
    required this.flags,
    required this.batteryPct,
    required this.rssiHintDbm,
  });

  final int deviceSlot;
  final int seq;
  final int flags;
  final int batteryPct;
  final int rssiHintDbm;
}

/// GATT UUID specification retrieved from Rust core.
@immutable
class BleGattSpecification {
  const BleGattSpecification({
    required this.serviceUuid,
    required this.challengeCharUuid,
    required this.heartbeatCharUuid,
    required this.panicCharUuid,
    required this.controlCharUuid,
  });

  final String serviceUuid;
  final String challengeCharUuid;
  final String heartbeatCharUuid;
  final String panicCharUuid;
  final String controlCharUuid;

  static const BleGattSpecification defaultV1 = BleGattSpecification(
    serviceUuid: '7a8f0001-4b6c-4e1a-9d2b-596174615631',
    challengeCharUuid: '7a8f0002-4b6c-4e1a-9d2b-596174615631',
    heartbeatCharUuid: '7a8f0003-4b6c-4e1a-9d2b-596174615631',
    panicCharUuid: '7a8f0004-4b6c-4e1a-9d2b-596174615631',
    controlCharUuid: '7a8f0005-4b6c-4e1a-9d2b-596174615631',
  );
}

/// Styled inline text run produced by Rust ArtCraft document parsers (RAM-only).
@immutable
class DocTextRun {
  const DocTextRun({
    required this.text,
    this.bold = false,
    this.italic = false,
    this.underline = false,
    this.strikethrough = false,
    this.fontSizePt = 0.0,
  });

  final String text;
  final bool bold;
  final bool italic;
  final bool underline;
  final bool strikethrough;
  final double fontSizePt;
}

/// Structured block for in-memory Word, RTF, Presentation, or PDF rendering.
@immutable
class DocBlock {
  const DocBlock({
    required this.blockType,
    this.level = 0,
    this.runs = const <DocTextRun>[],
    this.tableRows = const <List<String>>[],
    this.imageBytes,
    this.mediaKey,
  });

  final String blockType;
  final int level;
  final List<DocTextRun> runs;
  final List<List<String>> tableRows;
  final Uint8List? imageBytes;
  final String? mediaKey;
}

/// Editable slide text boxes and speaker notes for `.pptx` round-trip saves.
@immutable
class SlideEdit {
  const SlideEdit({
    required this.slideIndex,
    required this.shapeTexts,
    required this.notes,
  });

  final int slideIndex;
  final List<String> shapeTexts;
  final String notes;
}

/// Single worksheet grid parsed in memory from `.xlsx` / `.xlsm`.
@immutable
class SpreadsheetSheet {
  const SpreadsheetSheet({
    required this.name,
    required this.rows,
    this.truncated = false,
  });

  final String name;
  final List<List<String>> rows;
  final bool truncated;
}

/// Complete in-memory rendered document produced by Rust (`craft-libs` & `hayro`).
@immutable
class RenderedDocument {
  const RenderedDocument({
    required this.kind,
    required this.title,
    required this.engine,
    required this.pageCount,
    this.blocks = const <DocBlock>[],
    this.sheets = const <SpreadsheetSheet>[],
  });

  final String kind;
  final String title;
  final String engine;
  final int pageCount;
  final List<DocBlock> blocks;
  final List<SpreadsheetSheet> sheets;
}
