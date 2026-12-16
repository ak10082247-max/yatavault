import 'dart:async';

import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:yatavault/core/security/volatile_memory_registry.dart';
import 'package:yatavault/data/services/ble_proximity_service.dart';
import 'package:yatavault/data/services/vault_bridge_service.dart';
import 'package:yatavault/domain/models/vault_models.dart';

/// Injectable clock for deterministic testing of timers & Authorized Sleep Mode.
typedef ClockProvider = DateTime Function();

/// Injectable alert feedback hook (haptics + system alert tone) during `GRACE_WARNING`.
typedef GraceAlertCallback = Future<void> Function();

final vaultBridgeProvider = Provider<VaultCryptoBridge>(
  (ref) => const RustVaultCryptoBridge(),
);

final vaultDirectoryProvider = Provider<String>((ref) => '');

final clockProvider = Provider<ClockProvider>((ref) => DateTime.now);

final graceAlertProvider = Provider<GraceAlertCallback>(
  (ref) => () async {
    try {
      await HapticFeedback.heavyImpact();
      await SystemSound.play(SystemSoundType.alert);
    } catch (_) {
      // Headless/desktop test environments may not expose haptics/audio.
    }
  },
);

final vaultControllerProvider =
    NotifierProvider<VaultController, VaultAppState>(VaultController.new);

/// Central state machine orchestrating:
/// - `COLD_LOCKED` <-> `ACTIVE_UNLOCKED` <-> `GRACE_WARNING`
/// - Hourly 6-digit Session PIN Dead-Man's Switch
/// - Authorized Sleep Mode (pauses PIN prompt while keeping BLE & Panic armed)
/// - BLE Hardware / Simulator HMAC-SHA256 Heartbeat & Immediate `LOCK_NOW` Panic
/// - App Lifecycle Background Timeout RAM Purge
/// - Encrypted Vault CRUD & Offline `.aegis` Archive Export/Import
class VaultController extends Notifier<VaultAppState> {
  Timer? _mainTickTimer;
  Timer? _backgroundLockTimer;
  BleProximityService? _bleService;

  @override
  VaultAppState build() {
    ref.onDispose(_disposeTimers);

    final bridge = ref.read(vaultBridgeProvider);
    final vaultDir = ref.read(vaultDirectoryProvider);

    _bleService = BleProximityService(
      bridge: bridge,
      onVerifiedHeartbeat: _onVerifiedBleHeartbeat,
      onVerifiedPanicLock: _onVerifiedBlePanic,
      onVerifiedGraceAck: _onVerifiedBleGraceAck,
      onProximityDropped: _onBleProximityDropped,
      onAuditEvent: _appendBleAudit,
    );

    final exists = vaultDir.isNotEmpty && bridge.vaultExists(vaultDir);
    return VaultAppState(
      lockState:
          exists ? VaultLockState.coldLocked : VaultLockState.uninitialized,
      vaultDir: vaultDir,
    );
  }

  VaultCryptoBridge get _bridge => ref.read(vaultBridgeProvider);
  DateTime get _now => ref.read(clockProvider)();

  BleProximityService get bleService => _bleService!;

  String generateMnemonic(int wordCount) {
    return _bridge.generateBip39Mnemonic(wordCount);
  }

  bool validateMnemonic(String phrase) {
    return _bridge.validateBip39Mnemonic(phrase);
  }

  List<String> suggestBip39Words(String prefix, {int limit = 8}) {
    return _bridge.bip39SuggestWords(prefix, limit: limit);
  }

  BleGattSpecification getGattSpec() => _bridge.bleGattSpec();

  /// Creates a new vault during onboarding, derives MK via Argon2id into RAM,
  /// and optionally enables BLE hardware or Simulator Mode.
  Future<String?> createVault({
    required String mnemonic,
    required String sessionPin,
    required SecurityPolicy policy,
    bool enableBleSimulator = true,
    int bleDeviceSlot = 0,
    String? hardwareDeviceId,
    String? hardwareDeviceName,
    String? customBleSecretHex,
  }) async {
    state = state.copyWith(isBusy: true, clearErrorMessage: true);
    try {
      await _bridge.createVault(
        vaultDir: state.vaultDir,
        mnemonic: mnemonic,
        sessionPin: sessionPin,
        policy: policy,
      );

      String? provisionedSecretHex;
      if (hardwareDeviceId != null) {
        provisionedSecretHex = await _bridge.pairBleToken(
          deviceId: hardwareDeviceId,
          deviceName: hardwareDeviceName ?? 'YataFob Hardware',
          simulatorMode: false,
          deviceSlot: bleDeviceSlot,
          customSecretHex: customBleSecretHex,
        );
      } else if (enableBleSimulator) {
        provisionedSecretHex = await _bridge.pairBleToken(
          deviceId: 'yatavault-sim-01',
          deviceName: 'YataFob Simulator',
          simulatorMode: true,
          deviceSlot: bleDeviceSlot,
          customSecretHex: customBleSecretHex,
        );
      }

      final refreshedStatus = _bridge.getVaultStatus();
      _enterActiveUnlocked(
        status: refreshedStatus,
        policy: policy,
        hardwareDeviceId: hardwareDeviceId,
      );
      return provisionedSecretHex;
    } catch (e) {
      state = state.copyWith(isBusy: false, errorMessage: '$e');
      return null;
    }
  }

  /// Cold-unlocks an existing vault using the 12- or 24-word BIP-39 phrase.
  Future<bool> coldUnlock({required String mnemonic}) async {
    state = state.copyWith(isBusy: true, clearErrorMessage: true);
    try {
      final status = await _bridge.unlockVault(
        vaultDir: state.vaultDir,
        mnemonic: mnemonic,
      );
      final policy = _bridge.getVaultPolicy();
      _enterActiveUnlocked(status: status, policy: policy);
      return true;
    } catch (e) {
      state = state.copyWith(
        isBusy: false,
        errorMessage: 'Cold unlock failed: $e',
      );
      return false;
    }
  }

  /// Immediately purges Master Key in Rust RAM (`Zeroizing`), zeroes all tracked
  /// Dart plaintext buffers + decoded imageCache, and enters `COLD_LOCKED`.
  Future<void> triggerImmediateColdLock({
    String reason = 'Vault locked & RAM zeroized',
  }) async {
    VolatileMemoryRegistry.instance.purgeAll();
    _mainTickTimer?.cancel();
    _backgroundLockTimer?.cancel();
    await _bleService?.stop();

    try {
      _bridge.lockVault();
    } catch (_) {}

    state = VaultAppState(
      lockState: VaultLockState.coldLocked,
      vaultDir: state.vaultDir,
      ble: BleTelemetry(
        linkState: state.ble.linkState == BleLinkState.unpaired
            ? BleLinkState.unpaired
            : BleLinkState.disconnected,
        deviceSlot: state.ble.deviceSlot,
        simulatorMode: state.ble.simulatorMode,
        auditLog: <String>[
          '${_ts()} COLD_LOCKED: $reason',
          ...state.ble.auditLog.take(39),
        ],
      ),
      lastStatusMessage: reason,
    );
  }

  /// Transitions `ACTIVE_UNLOCKED -> GRACE_WARNING` with configurable 15-30s countdown.
  /// Immediately scrubs active Dart plaintext buffers and decoded image cache.
  void enterGraceWarning(GraceTriggerReason reason) {
    if (state.lockState != VaultLockState.activeUnlocked) return;
    VolatileMemoryRegistry.instance.purgeAll();
    final graceSeconds = state.policy.gracePeriodSeconds.clamp(15, 30);
    state = state.copyWith(
      lockState: VaultLockState.graceWarning,
      graceReason: reason,
      graceRemainingSeconds: graceSeconds,
      clearErrorMessage: true,
    );
    unawaited(ref.read(graceAlertProvider)());
    _appendBleAudit(
      'GRACE_WARNING started (${graceSeconds}s): ${reason.name}',
    );
  }

  /// Submits the 6-digit Session PIN during `GRACE_WARNING`.
  /// Valid PIN returns to `ACTIVE_UNLOCKED`; 3 wrong PINs trigger immediate Rust RAM purge.
  Future<bool> submitGraceSessionPin(String pin) async {
    if (state.lockState != VaultLockState.graceWarning) return false;
    try {
      final valid = await _bridge.verifySessionPin(pin);
      if (valid) {
        _recoverFromGrace('Session PIN verified');
        return true;
      }

      final runtime = _bridge.getVaultStatus();
      if (!runtime.isUnlocked) {
        await triggerImmediateColdLock(
          reason: '3 failed Session PIN attempts — RAM deterministically purged',
        );
        return false;
      }

      state = state.copyWith(
        failedPinAttempts: runtime.failedPinAttempts,
        errorMessage:
            'Incorrect PIN (${runtime.failedPinAttempts}/3 before RAM purge)',
      );
      return false;
    } catch (e) {
      state = state.copyWith(errorMessage: '$e');
      return false;
    }
  }

  /// Handles OS app lifecycle changes (immediate Dart buffer scrub + background RAM purge).
  void onAppLifecycleChanged(AppLifecycleState lifecycleState) {
    if (state.lockState != VaultLockState.activeUnlocked &&
        state.lockState != VaultLockState.graceWarning) {
      return;
    }

    if (lifecycleState == AppLifecycleState.inactive ||
        lifecycleState == AppLifecycleState.paused ||
        lifecycleState == AppLifecycleState.hidden ||
        lifecycleState == AppLifecycleState.detached) {
      // Zero all live decrypted Dart buffers & evict imageCache immediately on backgrounding.
      VolatileMemoryRegistry.instance.purgeAll();
    }

    if (lifecycleState == AppLifecycleState.detached) {
      unawaited(
        triggerImmediateColdLock(reason: 'App detached - volatile RAM purged'),
      );
      return;
    }

    if (lifecycleState == AppLifecycleState.paused ||
        lifecycleState == AppLifecycleState.hidden) {
      final timeoutSec = state.policy.backgroundLockSeconds;
      _backgroundLockTimer?.cancel();
      if (timeoutSec <= 0) {
        unawaited(
          triggerImmediateColdLock(
            reason: 'App backgrounded - immediate RAM purge',
          ),
        );
      } else {
        _backgroundLockTimer = Timer(Duration(seconds: timeoutSec), () {
          unawaited(
            triggerImmediateColdLock(
              reason: 'Background timeout (${timeoutSec}s) - RAM purged',
            ),
          );
        });
      }
    } else if (lifecycleState == AppLifecycleState.resumed) {
      _backgroundLockTimer?.cancel();
      _backgroundLockTimer = null;
    }
  }

  /// Updates Dead-Man's Switch / Sleep Mode policy inside `vault_index.enc`.
  Future<void> updatePolicy(SecurityPolicy newPolicy) async {
    try {
      final saved = await _bridge.updateVaultPolicy(newPolicy);
      final sleepNow = saved.isInSleepWindow(_now);
      state = state.copyWith(
        policy: saved,
        sleepWindowActiveNow: sleepNow,
        nextCheckInRemainingSeconds: saved.checkinIntervalMinutes * 60,
        lastStatusMessage: 'Security policy encrypted into vault_index.enc',
        clearErrorMessage: true,
      );
      if (state.ble.simulatorMode && _bleService!.isSimulatorActive) {
        _bleService!.startSimulator(
          heartbeatTimeoutSeconds: saved.bleHeartbeatTimeoutSeconds,
        );
      }
    } catch (e) {
      state = state.copyWith(errorMessage: 'Failed to update policy: $e');
    }
  }

  /// Updates the 6-digit Session PIN in the encrypted vault index.
  Future<bool> changeSessionPin(String newPin) async {
    try {
      await _bridge.updateSessionPin(newPin);
      state = state.copyWith(
        lastStatusMessage: '6-digit Session PIN updated (Argon2id)',
        clearErrorMessage: true,
      );
      return true;
    } catch (e) {
      state = state.copyWith(errorMessage: '$e');
      return false;
    }
  }

  /// Pairs a hardware BLE fob (for multi-device slot 0..3) or enables Simulator Mode.
  Future<String?> pairBleToken({
    required String deviceId,
    required String deviceName,
    required bool simulatorMode,
    int deviceSlot = 0,
    String? customSecretHex,
  }) async {
    try {
      final secretHex = await _bridge.pairBleToken(
        deviceId: deviceId,
        deviceName: deviceName,
        simulatorMode: simulatorMode,
        deviceSlot: deviceSlot,
        customSecretHex: customSecretHex,
      );
      if (simulatorMode) {
        _bleService!.startSimulator(
          heartbeatTimeoutSeconds: state.policy.bleHeartbeatTimeoutSeconds,
        );
        state = state.copyWith(
          ble: state.ble.copyWith(
            linkState: BleLinkState.connectedSimulator,
            deviceName: deviceName,
            deviceSlot: deviceSlot,
            simulatorMode: true,
            faradaySimulated: false,
          ),
          lastStatusMessage: 'BLE Token Simulator paired on Slot $deviceSlot',
          clearErrorMessage: true,
        );
      } else {
        final connected = await _bleService!.connectHardwareFob(
          deviceId: deviceId,
          heartbeatTimeoutSeconds: state.policy.bleHeartbeatTimeoutSeconds,
        );
        state = state.copyWith(
          ble: state.ble.copyWith(
            linkState: connected
                ? BleLinkState.connectedHardware
                : BleLinkState.disconnected,
            deviceName: deviceName,
            deviceSlot: deviceSlot,
            simulatorMode: false,
            faradaySimulated: false,
          ),
          lastStatusMessage: connected
              ? 'Hardware BLE fob connected ($deviceName, Slot $deviceSlot)'
              : 'Hardware BLE fob paired (Slot $deviceSlot); awaiting connection',
          clearErrorMessage: true,
        );
      }
      return secretHex;
    } catch (e) {
      state = state.copyWith(errorMessage: 'BLE pairing failed: $e');
      return null;
    }
  }

  Future<void> unpairBleToken() async {
    await _bleService?.stop();
    try {
      await _bridge.unpairBleToken();
      state = state.copyWith(
        ble: state.ble.copyWith(
          linkState: BleLinkState.unpaired,
          clearDeviceName: true,
          simulatorMode: false,
          faradaySimulated: false,
          clearLastHeartbeat: true,
        ),
        lastStatusMessage: 'BLE token unpaired',
      );
    } catch (e) {
      state = state.copyWith(errorMessage: '$e');
    }
  }

  /// Simulator control: toggle Faraday isolation (silences fob heartbeats).
  void toggleSimulatedFaraday(bool isolated) {
    _bleService?.setSimulatedFaradayIsolation(isolated);
    state = state.copyWith(
      ble: state.ble.copyWith(
        faradaySimulated: isolated,
        linkState: isolated
            ? BleLinkState.faradayIsolated
            : BleLinkState.connectedSimulator,
      ),
    );
  }

  /// Simulator control: press hardware panic button (signed `LOCK_NOW`).
  void triggerSimulatedBlePanic() {
    _bleService?.triggerSimulatedPanicButton();
  }

  /// Simulator control: tap hardware fob grace ACK button (`0xA5`).
  void triggerSimulatedBleGraceAck() {
    _bleService?.triggerSimulatedGraceAck();
  }

  String runBleSpoofAndReplaySelfTest() {
    return _bleService!.runSpoofAndReplaySelfTest();
  }

  /// Encrypts and saves a note, photo, video, or document directly from RAM bytes.
  Future<VaultItem?> saveEncryptedItem({
    String? existingId,
    required String filename,
    required String mimeType,
    required VaultItemCategory category,
    required Uint8List plaintextBytes,
    List<String> tags = const <String>[],
  }) async {
    try {
      final meta = await _bridge.putVaultItem(
        existingId: existingId,
        originalFilename: filename,
        mimeType: mimeType,
        category: category,
        plaintextBytes: plaintextBytes,
        tags: tags,
      );
      final items = _bridge.listVaultItems();
      state = state.copyWith(
        items: items,
        lastStatusMessage: 'Encrypted "${meta.originalFilename}" (AES-256-GCM)',
        clearErrorMessage: true,
      );
      return meta;
    } catch (e) {
      state = state.copyWith(errorMessage: 'Encryption failed: $e');
      return null;
    }
  }

  /// On-the-fly in-memory decryption (never writes temporary plaintext files).
  /// Registers the returned `Uint8List` with [VolatileMemoryRegistry] so it is
  /// guaranteed to be zero-filled on viewer disposal, backgrounding, or lock.
  Future<Uint8List?> decryptItemInMemory(String itemId) async {
    try {
      final bytes = await _bridge.readVaultItemInMemory(itemId);
      return VolatileMemoryRegistry.instance.register(bytes);
    } catch (e) {
      state = state.copyWith(errorMessage: 'Decryption failed: $e');
      return null;
    }
  }

  /// Decrypts and parses `.docx`, `.rtf`, `.xlsx`, `.pptx`, or `.pdf` strictly
  /// inside volatile RAM using ArtCraft `craft-libs` and `hayro`.
  /// All returned embedded/rendered image buffers are registered with
  /// [VolatileMemoryRegistry] for deterministic zeroization on close/lock.
  Future<RenderedDocument?> renderDocumentInMemory(String itemId) async {
    try {
      final doc = await _bridge.renderVaultDocumentInMemory(itemId);
      for (final block in doc.blocks) {
        if (block.imageBytes != null) {
          VolatileMemoryRegistry.instance.register(block.imageBytes!);
        }
      }
      return doc;
    } catch (e) {
      state = state.copyWith(errorMessage: 'Document render failed: $e');
      return null;
    }
  }

  /// Decrypts and renders a single 0-based PDF page to in-memory PNG bytes.
  Future<Uint8List?> renderPdfPageInMemory({
    required String itemId,
    required int pageIndex,
    double scale = 1.5,
  }) async {
    try {
      final bytes = await _bridge.renderVaultPdfPageInMemory(
        itemId: itemId,
        pageIndex: pageIndex,
        scale: scale,
      );
      return VolatileMemoryRegistry.instance.register(bytes);
    } catch (e) {
      state = state.copyWith(errorMessage: 'PDF page render failed: $e');
      return null;
    }
  }

  /// Creates or updates an encrypted `.docx` or `.rtf` document strictly in RAM.
  Future<VaultItem?> saveWordDocument({
    String? existingId,
    required String filename,
    required String format,
    required List<DocBlock> blocks,
    List<String> tags = const <String>[],
  }) async {
    try {
      final meta = await _bridge.saveVaultWordDocument(
        existingId: existingId,
        filename: filename,
        format: format,
        blocks: blocks,
        tags: tags,
      );
      state = state.copyWith(
        items: _bridge.listVaultItems(),
        lastStatusMessage:
            'Encrypted "${meta.originalFilename}" strictly in RAM (ArtCraft)',
        clearErrorMessage: true,
      );
      return meta;
    } catch (e) {
      state = state.copyWith(errorMessage: 'Save document failed: $e');
      return null;
    }
  }

  /// Creates or updates an encrypted `.xlsx` workbook strictly in RAM.
  Future<VaultItem?> saveSpreadsheet({
    String? existingId,
    required String filename,
    required List<SpreadsheetSheet> sheets,
    List<String> tags = const <String>[],
  }) async {
    try {
      final meta = await _bridge.saveVaultSpreadsheet(
        existingId: existingId,
        filename: filename,
        sheets: sheets,
        tags: tags,
      );
      state = state.copyWith(
        items: _bridge.listVaultItems(),
        lastStatusMessage:
            'Encrypted "${meta.originalFilename}" strictly in RAM (ArtCraft)',
        clearErrorMessage: true,
      );
      return meta;
    } catch (e) {
      state = state.copyWith(errorMessage: 'Save spreadsheet failed: $e');
      return null;
    }
  }

  /// Updates `.pptx` slide text boxes and speaker notes strictly in RAM.
  Future<VaultItem?> savePresentation({
    required String itemId,
    required List<SlideEdit> edits,
  }) async {
    try {
      final meta = await _bridge.saveVaultPresentation(
        itemId: itemId,
        edits: edits,
      );
      state = state.copyWith(
        items: _bridge.listVaultItems(),
        lastStatusMessage:
            'Encrypted "${meta.originalFilename}" slides in RAM (ArtCraft)',
        clearErrorMessage: true,
      );
      return meta;
    } catch (e) {
      state = state.copyWith(errorMessage: 'Save presentation failed: $e');
      return null;
    }
  }

  /// Break-glass plaintext export gated by mandatory 6-digit Session PIN in Rust.
  /// If 3 wrong PINs are entered, Rust automatically purges RAM and this controller
  /// immediately transitions to `COLD_LOCKED`.
  Future<int?> exportItemPlaintext({
    required String itemId,
    required String sessionPin,
    required String destinationPath,
  }) async {
    try {
      final written = await _bridge.exportVaultItemPlaintext(
        itemId: itemId,
        sessionPin: sessionPin,
        destinationPath: destinationPath,
      );
      _appendBleAudit('BREAK-GLASS EXPORT: $written bytes -> $destinationPath');
      state = state.copyWith(
        lastStatusMessage:
            'Exported decrypted copy ($written bytes) to $destinationPath',
        clearErrorMessage: true,
      );
      return written;
    } catch (e) {
      final runtime = _bridge.getVaultStatus();
      if (!runtime.isUnlocked) {
        await triggerImmediateColdLock(
          reason: '3 failed PIN attempts during Export - RAM deterministically purged',
        );
        return null;
      }
      state = state.copyWith(
        failedPinAttempts: runtime.failedPinAttempts,
        errorMessage: 'Export blocked: $e',
      );
      return null;
    }
  }

  Future<void> deleteItem(String itemId) async {
    try {
      await _bridge.deleteVaultItem(itemId);
      state = state.copyWith(
        items: _bridge.listVaultItems(),
        lastStatusMessage: 'Encrypted blob wiped & removed from vault index',
        clearErrorMessage: true,
      );
    } catch (e) {
      state = state.copyWith(errorMessage: 'Delete failed: $e');
    }
  }

  /// Exports the vault to a portable encrypted `.aegis` archive for local USB-C backup.
  Future<int?> exportAegisBackup(String outputPath) async {
    try {
      final size = await _bridge.exportAegisArchive(outputPath);
      state = state.copyWith(
        lastStatusMessage:
            'Exported encrypted .aegis archive ($size bytes) to $outputPath',
        clearErrorMessage: true,
      );
      return size;
    } catch (e) {
      state = state.copyWith(errorMessage: 'Export failed: $e');
      return null;
    }
  }

  /// Imports an offline `.aegis` archive using the user's BIP-39 mnemonic.
  Future<bool> importAegisBackup({
    required String archivePath,
    required String mnemonic,
  }) async {
    state = state.copyWith(isBusy: true, clearErrorMessage: true);
    try {
      final status = await _bridge.importAegisArchive(
        archivePath: archivePath,
        targetVaultDir: state.vaultDir,
        mnemonic: mnemonic,
      );
      final policy = _bridge.getVaultPolicy();
      _enterActiveUnlocked(status: status, policy: policy);
      state = state.copyWith(
        lastStatusMessage: 'Restored offline .aegis vault archive',
      );
      return true;
    } catch (e) {
      state = state.copyWith(
        isBusy: false,
        errorMessage: 'Import .aegis failed: $e',
      );
      return false;
    }
  }

  /// Advances the Dead-Man's Switch clock by 1 second (publicly invocable for deterministic tests).
  void tickOneSecond() {
    if (state.lockState == VaultLockState.activeUnlocked) {
      final sleepNow = state.policy.isInSleepWindow(_now);
      if (sleepNow) {
        if (!state.sleepWindowActiveNow) {
          state = state.copyWith(sleepWindowActiveNow: true);
          _appendBleAudit(
            'Authorized Sleep Mode active (${state.policy.sleepWindowLabel}) — PIN paused; BLE & Panic ARMED',
          );
        }
        return; // Hourly PIN countdown paused during sleep window; BLE watchdog stays armed!
      }

      final nextRemaining = state.nextCheckInRemainingSeconds - 1;
      if (nextRemaining <= 0) {
        state = state.copyWith(
          sleepWindowActiveNow: false,
          nextCheckInRemainingSeconds: 0,
        );
        enterGraceWarning(GraceTriggerReason.hourlyPinTimeout);
      } else {
        state = state.copyWith(
          sleepWindowActiveNow: false,
          nextCheckInRemainingSeconds: nextRemaining,
        );
      }
    } else if (state.lockState == VaultLockState.graceWarning) {
      final remaining = state.graceRemainingSeconds - 1;
      if (remaining <= 0) {
        final reasonLabel = switch (state.graceReason) {
          GraceTriggerReason.bleProximityDrop =>
            'BLE proximity grace expired — RAM purged',
          GraceTriggerReason.hourlyPinTimeout =>
            'Hourly PIN check-in grace expired — RAM purged',
          _ => 'Grace countdown expired — RAM purged',
        };
        unawaited(triggerImmediateColdLock(reason: reasonLabel));
      } else {
        state = state.copyWith(graceRemainingSeconds: remaining);
        unawaited(ref.read(graceAlertProvider)());
      }
    }
  }

  void _enterActiveUnlocked({
    required BridgeVaultStatus status,
    required SecurityPolicy policy,
    String? hardwareDeviceId,
  }) {
    final items = _bridge.listVaultItems();
    final sleepNow = policy.isInSleepWindow(_now);

    BleLinkState bleState = BleLinkState.unpaired;
    if (status.blePaired) {
      if (status.bleSimulatorMode) {
        bleState = BleLinkState.connectedSimulator;
        _bleService?.startSimulator(
          heartbeatTimeoutSeconds: policy.bleHeartbeatTimeoutSeconds,
        );
      } else {
        bleState = BleLinkState.disconnected;
        if (hardwareDeviceId != null) {
          unawaited(
            _bleService?.connectHardwareFob(
              deviceId: hardwareDeviceId,
              heartbeatTimeoutSeconds: policy.bleHeartbeatTimeoutSeconds,
            ),
          );
        }
      }
    }

    state = state.copyWith(
      lockState: VaultLockState.activeUnlocked,
      vaultId: status.vaultId,
      keyFingerprint: status.keyFingerprint,
      policy: policy,
      items: items,
      ble: state.ble.copyWith(
        linkState: bleState,
        deviceName: status.bleDeviceName,
        deviceSlot: status.bleDeviceSlot,
        simulatorMode: status.bleSimulatorMode,
        faradaySimulated: false,
      ),
      nextCheckInRemainingSeconds: policy.checkinIntervalMinutes * 60,
      graceRemainingSeconds: 0,
      clearGraceReason: true,
      sleepWindowActiveNow: sleepNow,
      failedPinAttempts: 0,
      memoryPinned: status.memoryPinned,
      coreDumpsDisabled: status.coreDumpsDisabled,
      isBusy: false,
      clearErrorMessage: true,
      lastStatusMessage: status.memoryPinned
          ? 'Vault active - Master Key locked in non-pageable Rust RAM'
          : 'Vault active - Warning: OS quota prevented RAM pinning (mlock/VirtualLock)',
    );

    _mainTickTimer?.cancel();
    _mainTickTimer = Timer.periodic(
      const Duration(seconds: 1),
      (_) => tickOneSecond(),
    );
  }

  void _recoverFromGrace(String message) {
    if (state.lockState != VaultLockState.graceWarning) return;
    if (state.ble.faradaySimulated) {
      _bleService?.setSimulatedFaradayIsolation(false);
    }
    state = state.copyWith(
      lockState: VaultLockState.activeUnlocked,
      graceRemainingSeconds: 0,
      clearGraceReason: true,
      failedPinAttempts: 0,
      nextCheckInRemainingSeconds: state.policy.checkinIntervalMinutes * 60,
      ble: state.ble.faradaySimulated
          ? state.ble.copyWith(
              faradaySimulated: false,
              linkState: BleLinkState.connectedSimulator,
            )
          : state.ble,
      lastStatusMessage: message,
      clearErrorMessage: true,
    );
    _appendBleAudit('Recovered from GRACE_WARNING: $message');
  }

  void _onVerifiedBleHeartbeat(BridgeHeartbeat hb) {
    state = state.copyWith(
      ble: state.ble.copyWith(
        linkState: state.ble.simulatorMode
            ? BleLinkState.connectedSimulator
            : BleLinkState.connectedHardware,
        lastSeq: hb.seq,
        batteryPct: hb.batteryPct,
        rssiDbm: hb.rssiHintDbm,
        lastHeartbeatAt: _now,
      ),
    );
  }

  void _onVerifiedBlePanic(int seq) {
    // Rust already purged MK synchronously inside `bleVerifyAndExecutePanic`.
    unawaited(
      triggerImmediateColdLock(
        reason: 'Signed BLE Panic Button (LOCK_NOW seq=$seq) — RAM purged',
      ),
    );
  }

  void _onVerifiedBleGraceAck(int seq) {
    if (state.lockState == VaultLockState.graceWarning) {
      _recoverFromGrace('Signed BLE Fob ACK verified (seq=$seq)');
    }
  }

  void _onBleProximityDropped(String reason) {
    if (state.lockState == VaultLockState.activeUnlocked) {
      state = state.copyWith(
        ble: state.ble.copyWith(
          linkState: state.ble.simulatorMode
              ? BleLinkState.faradayIsolated
              : BleLinkState.disconnected,
        ),
      );
      enterGraceWarning(GraceTriggerReason.bleProximityDrop);
    }
  }

  void _appendBleAudit(String line) {
    final nextLog = <String>['${_ts()} $line', ...state.ble.auditLog.take(39)];
    state = state.copyWith(ble: state.ble.copyWith(auditLog: nextLog));
  }

  String _ts() {
    final t = _now;
    String p(int v) => v.toString().padLeft(2, '0');
    return '[${p(t.hour)}:${p(t.minute)}:${p(t.second)}]';
  }

  void _disposeTimers() {
    _mainTickTimer?.cancel();
    _backgroundLockTimer?.cancel();
    unawaited(_bleService?.stop());
  }
}
