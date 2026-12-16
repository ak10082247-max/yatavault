import 'dart:typed_data';

import 'package:yatavault/domain/models/vault_models.dart';
import 'package:yatavault/src/rust/api/vault_api.dart' as rust_api;

/// Cryptographic & storage bridge abstraction backed by `yatavault_core` (Rust FFI).
abstract class VaultCryptoBridge {
  BleGattSpecification bleGattSpec();
  String generateBip39Mnemonic(int wordCount);
  bool validateBip39Mnemonic(String phrase);
  List<String> bip39SuggestWords(String prefix, {int limit = 8});
  bool vaultExists(String vaultDir);
  BridgeVaultStatus getVaultStatus();

  Future<BridgeVaultStatus> createVault({
    required String vaultDir,
    required String mnemonic,
    required String sessionPin,
    required SecurityPolicy policy,
  });

  Future<BridgeVaultStatus> unlockVault({
    required String vaultDir,
    required String mnemonic,
  });

  void lockVault();
  Future<bool> verifySessionPin(String pin);
  Future<void> updateSessionPin(String newPin);

  SecurityPolicy getVaultPolicy();
  Future<SecurityPolicy> updateVaultPolicy(SecurityPolicy policy);

  List<VaultItem> listVaultItems();
  Future<VaultItem> putVaultItem({
    String? existingId,
    required String originalFilename,
    required String mimeType,
    required VaultItemCategory category,
    required Uint8List plaintextBytes,
    List<String> tags = const <String>[],
  });

  /// Decrypts an item strictly into volatile memory (zero disk cache).
  Future<Uint8List> readVaultItemInMemory(String itemId);

  /// Decrypts and parses `.docx`, `.rtf`, `.xlsx`, `.pptx`, or `.pdf` strictly inside RAM.
  Future<RenderedDocument> renderVaultDocumentInMemory(String itemId);

  /// Decrypts and renders a single 0-based PDF page into in-memory PNG bytes.
  Future<Uint8List> renderVaultPdfPageInMemory({
    required String itemId,
    required int pageIndex,
    double scale = 1.5,
  });

  /// Creates or updates an encrypted `.docx` or `.rtf` document strictly in RAM.
  Future<VaultItem> saveVaultWordDocument({
    String? existingId,
    required String filename,
    required String format,
    required List<DocBlock> blocks,
    List<String> tags = const <String>[],
  });

  /// Creates or updates an encrypted `.xlsx` workbook strictly in RAM.
  Future<VaultItem> saveVaultSpreadsheet({
    String? existingId,
    required String filename,
    required List<SpreadsheetSheet> sheets,
    List<String> tags = const <String>[],
  });

  /// Updates `.pptx` slide text boxes and speaker notes strictly in RAM.
  Future<VaultItem> saveVaultPresentation({
    required String itemId,
    required List<SlideEdit> edits,
  });

  /// Break-glass plaintext export gated by 6-digit Session PIN in Rust.
  Future<int> exportVaultItemPlaintext({
    required String itemId,
    required String sessionPin,
    required String destinationPath,
  });

  Future<void> deleteVaultItem(String itemId);

  Future<String> pairBleToken({
    required String deviceId,
    required String deviceName,
    required bool simulatorMode,
    int deviceSlot = 0,
    String? customSecretHex,
  });
  Future<void> unpairBleToken();

  Uint8List bleIssueChallenge();
  BridgeHeartbeat bleVerifyHeartbeat(Uint8List packet);
  int bleVerifyAndExecutePanic(Uint8List packet);
  int bleVerifyGraceAck(Uint8List packet);

  Uint8List bleSimulatorRespondHeartbeat({
    required Uint8List challengePacket,
    required int batteryPct,
    required int rssiDbm,
  });
  Uint8List bleSimulatorSignPanic();
  Uint8List bleSimulatorSignGraceAck();

  Future<int> exportAegisArchive(String outputPath);
  Future<BridgeVaultStatus> importAegisArchive({
    required String archivePath,
    required String targetVaultDir,
    required String mnemonic,
  });
}

/// Production FFI implementation invoking Rust `yatavault_core` via `flutter_rust_bridge`.
class RustVaultCryptoBridge implements VaultCryptoBridge {
  const RustVaultCryptoBridge();

  @override
  BleGattSpecification bleGattSpec() {
    final dto = rust_api.bleGattSpec();
    return BleGattSpecification(
      serviceUuid: dto.serviceUuid,
      challengeCharUuid: dto.challengeCharUuid,
      heartbeatCharUuid: dto.heartbeatCharUuid,
      panicCharUuid: dto.panicCharUuid,
      controlCharUuid: dto.controlCharUuid,
    );
  }

  @override
  String generateBip39Mnemonic(int wordCount) {
    return rust_api.generateBip39Mnemonic(wordCount: wordCount);
  }

  @override
  bool validateBip39Mnemonic(String phrase) {
    return rust_api.validateBip39Mnemonic(phrase: phrase);
  }

  @override
  List<String> bip39SuggestWords(String prefix, {int limit = 8}) {
    return rust_api.bip39SuggestWords(prefix: prefix, limit: limit);
  }

  @override
  bool vaultExists(String vaultDir) {
    return rust_api.vaultExists(vaultDir: vaultDir);
  }

  @override
  BridgeVaultStatus getVaultStatus() {
    return _mapStatus(rust_api.getVaultStatus());
  }

  @override
  Future<BridgeVaultStatus> createVault({
    required String vaultDir,
    required String mnemonic,
    required String sessionPin,
    required SecurityPolicy policy,
  }) async {
    final dto = await rust_api.createVault(
      vaultDir: vaultDir,
      mnemonic: mnemonic,
      sessionPin: sessionPin,
      policy: _toPolicyDto(policy),
    );
    return _mapStatus(dto);
  }

  @override
  Future<BridgeVaultStatus> unlockVault({
    required String vaultDir,
    required String mnemonic,
  }) async {
    final dto = await rust_api.unlockVault(
      vaultDir: vaultDir,
      mnemonic: mnemonic,
    );
    return _mapStatus(dto);
  }

  @override
  void lockVault() {
    rust_api.lockVault();
  }

  @override
  Future<bool> verifySessionPin(String pin) {
    return rust_api.verifySessionPin(pin: pin);
  }

  @override
  Future<void> updateSessionPin(String newPin) {
    return rust_api.updateSessionPin(newPin: newPin);
  }

  @override
  SecurityPolicy getVaultPolicy() {
    return _mapPolicy(rust_api.getVaultPolicy());
  }

  @override
  Future<SecurityPolicy> updateVaultPolicy(SecurityPolicy policy) async {
    final updated = await rust_api.updateVaultPolicy(
      policy: _toPolicyDto(policy),
    );
    return _mapPolicy(updated);
  }

  @override
  List<VaultItem> listVaultItems() {
    return rust_api.listVaultItems().map(_mapItem).toList();
  }

  @override
  Future<VaultItem> putVaultItem({
    String? existingId,
    required String originalFilename,
    required String mimeType,
    required VaultItemCategory category,
    required Uint8List plaintextBytes,
    List<String> tags = const <String>[],
  }) async {
    final dto = await rust_api.putVaultItem(
      existingId: existingId,
      originalFilename: originalFilename,
      mimeType: mimeType,
      itemType: category.wireValue,
      plaintextBytes: plaintextBytes,
      tags: tags,
    );
    return _mapItem(dto);
  }

  @override
  Future<Uint8List> readVaultItemInMemory(String itemId) {
    return rust_api.readVaultItemInMemory(itemId: itemId);
  }

  @override
  Future<RenderedDocument> renderVaultDocumentInMemory(String itemId) async {
    final dto = await rust_api.renderVaultDocumentInMemory(itemId: itemId);
    return RenderedDocument(
      kind: dto.kind,
      title: dto.title,
      engine: dto.engine,
      pageCount: dto.pageCount,
      blocks: dto.blocks
          .map(
            (b) => DocBlock(
              blockType: b.blockType,
              level: b.level,
              runs: b.runs
                  .map(
                    (r) => DocTextRun(
                      text: r.text,
                      bold: r.bold,
                      italic: r.italic,
                      underline: r.underline,
                      strikethrough: r.strikethrough,
                      fontSizePt: r.fontSizePt,
                    ),
                  )
                  .toList(),
              tableRows: b.tableRows,
              imageBytes: b.imageBytes,
              mediaKey: b.mediaKey,
            ),
          )
          .toList(),
      sheets: dto.sheets
          .map(
            (s) => SpreadsheetSheet(
              name: s.name,
              rows: s.rows,
              truncated: s.truncated,
            ),
          )
          .toList(),
    );
  }

  @override
  Future<Uint8List> renderVaultPdfPageInMemory({
    required String itemId,
    required int pageIndex,
    double scale = 1.5,
  }) {
    return rust_api.renderVaultPdfPageInMemory(
      itemId: itemId,
      pageIndex: pageIndex,
      scale: scale,
    );
  }

  @override
  Future<VaultItem> saveVaultWordDocument({
    String? existingId,
    required String filename,
    required String format,
    required List<DocBlock> blocks,
    List<String> tags = const <String>[],
  }) async {
    final dto = await rust_api.saveVaultWordDocument(
      existingId: existingId,
      filename: filename,
      format: format,
      blocks: blocks
          .map(
            (b) => rust_api.DocBlockDto(
              blockType: b.blockType,
              level: b.level,
              runs: b.runs
                  .map(
                    (r) => rust_api.DocTextRunDto(
                      text: r.text,
                      bold: r.bold,
                      italic: r.italic,
                      underline: r.underline,
                      strikethrough: r.strikethrough,
                      fontSizePt: r.fontSizePt,
                    ),
                  )
                  .toList(),
              tableRows: b.tableRows,
              imageBytes: null,
              mediaKey: b.mediaKey,
            ),
          )
          .toList(),
      tags: tags,
    );
    return _mapItem(dto);
  }

  @override
  Future<VaultItem> saveVaultSpreadsheet({
    String? existingId,
    required String filename,
    required List<SpreadsheetSheet> sheets,
    List<String> tags = const <String>[],
  }) async {
    final dto = await rust_api.saveVaultSpreadsheet(
      existingId: existingId,
      filename: filename,
      sheets: sheets
          .map(
            (s) => rust_api.SpreadsheetSheetDto(
              name: s.name,
              rows: s.rows,
              truncated: s.truncated,
            ),
          )
          .toList(),
      tags: tags,
    );
    return _mapItem(dto);
  }

  @override
  Future<VaultItem> saveVaultPresentation({
    required String itemId,
    required List<SlideEdit> edits,
  }) async {
    final dto = await rust_api.saveVaultPresentation(
      itemId: itemId,
      edits: edits
          .map(
            (e) => rust_api.SlideEditDto(
              slideIndex: e.slideIndex,
              shapeTexts: e.shapeTexts,
              notes: e.notes,
            ),
          )
          .toList(),
    );
    return _mapItem(dto);
  }

  @override
  Future<int> exportVaultItemPlaintext({
    required String itemId,
    required String sessionPin,
    required String destinationPath,
  }) async {
    final written = await rust_api.exportVaultItemPlaintext(
      itemId: itemId,
      sessionPin: sessionPin,
      destinationPath: destinationPath,
    );
    return written.toInt();
  }

  @override
  Future<void> deleteVaultItem(String itemId) {
    return rust_api.deleteVaultItem(itemId: itemId);
  }

  @override
  Future<String> pairBleToken({
    required String deviceId,
    required String deviceName,
    required bool simulatorMode,
    int deviceSlot = 0,
    String? customSecretHex,
  }) {
    return rust_api.pairBleToken(
      deviceId: deviceId,
      deviceName: deviceName,
      simulatorMode: simulatorMode,
      deviceSlot: deviceSlot,
      customSecretHex: customSecretHex,
    );
  }

  @override
  Future<void> unpairBleToken() {
    return rust_api.unpairBleToken();
  }

  @override
  Uint8List bleIssueChallenge() {
    return rust_api.bleIssueChallenge();
  }

  @override
  BridgeHeartbeat bleVerifyHeartbeat(Uint8List packet) {
    final dto = rust_api.bleVerifyHeartbeat(packet: packet);
    return BridgeHeartbeat(
      deviceSlot: dto.deviceSlot,
      seq: dto.seq,
      flags: dto.flags,
      batteryPct: dto.batteryPct,
      rssiHintDbm: dto.rssiHintDbm,
    );
  }

  @override
  int bleVerifyAndExecutePanic(Uint8List packet) {
    return rust_api.bleVerifyAndExecutePanic(packet: packet);
  }

  @override
  int bleVerifyGraceAck(Uint8List packet) {
    return rust_api.bleVerifyGraceAck(packet: packet);
  }

  @override
  Uint8List bleSimulatorRespondHeartbeat({
    required Uint8List challengePacket,
    required int batteryPct,
    required int rssiDbm,
  }) {
    return rust_api.bleSimulatorRespondHeartbeat(
      challengePacket: challengePacket,
      batteryPct: batteryPct,
      rssiDbm: rssiDbm,
    );
  }

  @override
  Uint8List bleSimulatorSignPanic() {
    return rust_api.bleSimulatorSignPanic();
  }

  @override
  Uint8List bleSimulatorSignGraceAck() {
    return rust_api.bleSimulatorSignGraceAck();
  }

  @override
  Future<int> exportAegisArchive(String outputPath) async {
    final bytes = await rust_api.exportAegisArchive(outputPath: outputPath);
    return bytes.toInt();
  }

  @override
  Future<BridgeVaultStatus> importAegisArchive({
    required String archivePath,
    required String targetVaultDir,
    required String mnemonic,
  }) async {
    final dto = await rust_api.importAegisArchive(
      archivePath: archivePath,
      targetVaultDir: targetVaultDir,
      mnemonic: mnemonic,
    );
    return _mapStatus(dto);
  }

  BridgeVaultStatus _mapStatus(rust_api.VaultStatusDto dto) {
    return BridgeVaultStatus(
      isUnlocked: dto.isUnlocked,
      vaultId: dto.vaultId,
      keyFingerprint: dto.keyFingerprint,
      itemCount: dto.itemCount,
      blePaired: dto.blePaired,
      bleSimulatorMode: dto.bleSimulatorMode,
      bleDeviceSlot: dto.bleDeviceSlot,
      bleDeviceName: dto.bleDeviceName,
      failedPinAttempts: dto.failedPinAttempts,
      memoryPinned: dto.memoryPinned,
      coreDumpsDisabled: dto.coreDumpsDisabled,
    );
  }

  VaultItem _mapItem(rust_api.VaultItemMetaDto dto) {
    return VaultItem(
      id: dto.id,
      originalFilename: dto.originalFilename,
      mimeType: dto.mimeType,
      category: VaultItemCategory.fromWire(dto.itemType),
      sizeBytes: dto.sizeBytes.toInt(),
      sha256Hex: dto.sha256Hex,
      createdAtMs: dto.createdAtMs.toInt(),
      updatedAtMs: dto.updatedAtMs.toInt(),
      tags: dto.tags,
    );
  }

  SecurityPolicy _mapPolicy(rust_api.VaultPolicyDto dto) {
    return SecurityPolicy(
      checkinIntervalMinutes: dto.checkinIntervalMinutes,
      gracePeriodSeconds: dto.gracePeriodSeconds,
      backgroundLockSeconds: dto.backgroundLockSeconds,
      bleHeartbeatTimeoutSeconds: dto.bleHeartbeatTimeoutSeconds,
      requireBleOnUnlock: dto.requireBleOnUnlock,
      sleepModeEnabled: dto.sleepModeEnabled,
      sleepStartHour: dto.sleepStartHour,
      sleepStartMinute: dto.sleepStartMinute,
      sleepEndHour: dto.sleepEndHour,
      sleepEndMinute: dto.sleepEndMinute,
    );
  }

  rust_api.VaultPolicyDto _toPolicyDto(SecurityPolicy p) {
    return rust_api.VaultPolicyDto(
      checkinIntervalMinutes: p.checkinIntervalMinutes,
      gracePeriodSeconds: p.gracePeriodSeconds,
      backgroundLockSeconds: p.backgroundLockSeconds,
      bleHeartbeatTimeoutSeconds: p.bleHeartbeatTimeoutSeconds,
      requireBleOnUnlock: p.requireBleOnUnlock,
      sleepModeEnabled: p.sleepModeEnabled,
      sleepStartHour: p.sleepStartHour,
      sleepStartMinute: p.sleepStartMinute,
      sleepEndHour: p.sleepEndHour,
      sleepEndMinute: p.sleepEndMinute,
    );
  }
}
