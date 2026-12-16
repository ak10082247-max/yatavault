import 'dart:convert';
import 'dart:typed_data';

import 'package:yatavault/data/services/vault_bridge_service.dart';
import 'package:yatavault/domain/models/vault_models.dart';

/// Deterministic in-memory test double for [VaultCryptoBridge] used by unit
/// and widget tests. Mirrors the exact security semantics of `yatavault_core`
/// (including 3-strike PIN auto-purge, monotonic BLE sequence anti-replay,
/// and deterministic RAM wipe on `lockVault`).
class FakeVaultCryptoBridge implements VaultCryptoBridge {
  bool vaultCreatedOnDisk = false;
  bool unlocked = false;
  String? storedMnemonic;
  String? storedPin;
  SecurityPolicy policy = const SecurityPolicy();
  int failedPins = 0;

  bool blePaired = false;
  bool bleSimulatorMode = false;
  int bleDeviceSlot = 0;
  String? bleDeviceName;
  bool memoryPinned = true;
  bool coreDumpsDisabled = true;
  int _nextSeq = 1;
  int _lastRxSeq = 0;

  final Map<String, VaultItem> _items = <String, VaultItem>{};
  final Map<String, Uint8List> _blobs = <String, Uint8List>{};

  static const String sample24WordMnemonic =
      'abandon abandon abandon abandon abandon abandon abandon abandon '
      'abandon abandon abandon abandon abandon abandon abandon abandon '
      'abandon abandon abandon abandon abandon abandon abandon art';

  static const String sample12WordMnemonic =
      'abandon abandon abandon abandon abandon abandon abandon abandon '
      'abandon abandon abandon about';

  @override
  BleGattSpecification bleGattSpec() => BleGattSpecification.defaultV1;

  @override
  String generateBip39Mnemonic(int wordCount) {
    return wordCount == 12 ? sample12WordMnemonic : sample24WordMnemonic;
  }

  static const List<String> _sampleWordlist = <String>[
    'abandon',
    'ability',
    'able',
    'about',
    'above',
    'absent',
    'absorb',
    'abstract',
    'absurd',
    'abuse',
    'access',
    'accident',
    'account',
    'accuse',
    'achieve',
    'acid',
    'acoustic',
    'acquire',
    'across',
    'act',
    'action',
    'actor',
    'actress',
    'actual',
    'art',
    'zoo',
  ];

  @override
  bool validateBip39Mnemonic(String phrase) {
    final words = phrase.trim().split(RegExp(r'\s+'));
    return words.length == 12 || words.length == 24;
  }

  @override
  List<String> bip39SuggestWords(String prefix, {int limit = 8}) {
    final normalized = prefix.trim().toLowerCase();
    if (normalized.isEmpty || limit <= 0) return const <String>[];
    return _sampleWordlist
        .where((w) => w.startsWith(normalized))
        .take(limit)
        .toList();
  }

  @override
  bool vaultExists(String vaultDir) => vaultCreatedOnDisk;

  @override
  BridgeVaultStatus getVaultStatus() {
    return BridgeVaultStatus(
      isUnlocked: unlocked,
      vaultId: unlocked ? 'fake-vault-uuid-0001' : null,
      keyFingerprint: unlocked ? 'A1B2C3D4E5F60708' : null,
      itemCount: unlocked ? _items.length : 0,
      blePaired: unlocked && blePaired,
      bleSimulatorMode: unlocked && bleSimulatorMode,
      bleDeviceSlot: unlocked ? bleDeviceSlot : 0,
      bleDeviceName: unlocked ? bleDeviceName : null,
      failedPinAttempts: unlocked ? failedPins : 0,
      memoryPinned: unlocked && memoryPinned,
      coreDumpsDisabled: coreDumpsDisabled,
    );
  }

  @override
  Future<BridgeVaultStatus> createVault({
    required String vaultDir,
    required String mnemonic,
    required String sessionPin,
    required SecurityPolicy policy,
  }) async {
    if (!validateBip39Mnemonic(mnemonic)) {
      throw StateError('Invalid BIP-39 mnemonic');
    }
    if (!RegExp(r'^\d{6}$').hasMatch(sessionPin)) {
      throw StateError('Invalid 6-digit PIN');
    }
    vaultCreatedOnDisk = true;
    storedMnemonic = mnemonic.trim();
    storedPin = sessionPin;
    this.policy = policy;
    unlocked = true;
    failedPins = 0;
    return getVaultStatus();
  }

  @override
  Future<BridgeVaultStatus> unlockVault({
    required String vaultDir,
    required String mnemonic,
  }) async {
    if (!vaultCreatedOnDisk) throw StateError('Vault not found');
    if (mnemonic.trim() != storedMnemonic) {
      throw StateError('Invalid seed phrase');
    }
    unlocked = true;
    failedPins = 0;
    return getVaultStatus();
  }

  @override
  void lockVault() {
    unlocked = false;
    failedPins = 0;
  }

  @override
  Future<bool> verifySessionPin(String pin) async {
    if (!unlocked) throw StateError('Vault locked');
    if (pin == storedPin) {
      failedPins = 0;
      return true;
    }
    failedPins += 1;
    if (failedPins >= 3) {
      unlocked = false;
    }
    return false;
  }

  @override
  Future<void> updateSessionPin(String newPin) async {
    if (!unlocked) throw StateError('Vault locked');
    if (!RegExp(r'^\d{6}$').hasMatch(newPin)) {
      throw StateError('Invalid PIN format');
    }
    storedPin = newPin;
  }

  @override
  SecurityPolicy getVaultPolicy() {
    if (!unlocked) throw StateError('Vault locked');
    return policy;
  }

  @override
  Future<SecurityPolicy> updateVaultPolicy(SecurityPolicy policy) async {
    if (!unlocked) throw StateError('Vault locked');
    this.policy = policy.copyWith(
      gracePeriodSeconds: policy.gracePeriodSeconds.clamp(15, 30),
    );
    return this.policy;
  }

  @override
  List<VaultItem> listVaultItems() {
    if (!unlocked) throw StateError('Vault locked');
    return _items.values.toList()
      ..sort((a, b) => b.updatedAtMs.compareTo(a.updatedAtMs));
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
    if (!unlocked) throw StateError('Vault locked');
    final id = existingId ?? '00000000-0000-4000-8000-${(_items.length + 1).toString().padLeft(12, '0')}';
    final now = DateTime.now().millisecondsSinceEpoch;
    final meta = VaultItem(
      id: id,
      originalFilename: originalFilename,
      mimeType: mimeType,
      category: category,
      sizeBytes: plaintextBytes.length,
      sha256Hex: 'deadbeef0123456789abcdef0123456789abcdef0123456789abcdef01234567',
      createdAtMs: _items[id]?.createdAtMs ?? now,
      updatedAtMs: now,
      tags: tags,
    );
    _items[id] = meta;
    _blobs[id] = Uint8List.fromList(plaintextBytes);
    return meta;
  }

  @override
  Future<Uint8List> readVaultItemInMemory(String itemId) async {
    if (!unlocked) throw StateError('Vault locked');
    final bytes = _blobs[itemId];
    if (bytes == null) throw StateError('Item not found');
    return Uint8List.fromList(bytes);
  }

  @override
  Future<RenderedDocument> renderVaultDocumentInMemory(String itemId) async {
    if (!unlocked) throw StateError('Vault locked');
    final meta = _items[itemId];
    if (meta == null) throw StateError('Item not found');
    return RenderedDocument(
      kind: 'unsupported',
      title: meta.originalFilename,
      engine: 'fake-test-bridge',
      pageCount: 0,
    );
  }

  @override
  Future<Uint8List> renderVaultPdfPageInMemory({
    required String itemId,
    required int pageIndex,
    double scale = 1.5,
  }) async {
    if (!unlocked) throw StateError('Vault locked');
    return Uint8List(0);
  }

  @override
  Future<VaultItem> saveVaultWordDocument({
    String? existingId,
    required String filename,
    required String format,
    required List<DocBlock> blocks,
    List<String> tags = const <String>[],
  }) {
    return putVaultItem(
      existingId: existingId,
      originalFilename: filename,
      mimeType: format == 'rtf'
          ? 'application/rtf'
          : 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
      category: VaultItemCategory.document,
      plaintextBytes: Uint8List(8),
      tags: tags,
    );
  }

  @override
  Future<VaultItem> saveVaultSpreadsheet({
    String? existingId,
    required String filename,
    required List<SpreadsheetSheet> sheets,
    List<String> tags = const <String>[],
  }) {
    return putVaultItem(
      existingId: existingId,
      originalFilename: filename,
      mimeType:
          'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
      category: VaultItemCategory.document,
      plaintextBytes: Uint8List(8),
      tags: tags,
    );
  }

  @override
  Future<VaultItem> saveVaultPresentation({
    required String itemId,
    required List<SlideEdit> edits,
  }) async {
    final existing = _items[itemId];
    if (existing == null) throw StateError('Item not found');
    return existing;
  }

  @override
  Future<int> exportVaultItemPlaintext({
    required String itemId,
    required String sessionPin,
    required String destinationPath,
  }) async {
    if (!await verifySessionPin(sessionPin)) {
      throw StateError('InvalidCredentials');
    }
    final bytes = _blobs[itemId];
    if (bytes == null) throw StateError('Item not found');
    return bytes.length;
  }

  @override
  Future<void> deleteVaultItem(String itemId) async {
    if (!unlocked) throw StateError('Vault locked');
    _items.remove(itemId);
    _blobs.remove(itemId);
  }

  @override
  Future<String> pairBleToken({
    required String deviceId,
    required String deviceName,
    required bool simulatorMode,
    int deviceSlot = 0,
    String? customSecretHex,
  }) async {
    if (!unlocked) throw StateError('Vault locked');
    blePaired = true;
    bleSimulatorMode = simulatorMode;
    bleDeviceSlot = deviceSlot;
    bleDeviceName = deviceName;
    _nextSeq = 1;
    _lastRxSeq = 0;
    return customSecretHex ?? ('ab' * 32);
  }

  @override
  Future<void> unpairBleToken() async {
    if (!unlocked) throw StateError('Vault locked');
    blePaired = false;
    bleSimulatorMode = false;
    bleDeviceSlot = 0;
    bleDeviceName = null;
  }

  @override
  Uint8List bleIssueChallenge() {
    if (!unlocked || !blePaired) throw StateError('BLE unavailable');
    final seq = _nextSeq++;
    final pkt = Uint8List(23);
    pkt[0] = 0x02;
    pkt[1] = 0x01;
    pkt[2] = bleDeviceSlot;
    ByteData.sublistView(pkt).setUint32(3, seq, Endian.little);
    return pkt;
  }

  @override
  Uint8List bleSimulatorRespondHeartbeat({
    required Uint8List challengePacket,
    required int batteryPct,
    required int rssiDbm,
  }) {
    final slot = challengePacket[2];
    final seq =
        ByteData.sublistView(challengePacket).getUint32(3, Endian.little);
    final resp = Uint8List(49);
    resp[0] = 0x02;
    resp[1] = 0x01;
    resp[2] = slot;
    ByteData.sublistView(resp).setUint32(3, seq, Endian.little);
    resp[15] = batteryPct;
    resp[16] = rssiDbm & 0xFF;
    resp[48] = 0xAA; // Marker tag checked in fake verify
    return resp;
  }

  @override
  BridgeHeartbeat bleVerifyHeartbeat(Uint8List packet) {
    if (!unlocked || !blePaired) throw StateError('BLE unavailable');
    if (packet.length != 49 || packet[48] != 0xAA) {
      throw StateError('InvalidMac');
    }
    final slot = packet[2];
    if (slot != bleDeviceSlot) throw StateError('DeviceSlotMismatch');
    final seq = ByteData.sublistView(packet).getUint32(3, Endian.little);
    if (seq <= _lastRxSeq) throw StateError('ReplayDetected');
    _lastRxSeq = seq;
    return BridgeHeartbeat(
      deviceSlot: slot,
      seq: seq,
      flags: packet[1],
      batteryPct: packet[15],
      rssiHintDbm: packet[16].toSigned(8),
    );
  }

  @override
  Uint8List bleSimulatorSignPanic() {
    final seq = _lastRxSeq + 1;
    final pkt = Uint8List(55);
    pkt[0] = 0x02;
    pkt[1] = 0xFF;
    pkt[2] = bleDeviceSlot;
    ByteData.sublistView(pkt).setUint32(3, seq, Endian.little);
    pkt[54] = 0xEE;
    return pkt;
  }

  @override
  int bleVerifyAndExecutePanic(Uint8List packet) {
    if (!unlocked || !blePaired) throw StateError('BLE unavailable');
    if (packet.length != 55 || packet[1] != 0xFF || packet[54] != 0xEE) {
      throw StateError('InvalidMac');
    }
    final slot = packet[2];
    if (slot != bleDeviceSlot) throw StateError('DeviceSlotMismatch');
    final seq = ByteData.sublistView(packet).getUint32(3, Endian.little);
    if (seq <= _lastRxSeq) throw StateError('ReplayDetected');
    _lastRxSeq = seq;
    unlocked = false; // Immediate RAM purge!
    return seq;
  }

  @override
  Uint8List bleSimulatorSignGraceAck() {
    final seq = _lastRxSeq + 1;
    final pkt = Uint8List(55);
    pkt[0] = 0x02;
    pkt[1] = 0xA5;
    pkt[2] = bleDeviceSlot;
    ByteData.sublistView(pkt).setUint32(3, seq, Endian.little);
    pkt[54] = 0xCC;
    return pkt;
  }

  @override
  int bleVerifyGraceAck(Uint8List packet) {
    if (!unlocked || !blePaired) throw StateError('BLE unavailable');
    if (packet.length != 55 || packet[1] != 0xA5 || packet[54] != 0xCC) {
      throw StateError('InvalidMac');
    }
    final slot = packet[2];
    if (slot != bleDeviceSlot) throw StateError('DeviceSlotMismatch');
    final seq = ByteData.sublistView(packet).getUint32(3, Endian.little);
    if (seq <= _lastRxSeq) throw StateError('ReplayDetected');
    _lastRxSeq = seq;
    return seq;
  }

  @override
  Future<int> exportAegisArchive(String outputPath) async {
    if (!unlocked) throw StateError('Vault locked');
    return utf8.encode('YATAAGIS-TEST-EXPORT').length;
  }

  @override
  Future<BridgeVaultStatus> importAegisArchive({
    required String archivePath,
    required String targetVaultDir,
    required String mnemonic,
  }) async {
    vaultCreatedOnDisk = true;
    storedMnemonic = mnemonic.trim();
    unlocked = true;
    return getVaultStatus();
  }
}
