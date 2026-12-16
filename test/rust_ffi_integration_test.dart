import 'dart:convert';
import 'dart:io';

import 'package:flutter_rust_bridge/flutter_rust_bridge_for_generated.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:path/path.dart' as p;
import 'package:yatavault/data/services/vault_bridge_service.dart';
import 'package:yatavault/domain/models/vault_models.dart';
import 'package:yatavault/src/rust/frb_generated.dart';

/// End-to-end integration test exercising the REAL compiled Rust cryptographic
/// library (`yatavault_core`) over `flutter_rust_bridge` FFI.
void main() {
  String? findCompiledLibrary() {
    final candidates = <String>[
      p.join('rust', 'target', 'debug', 'yatavault_core.dll'),
      p.join('rust', 'target', 'release', 'yatavault_core.dll'),
      p.join('rust', 'target', 'debug', 'libyatavault_core.dylib'),
      p.join('rust', 'target', 'release', 'libyatavault_core.dylib'),
      p.join('rust', 'target', 'debug', 'libyatavault_core.so'),
      p.join('rust', 'target', 'release', 'libyatavault_core.so'),
    ];
    for (final c in candidates) {
      if (File(c).existsSync()) return c;
    }
    return null;
  }

  final libPath = findCompiledLibrary();

  test(
    'Real Rust FFI roundtrip: BIP-39 -> Argon2id -> AES-256-GCM -> BLE HMAC Panic -> .aegis',
    () async {
      await RustLib.init(
        externalLibrary: ExternalLibrary.open(libPath!),
      );
      const bridge = RustVaultCryptoBridge();
      final tempRoot = Directory.systemTemp.createTempSync('yatavault_ffi_');
      final vaultDir = p.join(tempRoot.path, 'vault_a');
      final restoreDir = p.join(tempRoot.path, 'vault_b');
      final aegisPath = p.join(tempRoot.path, 'backup.aegis');

      try {
        final phrase = bridge.generateBip39Mnemonic(24);
        expect(phrase.split(' ').length, 24);
        expect(bridge.validateBip39Mnemonic(phrase), isTrue);

        final created = await bridge.createVault(
          vaultDir: vaultDir,
          mnemonic: phrase,
          sessionPin: '482910',
          policy: const SecurityPolicy(gracePeriodSeconds: 20),
        );
        expect(created.isUnlocked, isTrue);
        expect(created.keyFingerprint, isNotNull);

        // Encrypt item into UUID blob and decrypt strictly in memory
        final payload = Uint8List.fromList(
          utf8.encode('Real Rust AES-256-GCM + Argon2id FFI verification'),
        );
        final meta = await bridge.putVaultItem(
          originalFilename: 'ffi-secret.md',
          mimeType: 'text/markdown',
          category: VaultItemCategory.note,
          plaintextBytes: payload,
          tags: const <String>['ffi', 'verified'],
        );
        final decrypted = await bridge.readVaultItemInMemory(meta.id);
        expect(utf8.decode(decrypted), utf8.decode(payload));

        // Verify Session PIN via Rust Argon2id + constant-time eq
        expect(await bridge.verifySessionPin('482910'), isTrue);
        expect(await bridge.verifySessionPin('000000'), isFalse);

        // Export .aegis offline archive
        final exportedBytes = await bridge.exportAegisArchive(aegisPath);
        expect(exportedBytes, greaterThan(64));

        // Pair BLE simulator -> HMAC heartbeat -> signed LOCK_NOW immediate RAM purge
        await bridge.pairBleToken(
          deviceId: 'ffi-sim-01',
          deviceName: 'FFI Sim Fob',
          simulatorMode: true,
        );
        final challenge = bridge.bleIssueChallenge();
        final hbResp = bridge.bleSimulatorRespondHeartbeat(
          challengePacket: challenge,
          batteryPct: 95,
          rssiDbm: -48,
        );
        final hb = bridge.bleVerifyHeartbeat(hbResp);
        expect(hb.batteryPct, 95);
        expect(hb.rssiHintDbm, -48);

        // Replay must throw
        expect(() => bridge.bleVerifyHeartbeat(hbResp), throwsA(anything));

        // Signed BLE Panic packet immediately purges Master Key in Rust RAM
        final panicPkt = bridge.bleSimulatorSignPanic();
        bridge.bleVerifyAndExecutePanic(panicPkt);
        expect(bridge.getVaultStatus().isUnlocked, isFalse);

        // Restore from .aegis backup into clean directory using only BIP-39 seed
        final restored = await bridge.importAegisArchive(
          archivePath: aegisPath,
          targetVaultDir: restoreDir,
          mnemonic: phrase,
        );
        expect(restored.isUnlocked, isTrue);
        expect(restored.itemCount, 1);
        final restoredBytes = await bridge.readVaultItemInMemory(meta.id);
        expect(utf8.decode(restoredBytes), utf8.decode(payload));

        bridge.lockVault();
        expect(bridge.getVaultStatus().isUnlocked, isFalse);
      } finally {
        try {
          bridge.lockVault();
        } catch (_) {}
        tempRoot.deleteSync(recursive: true);
      }
    },
    timeout: const Timeout(Duration(minutes: 2)),
    skip: libPath == null
        ? 'Compile rust library first with `cargo build` inside rust/'
        : false,
  );
}
