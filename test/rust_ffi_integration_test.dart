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
        expect(bridge.bip39SuggestWords('aban', limit: 8), <String>['abandon']);
        expect(bridge.bip39SuggestWords('a', limit: 5).length, 5);

        final created = await bridge.createVault(
          vaultDir: vaultDir,
          mnemonic: phrase,
          sessionPin: '482910',
          policy: const SecurityPolicy(gracePeriodSeconds: 20),
        );
        expect(created.isUnlocked, isTrue);
        expect(created.keyFingerprint, isNotNull);
        expect(created.memoryPinned, isTrue);
        expect(created.coreDumpsDisabled, isTrue);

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

        // Create & edit a real .docx strictly in RAM + test PIN-gated plaintext export
        final docxMeta = await bridge.saveVaultWordDocument(
          filename: 'case-notes',
          format: 'docx',
          blocks: const <DocBlock>[
            DocBlock(
              blockType: 'heading',
              level: 1,
              runs: <DocTextRun>[
                DocTextRun(text: 'Air-Gapped Report', bold: true),
              ],
            ),
            DocBlock(
              blockType: 'paragraph',
              runs: <DocTextRun>[
                DocTextRun(text: 'Authored strictly in YataVault RAM.'),
              ],
            ),
          ],
        );
        expect(docxMeta.originalFilename, 'case-notes.docx');
        final renderedDocx =
            await bridge.renderVaultDocumentInMemory(docxMeta.id);
        expect(renderedDocx.kind, 'word');
        expect(renderedDocx.blocks.length, 2);

        // Create a real .xlsx workbook strictly in RAM and verify cell roundtrip
        final xlsxMeta = await bridge.saveVaultSpreadsheet(
          filename: 'ledger',
          sheets: const <SpreadsheetSheet>[
            SpreadsheetSheet(
              name: 'Evidence',
              rows: <List<String>>[
                <String>['Item', 'Count'],
                <String>['USB-A', '3'],
              ],
            ),
          ],
        );
        final renderedXlsx =
            await bridge.renderVaultDocumentInMemory(xlsxMeta.id);
        expect(renderedXlsx.kind, 'spreadsheet');
        expect(renderedXlsx.sheets.first.rows[1], <String>['USB-A', '3']);

        // Break-glass export: wrong PIN MUST fail & write zero file; valid PIN writes valid ZIP/DOCX
        final exportedDocxPath = p.join(tempRoot.path, 'exported-case.docx');
        await expectLater(
          () => bridge.exportVaultItemPlaintext(
            itemId: docxMeta.id,
            sessionPin: '000000',
            destinationPath: exportedDocxPath,
          ),
          throwsA(anything),
        );
        expect(File(exportedDocxPath).existsSync(), isFalse);

        final exportedDocxLen = await bridge.exportVaultItemPlaintext(
          itemId: docxMeta.id,
          sessionPin: '482910',
          destinationPath: exportedDocxPath,
        );
        expect(exportedDocxLen, greaterThan(100));
        expect(File(exportedDocxPath).readAsBytesSync().sublist(0, 2),
            utf8.encode('PK'));

        await bridge.deleteVaultItem(docxMeta.id);
        await bridge.deleteVaultItem(xlsxMeta.id);

        // Encrypt an RTF document and verify ArtCraft craft-rtf renders it strictly in RAM
        final rtfMeta = await bridge.putVaultItem(
          originalFilename: 'briefing.rtf',
          mimeType: 'application/rtf',
          category: VaultItemCategory.document,
          plaintextBytes: Uint8List.fromList(
            utf8.encode(r'{\rtf1\ansi\pard\outlinelevel0 Airgap {\b Verified}\par}'),
          ),
        );
        final renderedRtf = await bridge.renderVaultDocumentInMemory(rtfMeta.id);
        expect(renderedRtf.kind, 'word');
        expect(renderedRtf.engine, contains('craft-rtf'));
        expect(renderedRtf.blocks, isNotEmpty);
        await bridge.deleteVaultItem(rtfMeta.id);

        // Verify Session PIN via Rust Argon2id + constant-time eq
        expect(await bridge.verifySessionPin('482910'), isTrue);
        expect(await bridge.verifySessionPin('000000'), isFalse);

        // Export .aegis offline archive
        final exportedBytes = await bridge.exportAegisArchive(aegisPath);
        expect(exportedBytes, greaterThan(64));

        // Pair BLE simulator on multi-device slot 2 -> HMAC heartbeat -> anti-replay -> signed LOCK_NOW
        await bridge.pairBleToken(
          deviceId: 'ffi-sim-01',
          deviceName: 'FFI Sim Fob',
          simulatorMode: true,
          deviceSlot: 2,
        );
        final challenge = bridge.bleIssueChallenge();
        expect(challenge.length, 23);
        expect(challenge[2], 2); // device_slot byte
        final hbResp = bridge.bleSimulatorRespondHeartbeat(
          challengePacket: challenge,
          batteryPct: 95,
          rssiDbm: -48,
        );
        expect(hbResp.length, 49);

        // Tampered packet with huge sequence must fail without desyncing counter
        final spam = Uint8List.fromList(hbResp);
        spam[3] = 0xFF;
        spam[4] = 0xFF;
        spam[5] = 0xFF;
        spam[6] = 0x7F;
        expect(() => bridge.bleVerifyHeartbeat(spam), throwsA(anything));

        // Authentic frame still passes after spam
        final hb = bridge.bleVerifyHeartbeat(hbResp);
        expect(hb.deviceSlot, 2);
        expect(hb.batteryPct, 95);
        expect(hb.rssiHintDbm, -48);

        // Replay must throw
        expect(() => bridge.bleVerifyHeartbeat(hbResp), throwsA(anything));

        // Signed BLE Panic packet immediately purges Master Key in Rust RAM
        final panicPkt = bridge.bleSimulatorSignPanic();
        expect(panicPkt.length, 55);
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
