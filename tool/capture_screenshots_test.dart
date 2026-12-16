import 'dart:convert';
import 'dart:io';
import 'dart:ui' as ui;

import 'package:flutter/material.dart';
import 'package:flutter/rendering.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:path/path.dart' as p;
import 'package:yatavault/data/services/dead_mans_switch_controller.dart';
import 'package:yatavault/domain/models/vault_models.dart';
import 'package:yatavault/main.dart';

import '../test/helpers/fake_vault_bridge.dart';

Future<void> _loadFontFamily(String family, List<String> paths) async {
  final loader = FontLoader(family);
  var loadedAny = false;
  for (final path in paths) {
    final file = File(path);
    if (file.existsSync()) {
      final bytes = await file.readAsBytes();
      loader.addFont(Future<ByteData>.value(ByteData.sublistView(bytes)));
      loadedAny = true;
    }
  }
  if (loadedAny) {
    await loader.load();
  }
}

Future<void> _loadRealFonts() async {
  // Locate Flutter's bundled Roboto + MaterialIcons fonts.
  final dartBin = File(Platform.resolvedExecutable).parent;
  final flutterCache = p.normalize(p.join(dartBin.path, '..', '..', '..'));
  final materialFonts = p.join(flutterCache, 'artifacts', 'material_fonts');

  final candidateDirs = <String>[
    materialFonts,
    if (Platform.environment['FLUTTER_ROOT'] != null)
      p.join(
        Platform.environment['FLUTTER_ROOT']!,
        'bin',
        'cache',
        'artifacts',
        'material_fonts',
      ),
    r'C:\Users\AK\flutter\bin\cache\artifacts\material_fonts',
  ];

  String? fontDir;
  for (final dir in candidateDirs) {
    if (Directory(dir).existsSync()) {
      fontDir = dir;
      break;
    }
  }

  if (fontDir != null) {
    await _loadFontFamily('Roboto', <String>[
      p.join(fontDir, 'roboto-regular.ttf'),
      p.join(fontDir, 'roboto-medium.ttf'),
      p.join(fontDir, 'roboto-bold.ttf'),
      p.join(fontDir, 'roboto-black.ttf'),
    ]);
    await _loadFontFamily('MaterialIcons', <String>[
      p.join(fontDir, 'materialicons-regular.otf'),
    ]);
  }

  await _loadFontFamily('monospace', <String>[
    r'C:\Windows\Fonts\consola.ttf',
    r'C:\Windows\Fonts\consolab.ttf',
    '/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf',
  ]);
}

Future<void> _saveBoundaryPng(
  WidgetTester tester,
  GlobalKey boundaryKey,
  String outputPath,
) async {
  await tester.runAsync(() async {
    final boundary = boundaryKey.currentContext!.findRenderObject()!
        as RenderRepaintBoundary;
    final image = await boundary.toImage(pixelRatio: 2.0);
    final byteData = await image.toByteData(format: ui.ImageByteFormat.png);
    image.dispose();
    final outFile = File(outputPath);
    outFile.parent.createSync(recursive: true);
    outFile.writeAsBytesSync(byteData!.buffer.asUint8List());
  });
}

void main() {
  testWidgets('Capture docs/screenshot_unlocked.png and docs/screenshot_locked.png',
      (WidgetTester tester) async {
    TestWidgetsFlutterBinding.ensureInitialized();
    await tester.runAsync(_loadRealFonts);

    final bridge = FakeVaultCryptoBridge();
    await bridge.createVault(
      vaultDir: '/tmp/yatavault_screenshots',
      mnemonic: FakeVaultCryptoBridge.sample24WordMnemonic,
      sessionPin: '482910',
      policy: const SecurityPolicy(
        checkinIntervalMinutes: 60,
        gracePeriodSeconds: 20,
        bleHeartbeatTimeoutSeconds: 15,
      ),
    );
    await bridge.pairBleToken(
      deviceId: 'esp32c3-fob-01',
      deviceName: 'YataFob-C3-SuperMini',
      simulatorMode: true,
      deviceSlot: 0,
    );

    await bridge.putVaultItem(
      existingId: '9f4c2a10-7b31-4e82-9a14-6c5d8e201f3a',
      originalFilename: 'seed-steel-backup-notes.md',
      mimeType: 'text/markdown',
      category: VaultItemCategory.note,
      plaintextBytes: Uint8List.fromList(
        utf8.encode('Offline split-custody storage locations and checksums.'),
      ),
      tags: const <String>['recovery', 'airgap'],
    );
    await bridge.putVaultItem(
      existingId: 'e3b719d4-2c8a-41f6-b890-1a3e5c7d9b2f',
      originalFilename: 'passport_scan_2026.png',
      mimeType: 'image/png',
      category: VaultItemCategory.photo,
      plaintextBytes: Uint8List(482190),
      tags: const <String>['identity', 'camera-ram'],
    );
    await bridge.putVaultItem(
      existingId: '4a82f01c-9d4e-47a3-81b5-f02e6c8a4d11',
      originalFilename: 'pgp_offline_master.asc',
      mimeType: 'application/pgp-keys',
      category: VaultItemCategory.document,
      plaintextBytes: Uint8List(8192),
      tags: const <String>['pgp', 'key'],
    );
    await bridge.putVaultItem(
      existingId: 'c71d6e8b-5f02-4c9a-a247-3e8b1d5f90c4',
      originalFilename: 'incident_evidence_log.txt',
      mimeType: 'text/plain',
      category: VaultItemCategory.document,
      plaintextBytes: Uint8List(24576),
      tags: const <String>['forensics', 'custody'],
    );

    tester.view.physicalSize = const Size(1180, 1760);
    tester.view.devicePixelRatio = 2.0;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    final boundaryKey = GlobalKey();
    final container = ProviderContainer(
      overrides: <Override>[
        vaultBridgeProvider.overrideWithValue(bridge),
        vaultDirectoryProvider.overrideWithValue('/tmp/yatavault_screenshots'),
        graceAlertProvider.overrideWithValue(() async {}),
      ],
    );
    addTearDown(container.dispose);

    await tester.pumpWidget(
      UncontrolledProviderScope(
        container: container,
        child: RepaintBoundary(
          key: boundaryKey,
          child: const YataVaultApp(),
        ),
      ),
    );

    // Unlock cleanly from cold-locked boot state so timers & BLE simulator arm.
    await tester.pumpAndSettle();
    await container.read(vaultControllerProvider.notifier).coldUnlock(
          mnemonic: FakeVaultCryptoBridge.sample24WordMnemonic,
        );
    await tester.pump(const Duration(seconds: 2));
    await tester.pumpAndSettle();

    expect(find.text('ACTIVE UNLOCKED'), findsOneWidget);
    expect(find.text('seed-steel-backup-notes.md'), findsOneWidget);

    await _saveBoundaryPng(
      tester,
      boundaryKey,
      'docs/screenshot_unlocked.png',
    );

    // Trigger BLE Faraday isolation + Grace Warning and let countdown advance 4s.
    final controller = container.read(vaultControllerProvider.notifier);
    controller.toggleSimulatedFaraday(true);
    controller.enterGraceWarning(GraceTriggerReason.bleProximityDrop);
    await tester.pump(const Duration(seconds: 4));
    await tester.pump();

    expect(find.byKey(const Key('grace_countdown_text')), findsOneWidget);

    await _saveBoundaryPng(
      tester,
      boundaryKey,
      'docs/screenshot_locked.png',
    );
  });
}
