import 'dart:io';

import 'package:flutter_test/flutter_test.dart';

void main() {
  group('Air-Gap, Zero-Telemetry & GPL-3.0 Compliance Audit', () {
    test('Android manifests strip INTERNET and ACCESS_NETWORK_STATE', () {
      final mainManifest =
          File('android/app/src/main/AndroidManifest.xml').readAsStringSync();
      expect(
        mainManifest,
        contains('android.permission.INTERNET'),
      );
      expect(
        RegExp(
          r'android\.permission\.INTERNET"[^>]*tools:node="remove"',
        ).hasMatch(mainManifest),
        isTrue,
        reason: 'Main AndroidManifest.xml must strip INTERNET via tools:node="remove"',
      );
      expect(
        RegExp(
          r'android\.permission\.ACCESS_NETWORK_STATE"[^>]*tools:node="remove"',
        ).hasMatch(mainManifest),
        isTrue,
        reason:
            'Main AndroidManifest.xml must strip ACCESS_NETWORK_STATE via tools:node="remove"',
      );
      expect(mainManifest, contains('android:allowBackup="false"'));
      expect(mainManifest, contains('android:usesCleartextTraffic="false"'));

      for (final path in <String>[
        'android/app/src/debug/AndroidManifest.xml',
        'android/app/src/profile/AndroidManifest.xml',
      ]) {
        final file = File(path);
        if (file.existsSync()) {
          final text = file.readAsStringSync();
          for (final line in text.split('\n')) {
            if (line.contains('android.permission.INTERNET') ||
                line.contains('android.permission.ACCESS_NETWORK_STATE')) {
              expect(
                line,
                contains('tools:node="remove"'),
                reason: '$path must not grant network permissions',
              );
            }
          }
        }
      }
    });

    test('iOS and macOS entitlements enforce App Sandbox and disable network', () {
      for (final path in <String>[
        'ios/Runner/Runner.entitlements',
        'macos/Runner/DebugProfile.entitlements',
        'macos/Runner/Release.entitlements',
      ]) {
        final file = File(path);
        expect(file.existsSync(), isTrue, reason: 'Missing $path');
        final content = file.readAsStringSync();
        expect(
          RegExp(r'com\.apple\.security\.app-sandbox</key>\s*<true/>')
              .hasMatch(content),
          isTrue,
          reason: '$path must enable App Sandbox',
        );
        expect(
          RegExp(r'com\.apple\.security\.network\.client</key>\s*<true/>')
              .hasMatch(content),
          isFalse,
          reason: '$path must NOT enable network.client',
        );
        expect(
          RegExp(r'com\.apple\.security\.network\.server</key>\s*<true/>')
              .hasMatch(content),
          isFalse,
          reason: '$path must NOT enable network.server',
        );
      }
    });

    test('pubspec.yaml and rust/Cargo.toml contain zero network or telemetry SDKs', () {
      final pubspec = File('pubspec.yaml').readAsStringSync();
      final forbiddenDart = RegExp(
        r'^\s*(http|dio|chopper|web_socket_channel|firebase_|sentry_|amplitude|mixpanel|onesignal|connectivity_plus)\s*:',
        multiLine: true,
      );
      expect(forbiddenDart.hasMatch(pubspec), isFalse);

      final cargoToml = File('rust/Cargo.toml').readAsStringSync();
      final forbiddenRust = RegExp(
        r'^\s*(reqwest|hyper|ureq|surf|isahc|actix-web|warp|axum|tungstenite)\s*=',
        multiLine: true,
      );
      expect(forbiddenRust.hasMatch(cargoToml), isFalse);
    });

    test('Windows runner has zero WinSock/WinHTTP network references', () {
      final winDir = Directory('windows');
      expect(winDir.existsSync(), isTrue);
      final forbidden = RegExp(r'(ws2_32|winhttp|wininet|winsock)', caseSensitive: false);
      for (final entity in winDir.listSync(recursive: true)) {
        if (entity is File &&
            (entity.path.endsWith('.txt') ||
                entity.path.endsWith('.cpp') ||
                entity.path.endsWith('.h') ||
                entity.path.endsWith('.cmake'))) {
          final text = entity.readAsStringSync();
          expect(
            forbidden.hasMatch(text),
            isFalse,
            reason: 'Forbidden Windows network reference in ${entity.path}',
          );
        }
      }
    });

    test('GPL-3.0 LICENSE, SPEC_BLE_PROTOCOL.md, and clean ASCII docs are valid', () {
      final license = File('LICENSE').readAsStringSync();
      expect(license, contains('GNU GENERAL PUBLIC LICENSE'));
      expect(license, contains('Version 3, 29 June 2007'));
      expect(license, isNot(contains('AFFERO')));

      final cargoToml = File('rust/Cargo.toml').readAsStringSync();
      expect(cargoToml, contains('license = "GPL-3.0-only"'));

      final spec = File('SPEC_BLE_PROTOCOL.md').readAsStringSync();
      expect(spec, contains('7a8f0001-4b6c-4e1a-9d2b-596174615631'));
      expect(spec, contains('HMAC-SHA256'));
      expect(spec, contains('LOCK_NOW'));
      expect(spec, contains('device_slot'));

      // Verify human-clean ASCII prose (no Unicode box-drawing or arrow tells)
      final unicodeTells = RegExp(r'[┌┐└┘│─├┤┬┴►▼▲◄→⇒•]');
      for (final doc in <String>[
        'README.md',
        'SPEC_BLE_PROTOCOL.md',
        'SECURITY.md',
        'docs/ARCHITECTURE_WALKTHROUGH.md',
        'firmware/esp32_c3_fob/README.md',
      ]) {
        final content = File(doc).readAsStringSync();
        expect(
          unicodeTells.hasMatch(content),
          isFalse,
          reason: '$doc must use plain ASCII diagrams/arrows instead of Unicode box-drawing characters',
        );
      }

      // Verify screenshots and ESP32-C3 SuperMini firmware deliverables exist
      expect(File('docs/screenshot_unlocked.png').existsSync(), isTrue);
      expect(File('docs/screenshot_locked.png').existsSync(), isTrue);
      expect(File('firmware/esp32_c3_fob/platformio.ini').existsSync(), isTrue);
      final espMain = File('firmware/esp32_c3_fob/src/main.cpp').readAsStringSync();
      expect(espMain, contains('7a8f0001-4b6c-4e1a-9d2b-596174615631'));
      expect(espMain, contains('YATA-BLE-HB-V2'));
      expect(espMain, contains('YATA-BLE-PANIC-V2'));
      expect(espMain, contains('YATA-BLE-ACK-V2'));
    });

    test('Android, iOS, and macOS runners disable snapshots and state restoration', () {
      final mainActivity = File(
        'android/app/src/main/kotlin/dev/yatavault/yatavault/MainActivity.kt',
      ).readAsStringSync();
      expect(mainActivity, contains('FLAG_SECURE'));
      expect(mainActivity, contains('onSaveInstanceState'));
      expect(mainActivity, contains('outState.clear()'));

      final iosAppDelegate =
          File('ios/Runner/AppDelegate.swift').readAsStringSync();
      expect(iosAppDelegate, contains('shouldSaveSecureApplicationState'));
      expect(iosAppDelegate, contains('shouldRestoreSecureApplicationState'));
      expect(iosAppDelegate, contains('privacyShieldView'));

      final iosSceneDelegate =
          File('ios/Runner/SceneDelegate.swift').readAsStringSync();
      expect(iosSceneDelegate, contains('stateRestorationActivity'));
      expect(iosSceneDelegate, contains('privacyShieldView'));

      final macAppDelegate =
          File('macos/Runner/AppDelegate.swift').readAsStringSync();
      expect(macAppDelegate, contains('applicationSupportsSecureRestorableState'));
      expect(
        RegExp(
          r'applicationSupportsSecureRestorableState[\s\S]*?return\s+false',
        ).hasMatch(macAppDelegate),
        isTrue,
        reason: 'macOS AppDelegate must return false for secure restorable state',
      );

      final macWindow =
          File('macos/Runner/MainFlutterWindow.swift').readAsStringSync();
      expect(macWindow, contains('self.isRestorable = false'));
      expect(macWindow, contains('self.sharingType = .none'));
    });
  });
}
