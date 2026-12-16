import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:yatavault/data/services/dead_mans_switch_controller.dart';
import 'package:yatavault/main.dart';

import 'helpers/fake_vault_bridge.dart';

void main() {
  testWidgets(
      'End-to-end onboarding (24w seed + forced quiz + PIN + BLE simulator), '
      'encrypted note CRUD, grace warning PIN recovery, BLE panic lock & cold unlock',
      (WidgetTester tester) async {
    final bridge = FakeVaultCryptoBridge();
    tester.view.physicalSize = const Size(1080, 1920);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.resetPhysicalSize);

    await tester.pumpWidget(
      ProviderScope(
        overrides: <Override>[
          vaultBridgeProvider.overrideWithValue(bridge),
          vaultDirectoryProvider.overrideWithValue('/tmp/yatavault_widget_test'),
          graceAlertProvider.overrideWithValue(() async {}),
        ],
        child: const YataVaultApp(),
      ),
    );
    await tester.pumpAndSettle();

    // 1. Onboarding Step 0: Air-Gap Manifesto -> Create New Vault
    expect(find.text('SETUP REQUIRED'), findsOneWidget);
    await tester.tap(find.byKey(const Key('onboarding_create_new_btn')));
    await tester.pumpAndSettle();

    // 2. Onboarding Step 1: 24-word seed displayed -> proceed to quiz
    expect(find.byKey(const Key('seed_word_0')), findsOneWidget);
    expect(find.byKey(const Key('seed_word_23')), findsOneWidget);
    await tester.ensureVisible(
      find.byKey(const Key('onboarding_seed_next_btn')),
    );
    await tester.tap(find.byKey(const Key('onboarding_seed_next_btn')));
    await tester.pumpAndSettle();

    // 3. Onboarding Step 2: Forced Word-Verification Quiz
    final expectedWords =
        FakeVaultCryptoBridge.sample24WordMnemonic.split(RegExp(r'\s+'));
    // First attempt with wrong answers MUST be blocked
    await tester.tap(find.byKey(const Key('onboarding_quiz_verify_btn')));
    await tester.pumpAndSettle();
    expect(
      find.textContaining('does not match your generated BIP-39 phrase'),
      findsOneWidget,
    );

    // Fill all 4 requested quiz fields accurately
    for (var i = 0; i < 24; i++) {
      final field = find.byKey(Key('quiz_word_field_$i'));
      if (field.evaluate().isNotEmpty) {
        await tester.enterText(field, expectedWords[i]);
      }
    }
    await tester.tap(find.byKey(const Key('onboarding_quiz_verify_btn')));
    await tester.pumpAndSettle();

    // 4. Onboarding Step 3: Set 6-digit Session PIN
    await tester.enterText(
      find.byKey(const Key('onboarding_pin_field')),
      '482910',
    );
    await tester.enterText(
      find.byKey(const Key('onboarding_pin_confirm_field')),
      '482910',
    );
    await tester.tap(find.byKey(const Key('onboarding_pin_next_btn')));
    await tester.pumpAndSettle();

    // 5. Onboarding Step 4: BLE Simulator Mode enabled by default -> finish
    await tester.tap(find.byKey(const Key('onboarding_finish_btn')));
    await tester.pumpAndSettle();

    // Verify ACTIVE UNLOCKED + BLE SIMULATOR ACTIVE status bar pills
    expect(find.text('ACTIVE UNLOCKED'), findsOneWidget);
    expect(find.text('BLE SIMULATOR ACTIVE'), findsOneWidget);

    // 6. Create an Encrypted Secure Note
    await tester.tap(find.byKey(const Key('new_note_btn')));
    await tester.pumpAndSettle();
    await tester.enterText(
      find.byKey(const Key('note_title_field')),
      'airgap-recovery',
    );
    await tester.enterText(
      find.byKey(const Key('note_body_field')),
      'Confidential AES-256-GCM vault payload.',
    );
    await tester.tap(find.byKey(const Key('save_note_btn')));
    await tester.pumpAndSettle();
    expect(find.text('airgap-recovery.md'), findsOneWidget);

    // Open in-memory viewer and confirm plaintext displays
    await tester.tap(find.text('airgap-recovery.md'));
    await tester.pumpAndSettle();
    expect(
      find.text('Confidential AES-256-GCM vault payload.'),
      findsOneWidget,
    );
    await tester.pageBack();
    await tester.pumpAndSettle();

    // 7. Navigate to Security tab -> Trigger Grace Warning Drill -> Recover with 6-digit PIN
    await tester.tap(find.text('Security'));
    await tester.pumpAndSettle();
    await tester.ensureVisible(
      find.byKey(const Key('test_grace_warning_btn')),
    );
    await tester.tap(find.byKey(const Key('test_grace_warning_btn')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('grace_countdown_text')), findsOneWidget);

    for (final digit in <String>['4', '8', '2', '9', '1', '0']) {
      await tester.tap(find.byKey(Key('pin_key_$digit')));
      await tester.pump();
    }
    await tester.pumpAndSettle();
    expect(find.text('ACTIVE UNLOCKED'), findsOneWidget);

    // 8. Navigate to BLE & Sim tab -> Press Fob PANIC -> Immediate COLD_LOCKED
    await tester.tap(find.text('BLE & Sim'));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('sim_ble_panic_btn')));
    await tester.pumpAndSettle();

    expect(find.text('VAULT COLD LOCKED'), findsOneWidget);
    expect(bridge.unlocked, isFalse);

    // 9. Cold-unlock with the 24-word BIP-39 phrase -> item restored!
    await tester.enterText(
      find.byKey(const Key('cold_unlock_phrase_field')),
      FakeVaultCryptoBridge.sample24WordMnemonic,
    );
    await tester.tap(find.byKey(const Key('cold_unlock_submit_btn')));
    await tester.pumpAndSettle();

    expect(find.text('ACTIVE UNLOCKED'), findsOneWidget);
    expect(find.text('airgap-recovery.md'), findsOneWidget);
  });
}
