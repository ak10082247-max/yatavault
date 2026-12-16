import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:yatavault/data/services/dead_mans_switch_controller.dart';
import 'package:yatavault/domain/models/vault_models.dart';
import 'package:yatavault/main.dart';

import 'helpers/fake_vault_bridge.dart';

/// Enters a BIP-39 word purely through YataVault's isolated in-app keyboard
/// using prefix taps + autocomplete suggestion chip (zero OS keyboard / IME).
Future<void> _tapIsolatedBip39Word(WidgetTester tester, String word) async {
  final prefixLen = word.length >= 4 ? 4 : word.length;
  for (var i = 0; i < prefixLen; i++) {
    final ch = word[i].toLowerCase();
    final keyFinder = find.byKey(Key('bip39_key_$ch'));
    await tester.ensureVisible(keyFinder);
    await tester.tap(keyFinder);
    await tester.pump();
  }
  final chipFinder = find.byKey(Key('bip39_suggestion_$word'));
  await tester.ensureVisible(chipFinder);
  await tester.tap(chipFinder);
  await tester.pump();
}

/// Enters a 6-digit PIN purely through YataVault's isolated numeric keypad.
Future<void> _tapIsolatedPin(WidgetTester tester, String pin) async {
  for (final digit in pin.split('')) {
    final keyFinder = find.byKey(Key('pin_key_$digit'));
    await tester.ensureVisible(keyFinder);
    await tester.tap(keyFinder);
    await tester.pump();
  }
}

void main() {
  testWidgets(
      'End-to-end onboarding (24w seed + isolated BIP-39 quiz + isolated randomized PIN + BLE simulator), '
      'encrypted note CRUD, grace warning PIN recovery, BLE panic lock & isolated cold unlock',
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

    // 3. Onboarding Step 2: Forced Word-Verification Quiz (ZERO OS TextField/EditableText!)
    expect(
      find.byType(EditableText),
      findsNothing,
      reason: 'Onboarding BIP-39 quiz must never invoke an OS keyboard/IME',
    );
    final expectedWords =
        FakeVaultCryptoBridge.sample24WordMnemonic.split(RegExp(r'\s+'));
    // First attempt with empty answers MUST be blocked
    await tester.ensureVisible(
      find.byKey(const Key('onboarding_quiz_verify_btn')),
    );
    await tester.tap(find.byKey(const Key('onboarding_quiz_verify_btn')));
    await tester.pumpAndSettle();
    expect(
      find.textContaining('does not match your generated BIP-39 phrase'),
      findsOneWidget,
    );

    // Fill all 4 requested quiz slots via isolated BIP-39 word keyboard
    for (var i = 0; i < 24; i++) {
      final slot = find.byKey(Key('quiz_word_slot_$i'));
      if (slot.evaluate().isNotEmpty) {
        await tester.ensureVisible(slot);
        await tester.tap(slot);
        await tester.pump();
        await _tapIsolatedBip39Word(tester, expectedWords[i]);
      }
    }
    await tester.ensureVisible(
      find.byKey(const Key('onboarding_quiz_verify_btn')),
    );
    await tester.tap(find.byKey(const Key('onboarding_quiz_verify_btn')));
    await tester.pumpAndSettle();

    // 4. Onboarding Step 3: Set 6-digit Session PIN via isolated randomized keypad (ZERO EditableText!)
    expect(
      find.byType(EditableText),
      findsNothing,
      reason: 'Onboarding Session PIN step must never invoke an OS keyboard/IME',
    );
    await tester.tap(find.byKey(const Key('pin_shuffle_toggle')));
    await tester.pump();
    await _tapIsolatedPin(tester, '482910');
    await tester.pumpAndSettle();
    await _tapIsolatedPin(tester, '482910');
    await tester.pumpAndSettle();
    await tester.ensureVisible(
      find.byKey(const Key('onboarding_pin_next_btn')),
    );
    await tester.tap(find.byKey(const Key('onboarding_pin_next_btn')));
    await tester.pumpAndSettle();

    // 5. Onboarding Step 4: BLE Simulator Mode enabled by default -> finish
    await tester.ensureVisible(find.byKey(const Key('onboarding_finish_btn')));
    await tester.tap(find.byKey(const Key('onboarding_finish_btn')));
    await tester.pumpAndSettle();

    // Verify ACTIVE UNLOCKED + BLE SIMULATOR ACTIVE + RAM PINNED status bar pills
    expect(find.text('ACTIVE UNLOCKED'), findsOneWidget);
    expect(find.text('BLE SIMULATOR ACTIVE'), findsOneWidget);
    expect(find.byKey(const Key('memory_pinned_pill')), findsOneWidget);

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

    // 7. Navigate to Security tab -> Trigger Grace Warning Drill -> Recover with isolated PIN keypad
    await tester.tap(find.text('Security'));
    await tester.pumpAndSettle();
    await tester.ensureVisible(
      find.byKey(const Key('test_grace_warning_btn')),
    );
    await tester.tap(find.byKey(const Key('test_grace_warning_btn')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('grace_countdown_text')), findsOneWidget);
    expect(
      find.byType(EditableText),
      findsNothing,
      reason: 'Grace Warning overlay must never expose OS keyboard/IME',
    );

    await _tapIsolatedPin(tester, '482910');
    await tester.pumpAndSettle();
    expect(find.text('ACTIVE UNLOCKED'), findsOneWidget);

    // 8. Navigate to BLE & Sim tab -> Press Fob PANIC -> Immediate COLD_LOCKED
    await tester.tap(find.text('BLE & Sim'));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('sim_ble_panic_btn')));
    await tester.pumpAndSettle();

    expect(find.text('VAULT COLD LOCKED'), findsOneWidget);
    expect(bridge.unlocked, isFalse);

    // 9. Cold-unlock with the 24-word BIP-39 phrase via isolated BIP-39 keyboard (ZERO EditableText!)
    expect(
      find.byType(EditableText),
      findsNothing,
      reason: 'ColdLockScreen must never expose OS keyboard/IME for recovery phrases',
    );
    for (final word in expectedWords) {
      await _tapIsolatedBip39Word(tester, word);
    }
    await tester.ensureVisible(
      find.byKey(const Key('cold_unlock_submit_btn')),
    );
    await tester.tap(find.byKey(const Key('cold_unlock_submit_btn')));
    await tester.pumpAndSettle();

    expect(find.text('ACTIVE UNLOCKED'), findsOneWidget);
    expect(find.text('airgap-recovery.md'), findsOneWidget);
  });

  testWidgets(
      'Status bar exposes non-fatal SWAP UNPINNED warning when OS quota blocks mlock/VirtualLock',
      (WidgetTester tester) async {
    final bridge = FakeVaultCryptoBridge()..memoryPinned = false;
    await bridge.createVault(
      vaultDir: '/tmp/yatavault_unpinned_test',
      mnemonic: FakeVaultCryptoBridge.sample12WordMnemonic,
      sessionPin: '123456',
      policy: const SecurityPolicy(),
    );
    bridge.lockVault();

    tester.view.physicalSize = const Size(1080, 1920);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.resetPhysicalSize);

    await tester.pumpWidget(
      ProviderScope(
        overrides: <Override>[
          vaultBridgeProvider.overrideWithValue(bridge),
          vaultDirectoryProvider.overrideWithValue('/tmp/yatavault_unpinned_test'),
          graceAlertProvider.overrideWithValue(() async {}),
        ],
        child: const YataVaultApp(),
      ),
    );
    await tester.pumpAndSettle();

    // Unlock via isolated 12-word BIP-39 keyboard
    final words =
        FakeVaultCryptoBridge.sample12WordMnemonic.split(RegExp(r'\s+'));
    for (final w in words) {
      await _tapIsolatedBip39Word(tester, w);
    }
    await tester.ensureVisible(find.byKey(const Key('cold_unlock_submit_btn')));
    await tester.tap(find.byKey(const Key('cold_unlock_submit_btn')));
    await tester.pumpAndSettle();

    expect(find.text('ACTIVE UNLOCKED'), findsOneWidget);
    expect(find.byKey(const Key('memory_pin_warning_pill')), findsOneWidget);
    expect(find.text('SWAP UNPINNED (OS QUOTA)'), findsOneWidget);
  });
}
