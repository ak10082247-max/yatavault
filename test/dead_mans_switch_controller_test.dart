import 'dart:convert';
import 'dart:typed_data';
import 'dart:ui';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:yatavault/core/security/volatile_memory_registry.dart';
import 'package:yatavault/data/services/dead_mans_switch_controller.dart';
import 'package:yatavault/domain/models/vault_models.dart';

import 'helpers/fake_vault_bridge.dart';

void main() {
  group('SecurityPolicy Sleep Mode Window Logic', () {
    test('handles overnight sleep window (23:00-07:00) accurately', () {
      const policy = SecurityPolicy(
        sleepModeEnabled: true,
        sleepStartHour: 23,
        sleepStartMinute: 0,
        sleepEndHour: 7,
        sleepEndMinute: 0,
      );

      expect(policy.isInSleepWindow(DateTime(2026, 12, 16, 23, 0)), isTrue);
      expect(policy.isInSleepWindow(DateTime(2026, 12, 16, 2, 30)), isTrue);
      expect(policy.isInSleepWindow(DateTime(2026, 12, 16, 6, 59)), isTrue);
      expect(policy.isInSleepWindow(DateTime(2026, 12, 16, 7, 0)), isFalse);
      expect(policy.isInSleepWindow(DateTime(2026, 12, 16, 14, 0)), isFalse);
    });

    test('returns false when sleep mode is disabled', () {
      const policy = SecurityPolicy(sleepModeEnabled: false);
      expect(policy.isInSleepWindow(DateTime(2026, 12, 16, 2, 0)), isFalse);
    });
  });

  group('Dead-Man Switch State Machine (VaultController)', () {
    late FakeVaultCryptoBridge bridge;
    late DateTime fakeNow;
    late int alertCount;
    late ProviderContainer container;

    setUp(() {
      bridge = FakeVaultCryptoBridge();
      fakeNow = DateTime(2026, 12, 16, 12, 0, 0);
      alertCount = 0;
      container = ProviderContainer(
        overrides: <Override>[
          vaultBridgeProvider.overrideWithValue(bridge),
          vaultDirectoryProvider.overrideWithValue('/tmp/yatavault_test'),
          clockProvider.overrideWithValue(() => fakeNow),
          graceAlertProvider.overrideWithValue(() async {
            alertCount += 1;
          }),
        ],
      );
    });

    tearDown(() {
      container.dispose();
    });

    test('hourly check-in timeout -> GRACE_WARNING -> PIN recovery', () async {
      final ctrl = container.read(vaultControllerProvider.notifier);
      await ctrl.createVault(
        mnemonic: FakeVaultCryptoBridge.sample24WordMnemonic,
        sessionPin: '482910',
        policy: const SecurityPolicy(
          checkinIntervalMinutes: 1,
          gracePeriodSeconds: 20,
        ),
        enableBleSimulator: true,
      );

      expect(
        container.read(vaultControllerProvider).lockState,
        VaultLockState.activeUnlocked,
      );

      // Tick 60 seconds -> hourly check-in expires -> enters GRACE_WARNING
      for (var i = 0; i < 60; i++) {
        ctrl.tickOneSecond();
      }
      final graceState = container.read(vaultControllerProvider);
      expect(graceState.lockState, VaultLockState.graceWarning);
      expect(graceState.graceReason, GraceTriggerReason.hourlyPinTimeout);
      expect(graceState.graceRemainingSeconds, 20);
      expect(alertCount, greaterThan(0));

      // Valid 6-digit Session PIN recovers back to ACTIVE_UNLOCKED without purging RAM
      final recovered = await ctrl.submitGraceSessionPin('482910');
      expect(recovered, isTrue);
      expect(
        container.read(vaultControllerProvider).lockState,
        VaultLockState.activeUnlocked,
      );
      expect(bridge.unlocked, isTrue);
    });

    test('grace countdown expiration deterministically purges RAM to COLD_LOCKED',
        () async {
      final ctrl = container.read(vaultControllerProvider.notifier);
      await ctrl.createVault(
        mnemonic: FakeVaultCryptoBridge.sample24WordMnemonic,
        sessionPin: '123456',
        policy: const SecurityPolicy(
          checkinIntervalMinutes: 1,
          gracePeriodSeconds: 15,
        ),
        enableBleSimulator: false,
      );

      ctrl.enterGraceWarning(GraceTriggerReason.bleProximityDrop);
      expect(
        container.read(vaultControllerProvider).lockState,
        VaultLockState.graceWarning,
      );

      for (var i = 0; i < 15; i++) {
        ctrl.tickOneSecond();
      }
      await Future<void>.delayed(Duration.zero);

      expect(
        container.read(vaultControllerProvider).lockState,
        VaultLockState.coldLocked,
      );
      expect(bridge.unlocked, isFalse);
      expect(container.read(vaultControllerProvider).keyFingerprint, isNull);
    });

    test('3 wrong Session PINs during grace warning immediately purge RAM',
        () async {
      final ctrl = container.read(vaultControllerProvider.notifier);
      await ctrl.createVault(
        mnemonic: FakeVaultCryptoBridge.sample12WordMnemonic,
        sessionPin: '654321',
        policy: const SecurityPolicy(gracePeriodSeconds: 25),
        enableBleSimulator: false,
      );

      ctrl.enterGraceWarning(GraceTriggerReason.hourlyPinTimeout);
      expect(await ctrl.submitGraceSessionPin('000001'), isFalse);
      expect(
        container.read(vaultControllerProvider).lockState,
        VaultLockState.graceWarning,
      );
      expect(await ctrl.submitGraceSessionPin('000002'), isFalse);
      expect(
        container.read(vaultControllerProvider).lockState,
        VaultLockState.graceWarning,
      );
      expect(await ctrl.submitGraceSessionPin('000003'), isFalse);
      expect(
        container.read(vaultControllerProvider).lockState,
        VaultLockState.coldLocked,
      );
      expect(bridge.unlocked, isFalse);
    });

    test(
        'Authorized Sleep Mode pauses hourly PIN timer while keeping BLE panic ARMED',
        () async {
      fakeNow = DateTime(2026, 12, 16, 23, 30, 0);
      final ctrl = container.read(vaultControllerProvider.notifier);
      await ctrl.createVault(
        mnemonic: FakeVaultCryptoBridge.sample24WordMnemonic,
        sessionPin: '112233',
        policy: const SecurityPolicy(
          checkinIntervalMinutes: 1,
          gracePeriodSeconds: 20,
          sleepModeEnabled: true,
          sleepStartHour: 23,
          sleepStartMinute: 0,
          sleepEndHour: 7,
          sleepEndMinute: 0,
        ),
        enableBleSimulator: true,
      );

      // Even after 120 seconds, hourly PIN timer does NOT fire during Sleep Mode
      for (var i = 0; i < 120; i++) {
        ctrl.tickOneSecond();
      }
      final stateDuringSleep = container.read(vaultControllerProvider);
      expect(stateDuringSleep.lockState, VaultLockState.activeUnlocked);
      expect(stateDuringSleep.sleepWindowActiveNow, isTrue);

      // BLE Panic Button MUST still immediately purge RAM during Sleep Mode!
      ctrl.triggerSimulatedBlePanic();
      await Future<void>.delayed(Duration.zero);
      expect(
        container.read(vaultControllerProvider).lockState,
        VaultLockState.coldLocked,
      );
      expect(bridge.unlocked, isFalse);
    });

    test('BLE Fob GRACE_ACK recovers from BLE proximity grace warning',
        () async {
      final ctrl = container.read(vaultControllerProvider.notifier);
      await ctrl.createVault(
        mnemonic: FakeVaultCryptoBridge.sample24WordMnemonic,
        sessionPin: '777888',
        policy: const SecurityPolicy(gracePeriodSeconds: 20),
        enableBleSimulator: true,
      );

      ctrl.enterGraceWarning(GraceTriggerReason.bleProximityDrop);
      expect(
        container.read(vaultControllerProvider).lockState,
        VaultLockState.graceWarning,
      );

      ctrl.triggerSimulatedBleGraceAck();
      expect(
        container.read(vaultControllerProvider).lockState,
        VaultLockState.activeUnlocked,
      );
    });

    test('app detached lifecycle event immediately purges RAM', () async {
      final ctrl = container.read(vaultControllerProvider.notifier);
      await ctrl.createVault(
        mnemonic: FakeVaultCryptoBridge.sample24WordMnemonic,
        sessionPin: '999000',
        policy: const SecurityPolicy(backgroundLockSeconds: 5),
        enableBleSimulator: false,
      );

      ctrl.onAppLifecycleChanged(AppLifecycleState.detached);
      await Future<void>.delayed(Duration.zero);
      expect(
        container.read(vaultControllerProvider).lockState,
        VaultLockState.coldLocked,
      );
      expect(bridge.unlocked, isFalse);
    });

    test(
        'VolatileMemoryRegistry zero-fills decrypted Uint8List buffers on backgrounding and COLD_LOCKED',
        () async {
      final ctrl = container.read(vaultControllerProvider.notifier);
      await ctrl.createVault(
        mnemonic: FakeVaultCryptoBridge.sample24WordMnemonic,
        sessionPin: '445566',
        policy: const SecurityPolicy(backgroundLockSeconds: 10),
        enableBleSimulator: false,
      );

      final item = await ctrl.saveEncryptedItem(
        filename: 'keys.txt',
        mimeType: 'text/plain',
        category: VaultItemCategory.note,
        plaintextBytes: Uint8List.fromList(utf8.encode('TOP-SECRET-KEY-DATA')),
      );
      expect(item, isNotNull);

      final liveBuf = await ctrl.decryptItemInMemory(item!.id);
      expect(liveBuf, isNotNull);
      expect(liveBuf!.any((b) => b != 0), isTrue);
      expect(VolatileMemoryRegistry.instance.activeBufferCount, 1);

      // Backgrounding immediately scrubs all tracked Dart plaintext buffers
      ctrl.onAppLifecycleChanged(AppLifecycleState.paused);
      expect(liveBuf.every((b) => b == 0), isTrue);
      expect(VolatileMemoryRegistry.instance.activeBufferCount, 0);

      // Decrypt again and verify COLD_LOCKED scrubs it deterministically
      final liveBuf2 = await ctrl.decryptItemInMemory(item.id);
      expect(liveBuf2!.any((b) => b != 0), isTrue);
      await ctrl.triggerImmediateColdLock(reason: 'Audit test lock');
      expect(liveBuf2.every((b) => b == 0), isTrue);
      expect(VolatileMemoryRegistry.instance.activeBufferCount, 0);
    });
  });
}
