import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:yatavault/core/theme/app_theme.dart';
import 'package:yatavault/data/services/dead_mans_switch_controller.dart';
import 'package:yatavault/domain/models/vault_models.dart';
import 'package:yatavault/ui/widgets/secure_pin_keypad.dart';

/// High-contrast `GRACE_WARNING` modal overlay shown for 15-30 seconds when
/// BLE proximity drops or the hourly check-in timer expires.
class GraceWarningOverlay extends ConsumerStatefulWidget {
  const GraceWarningOverlay({super.key});

  @override
  ConsumerState<GraceWarningOverlay> createState() =>
      _GraceWarningOverlayState();
}

class _GraceWarningOverlayState extends ConsumerState<GraceWarningOverlay> {
  String _enteredPin = '';
  bool _verifying = false;

  @override
  void dispose() {
    _enteredPin = '';
    super.dispose();
  }

  Future<void> _submitPin(String pin) async {
    setState(() => _verifying = true);
    final ok = await ref
        .read(vaultControllerProvider.notifier)
        .submitGraceSessionPin(pin);
    if (!mounted) return;
    setState(() {
      _verifying = false;
      if (!ok) _enteredPin = '';
    });
  }

  @override
  Widget build(BuildContext context) {
    final state = ref.watch(vaultControllerProvider);
    final controller = ref.read(vaultControllerProvider.notifier);

    final totalGrace = state.policy.gracePeriodSeconds.clamp(15, 30);
    final progress = (state.graceRemainingSeconds / totalGrace).clamp(0.0, 1.0);
    final urgent = state.graceRemainingSeconds <= 7;
    final accent =
        urgent ? YataColors.statusColdLock : YataColors.statusGrace;

    final reasonText = switch (state.graceReason) {
      GraceTriggerReason.bleProximityDrop =>
        'BLE PROXIMITY LOST — FARADAY OR OUT-OF-RANGE DETECTED',
      GraceTriggerReason.hourlyPinTimeout =>
        'HOURLY CHECK-IN REQUIRED — VERIFY PRESENCE',
      _ => 'DEAD-MAN SWITCH WARNING — VERIFY PRESENCE',
    };

    return Material(
      color: const Color(0xF5070A0F),
      child: SafeArea(
        child: Center(
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 440),
            child: SingleChildScrollView(
              padding: const EdgeInsets.all(20),
              child: Column(
                mainAxisSize: MainAxisSize.min,
                children: <Widget>[
                  Text(
                    reasonText,
                    textAlign: TextAlign.center,
                    style: TextStyle(
                      color: accent,
                      fontWeight: FontWeight.w800,
                      letterSpacing: 0.9,
                      fontSize: 13,
                    ),
                  ),
                  const SizedBox(height: 16),
                  SizedBox(
                    width: 112,
                    height: 112,
                    child: Stack(
                      alignment: Alignment.center,
                      children: <Widget>[
                        SizedBox(
                          width: 112,
                          height: 112,
                          child: CircularProgressIndicator(
                            value: progress,
                            strokeWidth: 7,
                            color: accent,
                            backgroundColor: YataColors.borderSubtle,
                          ),
                        ),
                        Column(
                          mainAxisSize: MainAxisSize.min,
                          children: <Widget>[
                            Text(
                              '${state.graceRemainingSeconds}s',
                              key: const Key('grace_countdown_text'),
                              style: TextStyle(
                                color: accent,
                                fontSize: 30,
                                fontWeight: FontWeight.w800,
                                fontFeatures: const <FontFeature>[
                                  FontFeature.tabularFigures(),
                                ],
                              ),
                            ),
                            const Text(
                              'RAM PURGE',
                              style: TextStyle(
                                fontSize: 9.5,
                                color: YataColors.textSecondary,
                                letterSpacing: 0.8,
                              ),
                            ),
                          ],
                        ),
                      ],
                    ),
                  ),
                  if (state.errorMessage != null) ...<Widget>[
                    const SizedBox(height: 10),
                    Text(
                      state.errorMessage!,
                      textAlign: TextAlign.center,
                      style: const TextStyle(
                        color: YataColors.statusColdLock,
                        fontSize: 12.5,
                        fontWeight: FontWeight.w600,
                      ),
                    ),
                  ],
                  const SizedBox(height: 14),
                  SecurePinKeypad(
                    value: _enteredPin,
                    accentColor: accent,
                    enabled: !_verifying,
                    label: 'Enter 6-Digit Session PIN or tap BLE Fob ACK',
                    onChanged: (next) => setState(() => _enteredPin = next),
                    onCompleted: _submitPin,
                  ),
                  const SizedBox(height: 12),
                  if (state.ble.simulatorMode)
                    SizedBox(
                      width: double.infinity,
                      child: OutlinedButton.icon(
                        key: const Key('grace_sim_fob_ack_btn'),
                        onPressed: controller.triggerSimulatedBleGraceAck,
                        icon: const Icon(
                          Icons.bluetooth_connected_rounded,
                          color: YataColors.statusBle,
                        ),
                        label: const Text(
                          'Tap Simulated BLE Fob ACK (Signed 0xA5)',
                        ),
                      ),
                    ),
                  const SizedBox(height: 10),
                  SizedBox(
                    width: double.infinity,
                    child: FilledButton.tonalIcon(
                      key: const Key('grace_purge_now_btn'),
                      style: FilledButton.styleFrom(
                        backgroundColor: const Color(0x33EF4444),
                        foregroundColor: YataColors.statusColdLock,
                      ),
                      onPressed: () => controller.triggerImmediateColdLock(
                        reason: 'Manual RAM purge from Grace Warning',
                      ),
                      icon: const Icon(Icons.bolt_rounded),
                      label: const Text('Purge RAM Immediately (COLD LOCK)'),
                    ),
                  ),
                ],
              ),
            ),
          ),
        ),
      ),
    );
  }
}
