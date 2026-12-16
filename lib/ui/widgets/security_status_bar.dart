import 'package:flutter/material.dart';
import 'package:yatavault/core/theme/app_theme.dart';
import 'package:yatavault/domain/models/vault_models.dart';

/// Persistent top security status bar exposing vault lock state, BLE link,
/// next hourly PIN check-in countdown, Authorized Sleep Mode, and Panic Lock.
class SecurityStatusBar extends StatelessWidget {
  const SecurityStatusBar({
    super.key,
    required this.state,
    required this.onPanicLock,
  });

  final VaultAppState state;
  final VoidCallback onPanicLock;

  @override
  Widget build(BuildContext context) {
    final (lockLabel, lockColor, lockIcon) = switch (state.lockState) {
      VaultLockState.uninitialized => (
          'SETUP REQUIRED',
          YataColors.textSecondary,
          Icons.shield_outlined,
        ),
      VaultLockState.coldLocked => (
          'COLD LOCKED',
          YataColors.statusColdLock,
          Icons.lock_rounded,
        ),
      VaultLockState.activeUnlocked => (
          'ACTIVE UNLOCKED',
          YataColors.statusUnlocked,
          Icons.verified_user_rounded,
        ),
      VaultLockState.graceWarning => (
          'GRACE WARNING (${state.graceRemainingSeconds}s)',
          YataColors.statusGrace,
          Icons.warning_amber_rounded,
        ),
    };

    final (bleLabel, bleColor, bleIcon) = switch (state.ble.linkState) {
      BleLinkState.connectedHardware => (
          'BLE CONNECTED',
          YataColors.statusBle,
          Icons.bluetooth_connected_rounded,
        ),
      BleLinkState.connectedSimulator => (
          'BLE SIMULATOR ACTIVE',
          YataColors.statusBle,
          Icons.developer_board_rounded,
        ),
      BleLinkState.faradayIsolated => (
          'BLE FARADAY DROP',
          YataColors.statusColdLock,
          Icons.bluetooth_disabled_rounded,
        ),
      BleLinkState.scanning || BleLinkState.connecting => (
          'BLE SCANNING',
          YataColors.statusGrace,
          Icons.bluetooth_searching_rounded,
        ),
      BleLinkState.disconnected => (
          'BLE DISCONNECTED',
          YataColors.statusGrace,
          Icons.bluetooth_disabled_rounded,
        ),
      BleLinkState.unpaired => (
          'BLE UNPAIRED',
          YataColors.textMuted,
          Icons.bluetooth_rounded,
        ),
    };

    final showLiveTimers = state.lockState == VaultLockState.activeUnlocked ||
        state.lockState == VaultLockState.graceWarning;

    return Container(
      width: double.infinity,
      padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
      decoration: const BoxDecoration(
        color: YataColors.bgSurface,
        border: Border(bottom: BorderSide(color: YataColors.borderSubtle)),
      ),
      child: Wrap(
        spacing: 8,
        runSpacing: 8,
        crossAxisAlignment: WrapCrossAlignment.center,
        alignment: WrapAlignment.spaceBetween,
        children: <Widget>[
          Wrap(
            spacing: 8,
            runSpacing: 6,
            crossAxisAlignment: WrapCrossAlignment.center,
            children: <Widget>[
              _StatusPill(
                label: lockLabel,
                color: lockColor,
                icon: lockIcon,
              ),
              _StatusPill(
                label: bleLabel,
                color: bleColor,
                icon: bleIcon,
              ),
              if (showLiveTimers)
                state.sleepWindowActiveNow
                    ? _StatusPill(
                        label: 'SLEEP MODE (${state.policy.sleepWindowLabel})',
                        color: YataColors.statusSleep,
                        icon: Icons.bedtime_rounded,
                      )
                    : _StatusPill(
                        label:
                            'PIN CHECK-IN ${_formatDuration(state.nextCheckInRemainingSeconds)}',
                        color: state.nextCheckInRemainingSeconds < 120
                            ? YataColors.statusGrace
                            : YataColors.textSecondary,
                        icon: Icons.timer_outlined,
                      ),
              if (state.keyFingerprint != null && showLiveTimers)
                _StatusPill(
                  label: 'MK ${state.keyFingerprint!.substring(0, 8)}',
                  color: YataColors.textMuted,
                  icon: Icons.memory_rounded,
                ),
              if (showLiveTimers)
                state.memoryPinned
                    ? const _StatusPill(
                        key: Key('memory_pinned_pill'),
                        label: 'RAM PINNED',
                        color: YataColors.statusUnlocked,
                        icon: Icons.shield_rounded,
                      )
                    : const _StatusPill(
                        key: Key('memory_pin_warning_pill'),
                        label: 'SWAP UNPINNED (OS QUOTA)',
                        color: YataColors.statusGrace,
                        icon: Icons.warning_amber_rounded,
                      ),
            ],
          ),
          if (showLiveTimers)
            FilledButton.tonalIcon(
              key: const Key('panic_lock_button'),
              onPressed: onPanicLock,
              style: FilledButton.styleFrom(
                backgroundColor: const Color(0x33EF4444),
                foregroundColor: YataColors.statusColdLock,
                padding:
                    const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
                minimumSize: Size.zero,
                tapTargetSize: MaterialTapTargetSize.shrinkWrap,
              ),
              icon: const Icon(Icons.bolt_rounded, size: 16),
              label: const Text(
                'PANIC LOCK',
                style: TextStyle(
                  fontSize: 12,
                  fontWeight: FontWeight.w700,
                  letterSpacing: 0.6,
                ),
              ),
            ),
        ],
      ),
    );
  }

  static String _formatDuration(int totalSeconds) {
    final safe = totalSeconds < 0 ? 0 : totalSeconds;
    final mins = (safe ~/ 60).toString().padLeft(2, '0');
    final secs = (safe % 60).toString().padLeft(2, '0');
    return '$mins:$secs';
  }
}

class _StatusPill extends StatelessWidget {
  const _StatusPill({
    super.key,
    required this.label,
    required this.color,
    required this.icon,
  });

  final String label;
  final Color color;
  final IconData icon;

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 5),
      decoration: BoxDecoration(
        color: color.withValues(alpha: 0.14),
        borderRadius: BorderRadius.circular(20),
        border: Border.all(color: color.withValues(alpha: 0.45)),
      ),
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: <Widget>[
          Icon(icon, size: 14, color: color),
          const SizedBox(width: 6),
          Text(
            label,
            style: TextStyle(
              color: color,
              fontSize: 11.5,
              fontWeight: FontWeight.w700,
              letterSpacing: 0.4,
              fontFeatures: const <FontFeature>[FontFeature.tabularFigures()],
            ),
          ),
        ],
      ),
    );
  }
}
