import 'dart:math';

import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:yatavault/core/theme/app_theme.dart';
import 'package:yatavault/data/services/ble_proximity_service.dart';
import 'package:yatavault/data/services/dead_mans_switch_controller.dart';
import 'package:yatavault/domain/models/vault_models.dart';

/// Multi-step onboarding flow:
/// 0. Air-Gap Manifesto (New Vault / Import Existing Seed / Restore `.aegis`)
/// 1. Generate 24-word (or 12-word) BIP-39 Seed Phrase
/// 2. Forced Word-Verification Quiz (4 randomly sampled word indices)
/// 3. Set 6-Digit Session PIN & Dead-Man's Switch Timers (15–30s Grace)
/// 4. Pair BLE Hardware Fob (`flutter_blue_plus`) OR Enable BLE Simulator Mode
class OnboardingScreen extends ConsumerStatefulWidget {
  const OnboardingScreen({super.key});

  @override
  ConsumerState<OnboardingScreen> createState() => _OnboardingScreenState();
}

class _OnboardingScreenState extends ConsumerState<OnboardingScreen> {
  int _step = 0;
  int _wordCount = 24;
  bool _importExistingPhraseMode = false;
  List<String> _words = <String>[];
  List<int> _quizIndices = <int>[];
  final Map<int, TextEditingController> _quizControllers =
      <int, TextEditingController>{};

  final TextEditingController _importPhraseController = TextEditingController();
  final TextEditingController _pinController = TextEditingController();
  final TextEditingController _pinConfirmController = TextEditingController();
  final TextEditingController _customBleSecretController =
      TextEditingController();

  int _checkinMinutes = 60;
  int _graceSeconds = 20;
  bool _useSimulatorMode = true;
  bool _scanningBle = false;
  List<DiscoveredBleFob> _discoveredFobs = <DiscoveredBleFob>[];
  DiscoveredBleFob? _selectedFob;
  String? _stepError;

  @override
  void dispose() {
    for (final c in _quizControllers.values) {
      c.dispose();
    }
    _importPhraseController.dispose();
    _pinController.dispose();
    _pinConfirmController.dispose();
    _customBleSecretController.dispose();
    super.dispose();
  }

  void _generateSeedAndQuiz() {
    final controller = ref.read(vaultControllerProvider.notifier);
    final phrase = controller.generateMnemonic(_wordCount);
    final words = phrase.trim().split(RegExp(r'\s+'));
    final rng = Random.secure();
    final indices = <int>{};
    while (indices.length < 4 && indices.length < words.length) {
      indices.add(rng.nextInt(words.length));
    }
    final sorted = indices.toList()..sort();

    for (final c in _quizControllers.values) {
      c.dispose();
    }
    _quizControllers.clear();
    for (final idx in sorted) {
      _quizControllers[idx] = TextEditingController();
    }

    setState(() {
      _words = words;
      _quizIndices = sorted;
      _stepError = null;
    });
  }

  bool _verifyQuizAnswers() {
    for (final idx in _quizIndices) {
      final expected = _words[idx].trim().toLowerCase();
      final actual =
          (_quizControllers[idx]?.text ?? '').trim().toLowerCase();
      if (actual != expected) {
        setState(() {
          _stepError =
              'Word #${idx + 1} does not match your generated BIP-39 phrase. Verify your offline backup.';
        });
        return false;
      }
    }
    setState(() => _stepError = null);
    return true;
  }

  bool _validatePinStep() {
    final pin = _pinController.text.trim();
    final confirm = _pinConfirmController.text.trim();
    if (!RegExp(r'^\d{6}$').hasMatch(pin)) {
      setState(() => _stepError = 'Session PIN must be exactly 6 numeric digits.');
      return false;
    }
    if (pin != confirm) {
      setState(() => _stepError = 'Session PIN confirmation does not match.');
      return false;
    }
    setState(() => _stepError = null);
    return true;
  }

  Future<void> _scanBleHardware() async {
    setState(() {
      _scanningBle = true;
      _stepError = null;
    });
    final fobs = await ref
        .read(vaultControllerProvider.notifier)
        .bleService
        .scanForHardwareFobs();
    if (!mounted) return;
    setState(() {
      _scanningBle = false;
      _discoveredFobs = fobs;
    });
  }

  Future<void> _importAegisFlow() async {
    final picked = await FilePicker.platform.pickFiles(
      dialogTitle: 'Select Encrypted .aegis Vault Archive',
      type: FileType.any,
    );
    final path = picked?.files.single.path;
    if (path == null || !mounted) return;

    final phraseCtrl = TextEditingController();
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('Restore Offline .aegis Archive'),
        content: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: <Widget>[
            Text(
              'Archive: $path',
              style: const TextStyle(fontSize: 12, color: YataColors.textSecondary),
            ),
            const SizedBox(height: 12),
            TextField(
              controller: phraseCtrl,
              maxLines: 3,
              decoration: const InputDecoration(
                labelText: '12 or 24-word BIP-39 Seed Phrase',
                hintText: 'Enter the seed phrase that encrypted this backup',
              ),
            ),
          ],
        ),
        actions: <Widget>[
          TextButton(
            onPressed: () => Navigator.pop(ctx, false),
            child: const Text('Cancel'),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(ctx, true),
            child: const Text('Verify & Restore'),
          ),
        ],
      ),
    );
    if (confirmed == true && mounted) {
      await ref.read(vaultControllerProvider.notifier).importAegisBackup(
            archivePath: path,
            mnemonic: phraseCtrl.text.trim(),
          );
    }
    phraseCtrl.dispose();
  }

  Future<void> _finalizeVaultCreation() async {
    final phrase = _importExistingPhraseMode
        ? _importPhraseController.text.trim()
        : _words.join(' ');
    final policy = SecurityPolicy(
      checkinIntervalMinutes: _checkinMinutes,
      gracePeriodSeconds: _graceSeconds,
    );
    final customSecret = _customBleSecretController.text.trim();
    final secretHex =
        await ref.read(vaultControllerProvider.notifier).createVault(
              mnemonic: phrase,
              sessionPin: _pinController.text.trim(),
              policy: policy,
              enableBleSimulator: _useSimulatorMode,
              hardwareDeviceId:
                  _useSimulatorMode ? null : _selectedFob?.deviceId,
              hardwareDeviceName: _useSimulatorMode ? null : _selectedFob?.name,
              customBleSecretHex: customSecret.isEmpty ? null : customSecret,
            );
    if (!mounted) return;
    if (secretHex != null && !_useSimulatorMode && _selectedFob != null) {
      await showDialog<void>(
        context: context,
        builder: (ctx) => AlertDialog(
          title: const Text('BLE Fob Provisioning Secret'),
          content: SelectableText(
            'Flash this 256-bit HMAC key to your hardware fob over USB-C / SWD (never sent over plaintext BLE):\n\n$secretHex',
            style: const TextStyle(fontFamily: 'monospace', fontSize: 12),
          ),
          actions: <Widget>[
            FilledButton(
              onPressed: () => Navigator.pop(ctx),
              child: const Text('I Have Provisioned My Fob'),
            ),
          ],
        ),
      );
    }
  }

  @override
  Widget build(BuildContext context) {
    final state = ref.watch(vaultControllerProvider);

    return Scaffold(
      body: SafeArea(
        child: Center(
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 680),
            child: SingleChildScrollView(
              padding: const EdgeInsets.all(24),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: <Widget>[
                  _buildHeader(),
                  const SizedBox(height: 18),
                  _buildProgressBar(),
                  const SizedBox(height: 20),
                  if (_stepError != null || state.errorMessage != null)
                    Container(
                      margin: const EdgeInsets.only(bottom: 16),
                      padding: const EdgeInsets.all(12),
                      decoration: BoxDecoration(
                        color: const Color(0x26EF4444),
                        borderRadius: BorderRadius.circular(10),
                        border: Border.all(color: YataColors.statusColdLock),
                      ),
                      child: Text(
                        _stepError ?? state.errorMessage!,
                        style: const TextStyle(
                          color: YataColors.statusColdLock,
                          fontSize: 13,
                        ),
                      ),
                    ),
                  Card(
                    child: Padding(
                      padding: const EdgeInsets.all(22),
                      child: switch (_step) {
                        0 => _buildWelcomeStep(),
                        1 => _buildSeedStep(),
                        2 => _buildQuizStep(),
                        3 => _buildPinStep(),
                        _ => _buildBleStep(state.isBusy),
                      },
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

  Widget _buildHeader() {
    return Row(
      children: <Widget>[
        Container(
          width: 44,
          height: 44,
          decoration: BoxDecoration(
            color: YataColors.accentPrimary.withValues(alpha: 0.15),
            borderRadius: BorderRadius.circular(12),
            border: Border.all(
              color: YataColors.accentPrimary.withValues(alpha: 0.5),
            ),
          ),
          child: const Icon(
            Icons.enhanced_encryption_rounded,
            color: YataColors.accentPrimary,
          ),
        ),
        const SizedBox(width: 14),
        const Expanded(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              Text(
                'YataVault',
                style: TextStyle(fontSize: 22, fontWeight: FontWeight.w800),
              ),
              Text(
                'Air-Gapped Vault · Argon2id + AES-256-GCM · BLE Dead-Man Switch',
                style: TextStyle(color: YataColors.textSecondary, fontSize: 12.5),
              ),
            ],
          ),
        ),
      ],
    );
  }

  Widget _buildProgressBar() {
    const labels = <String>['Air-Gap', 'Seed', 'Verify', 'PIN', 'BLE Fob'];
    return Row(
      children: List<Widget>.generate(labels.length, (i) {
        final active = i <= _step;
        return Expanded(
          child: Padding(
            padding: const EdgeInsets.symmetric(horizontal: 3),
            child: Column(
              children: <Widget>[
                Container(
                  height: 4,
                  decoration: BoxDecoration(
                    color: active
                        ? YataColors.accentPrimary
                        : YataColors.borderSubtle,
                    borderRadius: BorderRadius.circular(4),
                  ),
                ),
                const SizedBox(height: 6),
                Text(
                  labels[i],
                  style: TextStyle(
                    fontSize: 11,
                    fontWeight: i == _step ? FontWeight.w700 : FontWeight.w500,
                    color: active
                        ? YataColors.textPrimary
                        : YataColors.textMuted,
                  ),
                ),
              ],
            ),
          ),
        );
      }),
    );
  }

  Widget _buildWelcomeStep() {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        const Text(
          'Zero-Network Hardware-Grade Security',
          style: TextStyle(fontSize: 18, fontWeight: FontWeight.w700),
        ),
        const SizedBox(height: 12),
        const _GuaranteeRow(
          icon: Icons.wifi_off_rounded,
          title: 'Strict Air-Gap Enforced',
          subtitle:
              'Zero INTERNET permissions, zero telemetry, zero cloud sync. Every byte stays encrypted locally.',
        ),
        const SizedBox(height: 10),
        const _GuaranteeRow(
          icon: Icons.memory_rounded,
          title: 'Volatile RAM Zeroization',
          subtitle:
              'Master Key lives only in Rust Zeroizing<[u8; 32]> RAM and is deterministically overwritten on lock.',
        ),
        const SizedBox(height: 10),
        const _GuaranteeRow(
          icon: Icons.bluetooth_connected_rounded,
          title: 'BLE Proximity Tether & Panic Lock',
          subtitle:
              'Faraday isolation triggers a 15–30s grace warning; BLE panic button immediately purges RAM.',
        ),
        const SizedBox(height: 22),
        SizedBox(
          width: double.infinity,
          child: FilledButton.icon(
            key: const Key('onboarding_create_new_btn'),
            onPressed: () {
              _importExistingPhraseMode = false;
              _generateSeedAndQuiz();
              setState(() => _step = 1);
            },
            icon: const Icon(Icons.add_moderator_rounded),
            label: const Text('Create New Air-Gapped Vault (24-Word Seed)'),
          ),
        ),
        const SizedBox(height: 10),
        Row(
          children: <Widget>[
            Expanded(
              child: OutlinedButton.icon(
                key: const Key('onboarding_import_phrase_btn'),
                onPressed: () {
                  setState(() {
                    _importExistingPhraseMode = true;
                    _stepError = null;
                    _step = 1;
                  });
                },
                icon: const Icon(Icons.key_rounded, size: 18),
                label: const Text('Import BIP-39 Seed'),
              ),
            ),
            const SizedBox(width: 10),
            Expanded(
              child: OutlinedButton.icon(
                onPressed: _importAegisFlow,
                icon: const Icon(Icons.usb_rounded, size: 18),
                label: const Text('Restore .aegis USB'),
              ),
            ),
          ],
        ),
      ],
    );
  }

  Widget _buildSeedStep() {
    if (_importExistingPhraseMode) {
      return Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          const Text(
            'Import Existing 12 or 24-Word BIP-39 Phrase',
            style: TextStyle(fontSize: 17, fontWeight: FontWeight.w700),
          ),
          const SizedBox(height: 10),
          const Text(
            'YataVault derives your 256-bit Master Key locally using Argon2id (64 MiB). Your phrase is never written to disk.',
            style: TextStyle(color: YataColors.textSecondary, fontSize: 13),
          ),
          const SizedBox(height: 16),
          TextField(
            key: const Key('onboarding_import_phrase_field'),
            controller: _importPhraseController,
            maxLines: 4,
            decoration: const InputDecoration(
              labelText: 'BIP-39 Seed Phrase (space-separated)',
              hintText: 'word1 word2 word3 ...',
            ),
          ),
          const SizedBox(height: 18),
          Row(
            children: <Widget>[
              TextButton(
                onPressed: () => setState(() => _step = 0),
                child: const Text('Back'),
              ),
              const Spacer(),
              FilledButton(
                onPressed: () {
                  final phrase = _importPhraseController.text.trim();
                  final ok = ref
                      .read(vaultControllerProvider.notifier)
                      .validateMnemonic(phrase);
                  if (!ok) {
                    setState(
                      () => _stepError =
                          'Invalid BIP-39 mnemonic checksum or word count (must be 12 or 24 valid English words).',
                    );
                    return;
                  }
                  setState(() {
                    _stepError = null;
                    _step = 3; // Skip verification quiz for imported phrase
                  });
                },
                child: const Text('Validate & Continue'),
              ),
            ],
          ),
        ],
      );
    }

    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        Row(
          children: <Widget>[
            const Expanded(
              child: Text(
                'Write Down Your BIP-39 Recovery Phrase',
                style: TextStyle(fontSize: 17, fontWeight: FontWeight.w700),
              ),
            ),
            SegmentedButton<int>(
              segments: const <ButtonSegment<int>>[
                ButtonSegment<int>(value: 12, label: Text('12w')),
                ButtonSegment<int>(value: 24, label: Text('24w')),
              ],
              selected: <int>{_wordCount},
              onSelectionChanged: (sel) {
                _wordCount = sel.first;
                _generateSeedAndQuiz();
              },
            ),
          ],
        ),
        const SizedBox(height: 10),
        Container(
          padding: const EdgeInsets.all(10),
          decoration: BoxDecoration(
            color: const Color(0x1FF59E0B),
            borderRadius: BorderRadius.circular(10),
            border: Border.all(
              color: YataColors.statusGrace.withValues(alpha: 0.5),
            ),
          ),
          child: const Row(
            children: <Widget>[
              Icon(Icons.warning_amber_rounded,
                  color: YataColors.statusGrace, size: 18),
              SizedBox(width: 8),
              Expanded(
                child: Text(
                  'Never screenshot or store digitally. Write on paper/steel. Cold-unlocking after RAM purge requires these exact words.',
                  style: TextStyle(fontSize: 12, color: YataColors.textPrimary),
                ),
              ),
            ],
          ),
        ),
        const SizedBox(height: 14),
        Wrap(
          spacing: 8,
          runSpacing: 8,
          children: List<Widget>.generate(_words.length, (i) {
            return Container(
              width: 136,
              padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 8),
              decoration: BoxDecoration(
                color: YataColors.bgElevated,
                borderRadius: BorderRadius.circular(8),
                border: Border.all(color: YataColors.borderSubtle),
              ),
              child: Text(
                '${(i + 1).toString().padLeft(2, '0')}. ${_words[i]}',
                key: Key('seed_word_$i'),
                style: const TextStyle(
                  fontFamily: 'monospace',
                  fontSize: 13,
                  fontWeight: FontWeight.w600,
                ),
              ),
            );
          }),
        ),
        const SizedBox(height: 18),
        Wrap(
          spacing: 8,
          runSpacing: 8,
          crossAxisAlignment: WrapCrossAlignment.center,
          alignment: WrapAlignment.spaceBetween,
          children: <Widget>[
            Row(
              mainAxisSize: MainAxisSize.min,
              children: <Widget>[
                TextButton(
                  onPressed: () => setState(() => _step = 0),
                  child: const Text('Back'),
                ),
                TextButton.icon(
                  onPressed: _generateSeedAndQuiz,
                  icon: const Icon(Icons.refresh_rounded, size: 18),
                  label: const Text('Regenerate'),
                ),
              ],
            ),
            FilledButton(
              key: const Key('onboarding_seed_next_btn'),
              onPressed: () => setState(() => _step = 2),
              child: const Text('I Wrote It Down — Verify'),
            ),
          ],
        ),
      ],
    );
  }

  Widget _buildQuizStep() {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        const Text(
          'Mandatory Seed Phrase Verification Quiz',
          style: TextStyle(fontSize: 17, fontWeight: FontWeight.w700),
        ),
        const SizedBox(height: 8),
        const Text(
          'Enter the 4 requested words from your offline written backup to confirm you can recover from COLD_LOCKED.',
          style: TextStyle(color: YataColors.textSecondary, fontSize: 13),
        ),
        const SizedBox(height: 16),
        ..._quizIndices.map((idx) {
          return Padding(
            padding: const EdgeInsets.only(bottom: 12),
            child: TextField(
              key: Key('quiz_word_field_$idx'),
              controller: _quizControllers[idx],
              autocorrect: false,
              enableSuggestions: false,
              decoration: InputDecoration(
                labelText: 'Word #${idx + 1}',
                hintText: 'Enter exact word #${idx + 1}',
              ),
            ),
          );
        }),
        const SizedBox(height: 8),
        Row(
          children: <Widget>[
            TextButton(
              onPressed: () => setState(() => _step = 1),
              child: const Text('Back to Seed'),
            ),
            const Spacer(),
            FilledButton(
              key: const Key('onboarding_quiz_verify_btn'),
              onPressed: () {
                if (_verifyQuizAnswers()) {
                  setState(() => _step = 3);
                }
              },
              child: const Text('Verify Backup'),
            ),
          ],
        ),
      ],
    );
  }

  Widget _buildPinStep() {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        const Text(
          'Set 6-Digit Session PIN & Dead-Man\'s Switch',
          style: TextStyle(fontSize: 17, fontWeight: FontWeight.w700),
        ),
        const SizedBox(height: 8),
        const Text(
          'Used to confirm presence during hourly check-ins or cancel a 15–30s grace warning. 3 wrong PINs immediately zeroize RAM.',
          style: TextStyle(color: YataColors.textSecondary, fontSize: 13),
        ),
        const SizedBox(height: 16),
        TextField(
          key: const Key('onboarding_pin_field'),
          controller: _pinController,
          keyboardType: TextInputType.number,
          obscureText: true,
          maxLength: 6,
          decoration: const InputDecoration(
            labelText: '6-Digit Session PIN',
            hintText: '••••••',
          ),
        ),
        const SizedBox(height: 8),
        TextField(
          key: const Key('onboarding_pin_confirm_field'),
          controller: _pinConfirmController,
          keyboardType: TextInputType.number,
          obscureText: true,
          maxLength: 6,
          decoration: const InputDecoration(
            labelText: 'Confirm 6-Digit Session PIN',
            hintText: '••••••',
          ),
        ),
        const SizedBox(height: 12),
        Text(
          'Grace Warning Countdown: $_graceSeconds seconds (15–30s)',
          style: const TextStyle(fontWeight: FontWeight.w600, fontSize: 13),
        ),
        Slider(
          value: _graceSeconds.toDouble(),
          min: 15,
          max: 30,
          divisions: 15,
          label: '${_graceSeconds}s',
          onChanged: (v) => setState(() => _graceSeconds = v.round()),
        ),
        Text(
          'Hourly Check-In Interval: $_checkinMinutes minutes',
          style: const TextStyle(fontWeight: FontWeight.w600, fontSize: 13),
        ),
        Slider(
          value: _checkinMinutes.toDouble(),
          min: 15,
          max: 120,
          divisions: 7,
          label: '${_checkinMinutes}m',
          onChanged: (v) => setState(() => _checkinMinutes = v.round()),
        ),
        const SizedBox(height: 12),
        Row(
          children: <Widget>[
            TextButton(
              onPressed: () =>
                  setState(() => _step = _importExistingPhraseMode ? 1 : 2),
              child: const Text('Back'),
            ),
            const Spacer(),
            FilledButton(
              key: const Key('onboarding_pin_next_btn'),
              onPressed: () {
                if (_validatePinStep()) {
                  setState(() => _step = 4);
                }
              },
              child: const Text('Configure BLE Fob'),
            ),
          ],
        ),
      ],
    );
  }

  Widget _buildBleStep(bool isBusy) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        const Text(
          'Pair BLE Proximity & Panic Token',
          style: TextStyle(fontSize: 17, fontWeight: FontWeight.w700),
        ),
        const SizedBox(height: 8),
        const Text(
          'Choose Built-In BLE Token Simulator Mode for immediate hardware-free HMAC-SHA256 testing, or scan for a custom nRF52 / ESP32-C3 YataFob.',
          style: TextStyle(color: YataColors.textSecondary, fontSize: 13),
        ),
        const SizedBox(height: 14),
        SwitchListTile(
          key: const Key('onboarding_sim_switch'),
          contentPadding: EdgeInsets.zero,
          title: const Text('Enable Built-In BLE Token Simulator Mode'),
          subtitle: const Text(
            'Runs identical Rust HMAC-SHA256 challenge-response heartbeats, Faraday drop & panic tests locally',
            style: TextStyle(fontSize: 12),
          ),
          value: _useSimulatorMode,
          onChanged: (v) => setState(() => _useSimulatorMode = v),
        ),
        if (!_useSimulatorMode) ...<Widget>[
          const SizedBox(height: 10),
          Row(
            children: <Widget>[
              OutlinedButton.icon(
                onPressed: _scanningBle ? null : _scanBleHardware,
                icon: _scanningBle
                    ? const SizedBox(
                        width: 14,
                        height: 14,
                        child: CircularProgressIndicator(strokeWidth: 2),
                      )
                    : const Icon(Icons.bluetooth_searching_rounded, size: 18),
                label: Text(_scanningBle ? 'Scanning...' : 'Scan for YataFob'),
              ),
              const SizedBox(width: 12),
              Text(
                '${_discoveredFobs.length} device(s)',
                style: const TextStyle(color: YataColors.textSecondary),
              ),
            ],
          ),
          const SizedBox(height: 10),
          if (_discoveredFobs.isNotEmpty)
            ..._discoveredFobs.map((fob) {
              final selected = _selectedFob?.deviceId == fob.deviceId;
              return ListTile(
                dense: true,
                selected: selected,
                leading: const Icon(Icons.bluetooth_rounded),
                title: Text(fob.name),
                subtitle: Text('${fob.deviceId} · ${fob.rssi} dBm'),
                trailing: selected ? const Icon(Icons.check_circle) : null,
                onTap: () => setState(() => _selectedFob = fob),
              );
            }),
          const SizedBox(height: 10),
          TextField(
            controller: _customBleSecretController,
            decoration: const InputDecoration(
              labelText: 'Optional 64-Hex Pre-Provisioned BLE Secret',
              hintText: 'Leave blank to generate fresh 256-bit OS CSPRNG key',
            ),
          ),
        ],
        const SizedBox(height: 20),
        Wrap(
          spacing: 8,
          runSpacing: 8,
          crossAxisAlignment: WrapCrossAlignment.center,
          alignment: WrapAlignment.spaceBetween,
          children: <Widget>[
            TextButton(
              onPressed: isBusy ? null : () => setState(() => _step = 3),
              child: const Text('Back'),
            ),
            FilledButton.icon(
              key: const Key('onboarding_finish_btn'),
              onPressed: isBusy ? null : _finalizeVaultCreation,
              icon: isBusy
                  ? const SizedBox(
                      width: 16,
                      height: 16,
                      child: CircularProgressIndicator(strokeWidth: 2),
                    )
                  : const Icon(Icons.lock_open_rounded),
              label: Text(
                isBusy ? 'Deriving Argon2id Key...' : 'Initialize Vault',
              ),
            ),
          ],
        ),
      ],
    );
  }
}

class _GuaranteeRow extends StatelessWidget {
  const _GuaranteeRow({
    required this.icon,
    required this.title,
    required this.subtitle,
  });

  final IconData icon;
  final String title;
  final String subtitle;

  @override
  Widget build(BuildContext context) {
    return Row(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        Icon(icon, color: YataColors.accentPrimary, size: 20),
        const SizedBox(width: 12),
        Expanded(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              Text(title, style: const TextStyle(fontWeight: FontWeight.w700)),
              const SizedBox(height: 2),
              Text(
                subtitle,
                style: const TextStyle(
                  color: YataColors.textSecondary,
                  fontSize: 12.5,
                ),
              ),
            ],
          ),
        ),
      ],
    );
  }
}
