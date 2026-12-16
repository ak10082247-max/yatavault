import 'dart:math';

import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:yatavault/core/theme/app_theme.dart';
import 'package:yatavault/data/services/ble_proximity_service.dart';
import 'package:yatavault/data/services/dead_mans_switch_controller.dart';
import 'package:yatavault/domain/models/vault_models.dart';
import 'package:yatavault/ui/widgets/bip39_word_keyboard.dart';
import 'package:yatavault/ui/widgets/secure_pin_keypad.dart';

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
  final Map<int, String> _quizAnswers = <int, String>{};
  int? _activeQuizIndex;

  List<String> _importedWords = <String>[];
  bool _obscureImportedPhrase = false;
  String _pinFirst = '';
  String _pinConfirm = '';
  bool _confirmingPin = false;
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
    _words = <String>[];
    _quizAnswers.clear();
    _importedWords = <String>[];
    _pinFirst = '';
    _pinConfirm = '';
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

    _quizAnswers.clear();
    for (final idx in sorted) {
      _quizAnswers[idx] = '';
    }

    setState(() {
      _words = words;
      _quizIndices = sorted;
      _activeQuizIndex = sorted.isNotEmpty ? sorted.first : null;
      _stepError = null;
    });
  }

  bool _verifyQuizAnswers() {
    for (final idx in _quizIndices) {
      final expected = _words[idx].trim().toLowerCase();
      final actual = (_quizAnswers[idx] ?? '').trim().toLowerCase();
      if (actual != expected) {
        setState(() {
          _activeQuizIndex = idx;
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
    if (!RegExp(r'^\d{6}$').hasMatch(_pinFirst)) {
      setState(() {
        _confirmingPin = false;
        _stepError = 'Session PIN must be exactly 6 numeric digits.';
      });
      return false;
    }
    if (_pinFirst != _pinConfirm) {
      setState(() {
        _pinConfirm = '';
        _confirmingPin = true;
        _stepError = 'Session PIN confirmation does not match.';
      });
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

    final controller = ref.read(vaultControllerProvider.notifier);
    List<String> enteredWords = <String>[];
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, setDialogState) => AlertDialog(
          title: const Text('Restore Offline .aegis Archive'),
          content: SizedBox(
            width: 520,
            child: SingleChildScrollView(
              child: Column(
                mainAxisSize: MainAxisSize.min,
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  Text(
                    'Archive: $path',
                    style: const TextStyle(
                      fontSize: 12,
                      color: YataColors.textSecondary,
                    ),
                  ),
                  const SizedBox(height: 12),
                  Bip39WordKeyboard.phrase(
                    compact: true,
                    words: enteredWords,
                    onWordsChanged: (w) =>
                        setDialogState(() => enteredWords = w),
                    suggestWords: (prefix, limit) =>
                        controller.suggestBip39Words(prefix, limit: limit),
                  ),
                ],
              ),
            ),
          ),
          actions: <Widget>[
            TextButton(
              onPressed: () => Navigator.pop(ctx, false),
              child: const Text('Cancel'),
            ),
            FilledButton(
              onPressed: enteredWords.length == 12 || enteredWords.length == 24
                  ? () => Navigator.pop(ctx, true)
                  : null,
              child: const Text('Verify & Restore'),
            ),
          ],
        ),
      ),
    );
    if (confirmed == true && mounted) {
      await controller.importAegisBackup(
        archivePath: path,
        mnemonic: enteredWords.join(' '),
      );
    }
    enteredWords = <String>[];
  }

  Future<void> _finalizeVaultCreation() async {
    final phrase = _importExistingPhraseMode
        ? _importedWords.join(' ')
        : _words.join(' ');
    final policy = SecurityPolicy(
      checkinIntervalMinutes: _checkinMinutes,
      gracePeriodSeconds: _graceSeconds,
    );
    final customSecret = _customBleSecretController.text.trim();
    final secretHex =
        await ref.read(vaultControllerProvider.notifier).createVault(
              mnemonic: phrase,
              sessionPin: _pinFirst,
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
      final controller = ref.read(vaultControllerProvider.notifier);
      return Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          const Text(
            'Import Existing 12 or 24-Word BIP-39 Phrase',
            style: TextStyle(fontSize: 17, fontWeight: FontWeight.w700),
          ),
          const SizedBox(height: 10),
          const Text(
            'YataVault derives your 256-bit Master Key locally into non-pageable RAM using Argon2id (64 MiB). Your phrase is entered strictly via the isolated keyboard and never touches OS IME caches.',
            style: TextStyle(color: YataColors.textSecondary, fontSize: 13),
          ),
          const SizedBox(height: 16),
          Bip39WordKeyboard.phrase(
            key: const Key('onboarding_import_bip39_keyboard'),
            words: _importedWords,
            obscureWords: _obscureImportedPhrase,
            onToggleObscure: () => setState(
              () => _obscureImportedPhrase = !_obscureImportedPhrase,
            ),
            onWordsChanged: (w) => setState(() => _importedWords = w),
            suggestWords: (prefix, limit) =>
                controller.suggestBip39Words(prefix, limit: limit),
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
                key: const Key('onboarding_import_validate_btn'),
                onPressed: () {
                  final phrase = _importedWords.join(' ').trim();
                  final ok = controller.validateMnemonic(phrase);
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
    final controller = ref.read(vaultControllerProvider.notifier);
    final activeSlot = _activeQuizIndex ??
        (_quizIndices.isNotEmpty ? _quizIndices.first : null);

    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        const Text(
          'Mandatory Seed Phrase Verification Quiz',
          style: TextStyle(fontSize: 17, fontWeight: FontWeight.w700),
        ),
        const SizedBox(height: 8),
        const Text(
          'Tap each word slot below and choose the matching word using YataVault\'s isolated BIP-39 keyboard (zero OS keyboard caching).',
          style: TextStyle(color: YataColors.textSecondary, fontSize: 13),
        ),
        const SizedBox(height: 14),
        Wrap(
          spacing: 10,
          runSpacing: 10,
          children: _quizIndices.map((idx) {
            final answer = _quizAnswers[idx] ?? '';
            final isSelected = idx == activeSlot;
            final hasValue = answer.isNotEmpty;
            return InkWell(
              key: Key('quiz_word_slot_$idx'),
              borderRadius: BorderRadius.circular(10),
              onTap: () => setState(() => _activeQuizIndex = idx),
              child: Container(
                width: 146,
                padding:
                    const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
                decoration: BoxDecoration(
                  color: isSelected
                      ? YataColors.accentPrimary.withValues(alpha: 0.14)
                      : YataColors.bgElevated,
                  borderRadius: BorderRadius.circular(10),
                  border: Border.all(
                    color: isSelected
                        ? YataColors.accentPrimary
                        : (hasValue
                            ? YataColors.statusUnlocked.withValues(alpha: 0.6)
                            : YataColors.borderSubtle),
                    width: isSelected ? 1.8 : 1.0,
                  ),
                ),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    Text(
                      'Word #${idx + 1}',
                      style: TextStyle(
                        fontSize: 11,
                        fontWeight: FontWeight.w700,
                        color: isSelected
                            ? YataColors.accentPrimary
                            : YataColors.textSecondary,
                      ),
                    ),
                    const SizedBox(height: 4),
                    Text(
                      hasValue ? answer : 'Tap to enter...',
                      style: TextStyle(
                        fontFamily: 'monospace',
                        fontSize: 13.5,
                        fontWeight: FontWeight.w700,
                        color: hasValue
                            ? YataColors.textPrimary
                            : YataColors.textMuted,
                      ),
                    ),
                  ],
                ),
              ),
            );
          }).toList(),
        ),
        const SizedBox(height: 14),
        Bip39WordKeyboard.singleWord(
          key: const Key('onboarding_quiz_bip39_keyboard'),
          suggestWords: (prefix, limit) =>
              controller.suggestBip39Words(prefix, limit: limit),
          onWordSelected: (word) {
            if (activeSlot == null) return;
            setState(() {
              _quizAnswers[activeSlot] = word;
              _stepError = null;
              // Advance to next unfilled quiz slot automatically.
              final nextEmpty = _quizIndices.cast<int?>().firstWhere(
                    (i) => i != null && (_quizAnswers[i] ?? '').isEmpty,
                    orElse: () => null,
                  );
              if (nextEmpty != null) {
                _activeQuizIndex = nextEmpty;
              }
            });
          },
        ),
        const SizedBox(height: 14),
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
    final activePin = _confirmingPin ? _pinConfirm : _pinFirst;
    final pinReady =
        _pinFirst.length == 6 && _pinConfirm.length == 6 && _pinFirst == _pinConfirm;

    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        const Text(
          'Set 6-Digit Session PIN & Dead-Man\'s Switch',
          style: TextStyle(fontSize: 17, fontWeight: FontWeight.w700),
        ),
        const SizedBox(height: 8),
        const Text(
          'Entered via YataVault\'s isolated keypad (zero OS keyboard caching). Used during hourly check-ins or 15-30s grace warnings. 3 wrong PINs purge RAM.',
          style: TextStyle(color: YataColors.textSecondary, fontSize: 13),
        ),
        const SizedBox(height: 14),
        Center(
          child: Column(
            children: <Widget>[
              Container(
                padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 6),
                decoration: BoxDecoration(
                  color: pinReady
                      ? YataColors.statusUnlocked.withValues(alpha: 0.14)
                      : YataColors.bgElevated,
                  borderRadius: BorderRadius.circular(18),
                  border: Border.all(
                    color: pinReady
                        ? YataColors.statusUnlocked.withValues(alpha: 0.55)
                        : YataColors.borderSubtle,
                  ),
                ),
                child: Text(
                  pinReady
                      ? '6-Digit Session PIN Confirmed'
                      : (_confirmingPin
                          ? 'Step 2 of 2: Re-enter 6-Digit PIN to Confirm'
                          : 'Step 1 of 2: Enter New 6-Digit Session PIN'),
                  key: const Key('onboarding_pin_stage_label'),
                  style: TextStyle(
                    fontSize: 12,
                    fontWeight: FontWeight.w700,
                    color: pinReady
                        ? YataColors.statusUnlocked
                        : YataColors.accentPrimary,
                  ),
                ),
              ),
              const SizedBox(height: 12),
              SecurePinKeypad(
                key: const Key('onboarding_pin_keypad'),
                compact: true,
                value: activePin,
                accentColor: pinReady
                    ? YataColors.statusUnlocked
                    : YataColors.accentPrimary,
                onChanged: (next) {
                  setState(() {
                    _stepError = null;
                    if (_confirmingPin) {
                      _pinConfirm = next;
                    } else {
                      _pinFirst = next;
                    }
                  });
                },
                onCompleted: (completed) {
                  setState(() {
                    if (!_confirmingPin) {
                      _pinFirst = completed;
                      _pinConfirm = '';
                      _confirmingPin = true;
                    } else {
                      _pinConfirm = completed;
                      if (_pinConfirm != _pinFirst) {
                        _stepError = 'Session PIN confirmation does not match.';
                        _pinConfirm = '';
                      } else {
                        _stepError = null;
                      }
                    }
                  });
                },
              ),
              if (_confirmingPin)
                TextButton(
                  key: const Key('onboarding_pin_reset_btn'),
                  onPressed: () => setState(() {
                    _pinFirst = '';
                    _pinConfirm = '';
                    _confirmingPin = false;
                    _stepError = null;
                  }),
                  child: const Text('Start Over / Re-enter PIN'),
                ),
            ],
          ),
        ),
        const SizedBox(height: 12),
        Text(
          'Grace Warning Countdown: $_graceSeconds seconds (15-30s)',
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
