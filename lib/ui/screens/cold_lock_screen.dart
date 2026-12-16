import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:yatavault/core/theme/app_theme.dart';
import 'package:yatavault/data/services/dead_mans_switch_controller.dart';
import 'package:yatavault/ui/widgets/bip39_word_keyboard.dart';

/// `COLD_LOCKED` screen shown whenever zero key material resides in RAM.
/// Requires the full 12- or 24-word BIP-39 phrase entered via YataVault's
/// isolated in-app BIP-39 keyboard (zero OS IME / keyboard cache exposure).
class ColdLockScreen extends ConsumerStatefulWidget {
  const ColdLockScreen({super.key});

  @override
  ConsumerState<ColdLockScreen> createState() => _ColdLockScreenState();
}

class _ColdLockScreenState extends ConsumerState<ColdLockScreen> {
  List<String> _enteredWords = <String>[];
  bool _obscurePhrase = false;

  @override
  void dispose() {
    _enteredWords = <String>[];
    super.dispose();
  }

  Future<void> _unlock() async {
    final phrase = _enteredWords.join(' ').trim();
    final ok = await ref
        .read(vaultControllerProvider.notifier)
        .coldUnlock(mnemonic: phrase);
    if (ok && mounted) {
      setState(() => _enteredWords = <String>[]);
    }
  }

  Future<void> _restoreAegis() async {
    final picked = await FilePicker.platform.pickFiles(
      dialogTitle: 'Select Encrypted .aegis Archive',
      type: FileType.any,
    );
    final path = picked?.files.single.path;
    if (path == null || !mounted) return;
    final phrase = _enteredWords.join(' ').trim();
    if (phrase.isEmpty) {
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(
          content: Text(
            'Enter your BIP-39 seed phrase via the isolated keyboard first, then tap Restore .aegis',
          ),
        ),
      );
      return;
    }
    final ok = await ref
        .read(vaultControllerProvider.notifier)
        .importAegisBackup(archivePath: path, mnemonic: phrase);
    if (ok && mounted) {
      setState(() => _enteredWords = <String>[]);
    }
  }

  @override
  Widget build(BuildContext context) {
    final state = ref.watch(vaultControllerProvider);
    final controller = ref.read(vaultControllerProvider.notifier);

    return Scaffold(
      body: SafeArea(
        child: Center(
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 620),
            child: SingleChildScrollView(
              padding: const EdgeInsets.all(20),
              child: Card(
                child: Padding(
                  padding: const EdgeInsets.all(22),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: <Widget>[
                      Row(
                        children: <Widget>[
                          Container(
                            padding: const EdgeInsets.all(12),
                            decoration: BoxDecoration(
                              color: const Color(0x26EF4444),
                              borderRadius: BorderRadius.circular(12),
                              border: Border.all(
                                color: YataColors.statusColdLock
                                    .withValues(alpha: 0.6),
                              ),
                            ),
                            child: const Icon(
                              Icons.lock_rounded,
                              color: YataColors.statusColdLock,
                              size: 28,
                            ),
                          ),
                          const SizedBox(width: 14),
                          const Expanded(
                            child: Column(
                              crossAxisAlignment: CrossAxisAlignment.start,
                              children: <Widget>[
                                Text(
                                  'VAULT COLD LOCKED',
                                  style: TextStyle(
                                    fontSize: 18,
                                    fontWeight: FontWeight.w800,
                                    color: YataColors.statusColdLock,
                                    letterSpacing: 0.8,
                                  ),
                                ),
                                SizedBox(height: 2),
                                Text(
                                  'Volatile RAM purged - 0 bytes of Master Key in memory',
                                  style: TextStyle(
                                    color: YataColors.textSecondary,
                                    fontSize: 12.5,
                                  ),
                                ),
                              ],
                            ),
                          ),
                        ],
                      ),
                      if (state.lastStatusMessage != null) ...<Widget>[
                        const SizedBox(height: 14),
                        Container(
                          padding: const EdgeInsets.all(10),
                          decoration: BoxDecoration(
                            color: YataColors.bgElevated,
                            borderRadius: BorderRadius.circular(8),
                            border: Border.all(color: YataColors.borderSubtle),
                          ),
                          child: Text(
                            state.lastStatusMessage!,
                            style: const TextStyle(
                              fontSize: 12,
                              color: YataColors.textSecondary,
                            ),
                          ),
                        ),
                      ],
                      if (state.errorMessage != null) ...<Widget>[
                        const SizedBox(height: 12),
                        Container(
                          padding: const EdgeInsets.all(10),
                          decoration: BoxDecoration(
                            color: const Color(0x26EF4444),
                            borderRadius: BorderRadius.circular(8),
                            border: Border.all(color: YataColors.statusColdLock),
                          ),
                          child: Text(
                            state.errorMessage!,
                            style: const TextStyle(
                              fontSize: 12.5,
                              color: YataColors.statusColdLock,
                            ),
                          ),
                        ),
                      ],
                      const SizedBox(height: 18),
                      Bip39WordKeyboard.phrase(
                        key: const Key('cold_unlock_bip39_keyboard'),
                        words: _enteredWords,
                        obscureWords: _obscurePhrase,
                        enabled: !state.isBusy,
                        onToggleObscure: () =>
                            setState(() => _obscurePhrase = !_obscurePhrase),
                        onWordsChanged: (words) =>
                            setState(() => _enteredWords = words),
                        suggestWords: (prefix, limit) =>
                            controller.suggestBip39Words(prefix, limit: limit),
                      ),
                      const SizedBox(height: 18),
                      FilledButton.icon(
                        key: const Key('cold_unlock_submit_btn'),
                        onPressed: state.isBusy ? null : _unlock,
                        icon: state.isBusy
                            ? const SizedBox(
                                width: 16,
                                height: 16,
                                child: CircularProgressIndicator(strokeWidth: 2),
                              )
                            : const Icon(Icons.vpn_key_rounded),
                        label: Text(
                          state.isBusy
                              ? 'Deriving Master Key (Argon2id)...'
                              : 'Derive Master Key & Unlock',
                        ),
                      ),
                      const SizedBox(height: 10),
                      OutlinedButton.icon(
                        onPressed: state.isBusy ? null : _restoreAegis,
                        icon: const Icon(Icons.usb_rounded, size: 18),
                        label: const Text('Restore Offline .aegis Archive'),
                      ),
                    ],
                  ),
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }
}
