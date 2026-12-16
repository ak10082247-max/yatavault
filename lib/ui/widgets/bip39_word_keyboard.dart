import 'package:flutter/material.dart';
import 'package:yatavault/core/theme/app_theme.dart';

/// Callback returning matching English BIP-39 words for [prefix] (up to [limit]).
typedef Bip39Suggester = List<String> Function(String prefix, int limit);

/// Isolated in-app BIP-39 word-selector keyboard with local prefix autocomplete
/// against the canonical 2,048-word English BIP-39 wordlist.
///
/// Security guarantee: Uses zero OS [TextField] / [EditableText] / IME connections so
/// third-party mobile keyboards (Gboard, SwiftKey, iOS predictive text) never log or
/// learn the user's recovery phrase words.
class Bip39WordKeyboard extends StatefulWidget {
  /// Full multi-word phrase entry mode (12 or 24 words) used on Cold Lock,
  /// Seed Import, and offline `.aegis` archive restoration.
  const Bip39WordKeyboard.phrase({
    super.key,
    required this.words,
    required this.onWordsChanged,
    required this.suggestWords,
    this.maxWords = 24,
    this.obscureWords = false,
    this.onToggleObscure,
    this.enabled = true,
    this.compact = false,
    this.hintLabel = 'Tap letters below (unique 4-letter BIP-39 prefix autocomplete)',
  })  : singleWordMode = false,
        onWordSelected = null;

  /// Single-word selector mode used by the onboarding 4-word verification quiz.
  const Bip39WordKeyboard.singleWord({
    super.key,
    required this.suggestWords,
    required this.onWordSelected,
    this.enabled = true,
    this.compact = false,
    this.hintLabel = 'Select the active word slot above, then tap letters below',
  })  : singleWordMode = true,
        words = const <String>[],
        onWordsChanged = null,
        maxWords = 1,
        obscureWords = false,
        onToggleObscure = null;

  final bool singleWordMode;
  final List<String> words;
  final ValueChanged<List<String>>? onWordsChanged;
  final ValueChanged<String>? onWordSelected;
  final Bip39Suggester suggestWords;
  final int maxWords;
  final bool obscureWords;
  final VoidCallback? onToggleObscure;
  final bool enabled;
  final bool compact;
  final String hintLabel;

  @override
  State<Bip39WordKeyboard> createState() => _Bip39WordKeyboardState();
}

class _Bip39WordKeyboardState extends State<Bip39WordKeyboard> {
  static const List<List<String>> _qwertyRows = <List<String>>[
    <String>['q', 'w', 'e', 'r', 't', 'y', 'u', 'i', 'o', 'p'],
    <String>['a', 's', 'd', 'f', 'g', 'h', 'j', 'k', 'l'],
    <String>['z', 'x', 'c', 'v', 'b', 'n', 'm'],
  ];

  String _prefix = '';

  List<String> get _suggestions =>
      _prefix.isEmpty ? const <String>[] : widget.suggestWords(_prefix, 8);

  void _onLetter(String ch) {
    if (!widget.enabled) return;
    if (!widget.singleWordMode && widget.words.length >= widget.maxWords) {
      return;
    }
    if (_prefix.length >= 8) return; // Longest English BIP-39 word is 8 chars.
    setState(() => _prefix += ch);
  }

  void _onBackspace() {
    if (!widget.enabled) return;
    if (_prefix.isNotEmpty) {
      setState(() => _prefix = _prefix.substring(0, _prefix.length - 1));
      return;
    }
    if (!widget.singleWordMode && widget.words.isNotEmpty) {
      final updated = List<String>.from(widget.words)..removeLast();
      widget.onWordsChanged?.call(updated);
    }
  }

  void _onCommitWord(String word) {
    if (!widget.enabled) return;
    setState(() => _prefix = '');
    if (widget.singleWordMode) {
      widget.onWordSelected?.call(word);
      return;
    }
    if (widget.words.length >= widget.maxWords) return;
    final updated = List<String>.from(widget.words)..add(word);
    widget.onWordsChanged?.call(updated);
  }

  void _onRemoveWordAt(int index) {
    if (!widget.enabled || widget.singleWordMode) return;
    if (index < 0 || index >= widget.words.length) return;
    final updated = List<String>.from(widget.words)..removeAt(index);
    widget.onWordsChanged?.call(updated);
  }

  void _onClearAll() {
    if (!widget.enabled) return;
    setState(() => _prefix = '');
    if (!widget.singleWordMode) {
      widget.onWordsChanged?.call(const <String>[]);
    }
  }

  @override
  Widget build(BuildContext context) {
    final suggestions = _suggestions;
    final exactOrUnique = suggestions.length == 1
        ? suggestions.first
        : (suggestions.contains(_prefix) ? _prefix : null);

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      mainAxisSize: MainAxisSize.min,
      children: <Widget>[
        if (!widget.singleWordMode) ...<Widget>[
          Row(
            children: <Widget>[
              Expanded(
                child: Row(
                  children: <Widget>[
                    const Icon(
                      Icons.keyboard_hide_rounded,
                      size: 14,
                      color: YataColors.accentPrimary,
                    ),
                    const SizedBox(width: 6),
                    Flexible(
                      child: Text(
                        'BIP-39 Isolated Entry (${widget.words.length} / 12 or 24 words)',
                        key: const Key('bip39_word_count_label'),
                        overflow: TextOverflow.ellipsis,
                        style: const TextStyle(
                          fontWeight: FontWeight.w600,
                          fontSize: 12.5,
                        ),
                      ),
                    ),
                  ],
                ),
              ),
              if (widget.onToggleObscure != null)
                TextButton.icon(
                  onPressed: widget.onToggleObscure,
                  style: TextButton.styleFrom(
                    visualDensity: VisualDensity.compact,
                    padding: const EdgeInsets.symmetric(horizontal: 8),
                  ),
                  icon: Icon(
                    widget.obscureWords
                        ? Icons.visibility_rounded
                        : Icons.visibility_off_rounded,
                    size: 15,
                  ),
                  label: Text(widget.obscureWords ? 'Show' : 'Mask'),
                ),
              if (widget.words.isNotEmpty || _prefix.isNotEmpty)
                TextButton(
                  key: const Key('bip39_clear_all'),
                  onPressed: widget.enabled ? _onClearAll : null,
                  style: TextButton.styleFrom(
                    visualDensity: VisualDensity.compact,
                    padding: const EdgeInsets.symmetric(horizontal: 8),
                    foregroundColor: YataColors.statusColdLock,
                  ),
                  child: const Text('Clear'),
                ),
            ],
          ),
          const SizedBox(height: 6),
          Container(
            constraints: BoxConstraints(
              minHeight: widget.compact ? 58 : 76,
              maxHeight: widget.compact ? 110 : 164,
            ),
            padding: const EdgeInsets.all(10),
            decoration: BoxDecoration(
              color: YataColors.bgElevated,
              borderRadius: BorderRadius.circular(10),
              border: Border.all(color: YataColors.borderSubtle),
            ),
            child: widget.words.isEmpty
                ? Center(
                    child: Text(
                      widget.hintLabel,
                      textAlign: TextAlign.center,
                      style: const TextStyle(
                        fontSize: 12,
                        color: YataColors.textMuted,
                      ),
                    ),
                  )
                : SingleChildScrollView(
                    child: Wrap(
                      spacing: 6,
                      runSpacing: 6,
                      children: List<Widget>.generate(widget.words.length, (i) {
                        final display = widget.obscureWords
                            ? '${i + 1}. ******'
                            : '${i + 1}. ${widget.words[i]}';
                        return InputChip(
                          key: Key('bip39_entered_word_$i'),
                          visualDensity: VisualDensity.compact,
                          backgroundColor: YataColors.bgSurface,
                          side: const BorderSide(color: YataColors.borderSubtle),
                          label: Text(
                            display,
                            style: const TextStyle(
                              fontFamily: 'monospace',
                              fontSize: 11.5,
                              fontWeight: FontWeight.w600,
                            ),
                          ),
                          onDeleted:
                              widget.enabled ? () => _onRemoveWordAt(i) : null,
                          deleteIconColor: YataColors.textMuted,
                        );
                      }),
                    ),
                  ),
          ),
          const SizedBox(height: 10),
        ],
        // Active prefix display + zero-IME badge
        Container(
          padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
          decoration: BoxDecoration(
            color: YataColors.bgSurface,
            borderRadius: BorderRadius.circular(10),
            border: Border.all(
              color: _prefix.isEmpty
                  ? YataColors.borderSubtle
                  : YataColors.accentPrimary.withValues(alpha: 0.6),
            ),
          ),
          child: Row(
            children: <Widget>[
              Expanded(
                child: Text(
                  _prefix.isEmpty ? '> type prefix...' : '> $_prefix',
                  key: const Key('bip39_prefix_display'),
                  overflow: TextOverflow.ellipsis,
                  style: TextStyle(
                    fontFamily: 'monospace',
                    fontSize: 14,
                    fontWeight: FontWeight.w700,
                    color: _prefix.isEmpty
                        ? YataColors.textMuted
                        : YataColors.textPrimary,
                  ),
                ),
              ),
              const SizedBox(width: 8),
              if (exactOrUnique != null)
                FilledButton.tonal(
                  key: const Key('bip39_key_commit'),
                  style: FilledButton.styleFrom(
                    visualDensity: VisualDensity.compact,
                    padding: const EdgeInsets.symmetric(
                      horizontal: 10,
                      vertical: 4,
                    ),
                    minimumSize: Size.zero,
                  ),
                  onPressed:
                      widget.enabled ? () => _onCommitWord(exactOrUnique) : null,
                  child: Text('Select "$exactOrUnique"'),
                )
              else
                const Text(
                  'OS IME Blocked',
                  style: TextStyle(
                    fontSize: 10.5,
                    color: YataColors.textMuted,
                    fontWeight: FontWeight.w600,
                  ),
                ),
            ],
          ),
        ),
        const SizedBox(height: 8),
        // Autocomplete suggestion strip from canonical 2,048-word BIP-39 list
        SizedBox(
          height: 36,
          child: suggestions.isEmpty
              ? Align(
                  alignment: Alignment.centerLeft,
                  child: Text(
                    _prefix.isEmpty
                        ? 'Zero third-party keyboard caching (2,048-word local BIP-39 dictionary)'
                        : 'No English BIP-39 word starts with "$_prefix"',
                    style: TextStyle(
                      fontSize: 11.5,
                      color: _prefix.isEmpty
                          ? YataColors.textMuted
                          : YataColors.statusColdLock,
                    ),
                  ),
                )
              : ListView.separated(
                  scrollDirection: Axis.horizontal,
                  itemCount: suggestions.length,
                  separatorBuilder: (_, __) => const SizedBox(width: 6),
                  itemBuilder: (context, idx) {
                    final word = suggestions[idx];
                    return ActionChip(
                      key: Key('bip39_suggestion_$word'),
                      visualDensity: VisualDensity.compact,
                      backgroundColor:
                          YataColors.accentPrimary.withValues(alpha: 0.16),
                      side: BorderSide(
                        color: YataColors.accentPrimary.withValues(alpha: 0.55),
                      ),
                      label: Text(
                        word,
                        style: const TextStyle(
                          fontFamily: 'monospace',
                          fontSize: 12.5,
                          fontWeight: FontWeight.w700,
                          color: YataColors.accentPrimary,
                        ),
                      ),
                      onPressed:
                          widget.enabled ? () => _onCommitWord(word) : null,
                    );
                  },
                ),
        ),
        const SizedBox(height: 8),
        // Custom isolated A-Z QWERTY keyboard
        _buildKeyboardRows(),
      ],
    );
  }

  Widget _buildKeyboardRows() {
    final keyHeight = widget.compact ? 34.0 : 40.0;
    final rowGap = widget.compact ? 5.0 : 6.0;

    return Column(
      mainAxisSize: MainAxisSize.min,
      children: <Widget>[
        _buildLetterRow(_qwertyRows[0], keyHeight),
        SizedBox(height: rowGap),
        Padding(
          padding: const EdgeInsets.symmetric(horizontal: 10),
          child: _buildLetterRow(_qwertyRows[1], keyHeight),
        ),
        SizedBox(height: rowGap),
        Row(
          children: <Widget>[
            Expanded(
              flex: 15,
              child: _ActionKey(
                key: const Key('bip39_key_clear_prefix'),
                label: 'CLR',
                height: keyHeight,
                onTap: widget.enabled
                    ? () => setState(() => _prefix = '')
                    : null,
              ),
            ),
            const SizedBox(width: 4),
            ..._qwertyRows[2].map((ch) {
              return Expanded(
                flex: 10,
                child: Padding(
                  padding: const EdgeInsets.symmetric(horizontal: 2),
                  child: _LetterKey(
                    key: Key('bip39_key_$ch'),
                    letter: ch,
                    height: keyHeight,
                    onTap: widget.enabled ? () => _onLetter(ch) : null,
                  ),
                ),
              );
            }),
            const SizedBox(width: 4),
            Expanded(
              flex: 15,
              child: _ActionKey(
                key: const Key('bip39_key_backspace'),
                label: 'DEL',
                height: keyHeight,
                onTap: widget.enabled ? _onBackspace : null,
              ),
            ),
          ],
        ),
      ],
    );
  }

  Widget _buildLetterRow(List<String> letters, double keyHeight) {
    return Row(
      children: letters.map((ch) {
        return Expanded(
          child: Padding(
            padding: const EdgeInsets.symmetric(horizontal: 2),
            child: _LetterKey(
              key: Key('bip39_key_$ch'),
              letter: ch,
              height: keyHeight,
              onTap: widget.enabled ? () => _onLetter(ch) : null,
            ),
          ),
        );
      }).toList(),
    );
  }
}

class _LetterKey extends StatelessWidget {
  const _LetterKey({
    super.key,
    required this.letter,
    required this.height,
    required this.onTap,
  });

  final String letter;
  final double height;
  final VoidCallback? onTap;

  @override
  Widget build(BuildContext context) {
    return SizedBox(
      height: height,
      child: Material(
        color: YataColors.bgElevated,
        borderRadius: BorderRadius.circular(7),
        child: InkWell(
          borderRadius: BorderRadius.circular(7),
          onTap: onTap,
          child: Container(
            alignment: Alignment.center,
            decoration: BoxDecoration(
              borderRadius: BorderRadius.circular(7),
              border: Border.all(color: YataColors.borderSubtle),
            ),
            child: Text(
              letter,
              style: const TextStyle(
                fontFamily: 'monospace',
                fontSize: 14,
                fontWeight: FontWeight.w700,
                color: YataColors.textPrimary,
              ),
            ),
          ),
        ),
      ),
    );
  }
}

class _ActionKey extends StatelessWidget {
  const _ActionKey({
    super.key,
    required this.label,
    required this.height,
    required this.onTap,
  });

  final String label;
  final double height;
  final VoidCallback? onTap;

  @override
  Widget build(BuildContext context) {
    return SizedBox(
      height: height,
      child: Material(
        color: YataColors.bgSurface,
        borderRadius: BorderRadius.circular(7),
        child: InkWell(
          borderRadius: BorderRadius.circular(7),
          onTap: onTap,
          child: Container(
            alignment: Alignment.center,
            decoration: BoxDecoration(
              borderRadius: BorderRadius.circular(7),
              border: Border.all(color: YataColors.borderSubtle),
            ),
            child: Text(
              label,
              style: const TextStyle(
                fontSize: 11,
                fontWeight: FontWeight.w700,
                color: YataColors.textSecondary,
              ),
            ),
          ),
        ),
      ),
    );
  }
}
