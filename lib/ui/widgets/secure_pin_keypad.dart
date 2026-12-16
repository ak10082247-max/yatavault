import 'dart:math';

import 'package:flutter/material.dart';
import 'package:yatavault/core/theme/app_theme.dart';

/// Isolated in-app numeric PIN keypad with optional cryptographic layout randomization.
///
/// Security guarantee: Uses zero OS [TextField] / [EditableText] / IME connections so
/// third-party mobile keyboards (Gboard, SwiftKey, iOS QuickType) and OS predictive
/// text dictionaries never observe or cache the user's 6-digit Session PIN.
class SecurePinKeypad extends StatefulWidget {
  const SecurePinKeypad({
    super.key,
    required this.value,
    required this.onChanged,
    this.onCompleted,
    this.length = 6,
    this.accentColor = YataColors.accentPrimary,
    this.enabled = true,
    this.initialRandomized = false,
    this.compact = false,
    this.label,
    this.keyPrefix = 'pin_key_',
  });

  final String value;
  final ValueChanged<String> onChanged;
  final ValueChanged<String>? onCompleted;
  final int length;
  final Color accentColor;
  final bool enabled;
  final bool initialRandomized;
  final bool compact;
  final String? label;
  final String keyPrefix;

  @override
  State<SecurePinKeypad> createState() => _SecurePinKeypadState();
}

class _SecurePinKeypadState extends State<SecurePinKeypad> {
  static const List<String> _standardOrder = <String>[
    '1',
    '2',
    '3',
    '4',
    '5',
    '6',
    '7',
    '8',
    '9',
    '0',
  ];

  late bool _randomized;
  late List<String> _digits;

  @override
  void initState() {
    super.initState();
    _randomized = widget.initialRandomized;
    _digits = List<String>.from(_standardOrder);
    if (_randomized) {
      _shuffleDigits();
    }
  }

  void _shuffleDigits() {
    final rng = Random.secure();
    final copy = List<String>.from(_standardOrder);
    for (var i = copy.length - 1; i > 0; i--) {
      final j = rng.nextInt(i + 1);
      final tmp = copy[i];
      copy[i] = copy[j];
      copy[j] = tmp;
    }
    _digits = copy;
  }

  void _toggleRandomize() {
    setState(() {
      _randomized = !_randomized;
      if (_randomized) {
        _shuffleDigits();
      } else {
        _digits = List<String>.from(_standardOrder);
      }
    });
  }

  void _pressDigit(String digit) {
    if (!widget.enabled || widget.value.length >= widget.length) return;
    final next = '${widget.value}$digit';
    widget.onChanged(next);
    if (next.length == widget.length) {
      widget.onCompleted?.call(next);
      if (_randomized) {
        setState(_shuffleDigits);
      }
    }
  }

  void _pressBackspace() {
    if (!widget.enabled || widget.value.isEmpty) return;
    widget.onChanged(widget.value.substring(0, widget.value.length - 1));
  }

  void _pressClear() {
    if (!widget.enabled || widget.value.isEmpty) return;
    widget.onChanged('');
    if (_randomized) {
      setState(_shuffleDigits);
    }
  }

  @override
  Widget build(BuildContext context) {
    final keyWidth = widget.compact ? 64.0 : 78.0;
    final keyHeight = widget.compact ? 44.0 : 52.0;
    final hPad = widget.compact ? 5.0 : 8.0;
    final vPad = widget.compact ? 6.0 : 9.0;

    final rows = <List<String>>[
      _digits.sublist(0, 3),
      _digits.sublist(3, 6),
      _digits.sublist(6, 9),
      <String>['CLR', _digits[9], 'DEL'],
    ];

    return Column(
      mainAxisSize: MainAxisSize.min,
      children: <Widget>[
        if (widget.label != null) ...<Widget>[
          Text(
            widget.label!,
            textAlign: TextAlign.center,
            style: const TextStyle(
              color: YataColors.textSecondary,
              fontSize: 12.5,
              fontWeight: FontWeight.w600,
            ),
          ),
          const SizedBox(height: 10),
        ],
        Row(
          mainAxisAlignment: MainAxisAlignment.center,
          children: List<Widget>.generate(widget.length, (i) {
            final filled = i < widget.value.length;
            return Container(
              width: widget.compact ? 13 : 16,
              height: widget.compact ? 13 : 16,
              margin: EdgeInsets.symmetric(horizontal: widget.compact ? 5 : 7),
              decoration: BoxDecoration(
                shape: BoxShape.circle,
                color: filled ? widget.accentColor : Colors.transparent,
                border: Border.all(color: widget.accentColor, width: 1.8),
              ),
            );
          }),
        ),
        const SizedBox(height: 10),
        Row(
          mainAxisAlignment: MainAxisAlignment.center,
          children: <Widget>[
            const Icon(
              Icons.keyboard_hide_rounded,
              size: 13,
              color: YataColors.textMuted,
            ),
            const SizedBox(width: 4),
            const Text(
              'Isolated Keypad',
              style: TextStyle(fontSize: 11, color: YataColors.textMuted),
            ),
            const SizedBox(width: 10),
            InkWell(
              key: const Key('pin_shuffle_toggle'),
              borderRadius: BorderRadius.circular(14),
              onTap: widget.enabled ? _toggleRandomize : null,
              child: Container(
                padding:
                    const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
                decoration: BoxDecoration(
                  color: _randomized
                      ? widget.accentColor.withValues(alpha: 0.16)
                      : YataColors.bgElevated,
                  borderRadius: BorderRadius.circular(14),
                  border: Border.all(
                    color: _randomized
                        ? widget.accentColor.withValues(alpha: 0.6)
                        : YataColors.borderSubtle,
                  ),
                ),
                child: Row(
                  mainAxisSize: MainAxisSize.min,
                  children: <Widget>[
                    Icon(
                      Icons.shuffle_rounded,
                      size: 12,
                      color: _randomized
                          ? widget.accentColor
                          : YataColors.textSecondary,
                    ),
                    const SizedBox(width: 4),
                    Text(
                      _randomized ? 'Shuffled' : 'Randomize',
                      style: TextStyle(
                        fontSize: 11,
                        fontWeight: FontWeight.w600,
                        color: _randomized
                            ? widget.accentColor
                            : YataColors.textSecondary,
                      ),
                    ),
                  ],
                ),
              ),
            ),
          ],
        ),
        SizedBox(height: widget.compact ? 10 : 14),
        ...rows.map((row) {
          return Padding(
            padding: EdgeInsets.only(bottom: vPad),
            child: Row(
              mainAxisAlignment: MainAxisAlignment.center,
              children: row.map((token) {
                final isAction = token == 'CLR' || token == 'DEL';
                return Padding(
                  padding: EdgeInsets.symmetric(horizontal: hPad),
                  child: SizedBox(
                    width: keyWidth,
                    height: keyHeight,
                    child: OutlinedButton(
                      key: Key('${widget.keyPrefix}$token'),
                      style: OutlinedButton.styleFrom(
                        padding: EdgeInsets.zero,
                        foregroundColor: isAction
                            ? YataColors.textSecondary
                            : YataColors.textPrimary,
                      ),
                      onPressed: !widget.enabled
                          ? null
                          : () {
                              if (token == 'CLR') {
                                _pressClear();
                              } else if (token == 'DEL') {
                                _pressBackspace();
                              } else {
                                _pressDigit(token);
                              }
                            },
                      child: Text(
                        token,
                        style: TextStyle(
                          fontSize: isAction
                              ? (widget.compact ? 11 : 12)
                              : (widget.compact ? 17 : 20),
                          fontWeight: FontWeight.w700,
                        ),
                      ),
                    ),
                  ),
                );
              }).toList(),
            ),
          );
        }),
      ],
    );
  }
}
