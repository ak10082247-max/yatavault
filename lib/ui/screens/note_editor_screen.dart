import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:yatavault/core/theme/app_theme.dart';
import 'package:yatavault/data/services/dead_mans_switch_controller.dart';
import 'package:yatavault/domain/models/vault_models.dart';

/// Encrypted secure note editor that operates strictly in volatile RAM.
class NoteEditorScreen extends ConsumerStatefulWidget {
  const NoteEditorScreen({
    super.key,
    this.existingItem,
    this.initialBody = '',
  });

  final VaultItem? existingItem;
  final String initialBody;

  @override
  ConsumerState<NoteEditorScreen> createState() => _NoteEditorScreenState();
}

class _NoteEditorScreenState extends ConsumerState<NoteEditorScreen> {
  late final TextEditingController _titleController;
  late final TextEditingController _tagsController;
  late final TextEditingController _bodyController;
  bool _saving = false;

  @override
  void initState() {
    super.initState();
    _titleController = TextEditingController(
      text: widget.existingItem?.originalFilename ?? '',
    );
    _tagsController = TextEditingController(
      text: widget.existingItem?.tags.join(', ') ?? '',
    );
    _bodyController = TextEditingController(text: widget.initialBody);
  }

  @override
  void dispose() {
    // Clear sensitive note text from controller memory before disposing.
    _titleController.clear();
    _tagsController.clear();
    _bodyController.clear();
    _titleController.dispose();
    _tagsController.dispose();
    _bodyController.dispose();
    super.dispose();
  }

  Future<void> _saveNote() async {
    final rawTitle = _titleController.text.trim();
    final filename = rawTitle.isEmpty
        ? 'secure-note-${DateTime.now().millisecondsSinceEpoch}.md'
        : (rawTitle.endsWith('.md') || rawTitle.endsWith('.txt')
            ? rawTitle
            : '$rawTitle.md');
    final tags = _tagsController.text
        .split(',')
        .map((t) => t.trim())
        .where((t) => t.isNotEmpty)
        .toList();

    final encoded = Uint8List.fromList(utf8.encode(_bodyController.text));
    setState(() => _saving = true);
    try {
      final saved =
          await ref.read(vaultControllerProvider.notifier).saveEncryptedItem(
                existingId: widget.existingItem?.id,
                filename: filename,
                mimeType: 'text/markdown',
                category: VaultItemCategory.note,
                plaintextBytes: encoded,
                tags: tags,
              );
      if (saved != null && mounted) {
        Navigator.of(context).pop(true);
      }
    } finally {
      // Deterministically zero the transient Dart plaintext byte buffer.
      encoded.fillRange(0, encoded.length, 0);
      if (mounted) {
        setState(() => _saving = false);
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: Text(
          widget.existingItem == null
              ? 'New Encrypted Note'
              : 'Edit Encrypted Note',
        ),
        actions: <Widget>[
          Padding(
            padding: const EdgeInsets.only(right: 12),
            child: FilledButton.icon(
              key: const Key('save_note_btn'),
              onPressed: _saving ? null : _saveNote,
              icon: _saving
                  ? const SizedBox(
                      width: 14,
                      height: 14,
                      child: CircularProgressIndicator(strokeWidth: 2),
                    )
                  : const Icon(Icons.enhanced_encryption_rounded, size: 18),
              label: const Text('Encrypt & Save'),
            ),
          ),
        ],
      ),
      body: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: <Widget>[
            Container(
              padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
              decoration: BoxDecoration(
                color: YataColors.bgSurface,
                borderRadius: BorderRadius.circular(10),
                border: Border.all(color: YataColors.borderSubtle),
              ),
              child: const Row(
                children: <Widget>[
                  Icon(Icons.memory_rounded,
                      size: 16, color: YataColors.statusUnlocked),
                  SizedBox(width: 8),
                  Expanded(
                    child: Text(
                      'In-memory editor: encrypted with AES-256-GCM (fresh 96-bit nonce) directly to UUID blob.',
                      style: TextStyle(
                        fontSize: 12,
                        color: YataColors.textSecondary,
                      ),
                    ),
                  ),
                ],
              ),
            ),
            const SizedBox(height: 12),
            TextField(
              key: const Key('note_title_field'),
              controller: _titleController,
              decoration: const InputDecoration(
                labelText: 'Note Title / Filename',
                hintText: 'e.g. hardware-wallet-passphrase.md',
              ),
            ),
            const SizedBox(height: 10),
            TextField(
              key: const Key('note_tags_field'),
              controller: _tagsController,
              decoration: const InputDecoration(
                labelText: 'Tags (comma-separated, encrypted in vault_index.enc)',
                hintText: 'keys, recovery, offline',
              ),
            ),
            const SizedBox(height: 12),
            Expanded(
              child: TextField(
                key: const Key('note_body_field'),
                controller: _bodyController,
                maxLines: null,
                expands: true,
                textAlignVertical: TextAlignVertical.top,
                style: const TextStyle(fontFamily: 'monospace', fontSize: 14),
                decoration: const InputDecoration(
                  hintText: 'Write confidential note contents here...',
                  alignLabelWithHint: true,
                ),
              ),
            ),
          ],
        ),
      ),
    );
  }
}
