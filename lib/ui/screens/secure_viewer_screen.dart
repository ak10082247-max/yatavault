import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:yatavault/core/theme/app_theme.dart';
import 'package:yatavault/data/services/dead_mans_switch_controller.dart';
import 'package:yatavault/domain/models/vault_models.dart';
import 'package:yatavault/ui/screens/note_editor_screen.dart';

/// On-the-fly in-memory viewer for decrypted vault files.
///
/// Never writes decrypted bytes to temporary files or OS caches.
/// Deterministically zeroes the Dart `Uint8List` buffer when popped or disposed.
class SecureViewerScreen extends ConsumerStatefulWidget {
  const SecureViewerScreen({super.key, required this.item});

  final VaultItem item;

  @override
  ConsumerState<SecureViewerScreen> createState() => _SecureViewerScreenState();
}

class _SecureViewerScreenState extends ConsumerState<SecureViewerScreen> {
  Uint8List? _plaintextBuffer;
  bool _loading = true;
  String? _error;

  @override
  void initState() {
    super.initState();
    _decryptIntoRam();
  }

  Future<void> _decryptIntoRam() async {
    setState(() {
      _loading = true;
      _error = null;
    });
    final bytes = await ref
        .read(vaultControllerProvider.notifier)
        .decryptItemInMemory(widget.item.id);
    if (!mounted) {
      if (bytes != null) bytes.fillRange(0, bytes.length, 0);
      return;
    }
    setState(() {
      _plaintextBuffer = bytes;
      _loading = false;
      if (bytes == null) {
        _error = 'Failed to authenticate and decrypt blob from vault.';
      }
    });
  }

  void _zeroBuffer() {
    final buf = _plaintextBuffer;
    if (buf != null && buf.isNotEmpty) {
      buf.fillRange(0, buf.length, 0);
    }
    _plaintextBuffer = null;
  }

  @override
  void dispose() {
    _zeroBuffer();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final lockState = ref.watch(
      vaultControllerProvider.select((s) => s.lockState),
    );
    // Automatically close & zero memory if vault leaves ACTIVE_UNLOCKED!
    if (lockState != VaultLockState.activeUnlocked) {
      _zeroBuffer();
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (mounted && Navigator.of(context).canPop()) {
          Navigator.of(context).pop();
        }
      });
    }

    return Scaffold(
      appBar: AppBar(
        title: Text(widget.item.originalFilename),
        actions: <Widget>[
          if (widget.item.category == VaultItemCategory.note &&
              _plaintextBuffer != null)
            IconButton(
              tooltip: 'Edit Note',
              icon: const Icon(Icons.edit_note_rounded),
              onPressed: () async {
                final text = utf8.decode(_plaintextBuffer!, allowMalformed: true);
                final updated = await Navigator.of(context).push<bool>(
                  MaterialPageRoute<bool>(
                    builder: (_) => NoteEditorScreen(
                      existingItem: widget.item,
                      initialBody: text,
                    ),
                  ),
                );
                if (updated == true && mounted) {
                  _zeroBuffer();
                  await _decryptIntoRam();
                }
              },
            ),
        ],
      ),
      body: Column(
        children: <Widget>[
          Container(
            width: double.infinity,
            padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 10),
            color: YataColors.bgSurface,
            child: Wrap(
              spacing: 12,
              runSpacing: 6,
              children: <Widget>[
                const Text(
                  'RAM-ONLY DECRYPTION · ZERO DISK CACHE',
                  style: TextStyle(
                    color: YataColors.statusUnlocked,
                    fontSize: 11,
                    fontWeight: FontWeight.w700,
                    letterSpacing: 0.6,
                  ),
                ),
                Text(
                  'UUID: ${widget.item.id}',
                  style: const TextStyle(
                    fontFamily: 'monospace',
                    fontSize: 11,
                    color: YataColors.textMuted,
                  ),
                ),
                Text(
                  'SHA-256: ${widget.item.sha256Hex.substring(0, 16)}…',
                  style: const TextStyle(
                    fontFamily: 'monospace',
                    fontSize: 11,
                    color: YataColors.textMuted,
                  ),
                ),
              ],
            ),
          ),
          Expanded(child: _buildBody()),
        ],
      ),
    );
  }

  Widget _buildBody() {
    if (_loading) {
      return const Center(child: CircularProgressIndicator());
    }
    if (_error != null || _plaintextBuffer == null) {
      return Center(
        child: Text(
          _error ?? 'Unavailable',
          style: const TextStyle(color: YataColors.statusColdLock),
        ),
      );
    }

    final bytes = _plaintextBuffer!;
    if (widget.item.category == VaultItemCategory.photo ||
        widget.item.mimeType.startsWith('image/')) {
      return InteractiveViewer(
        child: Center(
          child: Image.memory(
            bytes,
            fit: BoxFit.contain,
            errorBuilder: (_, __, ___) => const Text(
              'Decrypted bytes are not a displayable bitmap image.',
              style: TextStyle(color: YataColors.textSecondary),
            ),
          ),
        ),
      );
    }

    if (widget.item.category == VaultItemCategory.note ||
        widget.item.mimeType.startsWith('text/') ||
        widget.item.mimeType == 'application/json') {
      final decoded = utf8.decode(bytes, allowMalformed: true);
      return SingleChildScrollView(
        padding: const EdgeInsets.all(20),
        child: SelectableText(
          decoded,
          key: const Key('viewer_note_plaintext'),
          style: const TextStyle(
            fontFamily: 'monospace',
            fontSize: 14,
            height: 1.5,
          ),
        ),
      );
    }

    // Binary document / video: show verified metadata & bounded hex preview in RAM
    final previewLen = bytes.length.clamp(0, 512);
    final hexDump = StringBuffer();
    for (var i = 0; i < previewLen; i += 16) {
      final end = (i + 16).clamp(0, previewLen);
      final chunk = bytes.sublist(i, end);
      hexDump.write('${i.toRadixString(16).padLeft(4, '0')}: ');
      hexDump.writeln(
        chunk.map((b) => b.toRadixString(16).padLeft(2, '0')).join(' '),
      );
    }

    return Padding(
      padding: const EdgeInsets.all(20),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Text(
            'Authenticated Binary Payload (${widget.item.formattedSize})',
            style: const TextStyle(fontSize: 16, fontWeight: FontWeight.w700),
          ),
          const SizedBox(height: 6),
          Text(
            'MIME: ${widget.item.mimeType} · Decrypted strictly into RAM buffer (never exported to OS temp files).',
            style: const TextStyle(
              color: YataColors.textSecondary,
              fontSize: 12.5,
            ),
          ),
          const SizedBox(height: 16),
          Expanded(
            child: Container(
              width: double.infinity,
              padding: const EdgeInsets.all(14),
              decoration: BoxDecoration(
                color: YataColors.bgSurface,
                borderRadius: BorderRadius.circular(12),
                border: Border.all(color: YataColors.borderSubtle),
              ),
              child: SingleChildScrollView(
                child: Text(
                  hexDump.toString(),
                  style: const TextStyle(fontFamily: 'monospace', fontSize: 12),
                ),
              ),
            ),
          ),
        ],
      ),
    );
  }
}
