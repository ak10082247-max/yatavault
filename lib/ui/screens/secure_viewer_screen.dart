import 'dart:convert';
import 'dart:typed_data';

import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:yatavault/core/security/volatile_memory_registry.dart';
import 'package:yatavault/core/theme/app_theme.dart';
import 'package:yatavault/data/services/dead_mans_switch_controller.dart';
import 'package:yatavault/domain/models/vault_models.dart';
import 'package:yatavault/ui/screens/note_editor_screen.dart';
import 'package:yatavault/ui/screens/office_editor_screen.dart';
import 'package:yatavault/ui/widgets/secure_pin_keypad.dart';

/// On-the-fly in-memory viewer for decrypted vault files.
///
/// Supports:
/// - Plain text / Markdown / JSON / CSV notes (with inline editing)
/// - Photos & images (`Image.memory`)
/// - `.docx` & `.rtf` rich documents (ArtCraft `craft-docx` / `craft-rtf`, RAM-only)
/// - `.xlsx` & `.xlsm` spreadsheets (ArtCraft `craft-xlsx`, RAM-only)
/// - `.pptx` presentations (ArtCraft `craft-pptx`, RAM-only)
/// - `.pdf` documents (ArtCraft / Hayro pure-Rust page rasterizer, RAM-only)
///
/// Never writes decrypted bytes to temporary files or launches external OS apps.
/// Deterministically zero-fills every `Uint8List` buffer via [VolatileMemoryRegistry]
/// and evicts Flutter's decoded `imageCache` on page flip, disposal, app
/// backgrounding, or any transition away from `ACTIVE_UNLOCKED`.
class SecureViewerScreen extends ConsumerStatefulWidget {
  const SecureViewerScreen({super.key, required this.item});

  final VaultItem item;

  @override
  ConsumerState<SecureViewerScreen> createState() => _SecureViewerScreenState();
}

class _SecureViewerScreenState extends ConsumerState<SecureViewerScreen>
    with WidgetsBindingObserver {
  Uint8List? _plaintextBuffer;
  RenderedDocument? _renderedDoc;
  Uint8List? _activePdfPagePng;
  int _activePdfPageIndex = 0;
  double _pdfScale = 1.5;
  bool _loadingPdfPage = false;
  int _activeSheetIndex = 0;
  bool _loading = true;
  String? _error;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    _decryptIntoRam();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state == AppLifecycleState.inactive ||
        state == AppLifecycleState.paused ||
        state == AppLifecycleState.hidden ||
        state == AppLifecycleState.detached) {
      _zeroAllBuffers();
      if (mounted && Navigator.of(context).canPop()) {
        Navigator.of(context).pop();
      }
    }
  }

  bool get _isRichOfficeOrPdf {
    final lower = widget.item.originalFilename.toLowerCase();
    final mime = widget.item.mimeType.toLowerCase();
    return lower.endsWith('.docx') ||
        lower.endsWith('.rtf') ||
        lower.endsWith('.xlsx') ||
        lower.endsWith('.xlsm') ||
        lower.endsWith('.pptx') ||
        lower.endsWith('.pdf') ||
        mime == 'application/pdf' ||
        mime == 'application/rtf' ||
        mime.contains('officedocument');
  }

  Future<void> _decryptIntoRam() async {
    setState(() {
      _loading = true;
      _error = null;
    });

    final controller = ref.read(vaultControllerProvider.notifier);

    if (_isRichOfficeOrPdf) {
      final doc = await controller.renderDocumentInMemory(widget.item.id);
      if (!mounted) {
        _zeroRenderedDoc(doc);
        return;
      }
      if (doc != null && doc.kind != 'unsupported') {
        Uint8List? firstPdfPng;
        if (doc.kind == 'pdf' && doc.blocks.isNotEmpty) {
          firstPdfPng = doc.blocks.first.imageBytes;
        }
        setState(() {
          _renderedDoc = doc;
          _activePdfPagePng = firstPdfPng;
          _activePdfPageIndex = 0;
          _activeSheetIndex = 0;
          _loading = false;
        });
        return;
      }
    }

    final bytes = await controller.decryptItemInMemory(widget.item.id);
    if (!mounted) {
      VolatileMemoryRegistry.instance.releaseAndZero(bytes);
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

  Future<void> _loadPdfPage(int pageIndex, {double? scale}) async {
    final doc = _renderedDoc;
    if (doc == null || doc.kind != 'pdf' || _loadingPdfPage) return;
    if (pageIndex < 0 || pageIndex >= doc.pageCount) return;

    final nextScale = scale ?? _pdfScale;
    setState(() => _loadingPdfPage = true);

    final previous = _activePdfPagePng;
    final png = await ref
        .read(vaultControllerProvider.notifier)
        .renderPdfPageInMemory(
          itemId: widget.item.id,
          pageIndex: pageIndex,
          scale: nextScale,
        );

    if (!mounted) {
      VolatileMemoryRegistry.instance.releaseAndZero(png);
      return;
    }
    if (previous != null && !identical(previous, png)) {
      VolatileMemoryRegistry.instance.releaseAndZero(previous);
    }
    setState(() {
      _activePdfPagePng = png;
      _activePdfPageIndex = pageIndex;
      _pdfScale = nextScale;
      _loadingPdfPage = false;
    });
  }

  void _zeroRenderedDoc(RenderedDocument? doc) {
    if (doc == null) return;
    for (final b in doc.blocks) {
      if (b.imageBytes != null) {
        VolatileMemoryRegistry.instance.releaseAndZero(b.imageBytes);
      }
    }
  }

  void _zeroAllBuffers() {
    VolatileMemoryRegistry.instance.releaseAndZero(_plaintextBuffer);
    _plaintextBuffer = null;
    VolatileMemoryRegistry.instance.releaseAndZero(_activePdfPagePng);
    _activePdfPagePng = null;
    _zeroRenderedDoc(_renderedDoc);
    _renderedDoc = null;
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    _zeroAllBuffers();
    super.dispose();
  }

  bool get _canEditInMemory {
    if (_loading) return false;
    if (widget.item.category == VaultItemCategory.note &&
        _plaintextBuffer != null) {
      return true;
    }
    final kind = _renderedDoc?.kind;
    return kind == 'word' || kind == 'spreadsheet' || kind == 'presentation';
  }

  Future<void> _openEditor() async {
    bool? updated;
    if (widget.item.category == VaultItemCategory.note &&
        _plaintextBuffer != null) {
      final text = utf8.decode(_plaintextBuffer!, allowMalformed: true);
      updated = await Navigator.of(context).push<bool>(
        MaterialPageRoute<bool>(
          builder: (_) => NoteEditorScreen(
            existingItem: widget.item,
            initialBody: text,
          ),
        ),
      );
    } else if (_renderedDoc?.kind == 'word') {
      final isRtf =
          widget.item.originalFilename.toLowerCase().endsWith('.rtf') ||
              widget.item.mimeType.toLowerCase() == 'application/rtf';
      updated = await Navigator.of(context).push<bool>(
        MaterialPageRoute<bool>(
          builder: (_) => WordDocumentEditorScreen(
            existingItem: widget.item,
            initialBlocks: _renderedDoc!.blocks,
            format: isRtf ? 'rtf' : 'docx',
          ),
        ),
      );
    } else if (_renderedDoc?.kind == 'spreadsheet') {
      updated = await Navigator.of(context).push<bool>(
        MaterialPageRoute<bool>(
          builder: (_) => SpreadsheetEditorScreen(
            existingItem: widget.item,
            initialSheets: _renderedDoc!.sheets,
          ),
        ),
      );
    } else if (_renderedDoc?.kind == 'presentation') {
      updated = await Navigator.of(context).push<bool>(
        MaterialPageRoute<bool>(
          builder: (_) => PresentationEditorScreen(
            item: widget.item,
            initialBlocks: _renderedDoc!.blocks,
          ),
        ),
      );
    }

    if (updated == true && mounted) {
      _zeroAllBuffers();
      await _decryptIntoRam();
    }
  }

  Future<void> _exportDecryptedCopy() async {
    String enteredPin = '';
    final confirmedPin = await showDialog<String>(
      context: context,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, setDialogState) => AlertDialog(
          icon: const Icon(
            Icons.warning_amber_rounded,
            color: YataColors.statusColdLock,
            size: 32,
          ),
          title: const Text('Break-Glass Plaintext Export'),
          content: SingleChildScrollView(
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Text(
                  'Exporting "${widget.item.originalFilename}" writes an UNENCRYPTED copy outside YataVault.\n\n'
                  'Forensic warning: SSD NAND wear-leveling, OS indexes, and cloud-synced folders (such as OneDrive or Desktop) may retain plaintext copies even after deletion. Prefer an offline USB drive.',
                  style: const TextStyle(fontSize: 12.5, height: 1.4),
                ),
                const SizedBox(height: 14),
                Center(
                  child: SecurePinKeypad(
                    compact: true,
                    value: enteredPin,
                    accentColor: YataColors.statusColdLock,
                    label: 'Re-enter 6-Digit Session PIN to Authorize',
                    onChanged: (next) =>
                        setDialogState(() => enteredPin = next),
                  ),
                ),
              ],
            ),
          ),
          actions: <Widget>[
            TextButton(
              onPressed: () => Navigator.pop(ctx),
              child: const Text('Cancel'),
            ),
            FilledButton(
              style: FilledButton.styleFrom(
                backgroundColor: YataColors.statusColdLock,
                foregroundColor: Colors.white,
              ),
              onPressed: enteredPin.length == 6
                  ? () => Navigator.pop(ctx, enteredPin)
                  : null,
              child: const Text('Authorize & Choose Path'),
            ),
          ],
        ),
      ),
    );
    enteredPin = '';

    if (confirmedPin == null || confirmedPin.isEmpty || !mounted) return;

    final savePath = await FilePicker.platform.saveFile(
      dialogTitle: 'Export Decrypted Copy (Breaks Air-Gap)',
      fileName: widget.item.originalFilename,
    );
    if (savePath == null || !mounted) return;

    final bytes = await ref
        .read(vaultControllerProvider.notifier)
        .exportItemPlaintext(
          itemId: widget.item.id,
          sessionPin: confirmedPin,
          destinationPath: savePath,
        );

    if (!mounted) return;
    if (bytes != null) {
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          content: Text(
            'Exported unencrypted copy ($bytes bytes) to $savePath',
          ),
        ),
      );
    } else {
      final err = ref.read(vaultControllerProvider).errorMessage;
      if (err != null) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text(err)),
        );
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    ref.listen<VaultLockState>(
      vaultControllerProvider.select((s) => s.lockState),
      (_, nextState) {
        if (nextState != VaultLockState.activeUnlocked) {
          _zeroAllBuffers();
          if (mounted && Navigator.of(context).canPop()) {
            Navigator.of(context).pop();
          }
        }
      },
    );

    final engineBadge = _renderedDoc != null
        ? 'AIR-GAPPED RAM RENDER | ${_renderedDoc!.engine}'
        : 'RAM-ONLY DECRYPTION | ZERO DISK CACHE';

    return Scaffold(
      appBar: AppBar(
        title: Text(widget.item.originalFilename),
        actions: <Widget>[
          if (_canEditInMemory)
            IconButton(
              key: const Key('viewer_edit_btn'),
              tooltip: 'Edit In-Memory (Air-Gapped)',
              icon: const Icon(Icons.edit_note_rounded),
              onPressed: _openEditor,
            ),
          IconButton(
            key: const Key('viewer_export_btn'),
            tooltip: 'Export Decrypted Copy (PIN Required)',
            icon: const Icon(Icons.file_download_outlined),
            onPressed: _exportDecryptedCopy,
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
                Text(
                  engineBadge,
                  style: const TextStyle(
                    color: YataColors.statusUnlocked,
                    fontSize: 11,
                    fontWeight: FontWeight.w700,
                    letterSpacing: 0.5,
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
                  'SHA-256: ${widget.item.sha256Hex.substring(0, 16)}...',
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
    if (_error != null) {
      return Center(
        child: Text(
          _error!,
          style: const TextStyle(color: YataColors.statusColdLock),
        ),
      );
    }

    if (_renderedDoc != null) {
      return switch (_renderedDoc!.kind) {
        'word' => _buildRichDocumentView(_renderedDoc!),
        'presentation' => _buildRichDocumentView(_renderedDoc!),
        'spreadsheet' => _buildSpreadsheetView(_renderedDoc!),
        'pdf' => _buildPdfView(_renderedDoc!),
        _ => _buildFallbackBinaryView(),
      };
    }

    if (_plaintextBuffer == null) {
      return const Center(child: Text('Unavailable'));
    }

    final bytes = _plaintextBuffer!;
    if (widget.item.category == VaultItemCategory.photo ||
        widget.item.mimeType.startsWith('image/')) {
      return InteractiveViewer(
        minScale: 0.5,
        maxScale: 5.0,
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

    return _buildFallbackBinaryView();
  }

  Widget _buildRichDocumentView(RenderedDocument doc) {
    if (doc.blocks.isEmpty) {
      return const Center(
        child: Text(
          'Document parsed cleanly in RAM, but contains no visible blocks.',
          style: TextStyle(color: YataColors.textSecondary),
        ),
      );
    }

    return SingleChildScrollView(
      padding: const EdgeInsets.symmetric(horizontal: 20, vertical: 18),
      child: Center(
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 820),
          child: Container(
            width: double.infinity,
            padding: const EdgeInsets.all(24),
            decoration: BoxDecoration(
              color: YataColors.bgSurface,
              borderRadius: BorderRadius.circular(14),
              border: Border.all(color: YataColors.borderSubtle),
            ),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: doc.blocks.map(_buildDocBlock).toList(),
            ),
          ),
        ),
      ),
    );
  }

  Widget _buildDocBlock(DocBlock block) {
    if (block.blockType == 'slide_header') {
      return Container(
        width: double.infinity,
        margin: const EdgeInsets.only(top: 18, bottom: 10),
        padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
        decoration: BoxDecoration(
          color: YataColors.bgElevated,
          borderRadius: BorderRadius.circular(8),
          border: Border.all(color: YataColors.accentPrimary.withValues(alpha: 0.4)),
        ),
        child: Text(
          block.runs.map((r) => r.text).join(),
          style: const TextStyle(
            color: YataColors.accentPrimary,
            fontSize: 15,
            fontWeight: FontWeight.w700,
          ),
        ),
      );
    }

    if (block.blockType == 'speaker_notes') {
      return Container(
        width: double.infinity,
        margin: const EdgeInsets.only(top: 6, bottom: 10),
        padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
        decoration: BoxDecoration(
          color: YataColors.bgVoid,
          borderRadius: BorderRadius.circular(8),
          border: Border.all(color: YataColors.borderSubtle),
        ),
        child: SelectableText(
          'Speaker Notes: ${block.runs.map((r) => r.text).join()}',
          style: const TextStyle(
            color: YataColors.textSecondary,
            fontSize: 12.5,
            fontStyle: FontStyle.italic,
          ),
        ),
      );
    }

    if (block.blockType == 'image' && block.imageBytes != null) {
      return Padding(
        padding: const EdgeInsets.symmetric(vertical: 12),
        child: ClipRRect(
          borderRadius: BorderRadius.circular(8),
          child: Image.memory(
            block.imageBytes!,
            fit: BoxFit.contain,
            errorBuilder: (_, __, ___) => const Text(
              '[Embedded image format not displayable]',
              style: TextStyle(color: YataColors.textMuted, fontSize: 12),
            ),
          ),
        ),
      );
    }

    if (block.blockType == 'table' && block.tableRows.isNotEmpty) {
      return Padding(
        padding: const EdgeInsets.symmetric(vertical: 12),
        child: SingleChildScrollView(
          scrollDirection: Axis.horizontal,
          child: Table(
            defaultColumnWidth: const IntrinsicColumnWidth(),
            border: TableBorder.all(color: YataColors.borderStrong, width: 0.8),
            children: block.tableRows.asMap().entries.map((entry) {
              final isHeader = entry.key == 0;
              final row = entry.value;
              return TableRow(
                decoration: BoxDecoration(
                  color: isHeader ? YataColors.bgElevated : Colors.transparent,
                ),
                children: row.map((cell) {
                  return Padding(
                    padding: const EdgeInsets.symmetric(
                      horizontal: 10,
                      vertical: 7,
                    ),
                    child: SelectableText(
                      cell,
                      style: TextStyle(
                        fontSize: 13,
                        fontWeight:
                            isHeader ? FontWeight.w700 : FontWeight.w400,
                        color: YataColors.textPrimary,
                      ),
                    ),
                  );
                }).toList(),
              );
            }).toList(),
          ),
        ),
      );
    }

    final isHeading = block.blockType == 'heading';
    final isList = block.blockType == 'list_item';
    final baseFontSize = isHeading
        ? switch (block.level) {
            1 => 22.0,
            2 => 19.0,
            3 => 16.5,
            _ => 15.0,
          }
        : 14.5;

    final spans = block.runs.map((run) {
      final decorations = <TextDecoration>[
        if (run.underline) TextDecoration.underline,
        if (run.strikethrough) TextDecoration.lineThrough,
      ];
      return TextSpan(
        text: run.text,
        style: TextStyle(
          fontSize: run.fontSizePt > 6.0 && !isHeading
              ? run.fontSizePt.clamp(11.0, 26.0)
              : baseFontSize,
          fontWeight:
              (isHeading || run.bold) ? FontWeight.w700 : FontWeight.w400,
          fontStyle: run.italic ? FontStyle.italic : FontStyle.normal,
          decoration: TextDecoration.combine(decorations),
          color: isHeading ? YataColors.textPrimary : YataColors.textPrimary,
          height: 1.55,
        ),
      );
    }).toList();

    return Padding(
      padding: EdgeInsets.only(
        top: isHeading ? 14 : 4,
        bottom: isHeading ? 6 : 6,
        left: isList ? (14.0 + block.level * 12.0) : 0,
      ),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          if (isList)
            const Padding(
              padding: EdgeInsets.only(right: 8, top: 2),
              child: Text(
                '-',
                style: TextStyle(
                  color: YataColors.accentPrimary,
                  fontWeight: FontWeight.w700,
                ),
              ),
            ),
          Expanded(
            child: SelectableText.rich(
              TextSpan(children: spans),
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildSpreadsheetView(RenderedDocument doc) {
    if (doc.sheets.isEmpty) {
      return const Center(
        child: Text(
          'Workbook contains no readable worksheets.',
          style: TextStyle(color: YataColors.textSecondary),
        ),
      );
    }

    final safeIdx = _activeSheetIndex.clamp(0, doc.sheets.length - 1);
    final sheet = doc.sheets[safeIdx];

    return Column(
      children: <Widget>[
        Container(
          width: double.infinity,
          padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 8),
          color: YataColors.bgElevated,
          child: SingleChildScrollView(
            scrollDirection: Axis.horizontal,
            child: Row(
              children: <Widget>[
                for (var i = 0; i < doc.sheets.length; i++)
                  Padding(
                    padding: const EdgeInsets.only(right: 8),
                    child: ChoiceChip(
                      label: Text(doc.sheets[i].name),
                      selected: i == safeIdx,
                      onSelected: (_) => setState(() => _activeSheetIndex = i),
                    ),
                  ),
                if (sheet.truncated)
                  const Padding(
                    padding: EdgeInsets.only(left: 8),
                    child: Text(
                      'Showing first 400 rows in RAM',
                      style: TextStyle(
                        color: YataColors.statusGrace,
                        fontSize: 11.5,
                      ),
                    ),
                  ),
              ],
            ),
          ),
        ),
        Expanded(
          child: sheet.rows.isEmpty
              ? const Center(child: Text('Worksheet is empty.'))
              : SingleChildScrollView(
                  padding: const EdgeInsets.all(14),
                  child: SingleChildScrollView(
                    scrollDirection: Axis.horizontal,
                    child: Table(
                      defaultColumnWidth: const IntrinsicColumnWidth(),
                      border: TableBorder.all(
                        color: YataColors.borderSubtle,
                        width: 0.8,
                      ),
                      children: sheet.rows.asMap().entries.map((entry) {
                        final isHeader = entry.key == 0;
                        return TableRow(
                          decoration: BoxDecoration(
                            color: isHeader
                                ? YataColors.bgElevated
                                : (entry.key.isOdd
                                    ? YataColors.bgSurface
                                    : YataColors.bgVoid),
                          ),
                          children: entry.value.map((cell) {
                            return Padding(
                              padding: const EdgeInsets.symmetric(
                                horizontal: 10,
                                vertical: 6,
                              ),
                              child: SelectableText(
                                cell,
                                style: TextStyle(
                                  fontFamily: 'monospace',
                                  fontSize: 12.5,
                                  fontWeight: isHeader
                                      ? FontWeight.w700
                                      : FontWeight.w400,
                                ),
                              ),
                            );
                          }).toList(),
                        );
                      }).toList(),
                    ),
                  ),
                ),
        ),
      ],
    );
  }

  Widget _buildPdfView(RenderedDocument doc) {
    return Column(
      children: <Widget>[
        Container(
          width: double.infinity,
          padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 8),
          color: YataColors.bgElevated,
          child: Wrap(
            spacing: 10,
            runSpacing: 6,
            alignment: WrapAlignment.spaceBetween,
            crossAxisAlignment: WrapCrossAlignment.center,
            children: <Widget>[
              Row(
                mainAxisSize: MainAxisSize.min,
                children: <Widget>[
                  IconButton(
                    tooltip: 'Previous Page',
                    onPressed: _activePdfPageIndex > 0 && !_loadingPdfPage
                        ? () => _loadPdfPage(_activePdfPageIndex - 1)
                        : null,
                    icon: const Icon(Icons.chevron_left_rounded),
                  ),
                  Text(
                    'Page ${_activePdfPageIndex + 1} / ${doc.pageCount}',
                    style: const TextStyle(
                      fontWeight: FontWeight.w700,
                      fontSize: 13,
                    ),
                  ),
                  IconButton(
                    tooltip: 'Next Page',
                    onPressed:
                        _activePdfPageIndex + 1 < doc.pageCount && !_loadingPdfPage
                            ? () => _loadPdfPage(_activePdfPageIndex + 1)
                            : null,
                    icon: const Icon(Icons.chevron_right_rounded),
                  ),
                ],
              ),
              Row(
                mainAxisSize: MainAxisSize.min,
                children: <Widget>[
                  IconButton(
                    tooltip: 'Zoom Out',
                    onPressed: _pdfScale > 1.0 && !_loadingPdfPage
                        ? () => _loadPdfPage(
                              _activePdfPageIndex,
                              scale: (_pdfScale - 0.5).clamp(1.0, 2.5),
                            )
                        : null,
                    icon: const Icon(Icons.zoom_out_rounded),
                  ),
                  Text(
                    '${(_pdfScale * 100).round()}%',
                    style: const TextStyle(fontSize: 12.5),
                  ),
                  IconButton(
                    tooltip: 'Zoom In',
                    onPressed: _pdfScale < 2.5 && !_loadingPdfPage
                        ? () => _loadPdfPage(
                              _activePdfPageIndex,
                              scale: (_pdfScale + 0.5).clamp(1.0, 2.5),
                            )
                        : null,
                    icon: const Icon(Icons.zoom_in_rounded),
                  ),
                ],
              ),
            ],
          ),
        ),
        Expanded(
          child: _loadingPdfPage
              ? const Center(child: CircularProgressIndicator())
              : _activePdfPagePng == null
                  ? const Center(child: Text('Unable to render PDF page.'))
                  : InteractiveViewer(
                      minScale: 0.5,
                      maxScale: 4.0,
                      child: Center(
                        child: Padding(
                          padding: const EdgeInsets.all(16),
                          child: Image.memory(
                            _activePdfPagePng!,
                            fit: BoxFit.contain,
                          ),
                        ),
                      ),
                    ),
        ),
      ],
    );
  }

  Widget _buildFallbackBinaryView() {
    final bytes = _plaintextBuffer ?? Uint8List(0);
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
            'MIME: ${widget.item.mimeType} - Decrypted strictly into RAM buffer (never exported to external OS apps).',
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
