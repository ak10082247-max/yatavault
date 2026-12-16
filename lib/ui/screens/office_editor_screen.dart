import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:yatavault/core/theme/app_theme.dart';
import 'package:yatavault/data/services/dead_mans_switch_controller.dart';
import 'package:yatavault/domain/models/vault_models.dart';

class _EditableDocBlock {
  _EditableDocBlock({
    required this.blockType,
    this.level = 0,
    String text = '',
    this.bold = false,
    this.italic = false,
    this.underline = false,
    this.strikethrough = false,
    List<List<TextEditingController>>? tableControllers,
    this.mediaKey,
  })  : textController = TextEditingController(text: text),
        tableControllers = tableControllers ?? <List<TextEditingController>>[];

  String blockType; // heading, paragraph, list_item, table, image
  int level;
  bool bold;
  bool italic;
  bool underline;
  bool strikethrough;
  final TextEditingController textController;
  final List<List<TextEditingController>> tableControllers;
  final String? mediaKey;

  void dispose() {
    textController.clear();
    textController.dispose();
    for (final row in tableControllers) {
      for (final cell in row) {
        cell.clear();
        cell.dispose();
      }
    }
  }

  DocBlock toDocBlock() {
    if (blockType == 'table') {
      return DocBlock(
        blockType: 'table',
        tableRows: tableControllers
            .map((row) => row.map((c) => c.text).toList())
            .toList(),
      );
    }
    if (blockType == 'image') {
      return DocBlock(
        blockType: 'image',
        mediaKey: mediaKey,
      );
    }
    return DocBlock(
      blockType: blockType,
      level: level,
      runs: <DocTextRun>[
        DocTextRun(
          text: textController.text,
          bold: bold,
          italic: italic,
          underline: underline,
          strikethrough: strikethrough,
        ),
      ],
    );
  }
}

/// Air-gapped, strictly in-memory `.docx` and `.rtf` document editor powered by
/// Rust ArtCraft (`craft-docx` / `craft-rtf`).
class WordDocumentEditorScreen extends ConsumerStatefulWidget {
  const WordDocumentEditorScreen({
    super.key,
    this.existingItem,
    this.initialBlocks,
    this.format = 'docx',
  });

  final VaultItem? existingItem;
  final List<DocBlock>? initialBlocks;
  final String format;

  @override
  ConsumerState<WordDocumentEditorScreen> createState() =>
      _WordDocumentEditorScreenState();
}

class _WordDocumentEditorScreenState
    extends ConsumerState<WordDocumentEditorScreen> {
  late final TextEditingController _filenameCtrl;
  final List<_EditableDocBlock> _blocks = <_EditableDocBlock>[];
  bool _saving = false;

  bool get _isRtf =>
      widget.format.toLowerCase() == 'rtf' ||
      (widget.existingItem?.originalFilename.toLowerCase().endsWith('.rtf') ??
          false);

  @override
  void initState() {
    super.initState();
    final defaultName = widget.existingItem?.originalFilename ??
        'untitled-${DateTime.now().millisecondsSinceEpoch}.${_isRtf ? 'rtf' : 'docx'}';
    _filenameCtrl = TextEditingController(text: defaultName);

    final src = widget.initialBlocks;
    if (src != null && src.isNotEmpty) {
      for (final b in src) {
        if (b.blockType == 'table') {
          final rows = b.tableRows
              .map((r) => r.map((c) => TextEditingController(text: c)).toList())
              .toList();
          _blocks.add(_EditableDocBlock(
            blockType: 'table',
            tableControllers: rows,
          ));
        } else if (b.blockType == 'image') {
          _blocks.add(_EditableDocBlock(
            blockType: 'image',
            mediaKey: b.mediaKey,
          ));
        } else {
          final combined = b.runs.map((r) => r.text).join();
          final firstRun = b.runs.isNotEmpty ? b.runs.first : null;
          _blocks.add(_EditableDocBlock(
            blockType: b.blockType,
            level: b.level,
            text: combined,
            bold: firstRun?.bold ?? false,
            italic: firstRun?.italic ?? false,
            underline: firstRun?.underline ?? false,
            strikethrough: firstRun?.strikethrough ?? false,
          ));
        }
      }
    } else {
      _blocks.add(_EditableDocBlock(
        blockType: 'heading',
        level: 1,
        text: 'Document Title',
        bold: true,
      ));
      _blocks.add(_EditableDocBlock(
        blockType: 'paragraph',
        text: '',
      ));
    }
  }

  @override
  void dispose() {
    _filenameCtrl.dispose();
    for (final b in _blocks) {
      b.dispose();
    }
    super.dispose();
  }

  void _addParagraph() {
    setState(() => _blocks.add(_EditableDocBlock(blockType: 'paragraph')));
  }

  void _addHeading() {
    setState(() => _blocks.add(_EditableDocBlock(
          blockType: 'heading',
          level: 2,
          bold: true,
        )));
  }

  void _addBullet() {
    setState(() => _blocks.add(_EditableDocBlock(blockType: 'list_item')));
  }

  void _addTable() {
    setState(() {
      _blocks.add(_EditableDocBlock(
        blockType: 'table',
        tableControllers: <List<TextEditingController>>[
          <TextEditingController>[
            TextEditingController(text: 'Column 1'),
            TextEditingController(text: 'Column 2'),
          ],
          <TextEditingController>[
            TextEditingController(text: ''),
            TextEditingController(text: ''),
          ],
        ],
      ));
    });
  }

  Future<void> _save() async {
    if (_saving) return;
    final name = _filenameCtrl.text.trim();
    if (name.isEmpty) {
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(content: Text('Please enter a document filename.')),
      );
      return;
    }

    setState(() => _saving = true);
    final payload = _blocks.map((b) => b.toDocBlock()).toList();
    final saved =
        await ref.read(vaultControllerProvider.notifier).saveWordDocument(
              existingId: widget.existingItem?.id,
              filename: name,
              format: _isRtf ? 'rtf' : 'docx',
              blocks: payload,
              tags: widget.existingItem?.tags ??
                  <String>[_isRtf ? 'rtf' : 'docx', 'airgap-editor'],
            );
    if (!mounted) return;
    setState(() => _saving = false);
    if (saved != null) {
      Navigator.of(context).pop(true);
    }
  }

  @override
  Widget build(BuildContext context) {
    final extLabel = _isRtf ? '.RTF' : '.DOCX';
    return Scaffold(
      appBar: AppBar(
        title: Text(
          widget.existingItem == null
              ? 'New Encrypted $extLabel'
              : 'Edit $extLabel (RAM-Only)',
        ),
        actions: <Widget>[
          Padding(
            padding: const EdgeInsets.only(right: 12),
            child: FilledButton.icon(
              onPressed: _saving ? null : _save,
              icon: _saving
                  ? const SizedBox(
                      width: 14,
                      height: 14,
                      child: CircularProgressIndicator(strokeWidth: 2),
                    )
                  : const Icon(Icons.lock_rounded, size: 16),
              label: const Text('Save Encrypted'),
            ),
          ),
        ],
      ),
      body: Column(
        children: <Widget>[
          Container(
            width: double.infinity,
            padding: const EdgeInsets.fromLTRB(16, 10, 16, 10),
            color: YataColors.bgSurface,
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                if (widget.existingItem == null) ...<Widget>[
                  TextField(
                    controller: _filenameCtrl,
                    decoration: InputDecoration(
                      labelText: 'Encrypted Filename ($extLabel)',
                      isDense: true,
                    ),
                  ),
                  const SizedBox(height: 10),
                ],
                Wrap(
                  spacing: 8,
                  runSpacing: 6,
                  children: <Widget>[
                    OutlinedButton.icon(
                      onPressed: _addHeading,
                      icon: const Icon(Icons.title_rounded, size: 16),
                      label: const Text('+ Heading'),
                    ),
                    OutlinedButton.icon(
                      onPressed: _addParagraph,
                      icon: const Icon(Icons.notes_rounded, size: 16),
                      label: const Text('+ Paragraph'),
                    ),
                    OutlinedButton.icon(
                      onPressed: _addBullet,
                      icon: const Icon(Icons.format_list_bulleted_rounded,
                          size: 16),
                      label: const Text('+ Bullet'),
                    ),
                    OutlinedButton.icon(
                      onPressed: _addTable,
                      icon: const Icon(Icons.table_chart_outlined, size: 16),
                      label: const Text('+ Table'),
                    ),
                  ],
                ),
              ],
            ),
          ),
          Expanded(
            child: ListView.builder(
              padding: const EdgeInsets.all(16),
              itemCount: _blocks.length,
              itemBuilder: (context, idx) => _buildBlockCard(idx),
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildBlockCard(int idx) {
    final block = _blocks[idx];

    if (block.blockType == 'image') {
      return Card(
        margin: const EdgeInsets.only(bottom: 12),
        child: ListTile(
          leading: const Icon(Icons.image_rounded, color: YataColors.statusBle),
          title: const Text('Embedded Image (Preserved Lossless on Save)'),
          subtitle: Text(
            'Media key: ${block.mediaKey ?? 'embedded'}',
            style: const TextStyle(fontSize: 12, color: YataColors.textMuted),
          ),
          trailing: IconButton(
            tooltip: 'Remove Image Block',
            icon: const Icon(Icons.delete_outline,
                color: YataColors.statusColdLock),
            onPressed: () {
              setState(() {
                block.dispose();
                _blocks.removeAt(idx);
              });
            },
          ),
        ),
      );
    }

    if (block.blockType == 'table') {
      return Card(
        margin: const EdgeInsets.only(bottom: 12),
        child: Padding(
          padding: const EdgeInsets.all(12),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              Row(
                children: <Widget>[
                  const Text(
                    'TABLE BLOCK',
                    style: TextStyle(
                      fontSize: 11,
                      fontWeight: FontWeight.w700,
                      color: YataColors.accentPrimary,
                    ),
                  ),
                  const Spacer(),
                  TextButton(
                    onPressed: () {
                      setState(() {
                        final cols = block.tableControllers.isNotEmpty
                            ? block.tableControllers.first.length
                            : 2;
                        block.tableControllers.add(
                          List<TextEditingController>.generate(
                            cols,
                            (_) => TextEditingController(),
                          ),
                        );
                      });
                    },
                    child: const Text('+ Row'),
                  ),
                  TextButton(
                    onPressed: () {
                      setState(() {
                        for (final row in block.tableControllers) {
                          row.add(TextEditingController());
                        }
                      });
                    },
                    child: const Text('+ Col'),
                  ),
                  IconButton(
                    tooltip: 'Delete Table',
                    icon: const Icon(Icons.delete_outline,
                        color: YataColors.statusColdLock, size: 18),
                    onPressed: () {
                      setState(() {
                        block.dispose();
                        _blocks.removeAt(idx);
                      });
                    },
                  ),
                ],
              ),
              SingleChildScrollView(
                scrollDirection: Axis.horizontal,
                child: Column(
                  children: block.tableControllers.asMap().entries.map((rEntry) {
                    return Row(
                      children: rEntry.value.map((ctrl) {
                        return Container(
                          width: 150,
                          margin: const EdgeInsets.all(3),
                          child: TextField(
                            controller: ctrl,
                            style: const TextStyle(fontSize: 13),
                            decoration: const InputDecoration(
                              isDense: true,
                              contentPadding: EdgeInsets.symmetric(
                                horizontal: 8,
                                vertical: 8,
                              ),
                            ),
                          ),
                        );
                      }).toList(),
                    );
                  }).toList(),
                ),
              ),
            ],
          ),
        ),
      );
    }

    return Card(
      margin: const EdgeInsets.only(bottom: 12),
      child: Padding(
        padding: const EdgeInsets.all(12),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: <Widget>[
            Wrap(
              spacing: 6,
              runSpacing: 6,
              crossAxisAlignment: WrapCrossAlignment.center,
              children: <Widget>[
                DropdownButton<String>(
                  value: block.blockType == 'heading'
                      ? 'h${block.level.clamp(1, 3)}'
                      : (block.blockType == 'list_item' ? 'bullet' : 'para'),
                  underline: const SizedBox.shrink(),
                  items: const <DropdownMenuItem<String>>[
                    DropdownMenuItem(value: 'para', child: Text('Paragraph')),
                    DropdownMenuItem(value: 'h1', child: Text('Heading 1')),
                    DropdownMenuItem(value: 'h2', child: Text('Heading 2')),
                    DropdownMenuItem(value: 'h3', child: Text('Heading 3')),
                    DropdownMenuItem(value: 'bullet', child: Text('Bullet')),
                  ],
                  onChanged: (val) {
                    if (val == null) return;
                    setState(() {
                      if (val.startsWith('h')) {
                        block.blockType = 'heading';
                        block.level = int.parse(val.substring(1));
                      } else if (val == 'bullet') {
                        block.blockType = 'list_item';
                        block.level = 0;
                      } else {
                        block.blockType = 'paragraph';
                        block.level = 0;
                      }
                    });
                  },
                ),
                FilterChip(
                  label: const Text('B',
                      style: TextStyle(fontWeight: FontWeight.w800)),
                  selected: block.bold,
                  onSelected: (v) => setState(() => block.bold = v),
                ),
                FilterChip(
                  label: const Text('I',
                      style: TextStyle(fontStyle: FontStyle.italic)),
                  selected: block.italic,
                  onSelected: (v) => setState(() => block.italic = v),
                ),
                FilterChip(
                  label: const Text('U',
                      style: TextStyle(decoration: TextDecoration.underline)),
                  selected: block.underline,
                  onSelected: (v) => setState(() => block.underline = v),
                ),
                IconButton(
                  tooltip: 'Delete Block',
                  icon: const Icon(Icons.delete_outline,
                      color: YataColors.statusColdLock, size: 18),
                  onPressed: _blocks.length <= 1
                      ? null
                      : () {
                          setState(() {
                            block.dispose();
                            _blocks.removeAt(idx);
                          });
                        },
                ),
              ],
            ),
            const SizedBox(height: 8),
            TextField(
              controller: block.textController,
              maxLines: null,
              style: TextStyle(
                fontSize: block.blockType == 'heading' ? 17 : 14,
                fontWeight: (block.bold || block.blockType == 'heading')
                    ? FontWeight.w700
                    : FontWeight.w400,
                fontStyle: block.italic ? FontStyle.italic : FontStyle.normal,
                decoration: block.underline
                    ? TextDecoration.underline
                    : TextDecoration.none,
              ),
              decoration: const InputDecoration(
                hintText: 'Enter text (encrypted in RAM on save)...',
              ),
            ),
          ],
        ),
      ),
    );
  }
}

class _EditableSheet {
  _EditableSheet({
    required String name,
    required this.rows,
  }) : nameCtrl = TextEditingController(text: name);

  final TextEditingController nameCtrl;
  final List<List<TextEditingController>> rows;

  void dispose() {
    nameCtrl.dispose();
    for (final r in rows) {
      for (final c in r) {
        c.clear();
        c.dispose();
      }
    }
  }
}

/// Air-gapped, strictly in-memory `.xlsx` spreadsheet editor powered by
/// Rust ArtCraft (`craft-xlsx`).
class SpreadsheetEditorScreen extends ConsumerStatefulWidget {
  const SpreadsheetEditorScreen({
    super.key,
    this.existingItem,
    this.initialSheets,
  });

  final VaultItem? existingItem;
  final List<SpreadsheetSheet>? initialSheets;

  @override
  ConsumerState<SpreadsheetEditorScreen> createState() =>
      _SpreadsheetEditorScreenState();
}

class _SpreadsheetEditorScreenState
    extends ConsumerState<SpreadsheetEditorScreen> {
  late final TextEditingController _filenameCtrl;
  final List<_EditableSheet> _sheets = <_EditableSheet>[];
  int _activeSheet = 0;
  bool _saving = false;

  @override
  void initState() {
    super.initState();
    final defaultName = widget.existingItem?.originalFilename ??
        'workbook-${DateTime.now().millisecondsSinceEpoch}.xlsx';
    _filenameCtrl = TextEditingController(text: defaultName);

    final src = widget.initialSheets;
    if (src != null && src.isNotEmpty) {
      for (final s in src) {
        final colCount = s.rows.isEmpty
            ? 4
            : s.rows.map((r) => r.length).reduce((a, b) => a > b ? a : b).clamp(1, 32);
        final rows = s.rows.isEmpty
            ? List<List<TextEditingController>>.generate(
                5,
                (_) => List<TextEditingController>.generate(
                  colCount,
                  (_) => TextEditingController(),
                ),
              )
            : s.rows
                .map(
                  (r) => List<TextEditingController>.generate(
                    colCount,
                    (i) => TextEditingController(text: i < r.length ? r[i] : ''),
                  ),
                )
                .toList();
        _sheets.add(_EditableSheet(name: s.name, rows: rows));
      }
    } else {
      _sheets.add(_EditableSheet(
        name: 'Sheet1',
        rows: List<List<TextEditingController>>.generate(
          6,
          (r) => List<TextEditingController>.generate(
            4,
            (c) => TextEditingController(
              text: r == 0 ? 'Column ${String.fromCharCode(65 + c)}' : '',
            ),
          ),
        ),
      ));
    }
  }

  @override
  void dispose() {
    _filenameCtrl.dispose();
    for (final s in _sheets) {
      s.dispose();
    }
    super.dispose();
  }

  void _addRow() {
    final s = _sheets[_activeSheet];
    final cols = s.rows.isNotEmpty ? s.rows.first.length : 4;
    setState(() {
      s.rows.add(
        List<TextEditingController>.generate(
          cols,
          (_) => TextEditingController(),
        ),
      );
    });
  }

  void _addColumn() {
    final s = _sheets[_activeSheet];
    if (s.rows.isNotEmpty && s.rows.first.length >= 26) return;
    setState(() {
      for (final row in s.rows) {
        row.add(TextEditingController());
      }
    });
  }

  void _addSheet() {
    setState(() {
      _sheets.add(_EditableSheet(
        name: 'Sheet${_sheets.length + 1}',
        rows: List<List<TextEditingController>>.generate(
          5,
          (_) => List<TextEditingController>.generate(
            4,
            (_) => TextEditingController(),
          ),
        ),
      ));
      _activeSheet = _sheets.length - 1;
    });
  }

  Future<void> _save() async {
    if (_saving) return;
    final name = _filenameCtrl.text.trim();
    if (name.isEmpty) return;
    setState(() => _saving = true);

    final outSheets = _sheets
        .map(
          (s) => SpreadsheetSheet(
            name: s.nameCtrl.text.trim().isEmpty
                ? 'Sheet'
                : s.nameCtrl.text.trim(),
            rows: s.rows
                .map((r) => r.map((c) => c.text).toList())
                .toList(),
          ),
        )
        .toList();

    final saved =
        await ref.read(vaultControllerProvider.notifier).saveSpreadsheet(
              existingId: widget.existingItem?.id,
              filename: name,
              sheets: outSheets,
              tags: widget.existingItem?.tags ??
                  const <String>['xlsx', 'airgap-editor'],
            );
    if (!mounted) return;
    setState(() => _saving = false);
    if (saved != null) {
      Navigator.of(context).pop(true);
    }
  }

  static String _colLabel(int idx) {
    var n = idx;
    final buf = StringBuffer();
    while (true) {
      buf.writeCharCode(65 + (n % 26));
      n = (n ~/ 26) - 1;
      if (n < 0) break;
    }
    return buf.toString().split('').reversed.join();
  }

  @override
  Widget build(BuildContext context) {
    final sheet = _sheets[_activeSheet];
    final colCount = sheet.rows.isNotEmpty ? sheet.rows.first.length : 0;

    return Scaffold(
      appBar: AppBar(
        title: Text(
          widget.existingItem == null
              ? 'New Encrypted .XLSX'
              : 'Edit .XLSX (RAM-Only)',
        ),
        actions: <Widget>[
          Padding(
            padding: const EdgeInsets.only(right: 12),
            child: FilledButton.icon(
              onPressed: _saving ? null : _save,
              icon: _saving
                  ? const SizedBox(
                      width: 14,
                      height: 14,
                      child: CircularProgressIndicator(strokeWidth: 2),
                    )
                  : const Icon(Icons.lock_rounded, size: 16),
              label: const Text('Save Encrypted'),
            ),
          ),
        ],
      ),
      body: Column(
        children: <Widget>[
          Container(
            width: double.infinity,
            padding: const EdgeInsets.fromLTRB(16, 10, 16, 10),
            color: YataColors.bgSurface,
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                if (widget.existingItem == null) ...<Widget>[
                  TextField(
                    controller: _filenameCtrl,
                    decoration: const InputDecoration(
                      labelText: 'Encrypted Workbook Filename (.xlsx)',
                      isDense: true,
                    ),
                  ),
                  const SizedBox(height: 10),
                ],
                Wrap(
                  spacing: 8,
                  runSpacing: 6,
                  crossAxisAlignment: WrapCrossAlignment.center,
                  children: <Widget>[
                    for (var i = 0; i < _sheets.length; i++)
                      ChoiceChip(
                        label: Text(_sheets[i].nameCtrl.text),
                        selected: i == _activeSheet,
                        onSelected: (_) => setState(() => _activeSheet = i),
                      ),
                    OutlinedButton.icon(
                      onPressed: _addSheet,
                      icon: const Icon(Icons.add_rounded, size: 16),
                      label: const Text('Sheet'),
                    ),
                    OutlinedButton.icon(
                      onPressed: _addRow,
                      icon: const Icon(Icons.table_rows_outlined, size: 16),
                      label: const Text('+ Row'),
                    ),
                    OutlinedButton.icon(
                      onPressed: _addColumn,
                      icon: const Icon(Icons.view_column_outlined, size: 16),
                      label: const Text('+ Col'),
                    ),
                  ],
                ),
              ],
            ),
          ),
          Expanded(
            child: SingleChildScrollView(
              padding: const EdgeInsets.all(14),
              child: SingleChildScrollView(
                scrollDirection: Axis.horizontal,
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    Row(
                      children: <Widget>[
                        const SizedBox(width: 42),
                        for (var c = 0; c < colCount; c++)
                          Container(
                            width: 140,
                            padding: const EdgeInsets.symmetric(vertical: 6),
                            alignment: Alignment.center,
                            decoration: BoxDecoration(
                              color: YataColors.bgElevated,
                              border: Border.all(
                                color: YataColors.borderSubtle,
                                width: 0.6,
                              ),
                            ),
                            child: Text(
                              _colLabel(c),
                              style: const TextStyle(
                                fontWeight: FontWeight.w700,
                                fontSize: 12,
                                color: YataColors.accentPrimary,
                              ),
                            ),
                          ),
                      ],
                    ),
                    for (var r = 0; r < sheet.rows.length; r++)
                      Row(
                        children: <Widget>[
                          Container(
                            width: 42,
                            height: 40,
                            alignment: Alignment.center,
                            decoration: BoxDecoration(
                              color: YataColors.bgElevated,
                              border: Border.all(
                                color: YataColors.borderSubtle,
                                width: 0.6,
                              ),
                            ),
                            child: Text(
                              '${r + 1}',
                              style: const TextStyle(
                                fontSize: 11.5,
                                color: YataColors.textMuted,
                              ),
                            ),
                          ),
                          for (var c = 0; c < sheet.rows[r].length; c++)
                            Container(
                              width: 140,
                              height: 40,
                              decoration: BoxDecoration(
                                border: Border.all(
                                  color: YataColors.borderSubtle,
                                  width: 0.6,
                                ),
                              ),
                              child: TextField(
                                controller: sheet.rows[r][c],
                                style: const TextStyle(
                                  fontFamily: 'monospace',
                                  fontSize: 12.5,
                                ),
                                decoration: const InputDecoration(
                                  filled: false,
                                  border: InputBorder.none,
                                  enabledBorder: InputBorder.none,
                                  focusedBorder: InputBorder.none,
                                  contentPadding: EdgeInsets.symmetric(
                                    horizontal: 8,
                                    vertical: 10,
                                  ),
                                ),
                              ),
                            ),
                        ],
                      ),
                  ],
                ),
              ),
            ),
          ),
        ],
      ),
    );
  }
}

class _EditableSlide {
  _EditableSlide({
    required this.slideIndex,
    required this.title,
    required this.shapeControllers,
    required String notes,
  }) : notesController = TextEditingController(text: notes);

  final int slideIndex;
  final String title;
  final List<TextEditingController> shapeControllers;
  final TextEditingController notesController;

  void dispose() {
    for (final c in shapeControllers) {
      c.clear();
      c.dispose();
    }
    notesController.clear();
    notesController.dispose();
  }
}

/// Air-gapped `.pptx` slide text and speaker-notes editor powered by Rust `craft-pptx`.
class PresentationEditorScreen extends ConsumerStatefulWidget {
  const PresentationEditorScreen({
    super.key,
    required this.item,
    required this.initialBlocks,
  });

  final VaultItem item;
  final List<DocBlock> initialBlocks;

  @override
  ConsumerState<PresentationEditorScreen> createState() =>
      _PresentationEditorScreenState();
}

class _PresentationEditorScreenState
    extends ConsumerState<PresentationEditorScreen> {
  final List<_EditableSlide> _slides = <_EditableSlide>[];
  bool _saving = false;

  @override
  void initState() {
    super.initState();
    _EditableSlide? current;
    for (final b in widget.initialBlocks) {
      if (b.blockType == 'slide_header') {
        final idx = (b.level - 1).clamp(0, 999);
        current = _EditableSlide(
          slideIndex: idx,
          title: b.runs.map((r) => r.text).join(),
          shapeControllers: <TextEditingController>[],
          notes: '',
        );
        _slides.add(current);
      } else if (current != null && b.blockType == 'speaker_notes') {
        current.notesController.text = b.runs.map((r) => r.text).join();
      } else if (current != null &&
          (b.blockType == 'heading' || b.blockType == 'paragraph')) {
        current.shapeControllers.add(
          TextEditingController(text: b.runs.map((r) => r.text).join()),
        );
      }
    }
  }

  @override
  void dispose() {
    for (final s in _slides) {
      s.dispose();
    }
    super.dispose();
  }

  Future<void> _save() async {
    if (_saving) return;
    setState(() => _saving = true);
    final edits = _slides
        .map(
          (s) => SlideEdit(
            slideIndex: s.slideIndex,
            shapeTexts: s.shapeControllers.map((c) => c.text).toList(),
            notes: s.notesController.text,
          ),
        )
        .toList();
    final saved =
        await ref.read(vaultControllerProvider.notifier).savePresentation(
              itemId: widget.item.id,
              edits: edits,
            );
    if (!mounted) return;
    setState(() => _saving = false);
    if (saved != null) {
      Navigator.of(context).pop(true);
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: const Text('Edit .PPTX Slides (RAM-Only)'),
        actions: <Widget>[
          Padding(
            padding: const EdgeInsets.only(right: 12),
            child: FilledButton.icon(
              onPressed: _saving ? null : _save,
              icon: _saving
                  ? const SizedBox(
                      width: 14,
                      height: 14,
                      child: CircularProgressIndicator(strokeWidth: 2),
                    )
                  : const Icon(Icons.lock_rounded, size: 16),
              label: const Text('Save Encrypted'),
            ),
          ),
        ],
      ),
      body: ListView.builder(
        padding: const EdgeInsets.all(16),
        itemCount: _slides.length,
        itemBuilder: (context, idx) {
          final slide = _slides[idx];
          return Card(
            margin: const EdgeInsets.only(bottom: 14),
            child: Padding(
              padding: const EdgeInsets.all(14),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  Text(
                    slide.title,
                    style: const TextStyle(
                      color: YataColors.accentPrimary,
                      fontWeight: FontWeight.w700,
                      fontSize: 15,
                    ),
                  ),
                  const SizedBox(height: 10),
                  for (var i = 0; i < slide.shapeControllers.length; i++) ...<Widget>[
                    TextField(
                      controller: slide.shapeControllers[i],
                      maxLines: null,
                      decoration: InputDecoration(
                        labelText: 'Text Box ${i + 1}',
                        isDense: true,
                      ),
                    ),
                    const SizedBox(height: 10),
                  ],
                  TextField(
                    controller: slide.notesController,
                    maxLines: 3,
                    decoration: const InputDecoration(
                      labelText: 'Speaker Notes',
                      isDense: true,
                    ),
                  ),
                ],
              ),
            ),
          );
        },
      ),
    );
  }
}
