import 'dart:io';
import 'dart:typed_data';

import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:path/path.dart' as p;
import 'package:yatavault/core/theme/app_theme.dart';
import 'package:yatavault/data/services/ble_proximity_service.dart';
import 'package:yatavault/data/services/dead_mans_switch_controller.dart';
import 'package:yatavault/domain/models/vault_models.dart';
import 'package:yatavault/ui/screens/note_editor_screen.dart';
import 'package:yatavault/ui/screens/office_editor_screen.dart';
import 'package:yatavault/ui/screens/secure_camera_screen.dart';
import 'package:yatavault/ui/screens/secure_viewer_screen.dart';
import 'package:yatavault/ui/widgets/bip39_word_keyboard.dart';
import 'package:yatavault/ui/widgets/secure_pin_keypad.dart';

/// Authenticated workspace when the vault is `ACTIVE_UNLOCKED`.
class VaultHomeScreen extends ConsumerStatefulWidget {
  const VaultHomeScreen({super.key});

  @override
  ConsumerState<VaultHomeScreen> createState() => _VaultHomeScreenState();
}

class _VaultHomeScreenState extends ConsumerState<VaultHomeScreen> {
  int _tabIndex = 0;
  String _searchQuery = '';
  VaultItemCategory? _selectedCategory;

  bool _scanningHardware = false;
  int _selectedBleSlot = 0;
  List<DiscoveredBleFob> _foundHardwareFobs = <DiscoveredBleFob>[];
  String? _lastSelfTestSummary;

  Future<void> _importLocalFile() async {
    final picked = await FilePicker.platform.pickFiles(
      dialogTitle: 'Select File to Encrypt into YataVault',
      withData: true,
    );
    final file = picked?.files.single;
    if (file == null || !mounted) return;

    Uint8List? bytes = file.bytes;
    if (bytes == null && file.path != null) {
      bytes = await File(file.path!).readAsBytes();
    }
    if (bytes == null || !mounted) return;

    final name = file.name;
    final (mime, category) = _classifyFile(name);

    try {
      final saved =
          await ref.read(vaultControllerProvider.notifier).saveEncryptedItem(
                filename: name,
                mimeType: mime,
                category: category,
                plaintextBytes: bytes,
                tags: const <String>['imported'],
              );
      if (saved != null && mounted) {
        await _showDeleteOriginalReminderDialog(name);
      }
    } finally {
      bytes.fillRange(0, bytes.length, 0);
    }
  }

  Future<void> _showDeleteOriginalReminderDialog(String originalName) async {
    await showDialog<void>(
      context: context,
      builder: (ctx) => AlertDialog(
        icon: const Icon(
          Icons.delete_forever_rounded,
          color: YataColors.statusGrace,
          size: 32,
        ),
        title: const Text('Operational Security Reminder'),
        content: Text(
          '"$originalName" is now encrypted inside YataVault (AES-256-GCM with a random UUID filename).\n\n'
          'To preserve your air-gap, permanently delete the original unencrypted source file from your device AND empty your OS Trash / Recycle Bin immediately.',
        ),
        actions: <Widget>[
          FilledButton(
            onPressed: () => Navigator.pop(ctx),
            child: const Text('Understood'),
          ),
        ],
      ),
    );
  }

  Future<void> _exportAegisArchive() async {
    final targetPath = await FilePicker.platform.saveFile(
      dialogTitle: 'Export Encrypted .aegis Backup (USB-C / Local Drive)',
      fileName:
          'yatavault-backup-${DateTime.now().millisecondsSinceEpoch}.aegis',
    );
    if (targetPath == null || !mounted) return;
    final normalizedPath =
        targetPath.endsWith('.aegis') ? targetPath : '$targetPath.aegis';
    await ref
        .read(vaultControllerProvider.notifier)
        .exportAegisBackup(normalizedPath);
  }

  Future<void> _importAegisArchive() async {
    final picked = await FilePicker.platform.pickFiles(
      dialogTitle: 'Select Encrypted .aegis Archive to Restore',
      type: FileType.any,
    );
    final path = picked?.files.single.path;
    if (path == null || !mounted) return;

    final controller = ref.read(vaultControllerProvider.notifier);
    List<String> enteredWords = <String>[];
    final ok = await showDialog<bool>(
      context: context,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, setDialogState) => AlertDialog(
          title: const Text('Import Offline .aegis Archive'),
          content: SizedBox(
            width: 520,
            child: SingleChildScrollView(
              child: Column(
                mainAxisSize: MainAxisSize.min,
                children: <Widget>[
                  const Text(
                    'Enter the BIP-39 seed phrase associated with this .aegis archive via the isolated keyboard to verify its AEAD signature and restore.',
                    style: TextStyle(fontSize: 13),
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
              child: const Text('Restore'),
            ),
          ],
        ),
      ),
    );
    if (ok == true && mounted) {
      await controller.importAegisBackup(
        archivePath: path,
        mnemonic: enteredWords.join(' '),
      );
    }
    enteredWords = <String>[];
  }

  Future<void> _changePinDialog() async {
    String enteredPin = '';
    final newPin = await showDialog<String>(
      context: context,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, setDialogState) => AlertDialog(
          title: const Text('Change 6-Digit Session PIN'),
          content: SingleChildScrollView(
            child: SecurePinKeypad(
              compact: true,
              value: enteredPin,
              label: 'Enter New 6-Digit Session PIN',
              onChanged: (next) => setDialogState(() => enteredPin = next),
            ),
          ),
          actions: <Widget>[
            TextButton(
              onPressed: () => Navigator.pop(ctx),
              child: const Text('Cancel'),
            ),
            FilledButton(
              onPressed: enteredPin.length == 6
                  ? () => Navigator.pop(ctx, enteredPin)
                  : null,
              child: const Text('Update PIN'),
            ),
          ],
        ),
      ),
    );
    enteredPin = '';
    if (newPin != null && mounted) {
      await ref
          .read(vaultControllerProvider.notifier)
          .changeSessionPin(newPin);
    }
  }

  @override
  Widget build(BuildContext context) {
    final state = ref.watch(vaultControllerProvider);
    final controller = ref.read(vaultControllerProvider.notifier);

    return Scaffold(
      body: IndexedStack(
        index: _tabIndex,
        children: <Widget>[
          _buildVaultTab(state, controller),
          _buildBleSimulatorTab(state, controller),
          _buildSecurityBackupTab(state, controller),
        ],
      ),
      bottomNavigationBar: NavigationBar(
        selectedIndex: _tabIndex,
        onDestinationSelected: (idx) => setState(() => _tabIndex = idx),
        destinations: const <NavigationDestination>[
          NavigationDestination(
            icon: Icon(Icons.folder_special_outlined),
            selectedIcon: Icon(Icons.folder_special_rounded),
            label: 'Vault',
          ),
          NavigationDestination(
            icon: Icon(Icons.bluetooth_outlined),
            selectedIcon: Icon(Icons.bluetooth_connected_rounded),
            label: 'BLE & Sim',
          ),
          NavigationDestination(
            icon: Icon(Icons.security_outlined),
            selectedIcon: Icon(Icons.security_rounded),
            label: 'Security',
          ),
        ],
      ),
    );
  }

  Widget _buildVaultTab(VaultAppState state, VaultController controller) {
    final filtered = state.items.where((item) {
      if (_selectedCategory != null && item.category != _selectedCategory) {
        return false;
      }
      if (_searchQuery.isNotEmpty) {
        final q = _searchQuery.toLowerCase();
        final matchName = item.originalFilename.toLowerCase().contains(q);
        final matchTag = item.tags.any((t) => t.toLowerCase().contains(q));
        if (!matchName && !matchTag) return false;
      }
      return true;
    }).toList();

    return Column(
      children: <Widget>[
        Padding(
          padding: const EdgeInsets.fromLTRB(16, 14, 16, 8),
          child: Column(
            children: <Widget>[
              if (state.lastStatusMessage != null || state.errorMessage != null)
                Container(
                  width: double.infinity,
                  margin: const EdgeInsets.only(bottom: 10),
                  padding:
                      const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
                  decoration: BoxDecoration(
                    color: state.errorMessage != null
                        ? const Color(0x26EF4444)
                        : YataColors.bgSurface,
                    borderRadius: BorderRadius.circular(10),
                    border: Border.all(
                      color: state.errorMessage != null
                          ? YataColors.statusColdLock
                          : YataColors.borderSubtle,
                    ),
                  ),
                  child: Text(
                    state.errorMessage ?? state.lastStatusMessage!,
                    style: TextStyle(
                      fontSize: 12,
                      color: state.errorMessage != null
                          ? YataColors.statusColdLock
                          : YataColors.textSecondary,
                    ),
                  ),
                ),
              Wrap(
                spacing: 8,
                runSpacing: 8,
                children: <Widget>[
                  FilledButton.icon(
                    key: const Key('new_note_btn'),
                    onPressed: () {
                      Navigator.of(context).push(
                        MaterialPageRoute<bool>(
                          builder: (_) => const NoteEditorScreen(),
                        ),
                      );
                    },
                    icon: const Icon(Icons.note_add_rounded, size: 18),
                    label: const Text('New Note'),
                  ),
                  FilledButton.tonalIcon(
                    key: const Key('secure_camera_btn'),
                    onPressed: () {
                      Navigator.of(context).push(
                        MaterialPageRoute<bool>(
                          builder: (_) => const SecureCameraScreen(),
                        ),
                      );
                    },
                    icon: const Icon(Icons.camera_alt_rounded, size: 18),
                    label: const Text('Secure Camera'),
                  ),
                  OutlinedButton.icon(
                    key: const Key('new_docx_btn'),
                    onPressed: () {
                      Navigator.of(context).push(
                        MaterialPageRoute<bool>(
                          builder: (_) => const WordDocumentEditorScreen(),
                        ),
                      );
                    },
                    icon: const Icon(Icons.article_outlined, size: 18),
                    label: const Text('New Doc'),
                  ),
                  OutlinedButton.icon(
                    key: const Key('new_xlsx_btn'),
                    onPressed: () {
                      Navigator.of(context).push(
                        MaterialPageRoute<bool>(
                          builder: (_) => const SpreadsheetEditorScreen(),
                        ),
                      );
                    },
                    icon: const Icon(Icons.grid_on_rounded, size: 18),
                    label: const Text('New Sheet'),
                  ),
                  OutlinedButton.icon(
                    key: const Key('import_file_btn'),
                    onPressed: _importLocalFile,
                    icon: const Icon(Icons.upload_file_rounded, size: 18),
                    label: const Text('Import File'),
                  ),
                ],
              ),
              const SizedBox(height: 12),
              TextField(
                onChanged: (v) => setState(() => _searchQuery = v.trim()),
                decoration: const InputDecoration(
                  prefixIcon: Icon(Icons.search_rounded),
                  hintText: 'Search encrypted filenames or tags (in RAM)...',
                  isDense: true,
                ),
              ),
              const SizedBox(height: 10),
              SingleChildScrollView(
                scrollDirection: Axis.horizontal,
                child: Row(
                  children: <Widget>[
                    _CategoryChip(
                      label: 'All (${state.items.length})',
                      selected: _selectedCategory == null,
                      onSelected: () =>
                          setState(() => _selectedCategory = null),
                    ),
                    ...VaultItemCategory.values.map((cat) {
                      final count =
                          state.items.where((i) => i.category == cat).length;
                      return _CategoryChip(
                        label: '${cat.label}s ($count)',
                        selected: _selectedCategory == cat,
                        onSelected: () =>
                            setState(() => _selectedCategory = cat),
                      );
                    }),
                  ],
                ),
              ),
            ],
          ),
        ),
        Expanded(
          child: filtered.isEmpty
              ? Center(
                  child: Padding(
                    padding: const EdgeInsets.all(32),
                    child: Column(
                      mainAxisSize: MainAxisSize.min,
                      children: <Widget>[
                        const Icon(
                          Icons.lock_outline_rounded,
                          size: 52,
                          color: YataColors.textMuted,
                        ),
                        const SizedBox(height: 12),
                        Text(
                          state.items.isEmpty
                              ? 'Your air-gapped vault is empty.'
                              : 'No encrypted items match your filter.',
                          style: const TextStyle(
                            fontSize: 15,
                            fontWeight: FontWeight.w600,
                          ),
                        ),
                        const SizedBox(height: 6),
                        const Text(
                          'Create a secure note, capture a photo directly into RAM, or import a local document.',
                          textAlign: TextAlign.center,
                          style: TextStyle(
                            color: YataColors.textSecondary,
                            fontSize: 12.5,
                          ),
                        ),
                      ],
                    ),
                  ),
                )
              : ListView.separated(
                  padding: const EdgeInsets.fromLTRB(16, 4, 16, 20),
                  itemCount: filtered.length,
                  separatorBuilder: (_, __) => const SizedBox(height: 8),
                  itemBuilder: (context, index) {
                    final item = filtered[index];
                    return Card(
                      child: ListTile(
                        leading: CircleAvatar(
                          backgroundColor: YataColors.bgElevated,
                          child: Icon(
                            _iconForCategory(item.category),
                            color: YataColors.accentPrimary,
                            size: 20,
                          ),
                        ),
                        title: Text(
                          item.originalFilename,
                          style: const TextStyle(fontWeight: FontWeight.w600),
                        ),
                        subtitle: Text(
                          '${item.category.label} · ${item.formattedSize} · UUID ${item.id.substring(0, 8)}… · AES-256-GCM',
                          style: const TextStyle(
                            fontFamily: 'monospace',
                            fontSize: 11.5,
                            color: YataColors.textSecondary,
                          ),
                        ),
                        trailing: IconButton(
                          tooltip: 'Secure Delete',
                          icon: const Icon(
                            Icons.delete_outline_rounded,
                            color: YataColors.textMuted,
                          ),
                          onPressed: () => controller.deleteItem(item.id),
                        ),
                        onTap: () {
                          Navigator.of(context).push(
                            MaterialPageRoute<void>(
                              builder: (_) => SecureViewerScreen(item: item),
                            ),
                          );
                        },
                      ),
                    );
                  },
                ),
        ),
      ],
    );
  }

  Widget _buildBleSimulatorTab(
    VaultAppState state,
    VaultController controller,
  ) {
    final spec = controller.getGattSpec();
    return ListView(
      padding: const EdgeInsets.all(16),
      children: <Widget>[
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Row(
                  children: <Widget>[
                    const Icon(
                      Icons.developer_board_rounded,
                      color: YataColors.statusBle,
                    ),
                    const SizedBox(width: 10),
                    const Expanded(
                      child: Text(
                        'BLE Token Simulator Console (HMAC-SHA256)',
                        style: TextStyle(
                          fontSize: 16,
                          fontWeight: FontWeight.w700,
                        ),
                      ),
                    ),
                    if (!state.ble.simulatorMode)
                      FilledButton(
                        key: const Key('enable_sim_mode_btn'),
                        onPressed: () => controller.pairBleToken(
                          deviceId: 'yatavault-sim-01',
                          deviceName: 'YataFob Simulator',
                          simulatorMode: true,
                          deviceSlot: _selectedBleSlot,
                        ),
                        child: const Text('Enable Simulator'),
                      ),
                  ],
                ),
                const SizedBox(height: 8),
                Text(
                  'Link: ${state.ble.linkState.name} | Slot: ${state.ble.deviceSlot} | Last Verified Seq: #${state.ble.lastSeq}'
                  '${state.ble.batteryPct != null ? ' | Battery: ${state.ble.batteryPct}%' : ''}'
                  '${state.ble.rssiDbm != null ? ' | RSSI: ${state.ble.rssiDbm} dBm' : ''}',
                  style: const TextStyle(
                    fontFamily: 'monospace',
                    fontSize: 12,
                    color: YataColors.textSecondary,
                  ),
                ),
                const SizedBox(height: 10),
                Row(
                  children: <Widget>[
                    const Text(
                      'Fob Device Slot:',
                      style: TextStyle(fontSize: 12.5, fontWeight: FontWeight.w600),
                    ),
                    const SizedBox(width: 10),
                    SegmentedButton<int>(
                      segments: const <ButtonSegment<int>>[
                        ButtonSegment<int>(value: 0, label: Text('0')),
                        ButtonSegment<int>(value: 1, label: Text('1')),
                        ButtonSegment<int>(value: 2, label: Text('2')),
                        ButtonSegment<int>(value: 3, label: Text('3')),
                      ],
                      selected: <int>{_selectedBleSlot},
                      onSelectionChanged: (sel) =>
                          setState(() => _selectedBleSlot = sel.first),
                    ),
                  ],
                ),
                const SizedBox(height: 14),
                if (state.ble.simulatorMode) ...<Widget>[
                  SwitchListTile(
                    key: const Key('sim_faraday_switch'),
                    contentPadding: EdgeInsets.zero,
                    title: const Text('Simulate Faraday Pouch / Proximity Drop'),
                    subtitle: Text(
                      'Silences HMAC heartbeats; enters GRACE_WARNING after ${state.policy.bleHeartbeatTimeoutSeconds}s timeout.',
                      style: const TextStyle(fontSize: 12),
                    ),
                    value: state.ble.faradaySimulated,
                    onChanged: controller.toggleSimulatedFaraday,
                  ),
                  const SizedBox(height: 8),
                  Wrap(
                    spacing: 10,
                    runSpacing: 10,
                    children: <Widget>[
                      FilledButton.icon(
                        key: const Key('sim_ble_panic_btn'),
                        style: FilledButton.styleFrom(
                          backgroundColor: YataColors.statusColdLock,
                          foregroundColor: Colors.white,
                        ),
                        onPressed: controller.triggerSimulatedBlePanic,
                        icon: const Icon(Icons.bolt_rounded, size: 18),
                        label: const Text('Press Fob PANIC (Signed LOCK_NOW)'),
                      ),
                      OutlinedButton.icon(
                        key: const Key('sim_spoof_test_btn'),
                        onPressed: () {
                          final result =
                              controller.runBleSpoofAndReplaySelfTest();
                          setState(() => _lastSelfTestSummary = result);
                        },
                        icon: const Icon(Icons.verified_outlined, size: 18),
                        label: const Text('Test Spoof & Replay Rejection'),
                      ),
                    ],
                  ),
                  if (_lastSelfTestSummary != null) ...<Widget>[
                    const SizedBox(height: 12),
                    Container(
                      padding: const EdgeInsets.all(10),
                      decoration: BoxDecoration(
                        color: YataColors.bgElevated,
                        borderRadius: BorderRadius.circular(8),
                        border: Border.all(
                          color: YataColors.statusUnlocked
                              .withValues(alpha: 0.5),
                        ),
                      ),
                      child: Text(
                        _lastSelfTestSummary!,
                        style: const TextStyle(
                          fontFamily: 'monospace',
                          fontSize: 11.5,
                          color: YataColors.statusUnlocked,
                        ),
                      ),
                    ),
                  ],
                ],
              ],
            ),
          ),
        ),
        const SizedBox(height: 14),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Row(
                  children: <Widget>[
                    const Icon(
                      Icons.bluetooth_searching_rounded,
                      color: YataColors.accentPrimary,
                    ),
                    const SizedBox(width: 10),
                    const Expanded(
                      child: Text(
                        'Hardware BLE Fob Scanner (flutter_blue_plus)',
                        style: TextStyle(
                          fontSize: 15,
                          fontWeight: FontWeight.w700,
                        ),
                      ),
                    ),
                    OutlinedButton(
                      onPressed: _scanningHardware
                          ? null
                          : () async {
                              setState(() => _scanningHardware = true);
                              final found = await controller.bleService
                                  .scanForHardwareFobs();
                              if (!mounted) return;
                              setState(() {
                                _scanningHardware = false;
                                _foundHardwareFobs = found;
                              });
                            },
                      child: Text(_scanningHardware ? 'Scanning...' : 'Scan'),
                    ),
                  ],
                ),
                const SizedBox(height: 8),
                Text(
                  'Service UUID:   ${spec.serviceUuid}\n'
                  'Challenge Char: ${spec.challengeCharUuid}\n'
                  'Heartbeat Char: ${spec.heartbeatCharUuid}\n'
                  'Panic Char:     ${spec.panicCharUuid}\n'
                  'Control Char:   ${spec.controlCharUuid}',
                  style: const TextStyle(
                    fontFamily: 'monospace',
                    fontSize: 11,
                    color: YataColors.textSecondary,
                  ),
                ),
                if (_foundHardwareFobs.isNotEmpty) ...<Widget>[
                  const Divider(height: 20),
                  ..._foundHardwareFobs.map((fob) {
                    return ListTile(
                      dense: true,
                      title: Text(fob.name),
                      subtitle: Text('${fob.deviceId} (${fob.rssi} dBm)'),
                      trailing: FilledButton.tonal(
                        onPressed: () => controller.pairBleToken(
                          deviceId: fob.deviceId,
                          deviceName: fob.name,
                          simulatorMode: false,
                          deviceSlot: _selectedBleSlot,
                        ),
                        child: Text('Pair Slot $_selectedBleSlot'),
                      ),
                    );
                  }),
                ],
                if (state.ble.linkState != BleLinkState.unpaired) ...<Widget>[
                  const SizedBox(height: 10),
                  TextButton.icon(
                    onPressed: controller.unpairBleToken,
                    icon: const Icon(Icons.link_off_rounded, size: 18),
                    label: const Text('Unpair Current BLE Token'),
                  ),
                ],
              ],
            ),
          ),
        ),
        const SizedBox(height: 14),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                const Text(
                  'Volatile BLE Cryptographic Audit Log',
                  style: TextStyle(fontSize: 14, fontWeight: FontWeight.w700),
                ),
                const SizedBox(height: 8),
                if (state.ble.auditLog.isEmpty)
                  const Text(
                    'No protocol events recorded yet.',
                    style: TextStyle(
                      color: YataColors.textMuted,
                      fontSize: 12,
                    ),
                  )
                else
                  ...state.ble.auditLog.take(15).map(
                        (line) => Padding(
                          padding: const EdgeInsets.only(bottom: 4),
                          child: Text(
                            line,
                            style: const TextStyle(
                              fontFamily: 'monospace',
                              fontSize: 11,
                              color: YataColors.textSecondary,
                            ),
                          ),
                        ),
                      ),
              ],
            ),
          ),
        ),
      ],
    );
  }

  Widget _buildSecurityBackupTab(
    VaultAppState state,
    VaultController controller,
  ) {
    final policy = state.policy;
    return ListView(
      padding: const EdgeInsets.all(16),
      children: <Widget>[
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                const Text(
                  'Dead-Man\'s Switch & Authorized Sleep Mode',
                  style: TextStyle(fontSize: 16, fontWeight: FontWeight.w700),
                ),
                const SizedBox(height: 12),
                Text(
                  'Grace Warning Countdown: ${policy.gracePeriodSeconds}s (15–30s)',
                  style: const TextStyle(fontWeight: FontWeight.w600),
                ),
                Slider(
                  value: policy.gracePeriodSeconds.toDouble().clamp(15, 30),
                  min: 15,
                  max: 30,
                  divisions: 15,
                  label: '${policy.gracePeriodSeconds}s',
                  onChanged: (v) => controller.updatePolicy(
                    policy.copyWith(gracePeriodSeconds: v.round()),
                  ),
                ),
                Text(
                  'Hourly PIN Check-In Interval: ${policy.checkinIntervalMinutes} min',
                  style: const TextStyle(fontWeight: FontWeight.w600),
                ),
                Slider(
                  value:
                      policy.checkinIntervalMinutes.toDouble().clamp(15, 120),
                  min: 15,
                  max: 120,
                  divisions: 7,
                  label: '${policy.checkinIntervalMinutes}m',
                  onChanged: (v) => controller.updatePolicy(
                    policy.copyWith(checkinIntervalMinutes: v.round()),
                  ),
                ),
                const Divider(),
                SwitchListTile(
                  key: const Key('sleep_mode_switch'),
                  contentPadding: EdgeInsets.zero,
                  title: const Text('Authorized Sleep Mode'),
                  subtitle: Text(
                    'Pauses hourly PIN prompts during ${policy.sleepWindowLabel} while keeping BLE proximity & panic button ARMED.',
                    style: const TextStyle(fontSize: 12),
                  ),
                  value: policy.sleepModeEnabled,
                  onChanged: (enabled) => controller.updatePolicy(
                    policy.copyWith(sleepModeEnabled: enabled),
                  ),
                ),
                if (policy.sleepModeEnabled)
                  Wrap(
                    spacing: 10,
                    children: <Widget>[
                      OutlinedButton.icon(
                        onPressed: () async {
                          final picked = await showTimePicker(
                            context: context,
                            initialTime: TimeOfDay(
                              hour: policy.sleepStartHour,
                              minute: policy.sleepStartMinute,
                            ),
                          );
                          if (picked != null) {
                            await controller.updatePolicy(
                              policy.copyWith(
                                sleepStartHour: picked.hour,
                                sleepStartMinute: picked.minute,
                              ),
                            );
                          }
                        },
                        icon: const Icon(Icons.bedtime_rounded, size: 16),
                        label: Text(
                          'Start ${policy.sleepStartHour.toString().padLeft(2, '0')}:${policy.sleepStartMinute.toString().padLeft(2, '0')}',
                        ),
                      ),
                      OutlinedButton.icon(
                        onPressed: () async {
                          final picked = await showTimePicker(
                            context: context,
                            initialTime: TimeOfDay(
                              hour: policy.sleepEndHour,
                              minute: policy.sleepEndMinute,
                            ),
                          );
                          if (picked != null) {
                            await controller.updatePolicy(
                              policy.copyWith(
                                sleepEndHour: picked.hour,
                                sleepEndMinute: picked.minute,
                              ),
                            );
                          }
                        },
                        icon: const Icon(Icons.wb_sunny_outlined, size: 16),
                        label: Text(
                          'End ${policy.sleepEndHour.toString().padLeft(2, '0')}:${policy.sleepEndMinute.toString().padLeft(2, '0')}',
                        ),
                      ),
                    ],
                  ),
                const SizedBox(height: 12),
                Wrap(
                  spacing: 10,
                  runSpacing: 10,
                  children: <Widget>[
                    OutlinedButton.icon(
                      key: const Key('test_grace_warning_btn'),
                      onPressed: () => controller
                          .enterGraceWarning(GraceTriggerReason.manualCheckIn),
                      icon: const Icon(Icons.warning_amber_rounded, size: 18),
                      label: const Text('Trigger Grace Warning Drill'),
                    ),
                    OutlinedButton.icon(
                      onPressed: _changePinDialog,
                      icon: const Icon(Icons.pin_outlined, size: 18),
                      label: const Text('Change 6-Digit PIN'),
                    ),
                  ],
                ),
              ],
            ),
          ),
        ),
        const SizedBox(height: 14),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                const Text(
                  'Offline Encrypted Backup (.aegis Archive)',
                  style: TextStyle(fontSize: 16, fontWeight: FontWeight.w700),
                ),
                const SizedBox(height: 6),
                const Text(
                  'Export a single authenticated AES-256-GCM .aegis bundle directly to a local USB-C drive for air-gapped cold storage.',
                  style: TextStyle(
                    color: YataColors.textSecondary,
                    fontSize: 12.5,
                  ),
                ),
                const SizedBox(height: 14),
                Wrap(
                  spacing: 10,
                  runSpacing: 10,
                  children: <Widget>[
                    FilledButton.icon(
                      key: const Key('export_aegis_btn'),
                      onPressed: _exportAegisArchive,
                      icon: const Icon(Icons.usb_rounded, size: 18),
                      label: const Text('Export .aegis Backup'),
                    ),
                    OutlinedButton.icon(
                      key: const Key('import_aegis_btn'),
                      onPressed: _importAegisArchive,
                      icon: const Icon(Icons.restore_rounded, size: 18),
                      label: const Text('Import .aegis Backup'),
                    ),
                  ],
                ),
              ],
            ),
          ),
        ),
        const SizedBox(height: 14),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                const Text(
                  'Air-Gap & Cryptographic Posture',
                  style: TextStyle(fontSize: 15, fontWeight: FontWeight.w700),
                ),
                const SizedBox(height: 8),
                Text(
                  '• Network Permissions: STRIPPED (Android tools:node="remove", Apple sandbox network=false, Windows zero sockets)\n'
                  '• Telemetry / Cloud SDKs: 0\n'
                  '• Key Derivation: BIP-39 -> Argon2id (64 MiB, t=3, p=4)\n'
                  '• File & Index Cipher: AES-256-GCM (unique 96-bit CSPRNG nonces + AAD)\n'
                  '• Volatile Memory: Rust Zeroizing<[u8; 32]> purged on lock\n'
                  '• Vault Directory: ${state.vaultDir}',
                  style: const TextStyle(
                    fontFamily: 'monospace',
                    fontSize: 11.5,
                    color: YataColors.textSecondary,
                    height: 1.5,
                  ),
                ),
              ],
            ),
          ),
        ),
      ],
    );
  }

  static IconData _iconForCategory(VaultItemCategory cat) {
    return switch (cat) {
      VaultItemCategory.note => Icons.description_rounded,
      VaultItemCategory.photo => Icons.photo_rounded,
      VaultItemCategory.video => Icons.videocam_rounded,
      VaultItemCategory.document => Icons.insert_drive_file_rounded,
    };
  }

  static (String, VaultItemCategory) _classifyFile(String filename) {
    final ext = p.extension(filename).toLowerCase();
    if (<String>{'.png', '.jpg', '.jpeg', '.webp', '.gif', '.bmp'}
        .contains(ext)) {
      return ('image/${ext.replaceFirst('.', '')}', VaultItemCategory.photo);
    }
    if (<String>{'.mp4', '.mov', '.mkv', '.webm'}.contains(ext)) {
      return ('video/${ext.replaceFirst('.', '')}', VaultItemCategory.video);
    }
    if (<String>{'.md', '.txt', '.json', '.csv', '.log', '.xml', '.yaml', '.yml'}
        .contains(ext)) {
      return ('text/plain', VaultItemCategory.note);
    }
    return switch (ext) {
      '.docx' => (
          'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
          VaultItemCategory.document,
        ),
      '.rtf' => ('application/rtf', VaultItemCategory.document),
      '.xlsx' || '.xlsm' => (
          'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
          VaultItemCategory.document,
        ),
      '.pptx' => (
          'application/vnd.openxmlformats-officedocument.presentationml.presentation',
          VaultItemCategory.document,
        ),
      '.pdf' => ('application/pdf', VaultItemCategory.document),
      _ => ('application/octet-stream', VaultItemCategory.document),
    };
  }
}

class _CategoryChip extends StatelessWidget {
  const _CategoryChip({
    required this.label,
    required this.selected,
    required this.onSelected,
  });

  final String label;
  final bool selected;
  final VoidCallback onSelected;

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.only(right: 8),
      child: ChoiceChip(
        label: Text(label),
        selected: selected,
        onSelected: (_) => onSelected(),
      ),
    );
  }
}
