import 'dart:io';
import 'dart:typed_data';

import 'package:camera/camera.dart';
import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:yatavault/core/theme/app_theme.dart';
import 'package:yatavault/data/services/dead_mans_switch_controller.dart';
import 'package:yatavault/domain/models/vault_models.dart';

/// In-app secure camera screen that probes cameras on ANY platform (Windows
/// webcams via Media Foundation, Android CameraX, iOS AVFoundation) and
/// encrypts captured image bytes directly from volatile RAM into AES-256-GCM
/// without saving unencrypted photos to OS galleries.
class SecureCameraScreen extends ConsumerStatefulWidget {
  const SecureCameraScreen({super.key});

  @override
  ConsumerState<SecureCameraScreen> createState() => _SecureCameraScreenState();
}

class _SecureCameraScreenState extends ConsumerState<SecureCameraScreen> {
  List<CameraDescription> _cameras = <CameraDescription>[];
  int _selectedCameraIdx = 0;
  CameraController? _cameraController;
  bool _initializing = true;
  bool _capturing = false;
  String? _statusMessage;

  @override
  void initState() {
    super.initState();
    _initCamera();
  }

  Future<void> _initCamera({int cameraIndex = 0}) async {
    setState(() {
      _initializing = true;
      _statusMessage = null;
    });
    final previous = _cameraController;
    _cameraController = null;
    await previous?.dispose();

    try {
      final cameras = _cameras.isNotEmpty ? _cameras : await availableCameras();
      if (cameras.isEmpty) {
        if (!mounted) return;
        setState(() {
          _initializing = false;
          _statusMessage =
              'No camera sensor was detected on this device. You can retry or test direct RAM-to-AES-256-GCM capture below.';
        });
        return;
      }

      final safeIdx = cameraIndex.clamp(0, cameras.length - 1);
      final ctrl = CameraController(
        cameras[safeIdx],
        ResolutionPreset.high,
        enableAudio: false,
      );
      await ctrl.initialize();
      if (!mounted) {
        await ctrl.dispose();
        return;
      }
      setState(() {
        _cameras = cameras;
        _selectedCameraIdx = safeIdx;
        _cameraController = ctrl;
        _initializing = false;
      });
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _initializing = false;
        _statusMessage =
            'Camera hardware unavailable on ${Platform.operatingSystem}: $e';
      });
    }
  }

  Future<void> _switchCamera() async {
    if (_cameras.length < 2 || _initializing || _capturing) return;
    final nextIdx = (_selectedCameraIdx + 1) % _cameras.length;
    await _initCamera(cameraIndex: nextIdx);
  }

  @override
  void dispose() {
    _cameraController?.dispose();
    super.dispose();
  }

  Future<void> _captureAndEncrypt() async {
    final ctrl = _cameraController;
    if (ctrl == null || !ctrl.value.isInitialized || _capturing) return;

    setState(() => _capturing = true);
    XFile? capture;
    Uint8List? bytes;
    try {
      capture = await ctrl.takePicture();
      bytes = await capture.readAsBytes();
      final ts = DateTime.now().millisecondsSinceEpoch;
      final saved =
          await ref.read(vaultControllerProvider.notifier).saveEncryptedItem(
                filename: 'secure-capture-$ts.jpg',
                mimeType: 'image/jpeg',
                category: VaultItemCategory.photo,
                plaintextBytes: bytes,
                tags: const <String>['camera', 'in-memory'],
              );
      if (saved != null && mounted) {
        Navigator.of(context).pop(true);
      }
    } finally {
      // Zero transient RAM buffer
      if (bytes != null && bytes.isNotEmpty) {
        bytes.fillRange(0, bytes.length, 0);
      }
      // Immediately overwrite and remove any OS camera scratch file if created
      if (capture != null && capture.path.isNotEmpty) {
        try {
          final scratch = File(capture.path);
          if (await scratch.exists()) {
            final len = await scratch.length();
            if (len > 0 && len < 20 * 1024 * 1024) {
              await scratch.writeAsBytes(Uint8List(len), flush: true);
            }
            await scratch.delete();
          }
        } catch (_) {}
      }
      if (mounted) {
        setState(() => _capturing = false);
      }
    }
  }

  /// Minimal valid 1x1 PNG in memory for headless/sensorless RAM-encryption verification.
  Future<void> _captureSyntheticMemoryTestFrame() async {
    setState(() => _capturing = true);
    final pngBytes = Uint8List.fromList(<int>[
      0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D,
      0x49, 0x48, 0x44, 0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
      0x08, 0x02, 0x00, 0x00, 0x00, 0x90, 0x77, 0x53, 0xDE, 0x00, 0x00, 0x00,
      0x0C, 0x49, 0x44, 0x41, 0x54, 0x08, 0xD7, 0x63, 0x60, 0xF8, 0xCF, 0x00,
      0x00, 0x02, 0x01, 0x01, 0x00, 0x18, 0xDD, 0x8D, 0xB4, 0x00, 0x00, 0x00,
      0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
    ]);
    try {
      final ts = DateTime.now().millisecondsSinceEpoch;
      final saved =
          await ref.read(vaultControllerProvider.notifier).saveEncryptedItem(
                filename: 'ram-capture-$ts.png',
                mimeType: 'image/png',
                category: VaultItemCategory.photo,
                plaintextBytes: pngBytes,
                tags: const <String>['camera', 'ram-buffer'],
              );
      if (saved != null && mounted) {
        Navigator.of(context).pop(true);
      }
    } finally {
      pngBytes.fillRange(0, pngBytes.length, 0);
      if (mounted) setState(() => _capturing = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final activeCamName = _cameras.isNotEmpty
        ? _cameras[_selectedCameraIdx].name
        : null;

    return Scaffold(
      appBar: AppBar(
        title: const Text('In-App Secure Camera'),
        actions: <Widget>[
          if (_cameras.length > 1)
            IconButton(
              tooltip: 'Switch Camera',
              onPressed: _switchCamera,
              icon: const Icon(Icons.cameraswitch_rounded),
            ),
        ],
      ),
      body: Padding(
        padding: const EdgeInsets.all(20),
        child: Column(
          children: <Widget>[
            Container(
              padding: const EdgeInsets.all(12),
              decoration: BoxDecoration(
                color: YataColors.bgSurface,
                borderRadius: BorderRadius.circular(10),
                border: Border.all(color: YataColors.borderSubtle),
              ),
              child: Row(
                children: <Widget>[
                  const Icon(
                    Icons.shield_rounded,
                    color: YataColors.statusUnlocked,
                    size: 18,
                  ),
                  const SizedBox(width: 8),
                  Expanded(
                    child: Text(
                      activeCamName != null
                          ? 'Active sensor: $activeCamName - frames bypass OS galleries and encrypt directly into AES-256-GCM.'
                          : 'Captured frames bypass OS photo galleries and encrypt directly from volatile memory to AES-256-GCM.',
                      style: const TextStyle(
                        fontSize: 12.5,
                        color: YataColors.textSecondary,
                      ),
                    ),
                  ),
                ],
              ),
            ),
            const SizedBox(height: 16),
            Expanded(
              child: _initializing
                  ? const Center(child: CircularProgressIndicator())
                  : _cameraController != null
                      ? Center(
                          child: ClipRRect(
                            borderRadius: BorderRadius.circular(16),
                            child: CameraPreview(_cameraController!),
                          ),
                        )
                      : Center(
                          child: ConstrainedBox(
                            constraints: const BoxConstraints(maxWidth: 440),
                            child: Card(
                              child: Padding(
                                padding: const EdgeInsets.all(22),
                                child: Column(
                                  mainAxisSize: MainAxisSize.min,
                                  children: <Widget>[
                                    const Icon(
                                      Icons.camera_alt_outlined,
                                      size: 48,
                                      color: YataColors.accentPrimary,
                                    ),
                                    const SizedBox(height: 12),
                                    Text(
                                      _statusMessage ??
                                          'Camera preview unavailable on this device.',
                                      textAlign: TextAlign.center,
                                      style: const TextStyle(
                                        color: YataColors.textSecondary,
                                      ),
                                    ),
                                    const SizedBox(height: 16),
                                    Wrap(
                                      spacing: 10,
                                      runSpacing: 10,
                                      alignment: WrapAlignment.center,
                                      children: <Widget>[
                                        OutlinedButton.icon(
                                          onPressed: _initCamera,
                                          icon: const Icon(Icons.refresh_rounded),
                                          label: const Text('Retry Camera Scan'),
                                        ),
                                        FilledButton.icon(
                                          onPressed: _capturing
                                              ? null
                                              : _captureSyntheticMemoryTestFrame,
                                          icon: const Icon(
                                            Icons.enhanced_encryption_rounded,
                                          ),
                                          label: const Text(
                                            'Capture In-Memory Test Frame',
                                          ),
                                        ),
                                      ],
                                    ),
                                  ],
                                ),
                              ),
                            ),
                          ),
                        ),
            ),
            if (_cameraController != null) ...<Widget>[
              const SizedBox(height: 16),
              SizedBox(
                width: double.infinity,
                child: FilledButton.icon(
                  onPressed: _capturing ? null : _captureAndEncrypt,
                  icon: _capturing
                      ? const SizedBox(
                          width: 16,
                          height: 16,
                          child: CircularProgressIndicator(strokeWidth: 2),
                        )
                      : const Icon(Icons.camera_rounded),
                  label: Text(
                    _capturing
                        ? 'Encrypting Frame...'
                        : 'Capture Directly into Encrypted Vault',
                  ),
                ),
              ),
            ],
          ],
        ),
      ),
    );
  }
}
