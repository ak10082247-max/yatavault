import 'dart:typed_data';

import 'package:flutter/painting.dart';

/// Process-wide tracker for volatile Dart `Uint8List` buffers holding decrypted
/// vault media or note bytes.
///
/// Guarantees deterministic zero-fill (`fillRange(0, len, 0)`) of every tracked
/// buffer plus eviction of Flutter's global decoded `imageCache` whenever:
/// - A viewer disposes
/// - The app transitions to `inactive`, `paused`, `hidden`, or `detached`
/// - The vault state machine enters `GRACE_WARNING` or `COLD_LOCKED`
class VolatileMemoryRegistry {
  VolatileMemoryRegistry._();

  static final VolatileMemoryRegistry instance = VolatileMemoryRegistry._();

  final Set<Uint8List> _activeBuffers = <Uint8List>{};

  /// Number of currently live decrypted buffers tracked in Dart RAM.
  int get activeBufferCount => _activeBuffers.length;

  /// Registers a decrypted plaintext buffer for mandatory zeroization on purge.
  Uint8List register(Uint8List buffer) {
    _activeBuffers.add(buffer);
    return buffer;
  }

  /// Zero-fills and unregisters a single buffer (safe to call repeatedly).
  void releaseAndZero(Uint8List? buffer) {
    if (buffer == null) return;
    if (buffer.isNotEmpty) {
      buffer.fillRange(0, buffer.length, 0);
    }
    _activeBuffers.remove(buffer);
  }

  /// Zero-fills EVERY live decrypted buffer in Dart RAM and clears Flutter's
  /// decoded bitmap `imageCache` so decrypted photos cannot linger in RAM.
  void purgeAll({bool clearImageCache = true}) {
    for (final buffer in _activeBuffers) {
      if (buffer.isNotEmpty) {
        buffer.fillRange(0, buffer.length, 0);
      }
    }
    _activeBuffers.clear();

    if (clearImageCache) {
      try {
        final cache = PaintingBinding.instance.imageCache;
        cache.clear();
        cache.clearLiveImages();
      } catch (_) {
        // Pure unit test runs without WidgetsFlutterBinding have no imageCache.
      }
    }
  }
}
