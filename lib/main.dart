import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_rust_bridge/flutter_rust_bridge_for_generated.dart';
import 'package:path/path.dart' as p;
import 'package:path_provider/path_provider.dart';
import 'package:yatavault/core/theme/app_theme.dart';
import 'package:yatavault/data/services/dead_mans_switch_controller.dart';
import 'package:yatavault/domain/models/vault_models.dart';
import 'package:yatavault/src/rust/frb_generated.dart';
import 'package:yatavault/ui/screens/cold_lock_screen.dart';
import 'package:yatavault/ui/screens/grace_warning_overlay.dart';
import 'package:yatavault/ui/screens/onboarding_screen.dart';
import 'package:yatavault/ui/screens/vault_home_screen.dart';
import 'package:yatavault/ui/widgets/security_status_bar.dart';

ExternalLibrary? _resolveNativeRustLibrary() {
  if (Platform.isWindows) {
    final exeDir = File(Platform.resolvedExecutable).parent.path;
    final adjacent = p.join(exeDir, 'yatavault_core.dll');
    if (File(adjacent).existsSync()) {
      return ExternalLibrary.open(adjacent);
    }
  } else if (Platform.isLinux) {
    final exeDir = File(Platform.resolvedExecutable).parent.path;
    final adjacent = p.join(exeDir, 'lib', 'libyatavault_core.so');
    if (File(adjacent).existsSync()) {
      return ExternalLibrary.open(adjacent);
    }
  } else if (Platform.isAndroid) {
    return ExternalLibrary.open('libyatavault_core.so');
  }
  return null;
}

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  await RustLib.init(externalLibrary: _resolveNativeRustLibrary());

  final supportDir = await getApplicationSupportDirectory();
  final vaultDir = Directory(p.join(supportDir.path, 'yatavault_store'));
  if (!await vaultDir.exists()) {
    await vaultDir.create(recursive: true);
  }

  runApp(
    ProviderScope(
      overrides: <Override>[
        vaultDirectoryProvider.overrideWithValue(vaultDir.path),
      ],
      child: const YataVaultApp(),
    ),
  );
}

/// Root widget observing app lifecycle for background timeout RAM purge
/// and routing strictly according to the YataVault security state machine.
class YataVaultApp extends ConsumerStatefulWidget {
  const YataVaultApp({super.key});

  @override
  ConsumerState<YataVaultApp> createState() => _YataVaultAppState();
}

class _YataVaultAppState extends ConsumerState<YataVaultApp>
    with WidgetsBindingObserver {
  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    super.dispose();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    ref.read(vaultControllerProvider.notifier).onAppLifecycleChanged(state);
  }

  @override
  Widget build(BuildContext context) {
    final appState = ref.watch(vaultControllerProvider);
    final controller = ref.read(vaultControllerProvider.notifier);

    return MaterialApp(
      title: 'YataVault',
      debugShowCheckedModeBanner: false,
      theme: buildYataVaultTheme(),
      home: Material(
        color: YataColors.bgVoid,
        child: Column(
          children: <Widget>[
            SafeArea(
              bottom: false,
              child: SecurityStatusBar(
                state: appState,
                onPanicLock: () => controller.triggerImmediateColdLock(
                  reason: 'Manual Panic Lock button pressed - RAM purged',
                ),
              ),
            ),
            Expanded(
              child: Stack(
                fit: StackFit.expand,
                children: <Widget>[
                  switch (appState.lockState) {
                    VaultLockState.uninitialized => const OnboardingScreen(),
                    VaultLockState.coldLocked => const ColdLockScreen(),
                    VaultLockState.activeUnlocked ||
                    VaultLockState.graceWarning =>
                      const VaultHomeScreen(),
                  },
                  if (appState.lockState == VaultLockState.graceWarning)
                    const GraceWarningOverlay(),
                ],
              ),
            ),
          ],
        ),
      ),
    );
  }
}
