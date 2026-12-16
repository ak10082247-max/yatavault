import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';

/// Dark-mode-first tactical security color palette and typography for YataVault.
abstract final class YataColors {
  static const Color bgVoid = Color(0xFF070A0F);
  static const Color bgSurface = Color(0xFF0F1520);
  static const Color bgElevated = Color(0xFF161F2E);
  static const Color borderSubtle = Color(0xFF223047);
  static const Color borderStrong = Color(0xFF334766);

  static const Color textPrimary = Color(0xFFF1F5F9);
  static const Color textSecondary = Color(0xFF94A3B8);
  static const Color textMuted = Color(0xFF64748B);

  /// Signal status colors
  static const Color statusUnlocked = Color(0xFF10B981);
  static const Color statusGrace = Color(0xFFF59E0B);
  static const Color statusColdLock = Color(0xFFEF4444);
  static const Color statusBle = Color(0xFF06B6D4);
  static const Color statusSleep = Color(0xFF818CF8);
  static const Color accentPrimary = Color(0xFF38BDF8);
}

ThemeData buildYataVaultTheme() {
  const colorScheme = ColorScheme.dark(
    primary: YataColors.accentPrimary,
    onPrimary: Color(0xFF04131D),
    secondary: YataColors.statusUnlocked,
    onSecondary: Color(0xFF031A12),
    error: YataColors.statusColdLock,
    onError: Colors.white,
    surface: YataColors.bgSurface,
    onSurface: YataColors.textPrimary,
    outline: YataColors.borderSubtle,
  );

  final base = ThemeData(
    useMaterial3: true,
    brightness: Brightness.dark,
    colorScheme: colorScheme,
  );

  return base.copyWith(
    scaffoldBackgroundColor: YataColors.bgVoid,
    appBarTheme: const AppBarTheme(
      backgroundColor: YataColors.bgVoid,
      foregroundColor: YataColors.textPrimary,
      elevation: 0,
      centerTitle: false,
      surfaceTintColor: Colors.transparent,
    ),
    cardTheme: CardThemeData(
      color: YataColors.bgSurface,
      elevation: 0,
      margin: EdgeInsets.zero,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(14),
        side: const BorderSide(color: YataColors.borderSubtle),
      ),
    ),
    inputDecorationTheme: InputDecorationTheme(
      filled: true,
      fillColor: YataColors.bgElevated,
      border: OutlineInputBorder(
        borderRadius: BorderRadius.circular(12),
        borderSide: const BorderSide(color: YataColors.borderSubtle),
      ),
      enabledBorder: OutlineInputBorder(
        borderRadius: BorderRadius.circular(12),
        borderSide: const BorderSide(color: YataColors.borderSubtle),
      ),
      focusedBorder: OutlineInputBorder(
        borderRadius: BorderRadius.circular(12),
        borderSide: const BorderSide(color: YataColors.accentPrimary, width: 1.5),
      ),
      labelStyle: const TextStyle(color: YataColors.textSecondary),
      hintStyle: const TextStyle(color: YataColors.textMuted),
    ),
    filledButtonTheme: FilledButtonThemeData(
      style: FilledButton.styleFrom(
        padding: const EdgeInsets.symmetric(horizontal: 20, vertical: 14),
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(12)),
        textStyle: Typography.material2021(platform: defaultTargetPlatform)
            .white
            .labelLarge
            ?.copyWith(fontWeight: FontWeight.w600, fontSize: 15),
      ),
    ),
    outlinedButtonTheme: OutlinedButtonThemeData(
      style: OutlinedButton.styleFrom(
        padding: const EdgeInsets.symmetric(horizontal: 18, vertical: 13),
        side: const BorderSide(color: YataColors.borderStrong),
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(12)),
      ),
    ),
    navigationBarTheme: const NavigationBarThemeData(
      backgroundColor: YataColors.bgSurface,
      indicatorColor: Color(0x2838BDF8),
      surfaceTintColor: Colors.transparent,
    ),
    dividerTheme: const DividerThemeData(
      color: YataColors.borderSubtle,
      thickness: 1,
    ),
  );
}
