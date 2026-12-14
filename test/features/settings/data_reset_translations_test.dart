import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:layergram/features/settings/data_reset_controller.dart';
import 'package:layergram/l10n/app_strings.dart';

void main() {
  test('reset warnings and confirmation are available without fallback', () {
    final required = {
      for (final action in ResetAction.values) ...[
        'reset_${action.name}',
        'reset_${action.name}_detail',
      ],
      'reset_type',
      'reset_done',
      'reset_failed',
      'security.cleanup.confirm_checkbox',
      'confirmResetFinalYes',
      'cancel',
      'delete',
    };
    for (final locale in AppStrings.supportedLocales) {
      final file = File('assets/translations/$locale.json');
      final strings =
          jsonDecode(file.readAsStringSync()) as Map<String, dynamic>;
      for (final key in required) {
        expect(((strings[key] as String?) ?? '').trim(), isNotEmpty,
            reason: '$locale.$key');
      }
      expect(RegExp(r'\bRESET\b').allMatches(strings['reset_type'] as String),
          hasLength(1),
          reason: '$locale.reset_type');
    }
  });
}
