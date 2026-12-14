import 'dart:convert';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter_localizations/flutter_localizations.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:layergram/features/onboarding/create_or_restore_view.dart';
import 'package:layergram/l10n/app_strings.dart';

Map<String, String> catalog(String code) => Map<String, String>.from(
  jsonDecode(File('assets/translations/$code.json').readAsStringSync()) as Map,
);

void main() {
  test('Every locale translates both onboarding actions', () {
    final english = catalog('en');
    for (final locale in AppStrings.supportedLocales) {
      final strings = catalog(locale.toString());
      for (final key in ['onboardingModeCreate', 'onboardingModeRestore']) {
        final reason = '$locale $key';
        expect((strings[key] ?? '').trim(), isNotEmpty, reason: reason);
        if (locale.languageCode != 'en') {
          expect(strings[key], isNot(english[key]), reason: reason);
        }
      }
      expect(
        strings['onboardingModeCreate'],
        isNot(strings['onboardingModeRestore']),
        reason: locale.toString(),
      );
    }
  });

  testWidgets('Spanish onboarding switches modes on a narrow display', (
    tester,
  ) async {
    AppStrings.registerStrings({'en': catalog('en'), 'es': catalog('es')});
    tester.view.physicalSize = const Size(320, 568);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    await tester.pumpWidget(
      ProviderScope(
        child: MaterialApp(
          locale: const Locale('es'),
          supportedLocales: const [Locale('es'), Locale('en')],
          localizationsDelegates: GlobalMaterialLocalizations.delegates,
          home: CreateOrRestoreView(onCompleted: (_) {}),
        ),
      ),
    );
    await tester.pumpAndSettle();
    final actions = find.byType(SegmentedButton<bool>);
    Finder action(String label) =>
        find.descendant(of: actions, matching: find.text(label));
    expect(action('Crear identidad'), findsOneWidget);
    final restore = action('Restaurar identidad');
    await tester.ensureVisible(restore);
    await tester.pumpAndSettle();
    await tester.tap(restore);
    await tester.pumpAndSettle();
    expect(tester.widget<SegmentedButton<bool>>(actions).selected, {true});
    expect(find.text('Restore identity'), findsNothing);
    expect(find.text('Create identity'), findsNothing);
  });
}
