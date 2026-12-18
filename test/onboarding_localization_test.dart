import 'dart:convert';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter_localizations/flutter_localizations.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:layergram/features/onboarding/create_or_restore_view.dart';
import 'package:layergram/l10n/app_strings.dart';

Map<String, String> catalog(String code) => Map<String, String>.from(
      jsonDecode(File('assets/translations/$code.json').readAsStringSync())
          as Map,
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
    final actions = find.byType(OutlinedButton);
    Finder action(String label) =>
        find.descendant(of: actions, matching: find.text(label));
    expect(action('Crear identidad'), findsOneWidget);
    final restore = action('Restaurar identidad');
    await tester.ensureVisible(restore);
    await tester.pumpAndSettle();
    await tester.tap(restore);
    await tester.pumpAndSettle();
    expect(
        tester
            .widget<Semantics>(find.byKey(const ValueKey('identity.restore')))
            .properties
            .selected,
        isTrue);
    expect(find.text('Restore identity'), findsNothing);
    expect(find.text('Create identity'), findsNothing);
  });

  testWidgets('Italian identity choices fill the card even with enlarged text',
      (tester) async {
    AppStrings.registerStrings({'en': catalog('en'), 'it': catalog('it')});
    tester.view.physicalSize = const Size(320, 640);
    tester.view.devicePixelRatio = 1;
    tester.platformDispatcher.textScaleFactorTestValue = 1.5;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    addTearDown(tester.platformDispatcher.clearTextScaleFactorTestValue);
    await tester.pumpWidget(ProviderScope(
      child: MaterialApp(
        locale: const Locale('it'),
        supportedLocales: const [Locale('it'), Locale('en')],
        localizationsDelegates: GlobalMaterialLocalizations.delegates,
        home: CreateOrRestoreView(onCompleted: (_) {}),
      ),
    ));
    await tester.pumpAndSettle();
    final create = find.byKey(const ValueKey('identity.create'));
    final restore = find.byKey(const ValueKey('identity.restore'));
    final first = tester.getRect(create);
    final second = tester.getRect(restore);
    expect(first.width, tester.getSize(find.byType(Card).first).width - 32);
    expect(second.width, first.width);
    expect(second.left, first.left);
    expect(second.top - first.bottom, 8);
    expect(first.height, greaterThanOrEqualTo(48));
    expect(tester.getTopLeft(find.text('Crea identità').first).dx,
        tester.getTopLeft(find.text('Ripristina identità').first).dx);
    for (final target in [restore, create]) {
      await tester.ensureVisible(target);
      await tester.pumpAndSettle();
      final rect = tester.getRect(target);
      await tester.tapAt(Offset(rect.right - 12, rect.center.dy));
      await tester.pumpAndSettle();
      expect(tester.widget<Semantics>(target).properties.selected, isTrue);
      expect(tester.takeException(), isNull);
    }
  });
}
