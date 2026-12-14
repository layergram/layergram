import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'package:easy_localization/easy_localization.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:layergram/main.dart' show StorageRetryScreen;
import 'package:layergram/l10n/app_strings.dart';
import 'package:flutter/services.dart';

class _Loader extends AssetLoader {
  @override
  Future<Map<String, dynamic>> load(String path, Locale locale) async =>
      jsonDecode(File('$path/en.json').readAsStringSync())
          as Map<String, dynamic>;
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  setUpAll(() async {
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(
      const MethodChannel('plugins.flutter.io/shared_preferences'),
      (call) async => call.method == 'getAll' ? <String, Object>{} : null,
    );
    await EasyLocalization.ensureInitialized();
  });
  testWidgets(
      'storage recovery renders translated retry and serializes attempts',
      (tester) async {
    final attempt = Completer<void>();
    var calls = 0;
    await tester.pumpWidget(EasyLocalization(
      supportedLocales: AppStrings.supportedLocales,
      path: 'assets/translations',
      assetLoader: _Loader(),
      fallbackLocale: const Locale('en'),
      startLocale: const Locale('en'),
      child: StorageRetryScreen(retry: () {
        calls++;
        return attempt.future;
      }),
    ));
    await tester.pumpAndSettle();
    expect(find.text('Storage unavailable'), findsOneWidget);
    await tester.tap(find.text('Retry'));
    await tester.pump();
    expect(tester.widget<FilledButton>(find.byType(FilledButton)).onPressed,
        isNull);
    attempt.complete();
    await tester.pumpAndSettle();
    expect(calls, 1);
    expect(tester.widget<FilledButton>(find.byType(FilledButton)).onPressed,
        isNotNull);
  });
}
