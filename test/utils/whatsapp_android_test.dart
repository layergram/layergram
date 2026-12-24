import 'package:flutter/material.dart';
import 'package:layergram/l10n/app_strings.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:layergram/utils/sharing.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  const channel = MethodChannel('layergram/whatsapp');
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
  final calls = <MethodCall>[];
  setUp(() {
    calls.clear();
    messenger.setMockMethodCallHandler(channel, (call) async {
      calls.add(call);
      return true;
    });
  });
  tearDown(() => messenger.setMockMethodCallHandler(channel, null));

  test('opens a WhatsApp draft by default for both carriers', () async {
    for (final text in ['layergram://m/m3.test', 'Ciao\u200b\u2061']) {
      expect(useAndroidSelector(text, forceStegoCover: false), isTrue);
      expect(await openWhatsAppDraft(text), isTrue);
      expect(calls.last.method, 'view');
      expect(calls.last.arguments, text);
    }
  });

  test('unrelated links and plain text keep the system selector', () {
    bool selects(String value) =>
        useAndroidSelector(value, forceStegoCover: false);
    expect(selects('layergram://identity/test'), isFalse);
    expect(selects('plain'), isFalse);
    expect(selects('m3.test'), isTrue);
    expect(selects('b3.test'), isTrue);
  });

  test('forwards a complete cover without URI encoding in Dart', () async {
    const prefix = 'è +%&#🔐\n\u200b\u2061\ufeff';
    final value = prefix.padRight(8001, '\u200b');
    expect(value.runes.length, 8000);
    expect(await openWhatsAppDraft(value), isTrue);
    expect(calls.single.method, 'view');
    expect(calls.single.arguments, value);
  });

  test('empty or oversized messages skip native launch', () async {
    expect(await openWhatsAppDraft(''), isFalse);
    expect(await openWhatsAppDraft('a' * 8000 + '🔐'), isFalse);
    expect(calls, isEmpty);
  });

  testWidgets('oversized cover copies every symbol and opens only on request',
      (tester) async {
    AppStrings.registerStrings({
      'en': {
        'shareAndroidWhatsAppDialogTitle': 'Copied',
        'shareAndroidWhatsAppDialogContent': 'Paste manually',
        'shareAndroidWhatsAppDialogOpen': 'Open WhatsApp',
        'shareAndroidWhatsAppDialogCancel': 'Cancel',
      }
    });
    final copied = <String>[];
    messenger.setMockMethodCallHandler(SystemChannels.platform, (call) async {
      if (call.method == 'Clipboard.setData') {
        copied.add(call.arguments['text'] as String);
      }
      return null;
    });
    addTearDown(() =>
        messenger.setMockMethodCallHandler(SystemChannels.platform, null));
    await tester
        .pumpWidget(const MaterialApp(home: Scaffold(body: Text('Share'))));
    final context = tester.element(find.text('Share'));
    final text = '🔐${'\u200b' * 8000}';
    final result = shareToWhatsAppAndroid(context, text);
    await tester.pumpAndSettle();
    expect(copied, [text]);
    expect(calls, isEmpty);
    await tester.tap(find.text('Open WhatsApp'));
    await tester.pumpAndSettle();
    expect((await result).raw, 'clipboard');
    expect(calls.single.method, 'open');
    expect(calls.single.arguments, isNull);
  });

  test('unavailable target permits manual fallback', () async {
    messenger.setMockMethodCallHandler(channel, (_) async => false);
    expect(await openWhatsAppDraft('test'), isFalse);
    messenger.setMockMethodCallHandler(
        channel, (_) async => throw PlatformException(code: 'failed'));
    expect(await openWhatsAppDraft('test'), isFalse);
  });
}
