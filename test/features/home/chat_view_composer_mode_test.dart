import 'package:flutter_localizations/flutter_localizations.dart';
import 'package:layergram/l10n/app_strings.dart';
import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:hive_flutter/hive_flutter.dart';
import 'package:layergram/core/crypto/fs_message_classification.dart';
import 'package:layergram/core/crypto/models.dart';
import 'package:layergram/core/providers.dart';
import 'package:layergram/core/storage/chat_meta_repository.dart';
import 'package:layergram/core/storage/local_database.dart';
import 'package:layergram/core/storage/messages_repository.dart';
import 'package:layergram/features/home/chat_view.dart';
import 'package:layergram/features/home/home_controller.dart';
import 'package:layergram/features/home/message_output_mode.dart';
import 'package:layergram/features/system_keyboard/keyboard_photo_request.dart';
import 'package:layergram/core/utils/clipboard_service.dart';
import 'package:layergram/utils/sharing.dart';
import 'package:share_plus/share_plus.dart';

void main() {
  late Directory tmpDir;

  setUpAll(() async {
    TestWidgetsFlutterBinding.ensureInitialized();
    tmpDir = await Directory.systemTemp.createTemp('layergram_chat_view_test_');
    Hive.init(tmpDir.path);
    await Hive.openBox<bool>(LocalDatabase.hintsBoxName, bytes: Uint8List(0));
    await Hive.openBox<Map>(LocalDatabase.chatMetaBoxName);
    await Hive.openBox<Map>(LocalDatabase.messagesBoxName);
  });

  tearDownAll(() async {
    await Hive.close();
    await tmpDir.delete(recursive: true);
  });

  setUp(() async {
    await Hive.box<Map>(LocalDatabase.chatMetaBoxName).clear();
    await Hive.box<Map>(LocalDatabase.messagesBoxName).clear();
  });

  testWidgets('a shared image refreshes only the visible matching chat',
      (tester) async {
    await _pumpChat(tester, chatMetaRepository: _TestChatMetaRepository());
    final state = tester.state<ChatViewState>(find.byType(ChatView));
    expect(ChatViewState.refreshVisible(state.ref, 'other'), isFalse);
    expect(ChatViewState.refreshVisible(state.ref, _contact.identityId), isTrue);
    await tester.pumpAndSettle();
    Navigator.of(state.context).push(MaterialPageRoute<void>(
        builder: (_) => const Scaffold(body: Text('another route'))));
    await tester.pumpAndSettle();
    expect(ChatViewState.refreshVisible(state.ref, _contact.identityId), isFalse);
    await tester.pumpWidget(const SizedBox());
  });

  testWidgets('photo tip is shown once per installation and first tap opens menu',
      (tester) async {
    const text = 'Da qui puoi inviare e ricevere immagini e scansioni di documenti con crittografia end-to-end.';
    await _pumpChat(tester, chatMetaRepository: _TestChatMetaRepository());
    expect(find.text(text), findsNothing);
    await tester.pumpWidget(const SizedBox());
    Future<void> openChat() async {
      await _pumpChat(
        tester,
        size: const Size(320, 640),
        locale: const Locale('it'),
        contact: _contact.copyWith(
          protocolVersion: 3,
          publicIdentityBase64: 'public-v3-identity',
        ),
        chatMetaRepository: _TestChatMetaRepository(),
        extraOverrides: [
          protocolV3MessagingEnabledProvider.overrideWithValue(true),
        ],
      );
      await tester.pump(const Duration(milliseconds: 300));
    }
    await openChat();
    expect(find.text(text), findsOneWidget);
    await tester.tap(find.byIcon(Icons.image_outlined));
    await tester.pumpAndSettle();
    expect(find.text('Invia immagine cifrata'), findsOneWidget);
    await tester.pumpWidget(const SizedBox());
    await openChat();
    expect(find.text(text), findsNothing);
    await tester.pumpWidget(const SizedBox());
  });

  for (final (language, send, open) in const [
    ('en', 'Send encrypted image', 'Open encrypted image'),
    ('it', 'Invia immagine cifrata', 'Apri immagine cifrata'),
    ('es', 'Enviar imagen cifrada', 'Abrir imagen cifrada'),
    ('ru', 'Отправить зашифрованное изображение', 'Открыть зашифрованное изображение'),
  ]) {
    testWidgets('Encrypted image menu in $language on a narrow phone',
        (tester) async {
      await _pumpChat(
        tester,
        size: const Size(320, 640),
        locale: Locale(language),
        contact: _contact.copyWith(
          protocolVersion: 3,
          publicIdentityBase64: 'public-v3-identity',
        ),
        chatMetaRepository: _TestChatMetaRepository(),
        extraOverrides: [
          protocolV3MessagingEnabledProvider.overrideWithValue(true),
        ],
      );
      await tester.tap(find.byIcon(Icons.image_outlined));
      await tester.pumpAndSettle();
      expect(find.text(send), findsOneWidget);
      expect(find.text(open), findsOneWidget);
      expect(tester.takeException(), isNull);
    });
  }

  for (final width in [320.0, 360.0, 390.0, 412.0]) {
    testWidgets('composer controls share one row at $width', (tester) async {
      await _pumpChat(
        tester,
        size: Size(width, 740),
        locale: const Locale('it'),
        chatMetaRepository: _TestChatMetaRepository(),
      );
      final modes = find.byType(ToggleButtons).first;
      final expiry = find.byIcon(Icons.hourglass_bottom_outlined);
      final readOnce = find.byType(Switch);
      final center = tester.getCenter(modes).dy;
      expect(tester.getCenter(expiry).dy, closeTo(center, 1));
      expect(tester.getCenter(readOnce).dy, closeTo(center, 1));
      expect(tester.getRect(modes).right, lessThan(tester.getRect(expiry).left));
      await tester.tap(readOnce);
      await tester.pumpAndSettle();
      expect(tester.widget<Switch>(readOnce).value, isTrue);
      expect(tester.takeException(), isNull);
    });
  }

  testWidgets('new chats default to text mode', (tester) async {
    await _pumpChat(
      tester,
      chatMetaRepository: _TestChatMetaRepository(),
    );

    expect(_composerModeSelection(tester), equals([false, true, false]));
    expect(find.text('coverText'), findsNothing);
  });

  testWidgets('desktop copy reports a blocked message export', (tester) async {
    await _pumpChat(
      tester,
      initialOutputMode: MessageOutputMode.text,
      initialSecret: 'Clipboard regression test',
      chatMetaRepository: _TestChatMetaRepository(),
      extraOverrides: [
        protocolV3MessagingEnabledProvider.overrideWithValue(true),
      ],
    );

    await tester.tap(find.byIcon(Icons.copy_outlined).last);
    await tester.pumpAndSettle();

    expect(
      find.text('security.fs.v3.contact_migration_required'),
      findsOneWidget,
    );
  });

  for (final layout in <String, Size>{
    'compact': const Size(390, 844),
    'desktop': const Size(1200, 800),
  }.entries) {
    for (final mode in MessageOutputMode.values.where(
      (mode) => mode != MessageOutputMode.link,
    )) {
      testWidgets(
        '${layout.key} ${mode.name} copy and share export the same output',
        (tester) async {
          final clipboard = _RecordingClipboardService();
          final share = _RecordingExternalShare();
          await _pumpChat(
            tester,
            size: layout.value,
            initialOutputMode: mode,
            initialCover: mode == MessageOutputMode.cover
                ? List<String>.filled(320, 'a').join()
                : null,
            initialSecret: 'Clipboard and sharing regression test',
            chatMetaRepository: _TestChatMetaRepository(),
            extraOverrides: [
              protocolV3MessagingEnabledProvider.overrideWithValue(false),
              homeControllerProvider.overrideWith(
                (ref) => _ExportHomeController(ref),
              ),
              clipboardServiceProvider.overrideWithValue(clipboard),
              externalTextShareProvider.overrideWithValue(share.call),
            ],
          );

          await tester.tap(find.byIcon(Icons.copy_outlined).last);
          await tester.pumpAndSettle();

          expect(clipboard.lastWritten, isNotNull);
          expect(find.text('messageCopiedClipboard'), findsOneWidget);

          // Copy confirmation must never intercept the adjacent Share action.
          await tester.tap(find.byIcon(Icons.ios_share_outlined).last);
          await tester.pumpAndSettle();

          expect(share.lastShared, clipboard.lastWritten);
          expect(
            share.forceStegoCover,
            mode == MessageOutputMode.cover,
          );
        },
      );
    }
  }

  testWidgets('desktop copy and share failures are never silent',
      (tester) async {
    final clipboard = _RecordingClipboardService(throwOnWrite: true);
    final share = _RecordingExternalShare(throwOnShare: true);
    await _pumpChat(
      tester,
      size: const Size(1200, 800),
      initialOutputMode: MessageOutputMode.text,
      initialSecret: 'Export failure regression test',
      chatMetaRepository: _TestChatMetaRepository(),
      extraOverrides: [
        protocolV3MessagingEnabledProvider.overrideWithValue(false),
        homeControllerProvider.overrideWith(
          (ref) => _ExportHomeController(ref),
        ),
        clipboardServiceProvider.overrideWithValue(clipboard),
        externalTextShareProvider.overrideWithValue(share.call),
      ],
    );

    await tester.tap(find.byIcon(Icons.copy_outlined).last);
    await tester.pumpAndSettle();
    expect(find.text('messageCopyFailed'), findsOneWidget);

    // A copy error must not prevent an immediate sharing attempt either.
    await tester.tap(find.byIcon(Icons.ios_share_outlined).last);
    await tester.pumpAndSettle();
    expect(find.text('messageShareFailed'), findsOneWidget);
  });

  testWidgets('explicit cover mode is preserved from initial state',
      (tester) async {
    await _pumpChat(
      tester,
      initialOutputMode: MessageOutputMode.cover,
      chatMetaRepository: _TestChatMetaRepository(),
    );

    expect(_composerModeSelection(tester), equals([true, false, false]));
    expect(find.text('coverText'), findsOneWidget);
  });

  testWidgets('persisted cover mode overrides the new-chat default',
      (tester) async {
    await _pumpChat(
      tester,
      chatMetaRepository: _TestChatMetaRepository(
        settings: const {
          'outputMode': 'cover',
          'expiryMinutes': null,
          'deleteAfterRead': false,
          'excludeFromBackups': false,
        },
      ),
    );

    expect(_composerModeSelection(tester), equals([true, false, false]));
    expect(find.text('coverText'), findsOneWidget);
  });

  testWidgets('manual mode selection is saved per chat', (tester) async {
    final repo = _TestChatMetaRepository();
    await _pumpChat(
      tester,
      chatMetaRepository: repo,
    );

    expect(_composerModeSelection(tester), equals([false, true, false]));

    await tester.tap(find.byIcon(Icons.link).first);
    await tester.pump();
    expect(_composerModeSelection(tester), equals([false, false, true]));
    expect(repo.savedOutputMode, 'link');
    expect(find.text('coverText'), findsNothing);

    await tester.tap(find.byIcon(Icons.chat_bubble_outline).first);
    await tester.pump();
    expect(_composerModeSelection(tester), equals([true, false, false]));
    expect(repo.savedOutputMode, 'cover');
    expect(find.text('coverText'), findsOneWidget);

    await tester.tap(find.byIcon(Icons.text_snippet_outlined).first);
    await tester.pump();
    expect(_composerModeSelection(tester), equals([false, true, false]));
    expect(repo.savedOutputMode, 'text');
    expect(find.text('coverText'), findsNothing);
  });

  testWidgets('secret clear button appears only with text and clears the field',
      (tester) async {
    await _pumpChat(
      tester,
      chatMetaRepository: _TestChatMetaRepository(),
    );

    final secretField = find.byType(TextField);
    expect(find.byKey(_secretClearButtonKey), findsNothing);

    await tester.enterText(secretField, 'A secret draft');
    await tester.pump();

    expect(find.byKey(_secretClearButtonKey), findsOneWidget);
    await tester.tap(find.byKey(_secretClearButtonKey));
    await tester.pump();

    final field = tester.widget<TextField>(secretField);
    expect(field.controller?.text, isEmpty);
    expect(find.byKey(_secretClearButtonKey), findsNothing);
  });

  testWidgets(
      'clear buttons fit compact landscape cover mode and clear independently',
      (tester) async {
    await _pumpChat(
      tester,
      size: const Size(844, 390),
      initialOutputMode: MessageOutputMode.cover,
      chatMetaRepository: _TestChatMetaRepository(),
    );

    expect(tester.takeException(), isNull);
    expect(_composerModeSelection(tester), equals([true, false, false]));

    final fields = find.byType(TextField);
    expect(fields, findsNWidgets(2));
    expect(tester.widget<TextField>(fields.at(0)).maxLines, 1);

    await tester.enterText(fields.at(0), 'Cover draft');
    await tester.enterText(fields.at(1), 'Secret draft');
    await tester.pump();

    expect(find.byKey(_coverClearButtonKey), findsOneWidget);
    expect(find.byKey(_secretClearButtonKey), findsOneWidget);
    expect(tester.takeException(), isNull);

    await tester.tap(find.byKey(_coverClearButtonKey));
    await tester.pump();

    final coverField = tester.widget<TextField>(fields.at(0));
    final secretField = tester.widget<TextField>(fields.at(1));
    expect(coverField.controller?.text, isEmpty);
    expect(secretField.controller?.text, 'Secret draft');
    expect(find.byKey(_coverClearButtonKey), findsNothing);
    expect(find.byKey(_secretClearButtonKey), findsOneWidget);
  });

  for (final source in KeyboardPhotoSource.values) {
    testWidgets(
        'keyboard ${source.name} requires confirmation before photo access',
        (tester) async {
      final peer =
          _contact.copyWith(protocolVersion: 3, publicIdentityBase64: 'v3');
      await _pumpChat(tester,
          size: const Size(951, 669),
          contact: peer,
          keyboardPhoto: source,
          chatMetaRepository: _TestChatMetaRepository(),
          extraOverrides: [
            protocolV3MessagingEnabledProvider.overrideWithValue(true)
          ]);
      await tester.pumpAndSettle();
      expect(find.text(peer.fingerprint), findsOneWidget);
      expect(
          find.text(source == KeyboardPhotoSource.camera
              ? 'Take photo'
              : 'Choose a photo'),
          findsOneWidget);
      tester.view.physicalSize = const Size(568, 320);
      await tester.pumpAndSettle();
      await tester.ensureVisible(find.text('Cancel'));
      await tester.tap(find.text('Cancel'));
      await tester.pumpAndSettle();
      expect(find.text('Encrypted image'), findsNothing);
      expect(tester.takeException(), isNull);
    });
  }

  testWidgets('cover and secret keep distinct drafts across Duo displays',
      (tester) async {
    await _pumpChat(tester,
        size: const Size(466, 678),
        initialOutputMode: MessageOutputMode.cover,
        chatMetaRepository: _TestChatMetaRepository());
    final fields = find.byType(TextField);
    await tester.enterText(fields.first, 'A visible cover');
    await tester.enterText(fields.last, 'Separate draft');
    for (final size in const [
      Size(678, 466),
      Size(951, 669),
      Size(669, 951),
      Size(320, 568)
    ]) {
      tester.view.physicalSize = size;
      await tester.pumpAndSettle();
      expect(tester.widget<TextField>(fields.first).controller!.text,
          'A visible cover');
      expect(tester.widget<TextField>(fields.last).controller!.text,
          'Separate draft');
      expect(
          tester.getTopLeft(fields.first).dy ==
              tester.getTopLeft(fields.last).dy,
          size.width > 500);
      expect(tester.takeException(), isNull);
    }
  });

  testWidgets('history and editor stay mounted with the landscape keyboard',
      (tester) async {
    addTearDown(tester.view.resetViewInsets);
    addTearDown(tester.view.resetPadding);
    tester.view.padding = const FakeViewPadding(left: 44, right: 44);
    await _pumpChat(
      tester,
      size: const Size(568, 320),
      initialOutputMode: MessageOutputMode.cover,
      chatMetaRepository: _TestChatMetaRepository(),
    );
    final editor = find.byType(TextField).last;
    await tester.enterText(editor, 'Keep this draft');
    tester.view.viewInsets = const FakeViewPadding(bottom: 168);
    await tester.pumpAndSettle();
    expect(tester.takeException(), isNull);
    expect(find.text('noMessagesYet'), findsOneWidget);
    expect(tester.widget<TextField>(editor).focusNode!.hasFocus, isTrue);
    expect(find.text('Keep this draft'), findsOneWidget);
    expect(tester.getRect(editor).right, lessThanOrEqualTo(568 - 44));
    tester.view.resetViewInsets();
    await tester.pumpAndSettle();
    expect(tester.getSize(find.text('noMessagesYet')).height, greaterThan(0));
  });

  testWidgets('clear buttons fit desktop cover mode', (tester) async {
    await _pumpChat(
      tester,
      size: const Size(1200, 800),
      initialOutputMode: MessageOutputMode.cover,
      chatMetaRepository: _TestChatMetaRepository(),
    );

    final fields = find.byType(TextField);
    expect(fields, findsNWidgets(2));

    await tester.enterText(fields.at(0), 'Cover draft');
    await tester.enterText(fields.at(1), 'Secret draft');
    await tester.pump();

    expect(find.byKey(_coverClearButtonKey), findsOneWidget);
    expect(find.byKey(_secretClearButtonKey), findsOneWidget);
    expect(tester.takeException(), isNull);
  });
}

const _coverClearButtonKey = ValueKey<String>('chat_composer_clear_cover');
const _secretClearButtonKey = ValueKey<String>('chat_composer_clear_secret');

List<bool> _composerModeSelection(WidgetTester tester) {
  final toggle = tester.widget<ToggleButtons>(find.byType(ToggleButtons).first);
  return toggle.isSelected;
}

Future<void> _pumpChat(
  WidgetTester tester, {
  Locale locale = const Locale('en'),
  Size size = const Size(390, 844),
  MessageOutputMode? initialOutputMode,
  String? initialSecret,
  String? initialCover,
  RemoteIdentity contact = _contact,
  KeyboardPhotoSource? keyboardPhoto,
  required _TestChatMetaRepository chatMetaRepository,
  MessagesRepository? messagesRepository,
  List<Override> extraOverrides = const [],
}) async {
  addTearDown(() {
    tester.view.resetPhysicalSize();
    tester.view.resetDevicePixelRatio();
  });
  tester.view.devicePixelRatio = 1.0;
  tester.view.physicalSize = size;
  await tester.pumpWidget(
    ProviderScope(
      overrides: [
        chatMetaRepositoryProvider.overrideWithValue(chatMetaRepository),
        messagesRepositoryProvider.overrideWithValue(
            messagesRepository ?? _EmptyMessagesRepository()),
        ...extraOverrides,
      ],
      child: MaterialApp(
        builder: (context, child) =>
            TooltipVisibility(visible: false, child: child!),
        locale: locale,
        supportedLocales: AppStrings.supportedLocales,
        localizationsDelegates: GlobalMaterialLocalizations.delegates,
        home: ChatView(
          contact: contact,
          embedded: keyboardPhoto == null,
          keyboardPhoto: keyboardPhoto,
          initialOutputMode: initialOutputMode,
          initialCover: initialCover,
          initialSecret: initialSecret,
        ),
      ),
    ),
  );
  await tester.pump();
}

const _contact = RemoteIdentity(
  identityId: 'contact-a',
  publicKeyBase64: 'public-key',
  fingerprint: 'AA-BB-CC',
  displayName: 'Contact A',
  verified: true,
);

class _TestChatMetaRepository extends ChatMetaRepository {
  _TestChatMetaRepository({Map<String, dynamic>? settings})
      : _settings = settings,
        super(identityId: 'me');

  final Map<String, dynamic>? _settings;
  String? savedOutputMode;
  bool? savedExcludeFromBackups;

  @override
  Future<Map<String, dynamic>?> getChatSettings({
    required String chatId,
  }) async {
    final settings = _settings;
    if (settings == null) return null;
    return Map<String, dynamic>.from(settings);
  }

  @override
  Future<void> saveChatSettings({
    required String chatId,
    required String outputMode,
    required int? expiryMinutes,
    required bool deleteAfterRead,
    required bool excludeFromBackups,
  }) async {
    savedOutputMode = outputMode;
    savedExcludeFromBackups = excludeFromBackups;
  }
}

class _EmptyMessagesRepository extends MessagesRepository {
  @override
  Stream<List<MessageRecord>> watchThread(
    String contactId, {
    int limit = 50,
  }) async* {
    yield const <MessageRecord>[];
  }

  @override
  Future<void> purgeReadDeleteAfterReadFor(String peerId) async {}

  @override
  void dispose() {}
}

class _RecordingClipboardService extends ClipboardService {
  _RecordingClipboardService({this.throwOnWrite = false});

  final bool throwOnWrite;
  String? lastWritten;

  @override
  Future<void> writeText(String value) async {
    if (throwOnWrite) throw StateError('clipboard unavailable');
    lastWritten = value;
  }
}

class _RecordingExternalShare {
  _RecordingExternalShare({this.throwOnShare = false});

  final bool throwOnShare;
  String? lastShared;
  bool? forceStegoCover;

  Future<ShareResult> call(
    BuildContext context,
    String text, {
    required bool forceStegoCover,
  }) async {
    if (throwOnShare) throw StateError('sharing unavailable');
    lastShared = text;
    this.forceStegoCover = forceStegoCover;
    return const ShareResult('', ShareResultStatus.success);
  }
}

class _ExportHomeController extends HomeController {
  _ExportHomeController(super.ref);

  @override
  bool isProtocolV3Contact(RemoteIdentity contact) => false;

  @override
  Future<
      ({
        EncryptedMessage message,
        bool isFsEncrypted,
        FsMessageClassification classification,
      })> encryptForRecipient({
    required String secretText,
    required RemoteIdentity recipient,
    int? expireAfter,
    bool deleteAfterRead = false,
    bool backupExcluded = false,
    bool selfCopy = false,
  }) async {
    return (
      message: EncryptedMessage(
        version: 2,
        senderId: 'me',
        recipientId: recipient.identityId,
        nonceBase64: base64Encode(List<int>.filled(12, 1)),
        ciphertextBase64: base64Encode(List<int>.filled(32, 2)),
      ),
      isFsEncrypted: false,
      classification: FsMessageClassification.legacy,
    );
  }

  @override
  String buildTextPayload(EncryptedMessage encrypted) => 'prepared-test-output';

  @override
  Future<String?> currentKeyTag() async => null;

  @override
  Future<void> persistMessageRecord(MessageRecord message) async {}
}
