import 'dart:io';
import 'package:layergram/ui/passphrase_button.dart';
import 'dart:convert';
import 'package:flutter/material.dart';
import 'package:layergram/l10n/app_strings.dart';
import 'package:layergram/features/settings/widgets/data_reset_section.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:hive/hive.dart';
import 'package:layergram/core/crypto/models.dart';
import 'package:layergram/core/providers.dart';
import 'package:layergram/core/storage/local_database.dart';
import 'package:layergram/core/storage/secure_storage.dart';
import 'package:layergram/features/settings/data_reset_controller.dart';

class _Storage extends SecureStorageService {
  final values = <String, String>{};
  @override
  Future<String?> read(String key) async => values[key];
  @override
  Future<void> write(String key, String value) async {
    values[key] = value;
  }

  @override
  Future<void> delete(String key) async {
    values.remove(key);
  }
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  late Directory dir;
  late ProviderContainer container;
  late LocalIdentity local;
  late _Storage store;
  late DataResetController resets;
  const item = MessageRecord(
      id: 'same',
      senderId: 'one',
      recipientId: 'two',
      direction: 'incoming',
      timestamp: 17,
      text: 'original');
  Future<void> ready() async {
    await container.read(originalKeyTagProvider.future);
    await container
        .read(messagesRepositoryProvider)
        .waitForReadyContext()
        .timeout(const Duration(seconds: 5));
  }

  Future<void> toggle(bool alternate) async {
    final notifier = container.read(passphraseProvider.notifier);
    if (alternate) {
      await notifier.activate(local.mnemonic, 'synthetic alternate',
          derivationVersion: local.derivationVersion);
    } else {
      await notifier.deactivate();
    }
    await ready();
  }

  setUp(() async {
    dir = await Directory.systemTemp.createTemp('layergram-reset-');
    Hive.init(dir.path);
    for (final box in [
      LocalDatabase.messagesBoxName,
      LocalDatabase.chatMetaBoxName,
      LocalDatabase.identitiesBoxName
    ]) {
      await Hive.openBox<Map>(box);
    }
    store = _Storage();
    container = ProviderContainer(overrides: [
      secureStorageProvider.overrideWithValue(store),
      protocolV3IdentityEnabledProvider.overrideWithValue(false),
      protocolV3MessagingEnabledProvider.overrideWithValue(false),
    ]);
    await container.read(localStorageSecurityProvider).ensureCurrentLayout();
    local = await container.read(identityManagerProvider).createNewIdentity();
    container.read(activeIdentityIdProvider.notifier).state = local.identityId;
    container.read(appLockStateReadyProvider.notifier).state = true;
    await ready();
    resets = container.read(dataResetControllerProvider);
    await container.read(messagesRepositoryProvider).add(item);
  });
  tearDown(() async {
    container.dispose();
    await Future<void>.delayed(Duration.zero);
    await Hive.close();
    await dir.delete(recursive: true);
  });

  testWidgets(
      'full reset stays disabled until RESET and cancellation preserves history',
      (tester) async {
    final strings =
        jsonDecode(File('assets/translations/en.json').readAsStringSync())
            as Map<String, dynamic>;
    AppStrings.registerStrings({'en': strings.cast<String, String>()});
    await tester.pumpWidget(UncontrolledProviderScope(
        container: container,
        child: const MaterialApp(
            home: Scaffold(
                body: SingleChildScrollView(child: DataResetSection())))));
    final tile = find.byKey(const ValueKey('reset-installation'));
    await tester.ensureVisible(tile);
    await tester.tap(tile);
    await tester.pump();
    await tester.runAsync(() async {
      await Future<void>.delayed(Duration.zero);
    });
    await tester.pump();
    await tester.runAsync(() async {
      await Future<void>.delayed(Duration.zero);
    });
    await tester.pumpAndSettle();
    final confirm = find.byKey(const ValueKey('reset-commit'));
    expect(tester.widget<FilledButton>(confirm).onPressed, isNull);
    await tester.enterText(find.byType(TextField), 'reset');
    await tester.pump();
    expect(tester.widget<FilledButton>(confirm).onPressed, isNull);
    await tester.enterText(find.byType(TextField), 'RESET');
    await tester.pump();
    expect(tester.widget<FilledButton>(confirm).onPressed, isNotNull);
    await tester.tap(find.text(strings['cancel'] as String));
    await tester.pumpAndSettle();
    expect(confirm, findsNothing);
    expect(Hive.box<Map>(LocalDatabase.messagesBoxName).length, 1);
  });

  for (final alternate in [false, true]) {
    test(
        'lock revokes history access without rewriting data, alternate=$alternate',
        () async {
      if (alternate) {
        await toggle(true);
        await container
            .read(messagesRepositoryProvider)
            .add(item.copyWith(text: 'alternate'));
      }
      final repo = container.read(messagesRepositoryProvider);
      final box = Hive.box<Map>(LocalDatabase.messagesBoxName);
      final before = box.toMap();
      final lease = await repo.acquireContextLease();
      container.read(appNeedsUnlockProvider.notifier).state = true;
      await expectLater(repo.getAllMessagesInContext(lease), throwsStateError);
      await expectLater(repo.acquireContextLease(), throwsStateError);
      expect(await repo.getAllMessages(), isEmpty);
      expect(box.toMap(), before);
      container.read(appNeedsUnlockProvider.notifier).state = false;
      await ready();
      await expectLater(repo.getAllMessagesInContext(lease), throwsStateError);
      final fresh = await repo.acquireContextLease();
      expect((await repo.getAllMessagesInContext(fresh)).single.text,
          alternate ? 'alternate' : 'original');
      expect(box.toMap(), before);
    });
  }

  testWidgets(
      'generated passphrase requires confirmation and is cleared by lock',
      (tester) async {
    final strings =
        jsonDecode(File('assets/translations/en.json').readAsStringSync())
            as Map<String, dynamic>;
    AppStrings.registerStrings({'en': strings.cast<String, String>()});
    await tester.pumpWidget(UncontrolledProviderScope(
        container: container,
        child: const MaterialApp(home: Scaffold(body: PassphraseButton()))));
    await tester.tap(find.byIcon(Icons.key));
    await tester.pumpAndSettle();
    await tester.tap(find.byIcon(Icons.casino_outlined));
    await tester.pumpAndSettle();
    final fields = find.byType(TextField);
    final first = tester.widget<TextField>(fields.first);
    expect(first.enableIMEPersonalizedLearning, false);
    expect(first.controller!.text.length, 22);
    expect(tester.widget<TextButton>(find.byType(TextButton).last).onPressed,
        isNull);
    await tester.enterText(fields.last, first.controller!.text);
    await tester.pump();
    expect(tester.widget<TextButton>(find.byType(TextButton).last).onPressed,
        isNotNull);
    container.read(appNeedsUnlockProvider.notifier).state = true;
    await tester.pumpAndSettle();
    expect(first.controller!.text, isEmpty);
    expect(fields, findsOneWidget);
    expect(tester.widget<TextField>(fields).enabled, false);
  });

  test('lock drops contacts, chat settings and cached plaintext until unlock',
      () async {
    final cache = container.read(fsPlaintextCacheProvider);
    final meta = container.read(chatMetaRepositoryProvider);
    final contacts = container.read(identitiesRepositoryProvider);
    await contacts.waitForReadyContext();
    await contacts.upsertRemoteIdentity(const RemoteIdentity(
        identityId: 'remote',
        publicKeyBase64: 'public',
        fingerprint: 'test',
        displayName: 'contact'));
    await meta.saveChatSettings(
        chatId: 'remote',
        outputMode: 'text',
        expiryMinutes: null,
        deleteAfterRead: false,
        excludeFromBackups: false);
    expect(await meta.getChatSettings(chatId: 'remote'), isNotNull);
    cache.put('sample', 'plain');
    container.read(appNeedsUnlockProvider.notifier).state = true;
    cache.put('late', 'plain');
    expect(cache.get('sample'), isNull);
    expect(cache.get('late'), isNull);
    expect(await contacts.getRemoteById('remote'), isNull);
    expect(await meta.getChatSettings(chatId: 'remote'), isNull);
    container.read(appNeedsUnlockProvider.notifier).state = false;
    await contacts.waitForReadyContext();
    expect(await contacts.getRemoteById('remote'), isNotNull);
    expect(await meta.getChatSettings(chatId: 'remote'), isNotNull);
    cache.put('new', 'plain');
    expect(cache.get('new'), 'plain');
    await toggle(true);
    expect(cache.get('new'), isNull);
  });

  test('a lock cycle invalidates a prior confirmation', () async {
    final reset = await resets.prepare(ResetAction.installation);
    container.read(appNeedsUnlockProvider.notifier).state = true;
    container.read(appNeedsUnlockProvider.notifier).state = false;
    await expectLater(reset(), throwsStateError);
    await ready();
    expect(
        (await container.read(messagesRepositoryProvider).getAllMessages())
            .single
            .text,
        'original');
  });

  test(
      'confirmation expires on key change and active history deletion preserves the base',
      () async {
    final old = await resets.prepare(ResetAction.history);
    await toggle(true);
    await container
        .read(messagesRepositoryProvider)
        .add(item.copyWith(text: 'alternate'));
    await expectLater(old(), throwsStateError);
    await expectLater(resets.prepare(ResetAction.identity), throwsStateError);
    expect(
        (await container.read(messagesRepositoryProvider).getAllMessages())
            .single
            .text,
        'alternate');
    final clear = await resets.prepare(ResetAction.history);
    await clear();
    await expectLater(clear(), throwsStateError);
    expect(await container.read(messagesRepositoryProvider).getAllMessages(),
        isEmpty);
    await toggle(false);
    expect(
        (await container.read(messagesRepositoryProvider).getAllMessages())
            .single
            .text,
        'original');
    await toggle(true);
    expect(await container.read(messagesRepositoryProvider).getAllMessages(),
        isEmpty);
  });
  test(
      'identity removal keeps sealed history and permits restore without deleting other contexts',
      () async {
    await toggle(true);
    await container
        .read(messagesRepositoryProvider)
        .add(item.copyWith(text: 'alternate'));
    await toggle(false);
    await (await resets.prepare(ResetAction.identity))();
    expect(await container.read(localIdentityVaultProvider).read(), isNull);
    expect(Hive.box<Map>(LocalDatabase.messagesBoxName).length, 2);
    final restored = await container
        .read(identityManagerProvider)
        .restoreIdentityFromMnemonic(local.mnemonic,
            derivationVersion: local.derivationVersion);
    container.read(activeIdentityIdProvider.notifier).state =
        restored.identityId;
    await ready();
    expect(
        (await container.read(messagesRepositoryProvider).getAllMessages())
            .single
            .text,
        'original');
    await toggle(true);
    expect(
        (await container.read(messagesRepositoryProvider).getAllMessages())
            .single
            .text,
        'alternate');
  });
  test(
      'only explicit installation reset deletes every box and the installation key',
      () async {
    await toggle(true);
    await container
        .read(messagesRepositoryProvider)
        .add(item.copyWith(text: 'alternate'));
    await toggle(false);
    await Hive.box<Map>(LocalDatabase.chatMetaBoxName)
        .put('other', {'foreign': true});
    store.values['unrelated'] = 'untouched';
    await (await resets.prepare(ResetAction.installation))();
    expect(await container.read(localIdentityVaultProvider).read(), isNull);
    expect(store.values['layergram_db_master_key_v2'], isNull);
    expect(store.values['unrelated'], 'untouched');
    for (final box in [
      LocalDatabase.messagesBoxName,
      LocalDatabase.chatMetaBoxName,
      LocalDatabase.identitiesBoxName
    ]) {
      expect(Hive.box<Map>(box).isEmpty, isTrue);
    }
  });
}
