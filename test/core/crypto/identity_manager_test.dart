import 'dart:convert';
import 'dart:io';

import 'package:cryptography/cryptography.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:hive/hive.dart';

import 'package:layergram/core/crypto/identity_manager.dart';
import 'package:layergram/core/crypto/models.dart';
import 'package:layergram/core/crypto/seed_service.dart';
import 'package:layergram/core/crypto/sealed_map_cipher.dart';
import 'package:layergram/core/storage/ios_installation_boundary.dart';
import 'package:layergram/core/storage/local_database.dart';
import 'package:layergram/core/storage/local_identity_vault.dart';
import 'package:layergram/core/storage/local_storage_security_service.dart';
import 'package:layergram/core/storage/secure_storage.dart';
import 'package:layergram/core/storage/messages_repository.dart';

class InMemorySecureStorageService extends SecureStorageService {
  int rootWrites = 0;
  bool dropIdentity = false;
  bool rejectWrites = false;
  final Map<String, String> _values = <String, String>{};

  @override
  Future<void> write(String key, String value) async {
    if (rejectWrites) {
      throw StateError('Secure storage temporarily unavailable');
    }
    if (key == 'layergram_db_master_key_v2') rootWrites++;
    if (key == LocalIdentityVault.storageKey && dropIdentity) return;
    _values[key] = value;
  }

  @override
  Future<String?> read(String key) async {
    return _values[key];
  }

  @override
  Future<void> delete(String key) async {
    _values.remove(key);
  }

  @override
  Future<void> deleteAll() async {
    _values.clear();
  }
}

void main() {
  late Directory tmpDir;
  late InMemorySecureStorageService secureStorage;
  late LocalIdentityVault vault;
  late SeedService seedService;
  late IdentityManager manager;
  late LocalStorageSecurityService storageSecurity;

  setUpAll(() async {
    TestWidgetsFlutterBinding.ensureInitialized();
    tmpDir = await Directory.systemTemp.createTemp('layergram_identity_mgr_');
    Hive.init(tmpDir.path);
    await Hive.openBox<Map>(LocalDatabase.identitiesBoxName);
    await Hive.openBox<Map>(LocalDatabase.messagesBoxName);
    await Hive.openBox<Map>(LocalDatabase.chatMetaBoxName);
  });

  tearDownAll(() async {
    await Hive.close();
    await tmpDir.delete(recursive: true);
  });

  setUp(() async {
    await Hive.box<Map>(LocalDatabase.identitiesBoxName).clear();
    await Hive.box<Map>(LocalDatabase.messagesBoxName).clear();
    await Hive.box<Map>(LocalDatabase.chatMetaBoxName).clear();
    secureStorage = InMemorySecureStorageService();
    vault = LocalIdentityVault(secureStorage: secureStorage);
    seedService = SeedService();
    manager = IdentityManager(
      seedService: seedService,
      localIdentityVault: vault,
    );
    storageSecurity = LocalStorageSecurityService(
      secureStorage: secureStorage,
      localIdentityVault: vault,
    );
  });

  group('iOS keyboard mirror after reinstall', () {
    Future<void> checkEmpty(Future<void> Function() isolate) =>
        IosInstallationBoundary.isolateKeyboardOrphanIfEmpty(
            secureStorage: secureStorage, isolate: isolate);

    test('an empty install can restore and later launches preserve custody',
        () async {
      var pending = true;
      final guarded = IdentityManager(
        seedService: seedService,
        localIdentityVault: vault,
        beforeIdentityMutation: () async {
          if (pending) throw StateError('Identity required for recovery');
        },
      );
      final phrase = seedService.generateMnemonic();
      await expectLater(guarded.restoreIdentityFromMnemonic(phrase),
          throwsA(isA<IdentityChangeBlocked>()));
      await checkEmpty(() async {
        pending = false;
      });
      await guarded.restoreIdentityFromMnemonic(phrase);
      await checkEmpty(() async => fail('Existing identity must be preserved'));
      expect((await vault.read())?.mnemonic, phrase);
    });

    test('malformed identity and any private data prevent isolation', () async {
      Future<void> unexpected() async => fail('Not an empty installation');
      await secureStorage.write(LocalIdentityVault.storageKey, 'invalid');
      await checkEmpty(unexpected);
      await secureStorage.delete(LocalIdentityVault.storageKey);
      for (final name in [
        LocalDatabase.messagesBoxName,
        LocalDatabase.identitiesBoxName,
        LocalDatabase.chatMetaBoxName
      ]) {
        final box = Hive.box<Map>(name);
        await box.put('record', {'encryptedRecord': 'existing'});
        await checkEmpty(unexpected);
        await box.clear();
      }
      await expectLater(checkEmpty(() async => throw StateError('unavailable')),
          throwsStateError);
    });
  });

  group('IdentityManager', () {
    test('24 words with mobile separators restore the same identity', () async {
      final original = await manager.createNewIdentity();
      final words = original.mnemonic.split(' ');
      expect(words, hasLength(24));
      final input = '  ${words.take(12).join("  ")}\r\n'
          '${words.skip(12).join("\u00a0\t")}\n';
      final restored =
          await manager.restoreIdentityFromMnemonic(input.toUpperCase());
      expect(restored.identityId, original.identityId);
      expect((await vault.read())?.mnemonic, original.mnemonic);
    });

    test('wrong 24-word checksum never replaces the existing identity',
        () async {
      final original = await manager.createNewIdentity();
      final invalid = List.filled(24, 'abandon').join(' ');
      await expectLater(
          manager.restoreIdentityFromMnemonic(invalid), throwsArgumentError);
      expect((await vault.read())?.identityId, original.identityId);
    });

    test(
        'creates a new identity in the secure vault and derives the private key on demand',
        () async {
      final created = await manager.createNewIdentity(displayName: 'Alice');

      final storedRaw = await secureStorage.read(LocalIdentityVault.storageKey);
      expect(storedRaw, isNotNull);
      expect(Hive.box<Map>(LocalDatabase.identitiesBoxName).isEmpty, isTrue);

      final loaded = await manager.getLocalIdentity();
      expect(loaded?.identityId, created.identityId);
      expect(loaded?.displayName, 'Alice');
      expect(loaded?.mnemonic, created.mnemonic);
      expect(loaded?.derivationVersion, IdentityDerivationVersion.v2);
      expect(
          loaded?.derivationAlgorithm, IdentityDerivationVersion.v2.algorithm);

      final privateKeyBase64 = await manager.getLocalPrivateKeyBase64();
      final expectedPrivateKey = base64Encode(
        await seedService.deriveIdentityPrivateKey(
          seedService.mnemonicToSeed(created.mnemonic),
          version: IdentityDerivationVersion.v2,
        ),
      );
      expect(privateKeyBase64, expectedPrivateKey);
    });

    test('restores and clears the secure local identity vault', () async {
      const mnemonic =
          'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';

      final restored = await manager.restoreIdentityFromMnemonic(
        mnemonic,
        displayName: 'Recovered',
      );
      expect(restored.displayName, 'Recovered');
      expect(restored.derivationVersion, IdentityDerivationVersion.v2);
      expect(
          restored.derivationAlgorithm, IdentityDerivationVersion.v2.algorithm);

      await manager.clearLocalIdentity();

      expect(await manager.getLocalIdentity(), isNull);
      expect(await secureStorage.read(LocalIdentityVault.storageKey), isNull);
    });

    test('does not persist a partial identity when v3 runtime is gated',
        () async {
      const mnemonic =
          'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';

      await expectLater(
        manager.restoreIdentityFromMnemonic(
          mnemonic,
          derivationVersion: IdentityDerivationVersion.v3,
        ),
        throwsUnsupportedError,
      );
      expect(await manager.getLocalIdentity(), isNull);
      expect(await secureStorage.read(LocalIdentityVault.storageKey), isNull);
    });

    test(
        'restores the same mnemonic deterministically for the selected derivation version',
        () async {
      const mnemonic =
          'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';

      final restoredV1 = await manager.restoreIdentityFromMnemonic(
        mnemonic,
        displayName: 'Recovered',
        derivationVersion: IdentityDerivationVersion.v1,
      );
      final restoredV1Again = await manager.restoreIdentityFromMnemonic(
        mnemonic,
        displayName: 'Recovered Again',
        derivationVersion: IdentityDerivationVersion.v1,
      );
      final restoredV2 = await manager.restoreIdentityFromMnemonic(
        mnemonic,
        displayName: 'Recovered V2',
        derivationVersion: IdentityDerivationVersion.v2,
      );
      final restoredV2Again = await manager.restoreIdentityFromMnemonic(
        mnemonic,
        displayName: 'Recovered V2 Again',
        derivationVersion: IdentityDerivationVersion.v2,
      );

      expect(restoredV1.identityId, restoredV1Again.identityId);
      expect(restoredV1.fingerprint, restoredV1Again.fingerprint);
      expect(restoredV2.identityId, restoredV2Again.identityId);
      expect(restoredV2.fingerprint, restoredV2Again.fingerprint);
      expect(restoredV2.identityId, isNot(restoredV1.identityId));
      expect(restoredV2.fingerprint, isNot(restoredV1.fingerprint));
      expect(restoredV2.derivationVersion, IdentityDerivationVersion.v2);
    });

    test(
        'derives stored local private keys using the saved legacy v1 version without upgrading',
        () async {
      const mnemonic =
          'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
      final seed = seedService.mnemonicToSeed(mnemonic);
      final legacyPrivateKey = seedService.derivePrivateKeyV1(seed);
      final pair = await X25519().newKeyPairFromSeed(legacyPrivateKey);
      final publicKey = await pair.extractPublicKey();

      final legacyIdentity = LocalIdentity(
        identityId: 'LEGACY-V1',
        publicKeyBase64: base64Encode(publicKey.bytes),
        fingerprint: 'AA-BB-CC-DD',
        displayName: 'Legacy User',
        mnemonic: mnemonic,
        derivationVersion: IdentityDerivationVersion.v1,
        derivationAlgorithm: IdentityDerivationVersion.v1.algorithm,
      );
      await vault.save(legacyIdentity);

      final privateKeyBase64 = await manager.getLocalPrivateKeyBase64();
      final loaded = await manager.getLocalIdentity();

      expect(privateKeyBase64, base64Encode(legacyPrivateKey));
      expect(loaded?.derivationVersion, IdentityDerivationVersion.v1);
      expect(
          loaded?.derivationAlgorithm, IdentityDerivationVersion.v1.algorithm);
    });

    test('parallel first reads share one root and refuse unknown layouts',
        () async {
      await secureStorage.write('layergram_storage_layout_version', '3');
      await expectLater(
          storageSecurity.ensureCurrentLayout(), throwsStateError);
      expect(secureStorage.rootWrites, 0);
      await secureStorage.delete('layergram_storage_layout_version');
      final contexts = await Future.wait(
          List.generate(8, (_) => storageSecurity.contextForIdentity('same')));
      expect(secureStorage.rootWrites, 1);
      expect(contexts.map((c) => c!.scopeToken).toSet(), hasLength(1));
      for (final c in contexts) {
        c!.destroy();
      }
    });

    test('sealed history survives unavailable and malformed installation keys',
        () async {
      await storageSecurity.ensureCurrentLayout();
      const key = 'layergram_db_master_key_v2';
      final saved = (await secureStorage.read(key))!;
      final box = Hive.box<Map>(LocalDatabase.messagesBoxName);
      await box.put('opaque', {'encryptedRecord': 'preserve'});
      final before = box.toMap();
      await secureStorage.delete(key);
      await expectLater(
          storageSecurity.ensureCurrentLayout(), throwsStateError);
      expect(await secureStorage.read(key), isNull);
      await secureStorage.write(key, 'AA');
      await expectLater(
          storageSecurity.ensureCurrentLayout(), throwsStateError);
      expect(await secureStorage.read(key), 'AA');
      await secureStorage.write(key, saved);
      await storageSecurity.ensureCurrentLayout();
      expect(box.toMap(), before);
    });

    test('missing layout marker preserves sealed history and its routing key',
        () async {
      await storageSecurity.ensureCurrentLayout();
      final key = SecretKey(List.filled(32, 7));
      Future<MessagesRepository> open() async {
        final context = (await storageSecurity.contextForIdentity('owner'))!;
        final repo = MessagesRepository();
        addTearDown(repo.dispose);
        await repo.setActiveContext(
            scopeToken: context.scopeToken,
            storageKey: key,
            messageRoutingKey: context.messageRoutingKey);
        context.destroy();
        return repo;
      }

      final repo = await open();
      await repo.add(const MessageRecord(
          id: 'keep',
          senderId: 'one',
          recipientId: 'two',
          direction: 'incoming',
          timestamp: 42,
          text: 'retained'));
      final ctx = (await storageSecurity.contextForIdentity('owner'))!;
      final contacts = Hive.box<Map>(LocalDatabase.identitiesBoxName);
      final meta = Hive.box<Map>(LocalDatabase.chatMetaBoxName);
      final contactsId = 'r|${ctx.scopeToken}';
      final metaId = 't|${ctx.scopeToken}';
      final contact = {
        'encryptedRecord': await SealedMapCipher.encrypt(record: {
          'contacts': ['one']
        }, key: ctx.contactsKey)
      };
      final chat = {
        'encryptedRecord': await SealedMapCipher.encrypt(
            record: {'pinned': 42}, key: ctx.chatMetaKey)
      };
      await contacts.put(contactsId, contact);
      await meta.put(metaId, chat);
      final messages = Hive.box<Map>(LocalDatabase.messagesBoxName);
      final auxId = 'm|${ctx.scopeToken}|rAAAAAAAAAAAAAAAAAAAAAA';
      final aux = {...contact, 'a': true, '_rid': 'legacy'};
      await messages.put(auxId, aux);
      ctx.destroy();
      await secureStorage.delete('layergram_storage_layout_version');
      await storageSecurity.ensureCurrentLayout();
      expect(contacts.get(contactsId), contact);
      expect(meta.get(metaId), chat);
      expect(messages.get(auxId), aux);
      expect((await (await open()).getAllMessages()).single.text, 'retained');
    });

    test(
        'bootstraps legacy layout by migrating local identity to secure storage and clearing Hive boxes',
        () async {
      final legacyIdentity = <String, dynamic>{
        'identityId': 'LEGACY',
        'publicKeyBase64': base64Encode(List<int>.filled(32, 7)),
        'fingerprint': 'AA-BB-CC-DD',
        'displayName': 'Legacy User',
        'mnemonic':
            'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about',
      };

      await Hive.box<Map>(LocalDatabase.identitiesBoxName)
          .put('__local_identity__', legacyIdentity);
      await Hive.box<Map>(LocalDatabase.messagesBoxName)
          .put('legacy-message', {'plaintext': true});
      await Hive.box<Map>(LocalDatabase.chatMetaBoxName)
          .put('legacy-meta', {'plaintext': true});

      secureStorage.rejectWrites = true;
      await expectLater(
          storageSecurity.ensureCurrentLayout(), throwsStateError);
      expect(
          Hive.box<Map>(LocalDatabase.identitiesBoxName)
              .get('__local_identity__'),
          legacyIdentity);
      expect(
          await secureStorage.read('layergram_storage_layout_version'), isNull);
      secureStorage.rejectWrites = false;
      secureStorage.dropIdentity = true;
      await expectLater(
          storageSecurity.ensureCurrentLayout(), throwsStateError);
      expect(
          Hive.box<Map>(LocalDatabase.identitiesBoxName)
              .get('__local_identity__'),
          legacyIdentity);
      secureStorage.dropIdentity = false;
      await storageSecurity.ensureCurrentLayout();

      final migrated = await vault.read();
      expect(migrated?.identityId, 'LEGACY');
      expect(migrated?.derivationVersion, IdentityDerivationVersion.v1);
      expect(migrated?.derivationAlgorithm,
          IdentityDerivationVersion.v1.algorithm);
      expect(
        Hive.box<Map>(LocalDatabase.identitiesBoxName).isEmpty,
        isTrue,
      );
      expect(
        Hive.box<Map>(LocalDatabase.messagesBoxName).isEmpty,
        isTrue,
      );
      expect(
        Hive.box<Map>(LocalDatabase.chatMetaBoxName).isEmpty,
        isTrue,
      );
    });
  });
}
