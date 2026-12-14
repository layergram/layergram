import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:hive/hive.dart';
import 'package:layergram/core/crypto/models.dart';
import 'package:layergram/core/crypto/sealed_map_cipher.dart';
import 'package:layergram/core/storage/local_database.dart';
import 'package:layergram/core/storage/messages_repository.dart';
import 'package:layergram/core/storage/message_archive.dart';

void main() {
  late Directory tmp;
  late Box<Map> box;
  final primary = SecretKey(List.filled(32, 1));
  final alternate = SecretKey(List.filled(32, 2));
  final routing = Uint8List.fromList(List.filled(32, 3));
  const scope = 'abcdefghijklmnop';
  const legacy = 'm|$scope|rAAAAAAAAAAAAAAAAAAAAAA';
  const message = MessageRecord(
      id: 'original',
      senderId: 'sender',
      recipientId: 'recipient',
      direction: 'incoming',
      timestamp: 123,
      text: 'secret',
      ciphertextBase64: 'cipher');
  final body = base64Encode(Uint8List(250000));

  Future<MessagesRepository> open(SecretKey key, {bool other = false}) async {
    final repo = MessagesRepository();
    addTearDown(repo.dispose);
    await repo.setActiveContext(
        scopeToken: other ? 'other' : scope,
        storageKey: key,
        messageRoutingKey: other ? Uint8List(32) : routing);
    return repo;
  }

  setUp(() async {
    tmp = await Directory.systemTemp.createTemp('lg-archive-');
    Hive.init(tmp.path);
    box = await Hive.openBox<Map>(LocalDatabase.messagesBoxName);
  });
  tearDown(() async {
    await Hive.close();
    await tmp.delete(recursive: true);
  });

  test('padding bands hide small changes and bound aggregate overhead', () {
    final minimum = MessageArchive.paddedMinimum;
    expect(minimum(100), minimum(8100));
    expect(minimum(270000), minimum(291000));
    expect(minimum(5400000), minimum(5700000));
    const maxBlock = 96 * 1024 + 44;
    for (final n in [
      28,
      8192,
      8193,
      65536,
      maxBlock - 1,
      maxBlock,
      maxBlock + 1,
      131072,
      262143,
      262144,
      1 << 20,
      1 << 24,
      (1 << 28) + 1
    ]) {
      final padded = minimum(n);
      expect(padded, inInclusiveRange(n, n + 1048575));
      expect(padded > maxBlock, n > maxBlock);
    }
  });

  test(
      'legacy upgrade is lazy, tolerates interrupted cleanup and preserves locked records',
      () async {
    final original = {
      'encryptedRecord': await SealedMapCipher.encrypt(record: {
        'messages': [message.copyWith(imageBody: body).toMap()]
      }, key: primary)
    };
    await box.put(legacy, original);
    final locked = await open(alternate);
    await locked.add(message);
    final residual = box.keys.singleWhere((k) => k != legacy);
    final before = box.get(residual)!['encryptedRecord'];
    final repo = await open(primary);
    expect((await repo.getAllMessages()).single.imageBody, body);
    expect(box.get(legacy), original);
    await repo.markRead('original');
    expect(box.containsKey(legacy), isFalse);
    expect(box.length, greaterThan(4));
    final prefixes = <String>{};
    for (final k in box.keys.cast<String>()) {
      expect(k, isNot(startsWith('m|$scope|')));
      expect(prefixes.add(k.split('|')[1]), isTrue);
      expect(box.get(k)!.keys, ['encryptedRecord']);
      final raw = box.get(k)!['encryptedRecord'] as String;
      expect(base64Url.decode(base64Url.normalize(raw)).length,
          inInclusiveRange(8192 + 44, 98304 + 44));
    }
    await box.put(legacy, original);
    await box.close();
    box = await Hive.openBox<Map>(LocalDatabase.messagesBoxName);
    final restored = await open(primary);
    final saved = (await restored.getAllMessages()).single;
    expect(saved.readAt, isNotNull);
    expect(saved.imageBody, body);
    expect(box.containsKey(legacy), isFalse);
    await restored.stripEncryptedPlaintextAcrossKnownContexts();
    expect(box.get(residual)!['encryptedRecord'], before);
    final clean = (await (await open(primary)).getAllMessages()).single;
    expect(clean.text, isNull);
    expect(clean.imageBody, body);
    expect(
        (await (await open(alternate)).getAllMessages()).single.text, 'secret');
    await restored.stripEncryptedPlaintextAcrossKnownContexts(
        additionalStorageKeys: [alternate]);
    expect(
        (await (await open(alternate)).getAllMessages()).single.text, isNull);
  });

  test(
      'large text and images share envelopes, history reset is limited to one active key',
      () async {
    final repo = await open(primary);
    await repo.add(message.copyWith(text: body));
    final previous = box.keys.toSet();
    expect(previous.length, greaterThan(3));
    final restored = await open(primary);
    expect((await restored.getAllMessages()).single.text, body);
    await restored.add(message);
    expect(box.length, 1);
    await (await open(alternate)).add(message.copyWith(imageBody: body));
    final other = await open(primary, other: true);
    expect(await other.getAllMessages(), isEmpty);
    await other.add(message);
    final before = box.length;
    await restored.clearAll();
    expect(box.length, before - 1);
    expect((await (await open(alternate)).getAllMessages()).single.imageBody,
        body);
    expect(await (await open(primary)).getAllMessages(), isEmpty);
    expect(
        (await (await open(primary, other: true)).getAllMessages()).single.text,
        'secret');
  });

  test('missing or altered block fails closed without replacing the archive',
      () async {
    final repo = await open(primary);
    await repo.add(message.copyWith(imageBody: body));
    String? piece;
    for (final k in box.keys.cast<String>()) {
      if (await SealedMapCipher.decrypt(
              encryptedRecord: box.get(k)!['encryptedRecord'] as String,
              key: primary) ==
          null) {
        piece = k;
        break;
      }
    }
    final original = box.get(piece!)!;
    await box.delete(piece);
    await expectLater(open(primary), throwsFormatException);
    final raw = original['encryptedRecord'] as String;
    await box.put(piece, {
      'encryptedRecord': (raw.startsWith('A') ? 'B' : 'A') + raw.substring(1)
    });
    await expectLater(
        open(primary), throwsA(isA<SecretBoxAuthenticationError>()));
    await expectLater(repo.stripEncryptedPlaintextAcrossKnownContexts(),
        throwsA(isA<SecretBoxAuthenticationError>()));
    await box.put(piece, original);
    expect(
        (await (await open(primary)).getAllMessages()).single.imageBody, body);
  });
}
