import 'dart:io';
import 'dart:typed_data';

import 'package:image/image.dart' as img;
import 'package:layergram/core/images/image_carrier.dart';
import 'package:layergram/core/images/image_attachment.dart';
import 'package:layergram/core/images/full_image.dart';
import 'package:layergram/core/crypto/v3/ml_kem_768_ffi.dart';
import 'package:cryptography/cryptography.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:hive/hive.dart';
import 'package:layergram/core/crypto/seed_service.dart';
import 'package:layergram/core/crypto/models.dart';
import 'package:layergram/core/crypto/v3/application_chat_bridge_v3.dart';
import 'package:layergram/core/crypto/v3/application_session_runtime_v3.dart';
import 'package:layergram/core/crypto/v3/identity_v3_adapter.dart';
import 'package:layergram/core/crypto/v3/local_identity_v3.dart';
import 'package:layergram/core/crypto/v3/scka_candidate_ffi.dart';
import 'package:layergram/core/storage/local_database.dart';
import 'package:layergram/core/storage/messages_repository.dart';

void main() {
  const aliceScope = 'alice-v3-scope01';
  const bobScope = 'bob-v3-scope0000';

  late Directory temporaryDirectory;
  late Box<Map> box;
  late V3LocalIdentityHandle alice;
  late V3LocalIdentityHandle bob;

  setUpAll(() async {
    TestWidgetsFlutterBinding.ensureInitialized();
    temporaryDirectory =
        await Directory.systemTemp.createTemp('layergram_v3_app_runtime_');
    Hive.init(temporaryDirectory.path);
    await Hive.openBox<Map>(LocalDatabase.messagesBoxName);
    box = Hive.box<Map>(LocalDatabase.messagesBoxName);
  });

  tearDownAll(() async {
    await Hive.close();
    await temporaryDirectory.delete(recursive: true);
  });

  late V3LocalIdentityFactory factory;
  setUp(() async {
    await box.clear();
    final native = Platform.environment['LG_IMAGE_TEST_MLKEM'];
    factory = V3LocalIdentityFactory(
      seedService: SeedService(),
      mlKem768Backend: MlKem768FfiBackend.open(libraryPath: native!),
    );
    alice = await factory.restorePrimary(mnemonic: SeedService().generateMnemonic());
    bob = await factory.restorePrimary(mnemonic: SeedService().generateMnemonic());
  });

  tearDown(() async {
    await alice.close();
    await bob.close();
  });

  test('physical PNG and JPEG relay with disposable V3 identities', () async {
    final dir = Directory(Platform.environment['PHOTO_RELAY']!);
    final input = Directory('${dir.path}/in')..createSync();
    final output = Directory('${dir.path}/out')..createSync();
    final native = Platform.environment['LAYERGRAM_SCKA_CANDIDATE_LIBRARY']!;
    final cover =
        File('assets/covers/Mountain_Lake_Sunset.jpg').readAsBytesSync();
    final raster = img.Image(width: 640, height: 480);
    for (final p in raster) {
      p.setRgb(p.x * 255 ~/ 640, p.y * 255 ~/ 480,
          (p.x ~/ 80 + p.y ~/ 60).isEven ? 160 : 80);
    }
    final photo = img.encodeJpg(raster, quality: 92);
    final aliceRuntime = await V3ApplicationSessionRuntime.open(
      localIdentity: alice,
      scopeToken: aliceScope,
      sckaBackend: V3SckaCandidateFfiBackend.open(libraryPath: native),
    );
    final bobRuntime = await V3ApplicationSessionRuntime.open(
      localIdentity: bob,
      scopeToken: bobScope,
      sckaBackend: V3SckaCandidateFfiBackend.open(libraryPath: native),
    );
    final aliceMessages = MessagesRepository();
    final bobMessages = MessagesRepository();
    await aliceMessages.setActiveContext(
      scopeToken: aliceScope,
      storageKey: await AesGcm.with256bits().newSecretKey(),
    );
    await bobMessages.setActiveContext(
      scopeToken: bobScope,
      storageKey: await AesGcm.with256bits().newSecretKey(),
    );
    final aliceBridge = V3ApplicationChatBridge(
      runtime: aliceRuntime,
      messagesRepository: aliceMessages,
      keyTag: 'alice-primary',
    );
    final bobBridge = V3ApplicationChatBridge(
      runtime: bobRuntime,
      messagesRepository: bobMessages,
      keyTag: 'bob-primary',
    );
    final aliceContact = V3IdentityAdapter.toRemoteIdentity(
      alice.publicIdentity,
      verified: true,
    );
    final bobContact = V3IdentityAdapter.toRemoteIdentity(
      bob.publicIdentity,
      verified: true,
    );

    try {
      const mode = V3HandshakeMode.normal;
      final compact = ImagePayload.prepare(photo);
      final full = await ImageAttachment.seal(photo);
      await aliceBridge.ensureContactPolicy(bobContact, mode);
      await bobBridge.ensureContactPolicy(aliceContact, mode);
      final a = await aliceBridge.prepareOutbound(
          contact: bobContact,
          mode: mode,
          carrierMode: V3ChatCarrierMode.text,
          text: full.manifest,
          eligibilityPolicy: aliceBridge.eligibilityForContact(bobContact));
      final b = await bobBridge.prepareOutbound(
          contact: aliceContact,
          mode: mode,
          carrierMode: V3ChatCarrierMode.text,
          text: compact,
          eligibilityPolicy: bobBridge.eligibilityForContact(aliceContact));
      final sentId = 'v3m:${a.preFsMetadata!.messageId}';
      expect(
          await aliceBridge.storeImageBody(full.body,
              contactId: bobContact.identityId,
              outgoing: true,
              recordId: sentId),
          isTrue);
      await aliceBridge.markExported(a);
      await bobBridge.markExported(b);
      void save(String name, Uint8List bytes) =>
          File('${input.path}/$name.png').writeAsBytesSync(bytes);
      save(
          'full',
          FullImage.render(
              (sealed: a.bundledText, body: full.body, source: cover)));
      save('grid', ImageCarrier.render(b.bundledText));
      for (final style in CoverMode.values) {
        save(
            style == CoverMode.jpeg ? 'cover' : 'exact',
            PhotoCover.render((
              sealed: b.bundledText,
              rgb: PhotoCover.prepare(cover),
              mode: style
            )));
      }
      final ready = File('${dir.path}/ready')..createSync();
      while (!File('${dir.path}/done').existsSync()) {
        await Future<void>.delayed(const Duration(seconds: 1));
      }
      ready.deleteSync();
      Future<V3ChatInboundResult> deliver(V3ApplicationChatBridge bridge,
              RemoteIdentity contact, ImagePacket data) =>
          bridge.receiveCarrier(
              imageOnly: true,
              carrier: data.sealed,
              contacts: [contact],
              modeForContact: bridge.modeForContact,
              eligibilityForContact: bridge.eligibilityForContact,
              ensureEligibilityForContact: bridge.ensureContactPolicy,
              pinMaximumDevice: bridge.pinMaximumDevice);
      if (Platform.environment['PHOTO_RELAY_SINGLE'] == '1') {
        // External messenger round trip with the actual returned media.
        final file = output.listSync().whereType<File>().single;
        final packet = FullImage.read(file.readAsBytesSync());
        expect(packet.sealed == b.bundledText, isTrue);
        expect(packet.body, isNull);
        final received = await deliver(aliceBridge, bobContact, packet);
        expect(received.status, V3ChatInboundStatus.delivered);
        expect(received.payload?.text == compact, isTrue);
        expect((await deliver(aliceBridge, bobContact, packet)).payload, isNull);
        expect(await aliceBridge.openImageBody(sentId), photo);
        stdout.writeln('Verified external delivery, replay and sent image.');
        return;
      }
      expect(output.listSync().length, 81);
      final recovered = <String, ImagePacket>{};
      for (final file in output.listSync().whereType<File>()) {
        final name = file.uri.pathSegments.last;
        if (!name.contains('-')) continue;
        final isFull = name.contains('-full-');
        try {
          final packet = FullImage.read(file.readAsBytesSync());
          expect(packet.sealed == (isFull ? a : b).bundledText, isTrue,
              reason: name);
          if (isFull) {
            expect(
                await ImageAttachment.open(full.manifest, packet.body!), photo);
          } else {
            expect(packet.body, isNull);
          }
          recovered[name] = packet;
          stdout.writeln('PASS $name');
        } on FormatException {
          stdout.writeln('REJECT $name');
        }
      }
      for (final name in ['grid', 'full', 'exact', 'cover']) {
        for (final endpoint in ['android', 'ios', 'back']) {
          expect(recovered.containsKey('$endpoint-$name-lossless.png'), isTrue);
        }
      }
      final packet = recovered['android-full-original.png']!;
      final first = await deliver(bobBridge, aliceContact, packet);
      expect(first.status, V3ChatInboundStatus.delivered);
      expect(
          await bobBridge.storeImageBody(packet.body!,
              contactId: aliceContact.identityId,
              outgoing: false,
              recordId: sentId),
          isTrue);
      expect(await bobBridge.openImageBody(sentId), photo);
      final reply = await deliver(
          aliceBridge, bobContact, recovered['back-twice-q75.jpg']!);
      expect(reply.status, V3ChatInboundStatus.delivered);
      expect(reply.payload!.text == compact, isTrue);
      expect(await aliceBridge.openImageBody(sentId), photo);
      expect(
          (await aliceMessages.watchThread(bobContact.identityId).first).length,
          2);
      stdout.writeln('Verified both deliveries and retained sent image.');
    } finally {
      aliceMessages.dispose();
      bobMessages.dispose();
      await aliceRuntime.close();
      await bobRuntime.close();
    }
  }, timeout: const Timeout(Duration(minutes: 20)));
}
