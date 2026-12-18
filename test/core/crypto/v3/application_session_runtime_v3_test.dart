import 'dart:io';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:image/image.dart' as img;
import 'package:layergram/core/images/image_carrier.dart';
import 'package:layergram/core/images/image_attachment.dart';
import 'package:layergram/core/images/full_image.dart';
import 'package:layergram/core/images/image_format.dart';
import 'package:layergram/core/crypto/v3/ml_kem_768_ffi.dart';
import 'package:cryptography/cryptography.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:layergram/core/crypto/v3/identity_runtime_v3.dart';
import 'package:layergram/core/providers.dart';
import 'package:layergram/features/home/home_controller.dart';
import 'package:hive/hive.dart';
import 'package:layergram/core/crypto/fs_security_mode.dart';
import 'package:layergram/core/crypto/seed_service.dart';
import 'package:layergram/core/crypto/models.dart';
import 'package:layergram/core/crypto/v3/application_chat_bridge_v3.dart';
import 'package:layergram/core/crypto/v3/application_session_runtime_v3.dart';
import 'package:layergram/core/crypto/v3/application_projection_v3.dart';
import 'package:layergram/core/crypto/v3/application_transport_v3.dart';
import 'package:layergram/core/crypto/v3/identity_v3_adapter.dart';
import 'package:layergram/core/crypto/v3/key_schedule_v3.dart';
import 'package:layergram/core/crypto/v3/lmf_v3.dart';
import 'package:layergram/core/crypto/v3/lmf_v3_persistence.dart';
import 'package:layergram/core/crypto/v3/local_identity_v3.dart';
import 'package:layergram/core/crypto/v3/ml_kem_768.dart';
import 'package:layergram/core/crypto/v3/sparse_pq_ratchet_v3.dart';
import 'package:layergram/core/crypto/v3/scka_candidate_ffi.dart';
import 'package:layergram/core/storage/aux_record_repository.dart';
import 'package:layergram/core/storage/local_database.dart';
import 'package:layergram/core/storage/messages_repository.dart';
import 'package:layergram/core/storage/identities_repository.dart';

void main() {
  const aliceMnemonic =
      'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
  const bobMnemonic = 'zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong';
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
      mlKem768Backend: native == null
          ? _HandshakeMlKemBackend()
          : MlKem768FfiBackend.open(libraryPath: native),
    );
    alice = await factory.restorePrimary(mnemonic: aliceMnemonic);
    bob = await factory.restorePrimary(mnemonic: bobMnemonic);
  });

  tearDown(() async {
    await alice.close();
    await bob.close();
  });

  test('closing a runtime drains concurrent pre-FS manifest writes', () async {
    final runtime = await V3ApplicationSessionRuntime.open(
      localIdentity: alice,
      scopeToken: aliceScope,
      sckaBackend: _InitialSckaBackend(),
    );
    final writes = <Future<void>>[
      for (var index = 0; index < 40; index++)
        runtime.preFsPendingStore.markPeerFsReady(
          contactDigest: 'contact',
          handshakeId: 'handshake-$index',
          preFsFenceUnixSeconds: index + 1,
        ),
    ];
    final closing = runtime.close();
    await Future.wait(writes);
    await closing;

    final reopened = await V3ApplicationSessionRuntime.open(
      localIdentity: alice,
      scopeToken: aliceScope,
      sckaBackend: _InitialSckaBackend(),
    );
    try {
      for (var index = 0; index < 40; index++) {
        expect(
          await reopened.preFsPendingStore
              .preFsFenceFor('contact', 'handshake-$index'),
          index + 1,
        );
      }
    } finally {
      await reopened.close();
    }
  });

  test('first inbound chat handshake initializes policy without deadlock',
      () async {
    final aliceRuntime = await V3ApplicationSessionRuntime.open(
      localIdentity: alice,
      scopeToken: aliceScope,
      sckaBackend: _InitialSckaBackend(),
    );
    final bobRuntime = await V3ApplicationSessionRuntime.open(
      localIdentity: bob,
      scopeToken: bobScope,
      sckaBackend: _InitialSckaBackend(),
    );
    final aliceMessages = MessagesRepository();
    final bobMessages = MessagesRepository();
    await aliceMessages.setActiveContext(
      scopeToken: aliceScope,
      storageKey: SecretKey(_testBytes(32, 0x81)),
    );
    await bobMessages.setActiveContext(
      scopeToken: bobScope,
      storageKey: SecretKey(_testBytes(32, 0x91)),
    );
    final aliceBridge = V3ApplicationChatBridge(
      runtime: aliceRuntime,
      messagesRepository: aliceMessages,
      keyTag: 'alice-primary',
      preFsBootstrapEnabled: false,
    );
    final bobBridge = V3ApplicationChatBridge(
      runtime: bobRuntime,
      messagesRepository: bobMessages,
      keyTag: 'bob-primary',
      preFsBootstrapEnabled: false,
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
      final alicePolicy = await aliceBridge.ensureContactPolicy(
        bobContact,
        V3HandshakeMode.normal,
      );
      final offer = await aliceBridge.prepareOutbound(
        contact: bobContact,
        mode: V3HandshakeMode.normal,
        carrierMode: V3ChatCarrierMode.text,
        text: 'queued until setup completes',
        eligibilityPolicy: alicePolicy,
      );

      V3ChatInboundResult? received;
      for (final part in offer.parts) {
        received = await bobBridge
            .receiveCarrier(
              carrier: part,
              contacts: <RemoteIdentity>[aliceContact],
              modeForContact: bobBridge.modeForContact,
              eligibilityForContact: bobBridge.eligibilityForContact,
              ensureEligibilityForContact: bobBridge.ensureContactPolicy,
            )
            .timeout(const Duration(seconds: 2));
      }

      expect(received?.status, V3ChatInboundStatus.handshakeResponse);
      expect(bobBridge.eligibilityForContact(aliceContact), isNotNull);
    } finally {
      aliceMessages.dispose();
      bobMessages.dispose();
      await aliceRuntime.close();
      await bobRuntime.close();
    }
  });

  test('application before its FS confirmation is delivered and projected',
      () async {
    final aliceRuntime = await V3ApplicationSessionRuntime.open(
      localIdentity: alice,
      scopeToken: aliceScope,
      sckaBackend: _InitialSckaBackend(),
    );
    final bobRuntime = await V3ApplicationSessionRuntime.open(
      localIdentity: bob,
      scopeToken: bobScope,
      sckaBackend: _InitialSckaBackend(),
    );
    final aliceMessages = MessagesRepository();
    final bobMessages = MessagesRepository();
    await aliceMessages.setActiveContext(
      scopeToken: aliceScope,
      storageKey: SecretKey(_testBytes(32, 0x81)),
    );
    await bobMessages.setActiveContext(
      scopeToken: bobScope,
      storageKey: SecretKey(_testBytes(32, 0x91)),
    );
    final aliceBridge = V3ApplicationChatBridge(
      runtime: aliceRuntime,
      messagesRepository: aliceMessages,
      keyTag: 'alice-primary',
      preFsBootstrapEnabled: false,
    );
    final bobBridge = V3ApplicationChatBridge(
      runtime: bobRuntime,
      messagesRepository: bobMessages,
      keyTag: 'bob-primary',
      preFsBootstrapEnabled: false,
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
      await aliceBridge.ensureContactPolicy(bobContact, V3HandshakeMode.normal);
      await bobBridge.ensureContactPolicy(aliceContact, V3HandshakeMode.normal);
      final offer = await aliceRuntime.createOffer(
        remoteIdentity: bob.publicIdentity,
        mode: V3HandshakeMode.normal,
      );
      final reply = await bobRuntime.receiveOffer(
        frames: offer.frames,
        initiatorIdentity: alice.publicIdentity,
        expectedMode: V3HandshakeMode.normal,
      );
      final confirmation = await aliceRuntime.receiveReply(
        frames: reply.frames,
        responderIdentity: bob.publicIdentity,
      );
      expect(confirmation.frames, hasLength(2));
      expect(await bobRuntime.sessionsForRemoteIdentity(alice.publicIdentity),
          isEmpty);

      final outgoing = await aliceBridge.prepareOutbound(
        contact: bobContact,
        mode: V3HandshakeMode.normal,
        carrierMode: V3ChatCarrierMode.text,
        text: 'La risposta deve apparire nella chat',
        eligibilityPolicy: aliceBridge.eligibilityForContact(bobContact),
      );
      expect(outgoing.purpose, V3ChatOutboundPurpose.application);
      expect(outgoing.parts, hasLength(1));
      // This is the exact wire order observed from the iOS keyboard: one m3
      // application line followed by two m3 FS-confirmation fragments.
      final carrier = [
        ...outgoing.parts,
        ...confirmation.frames.map(V3ApplicationTransport.encodeText),
      ].join('\n');
      final inbound = await bobBridge.receiveCarrier(
        carrier: carrier,
        contacts: [aliceContact],
        modeForContact: bobBridge.modeForContact,
        eligibilityForContact: bobBridge.eligibilityForContact,
      );
      expect(inbound.status, V3ChatInboundStatus.delivered);
      expect(inbound.payload?.text, 'La risposta deve apparire nella chat');
      final stored = (await bobMessages.getAllMessages())
          .where((record) => record.direction == 'incoming')
          .toList();
      expect(stored, hasLength(1));
      expect(await bobBridge.loadPlaintext(stored.single.id),
          'La risposta deve apparire nella chat');
      await bobRuntime.clearProjectedHistory(
          messagesRepository: bobMessages,
          lease: await bobMessages.acquireContextLease(),
          keyTag: 'bob-primary');
      expect(await bobMessages.getAllMessages(), isEmpty);
      await bobRuntime.reconcileMessageRepository(
          messagesRepository: bobMessages, keyTag: 'bob-primary');
      expect(await bobMessages.getAllMessages(), isEmpty);
      expect(await bobBridge.loadPlaintext(stored.single.id), isNull);
    } finally {
      aliceMessages.dispose();
      bobMessages.dispose();
      await aliceRuntime.close();
      await bobRuntime.close();
    }
  });

  V3SckaBackend imageBackend() {
    final library = Platform.environment['LAYERGRAM_SCKA_CANDIDATE_LIBRARY'];
    return library == null
        ? _InitialSckaBackend()
        : V3SckaCandidateFfiBackend.open(libraryPath: library);
  }

  test('shared JPEG cover opens as first message with no existing thread',
      () async {
    final native = Platform.environment['LG_IMAGE_TEST_MLKEM'];
    final identities = V3IdentityRuntime(
      seedService: SeedService(),
      backendLoader: () => native == null
          ? _HandshakeMlKemBackend()
          : MlKem768FfiBackend.open(libraryPath: native),
    );
    addTearDown(identities.close);
    final local = LocalIdentity(
      identityId: 'legacy-storage-owner',
      publicKeyBase64: 'legacy-public-key',
      fingerprint: 'legacy-fingerprint',
      displayName: 'Alice',
      mnemonic: aliceMnemonic,
    );
    final handle = await identities.primaryHandle(local);
    expect(handle.publicIdentity.identityId, isNot(local.identityId));
    final runtime = await V3ApplicationSessionRuntime.open(
      localIdentity: handle,
      scopeToken: aliceScope,
      sckaBackend: imageBackend(),
    );
    addTearDown(runtime.close);
    final messages = MessagesRepository();
    addTearDown(messages.dispose);
    await messages.setActiveContext(
        scopeToken: aliceScope, storageKey: SecretKey(_testBytes(32, 0x92)));
    final peer = V3IdentityAdapter.toRemoteIdentity(bob.publicIdentity, verified: true);
    final container = ProviderContainer(overrides: [
      identitiesRepositoryProvider.overrideWithValue(_ImagePeers(peer)),
      activeIdentityIdProvider.overrideWith((_) => local.identityId),
      effectiveKeyTagProvider.overrideWithValue('alice-primary'),
      v3IdentityRuntimeProvider.overrideWithValue(identities),
      v3ApplicationSessionRuntimeProvider.overrideWith((_) async => runtime),
      messagesRepositoryProvider.overrideWithValue(messages),
    ]);
    addTearDown(container.dispose);
    final controller = container.read(homeControllerProvider);
    final remote = await V3ApplicationSessionRuntime.open(
      localIdentity: bob, scopeToken: bobScope, sckaBackend: imageBackend());
    addTearDown(remote.close);
    final outgoing = MessagesRepository();
    addTearDown(outgoing.dispose);
    await outgoing.setActiveContext(scopeToken: bobScope,
        storageKey: SecretKey(_testBytes(32, 0x94)));
    final bridge = V3ApplicationChatBridge(runtime: remote,
        messagesRepository: outgoing, keyTag: 'bob-primary');
    final target = V3IdentityAdapter.toRemoteIdentity(handle.publicIdentity, verified: true);
    await bridge.ensureContactPolicy(target, V3HandshakeMode.normal);
    final image = ImagePayload.prepare(img.encodePng(img.Image(width:128,height:96)));
    final export = await bridge.prepareOutbound(contact: target,
        mode: V3HandshakeMode.normal, carrierMode: V3ChatCarrierMode.text,
        text: image, eligibilityPolicy: bridge.eligibilityForContact(target));
    final png = PhotoCover.render((sealed: export.bundledText,
        rgb: PhotoCover.prepare(File('assets/covers/Waves_at_beach.jpg').readAsBytesSync()),
        mode: CoverMode.jpeg));
    final packet = FullImage.read(img.encodeJpg(img.decodePng(png)!,quality:75,
        chroma: img.JpegChroma.yuv420));
    expect(await messages.getAllMessages(), isEmpty);
    final result = await controller.receiveImage(packet.sealed, null, body: packet.body);
    expect(result?.kind, DecodeKind.success);
    expect(result?.v3Inbound?.contact?.identityId, peer.identityId);
    final record = (await messages.watchThread(peer.identityId).first).single;
    expect(await controller.openCompactImage(record.id), ImagePayload.preview(image));
  });

  test('chat prepares a first image only for the current storage owner',
      () async {
    final native = Platform.environment['LG_IMAGE_TEST_MLKEM'];
    final identities = V3IdentityRuntime(
      seedService: SeedService(),
      backendLoader: () => native == null
          ? _HandshakeMlKemBackend()
          : MlKem768FfiBackend.open(libraryPath: native),
    );
    addTearDown(identities.close);
    final local = LocalIdentity(
      identityId: 'legacy-storage-owner',
      publicKeyBase64: 'legacy-public-key',
      fingerprint: 'legacy-fingerprint',
      displayName: 'Alice',
      mnemonic: aliceMnemonic,
    );
    final handle = await identities.primaryHandle(local);
    expect(handle.publicIdentity.identityId, isNot(local.identityId));
    final runtime = await V3ApplicationSessionRuntime.open(
      localIdentity: handle,
      scopeToken: aliceScope,
      sckaBackend: imageBackend(),
    );
    addTearDown(runtime.close);
    final messages = MessagesRepository();
    addTearDown(messages.dispose);
    await messages.setActiveContext(
        scopeToken: aliceScope, storageKey: SecretKey(_testBytes(32, 0x92)));
    final container = ProviderContainer(overrides: [
      activeIdentityIdProvider.overrideWith((_) => local.identityId),
      effectiveKeyTagProvider.overrideWithValue('alice-primary'),
      v3IdentityRuntimeProvider.overrideWithValue(identities),
      v3ApplicationSessionRuntimeProvider.overrideWith((_) async => runtime),
      messagesRepositoryProvider.overrideWithValue(messages),
    ]);
    addTearDown(container.dispose);
    final controller = container.read(homeControllerProvider);
    final contact =
        V3IdentityAdapter.toRemoteIdentity(bob.publicIdentity, verified: true);
    final image =
        ImagePayload.prepare(img.encodePng(img.Image(width: 128, height: 96)));
    Future<V3ChatOutboundExport> send() => controller.prepareProtocolV3Outbound(
        recipient: contact, carrierMode: V3ChatCarrierMode.text, text: image);
    final status = await controller.protocolV3SecurityStatus(contact);
    expect(status!.activeSessionCount, 0);
    expect((await send()).carriesPreFs, isTrue);
    container.read(activeIdentityIdProvider.notifier).state = 'other-owner';
    await expectLater(send(), throwsStateError);
  });

  Future<void> checkAttachment(
      V3ApplicationChatBridge sender,
      V3ApplicationChatBridge receiver,
      RemoteIdentity contact,
      V3HandshakeMode mode,
      Future<V3ChatInboundResult> Function(String) receive,
      MessagesRepository repository,
      V3ApplicationSessionRuntime runtime) async {
    final secret = img.encodePng(img.Image(width: 710, height: 980));
    final encrypted = await ImageAttachment.seal(secret);
    final export = await sender.prepareOutbound(
        contact: contact,
        mode: mode,
        carrierMode: V3ChatCarrierMode.text,
        text: encrypted.manifest,
        deleteAfterRead: true,
        eligibilityPolicy: sender.eligibilityForContact(contact));
    final id =
        'v3m:${export.messageExport?.logicalMessageId ?? export.preFsMetadata!.messageId}';
    expect(await sender.loadPlaintext(id), ImageManifest.label);
    expect(
        await sender.storeImageBody(encrypted.body,
            contactId: contact.identityId, outgoing: true, recordId: id),
        isTrue);
    final body = await sender.openImageBody(id, forRetry: true);
    expect(body, encrypted.body);
    final pending = await sender.pendingExportsForContact(
        contact: contact,
        carrierMode: V3ChatCarrierMode.text,
        imagesOnly: true);
    final png = FullImage.render((
      sealed: pending.single.bundledText,
      body: body!,
      source: File('assets/covers/Mountain_Lake_Sunset.jpg').readAsBytesSync()
    ));
    final grid = FullImage.render(
        (sealed: pending.single.bundledText, body: body, source: null));
    final decoded = FullImage.read(grid);
    final covered = FullImage.read(png);
    expect(decoded.sealed, covered.sealed);
    expect(decoded.body, covered.body);
    final result = await receive(decoded.sealed);
    expect(result.status, V3ChatInboundStatus.delivered);
    expect(result.payload!.text, ImageManifest.label);
    expect('v3m:${result.payload!.stableMessageId}', id);
    final corrupt = Uint8List.fromList(body)..[23] ^= 1;
    expect(
        await receiver.storeImageBody(corrupt,
            contactId: sender.localIdentityId, outgoing: false, recordId: id),
        isFalse);
    expect(
        await receiver.storeImageBody(decoded.body!,
            contactId: sender.localIdentityId, outgoing: false, recordId: id),
        isTrue);
    expect(await receiver.openImageBody(id), secret);
    expect(await receiver.openImageBody(id, forRetry: true), isNull);
    expect((await receive(covered.sealed)).payload, isNull);
    expect(
        await receiver.storeImageBody(body,
            contactId: sender.localIdentityId, outgoing: false, recordId: null),
        isFalse);
    final snapshot =
        (await repository.getAllMessages()).singleWhere((m) => m.id == id);
    expect(snapshot.toMap().toString().contains(encrypted.manifest), isFalse);
    final guarded = V3ApplicationChatBridge(
        runtime: runtime,
        messagesRepository: repository,
        repositoryContextLease: await repository.acquireContextLease(),
        keyTag: 'bob-primary');
    expect(await guarded.openImageBody(id), secret);
    await repository.setActiveContext(
        scopeToken: aliceScope, storageKey: SecretKey(_testBytes(32, 0x92)));
    await expectLater(guarded.openImageBody(id), throwsStateError);
    expect(await receiver.openImageBody(id), isNull);
    await repository.setActiveContext(
        scopeToken: bobScope, storageKey: SecretKey(_testBytes(32, 0x38)));
    expect(await receiver.openImageBody(id), isNull);
    await repository.setActiveContext(
        scopeToken: bobScope, storageKey: SecretKey(_testBytes(32, 0x92)));
    await expectLater(guarded.openImageBody(id), throwsStateError);
    expect(await receiver.openImageBody(id), secret);
    await runtime.markProjectedMessageRead(
        messagesRepository: repository,
        messageRecordId: id,
        keyTag: 'bob-primary');
    expect(await receiver.openImageBody(id), isNull);
    await sender.markExported(export);
  }

  // Each character describes one user send. No automatic replies are exported.
  // T = direct text, C = compact image, F = full resolution image.
  for (final pattern in ['T', 'C', 'F', 'TC', 'CT', 'TCFT', 'CFTT']) {
    for (final burst in [0, 5]) {
      test('organic FS sequence $pattern initial burst $burst', () async {
        final aliceRuntime = await V3ApplicationSessionRuntime.open(
          localIdentity: alice,
          scopeToken: aliceScope,
          sckaBackend: imageBackend(),
        );
        final bobRuntime = await V3ApplicationSessionRuntime.open(
          localIdentity: bob,
          scopeToken: bobScope,
          sckaBackend: imageBackend(),
        );
        final aliceMessages = MessagesRepository();
        final bobMessages = MessagesRepository();
        await aliceMessages.setActiveContext(
          scopeToken: aliceScope,
          storageKey: SecretKey(_testBytes(32, 0x82)),
        );
        await bobMessages.setActiveContext(
          scopeToken: bobScope,
          storageKey: SecretKey(_testBytes(32, 0x92)),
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

        final pixels = img.encodePng(img.Image(width: 128, height: 96));
        final compact = ImagePayload.prepare(pixels);
        String? firstSentPhoto;
        int? firstA, firstB, firstProtected;
        final protectedSenders = <String>{};
        try {
          await aliceBridge.ensureContactPolicy(
              bobContact, V3HandshakeMode.normal);
          await bobBridge.ensureContactPolicy(
              aliceContact, V3HandshakeMode.normal);
          for (int i = 0; i < burst + 20; i++) {
            final fromA =
                i < burst || (burst == 0 ? i.isEven : (i - burst).isOdd);
            final sender = fromA ? aliceBridge : bobBridge;
            final receiver = fromA ? bobBridge : aliceBridge;
            final target = fromA ? bobContact : aliceContact;
            final source = fromA ? aliceContact : bobContact;
            final type = pattern[i % pattern.length];
            final attachment =
                type == 'F' ? await ImageAttachment.seal(pixels) : null;
            final text =
                attachment?.manifest ?? (type == 'T' ? 'turn $i' : compact);
            final out = await sender.prepareOutbound(
                contact: target,
                mode: V3HandshakeMode.normal,
                carrierMode: V3ChatCarrierMode.text,
                text: text,
                eligibilityPolicy: sender.eligibilityForContact(target),
                eligibilityForContact: sender.eligibilityForContact);
            expect(out.parts, hasLength(1));
            if (i == 0) expect(out.carriesPreFs, isTrue);
            if (out.purpose == V3ChatOutboundPurpose.application) {
              firstProtected ??= i + 1;
              protectedSenders.add(sender.localIdentityId);
            }
            if (i == 0 && attachment != null) {
              firstSentPhoto =
                  'v3m:${out.messageExport?.logicalMessageId ?? out.preFsMetadata!.messageId}';
              expect(await sender.storeImageBody(attachment.body,
                  contactId: target.identityId, outgoing: true, recordId: firstSentPhoto), isTrue);
            }
            await sender.markExported(out);
            final token = out.bundledText;
            final packet = attachment == null
                ? null
                : FullImage.read(FullImage.render(
                    (
                      sealed: token,
                      body: attachment.body,
                      source: firstSentPhoto != null && !fromA && i == 1
                          ? File('assets/covers/Mountain_Lake_Sunset.jpg')
                              .readAsBytesSync()
                          : null,
                    )));
            final carrier = packet?.sealed ??
                (type == 'C'
                    ? ImageCarrier.read(ImageCarrier.render(token))
                    : token);
            final result = await receiver.receiveCarrier(
                imageOnly: type != 'T',
                carrier: carrier,
                contacts: [source],
                modeForContact: receiver.modeForContact,
                eligibilityForContact: receiver.eligibilityForContact,
                ensureEligibilityForContact: receiver.ensureContactPolicy);
            expect(result.status, V3ChatInboundStatus.delivered,
                reason: 'delivery ${i + 1}');
            expect(
                result.payload?.text ==
                    (attachment == null ? text : ImageManifest.label),
                isTrue);
            if (packet != null) {
              final id = 'v3m:${result.payload!.stableMessageId}';
              expect(
                  await receiver.storeImageBody(packet.body!,
                      contactId: source.identityId,
                      outgoing: false,
                      recordId: id),
                  isTrue);
              expect(await receiver.openImageBody(id), pixels);
            }
            final ast = await aliceBridge.securityStatus(
                contact: bobContact,
                selectedMode: V3HandshakeMode.normal,
                eligibilityPolicy:
                    aliceBridge.eligibilityForContact(bobContact));
            final bst = await bobBridge.securityStatus(
                contact: aliceContact,
                selectedMode: V3HandshakeMode.normal,
                eligibilityPolicy:
                    bobBridge.eligibilityForContact(aliceContact));
            if (ast.isActive) firstA ??= i + 1;
            if (bst.isActive) firstB ??= i + 1;
            if (i < burst) expect(ast.isActive && bst.isActive, isFalse);
            if (firstA != null) expect(ast.isActive, isTrue);
            if (firstB != null) expect(bst.isActive, isTrue);
            if (ast.isActive && bst.isActive && protectedSenders.length == 2) {
              // ignore: avoid_print
              print(
                  'FS_RESULT pattern=$pattern burst=$burst A=$firstA B=$firstB firstProtected=$firstProtected bothSent=${i + 1}');
              break;
            }
          }
          if (firstSentPhoto != null) {
            await aliceMessages.setActiveContext(
              scopeToken: aliceScope,
              storageKey: SecretKey(_testBytes(32, 0x82)),
            );
            final thread = await aliceMessages.watchThread(bobContact.identityId).first;
            expect(thread.any((m) => m.id == firstSentPhoto && m.direction == 'outgoing'), isTrue);
            expect(await aliceBridge.openImageBody(firstSentPhoto), pixels);
          }
          expect(firstA, isNotNull);
          expect(firstB, isNotNull);
          expect(protectedSenders, hasLength(2));
        } finally {
          aliceMessages.dispose();
          bobMessages.dispose();
          await aliceRuntime.close();
          await bobRuntime.close();
        }
      }, timeout: const Timeout(Duration(minutes: 5)));
    }
  }

  Future<void> bootstrapImage(bool full) async {
    final aliceRuntime = await V3ApplicationSessionRuntime.open(
      localIdentity: alice,
      scopeToken: aliceScope,
      sckaBackend: imageBackend(),
    );
    final bobRuntime = await V3ApplicationSessionRuntime.open(
      localIdentity: bob,
      scopeToken: bobScope,
      sckaBackend: imageBackend(),
    );
    final aliceMessages = MessagesRepository();
    final bobMessages = MessagesRepository();
    await aliceMessages.setActiveContext(
      scopeToken: aliceScope,
      storageKey: SecretKey(_testBytes(32, 0x82)),
    );
    await bobMessages.setActiveContext(
      scopeToken: bobScope,
      storageKey: SecretKey(_testBytes(32, 0x92)),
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
      final payload = 'LG-photo-1:${'A' * 7200}';
      Future<V3ChatOutboundExport> send() => aliceBridge.prepareOutbound(
          contact: bobContact,
          mode: V3HandshakeMode.normal,
          carrierMode: V3ChatCarrierMode.text,
          text: payload,
          eligibilityPolicy: aliceBridge.eligibilityForContact(bobContact));
      Future<V3ChatInboundResult> receive(String carrier) =>
          bobBridge.receiveCarrier(
              imageOnly: true,
              carrier: carrier,
              contacts: [aliceContact],
              modeForContact: bobBridge.modeForContact,
              eligibilityForContact: bobBridge.eligibilityForContact,
              ensureEligibilityForContact: bobBridge.ensureContactPolicy,
              pinMaximumDevice: bobBridge.pinMaximumDevice);
      await aliceBridge.ensureContactPolicy(bobContact, V3HandshakeMode.normal);
      await bobBridge.ensureContactPolicy(aliceContact, V3HandshakeMode.normal);
      if (full) {
        await checkAttachment(aliceBridge, bobBridge, bobContact,
            V3HandshakeMode.normal, receive, bobMessages, bobRuntime);
        return;
      }
      final first = await send();
      expect(first.bundledText.startsWith('i1.'), isTrue);
      expect(first.bundledText.length, lessThanOrEqualTo(19834));
      final restored = await aliceBridge.pendingExportsForContact(
          contact: bobContact,
          carrierMode: V3ChatCarrierMode.text,
          imagesOnly: true);
      expect(restored.single.bundledText, first.bundledText);
      final token = first.parts.single.split('\n').first;
      final tampered =
          token.replaceRange(500, 501, token[500] == 'A' ? 'B' : 'A');
      expect((await receive(tampered)).status, V3ChatInboundStatus.invalid);
      final cover = PhotoCover.prepare(
          File('assets/covers/Mountain_Lake_Sunset.jpg').readAsBytesSync());
      final wrapped = PhotoCover.render((
        sealed: restored.single.bundledText,
        rgb: cover,
        mode: CoverMode.jpeg
      ));
      final carrier = ImageCarrier.render(first.bundledText);
      final jpeg = img.encodeJpg(img.decodePng(carrier)!,
          quality: 70, chroma: img.JpegChroma.yuv420);
      final result = await receive(ImageCarrier.read(jpeg));
      expect(result.status, V3ChatInboundStatus.delivered);
      expect(result.payload?.text == payload, isTrue);
      final receivedId = 'v3m:${result.payload!.stableMessageId}';
      final record = (await bobMessages.getAllMessages())
          .singleWhere((m) => m.id == receivedId);
      expect(record.text, ImageFormatV1.compactLabel);
      expect(record.toMap().toString().contains(payload), isFalse);
      expect(await bobBridge.loadPlaintext(receivedId),
          ImageFormatV1.compactLabel);
      expect(await bobBridge.loadCompactImage(receivedId) == payload, isTrue);
      // Rewrapping the pending ciphertext does not bypass replay checks.
      expect((await receive(ImageCarrier.read(wrapped))).payload, isNull);
      expect((await receive(first.bundledText)).payload, isNull);
      await aliceBridge.markExported(first);
      final photo = ImagePayload.prepare(
          img.encodePng(img.Image(width: 128, height: 90)));
      final second = await aliceBridge.prepareOutbound(
          contact: bobContact,
          mode: V3HandshakeMode.normal,
          carrierMode: V3ChatCarrierMode.text,
          text: photo,
          eligibilityPolicy: aliceBridge.eligibilityForContact(bobContact));
      final decoded = await receive(
          ImageCarrier.read(ImageCarrier.render(second.bundledText)));
      expect(decoded.payload?.text == photo, isTrue);
      await aliceBridge.markExported(second);
      final activeSenders = <String>{};
      for (var i = 0; i < 12 && activeSenders.length < 2; i++) {
        final sender = i.isEven ? bobBridge : aliceBridge;
        final receiver = i.isEven ? aliceBridge : bobBridge;
        final target = i.isEven ? aliceContact : bobContact;
        final out = await sender.prepareOutbound(
            contact: target,
            mode: V3HandshakeMode.normal,
            carrierMode: V3ChatCarrierMode.text,
            text: photo,
            eligibilityPolicy: sender.eligibilityForContact(target));
        if (out.purpose == V3ChatOutboundPurpose.application) {
          activeSenders.add(sender.localIdentityId);
        }
        await sender.markExported(out);
        final received = await receiver.receiveCarrier(
            imageOnly: true,
            carrier: ImageCarrier.read(PhotoCover.render(
                (sealed: out.bundledText, rgb: cover, mode: CoverMode.exact))),
            contacts: [i.isEven ? bobContact : aliceContact],
            modeForContact: receiver.modeForContact,
            eligibilityForContact: receiver.eligibilityForContact,
            ensureEligibilityForContact: receiver.ensureContactPolicy,
            pinMaximumDevice: receiver.pinMaximumDevice);
        expect(received.payload?.text == photo, isTrue,
            reason: 'image turn $i: ${received.status}');
        final id = 'v3m:${received.payload!.stableMessageId}';
        expect(await receiver.loadPlaintext(id), ImageFormatV1.compactLabel);
        expect(await receiver.loadCompactImage(id) == photo, isTrue);
      }
      expect(activeSenders, hasLength(2));
    } finally {
      aliceMessages.dispose();
      bobMessages.dispose();
      await aliceRuntime.close();
      await bobRuntime.close();
    }
  }

  Future<void> maximumImage(bool full) async {
    final aliceRuntime = await V3ApplicationSessionRuntime.open(
      localIdentity: alice,
      scopeToken: aliceScope,
      sckaBackend: imageBackend(),
    );
    final bobRuntime = await V3ApplicationSessionRuntime.open(
      localIdentity: bob,
      scopeToken: bobScope,
      sckaBackend: imageBackend(),
    );
    final aliceMessages = MessagesRepository();
    final bobMessages = MessagesRepository();
    await aliceMessages.setActiveContext(
      scopeToken: aliceScope,
      storageKey: SecretKey(_testBytes(32, 0x82)),
    );
    await bobMessages.setActiveContext(
      scopeToken: bobScope,
      storageKey: SecretKey(_testBytes(32, 0x92)),
    );
    final aliceBridge = V3ApplicationChatBridge(
      runtime: aliceRuntime,
      messagesRepository: aliceMessages,
      keyTag: 'alice-primary',
      preFsBootstrapEnabled: false,
    );
    final bobBridge = V3ApplicationChatBridge(
      runtime: bobRuntime,
      messagesRepository: bobMessages,
      keyTag: 'bob-primary',
      preFsBootstrapEnabled: false,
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
      final alicePolicy = await aliceBridge.ensureContactPolicy(
        bobContact,
        V3HandshakeMode.maximum,
      );
      await bobBridge.ensureContactPolicy(
        aliceContact,
        V3HandshakeMode.maximum,
      );
      await expectLater(
          aliceBridge.prepareOutbound(
              contact: bobContact,
              mode: V3HandshakeMode.maximum,
              carrierMode: V3ChatCarrierMode.text,
              text: 'LG-photo-1:AA==',
              eligibilityPolicy: alicePolicy),
          throwsStateError);
      final offer = await aliceBridge.prepareOutbound(
        contact: bobContact,
        mode: V3HandshakeMode.maximum,
        carrierMode: V3ChatCarrierMode.text,
        text: 'queued until maximum setup completes',
        eligibilityPolicy: alicePolicy,
      );

      V3ChatInboundResult? receivedOffer;
      for (final part in offer.parts) {
        receivedOffer = await bobBridge.receiveCarrier(
          carrier: part,
          contacts: <RemoteIdentity>[aliceContact],
          modeForContact: bobBridge.modeForContact,
          eligibilityForContact: bobBridge.eligibilityForContact,
          ensureEligibilityForContact: bobBridge.ensureContactPolicy,
          pinMaximumDevice: bobBridge.pinMaximumDevice,
        );
      }
      expect(receivedOffer?.status, V3ChatInboundStatus.handshakeResponse);

      V3ChatInboundResult? receivedReply;
      for (final part in receivedOffer!.response!.parts) {
        receivedReply = await aliceBridge.receiveCarrier(
          carrier: part,
          contacts: <RemoteIdentity>[bobContact],
          modeForContact: aliceBridge.modeForContact,
          eligibilityForContact: aliceBridge.eligibilityForContact,
          ensureEligibilityForContact: aliceBridge.ensureContactPolicy,
          pinMaximumDevice: aliceBridge.pinMaximumDevice,
        );
      }
      expect(receivedReply?.status, V3ChatInboundStatus.handshakeResponse);
      final confirmation = receivedReply!.response!;
      expect(
        confirmation.policyRevision,
        aliceBridge.eligibilityForContact(bobContact)!.revision,
      );
      await aliceBridge.markExported(confirmation, partIndex: 0);
      Future<V3ChatInboundResult> receiveImage(String carrier) =>
          bobBridge.receiveCarrier(
              carrier: carrier,
              contacts: [aliceContact],
              modeForContact: bobBridge.modeForContact,
              eligibilityForContact: bobBridge.eligibilityForContact,
              ensureEligibilityForContact: bobBridge.ensureContactPolicy,
              pinMaximumDevice: bobBridge.pinMaximumDevice);
      for (final part in confirmation.parts) {
        await receiveImage(part);
      }
      if (full) {
        await checkAttachment(aliceBridge, bobBridge, bobContact,
            V3HandshakeMode.maximum, receiveImage, bobMessages, bobRuntime);
        return;
      }
      final payload = 'LG-photo-1:${'A' * 7200}';
      final image = await aliceBridge.prepareOutbound(
          contact: bobContact,
          mode: V3HandshakeMode.maximum,
          carrierMode: V3ChatCarrierMode.text,
          text: payload,
          eligibilityPolicy: aliceBridge.eligibilityForContact(bobContact));
      expect(image.messageExport!.image, isTrue);
      expect(image.bundledText.length, lessThanOrEqualTo(19834));
      final retry = await aliceBridge.pendingExportsForContact(
          contact: bobContact,
          carrierMode: V3ChatCarrierMode.text,
          imagesOnly: true);
      expect(retry.single.bundledText == image.bundledText, isTrue);
      final covered = PhotoCover.render((
        sealed: retry.single.bundledText,
        rgb: PhotoCover.prepare(
            File('assets/covers/Waves_at_beach.jpg').readAsBytesSync()),
        mode: CoverMode.jpeg
      ));
      final jpeg = img.encodeJpg(img.decodePng(covered)!,
          quality: 75, chroma: img.JpegChroma.yuv420);
      expect(
          (await receiveImage(ImageCarrier.read(jpeg))).payload?.text ==
              payload,
          isTrue);
      expect((await receiveImage(image.bundledText)).payload, isNull);
    } finally {
      aliceMessages.dispose();
      bobMessages.dispose();
      await aliceRuntime.close();
      await bobRuntime.close();
    }
  }

  for (final maximum in [false, true]) {
    test('private image with passphrase identities maximum=$maximum', () async {
      await alice.close();
      await bob.close();
      alice = await factory.restorePassphrase(
          mnemonic: aliceMnemonic, passphrase: 'fixture-a');
      bob = await factory.restorePassphrase(
          mnemonic: bobMnemonic, passphrase: 'fixture-b');
      if (maximum) {
        await maximumImage(true);
      } else {
        await bootstrapImage(true);
      }
    });
  }
  for (final full in [false, true]) {
    test('image bootstrap, tamper, restore and replay full=$full',
        () => bootstrapImage(full));
    test(
        'maximum confirmation uses the policy revision after device pin full=$full',
        () => maximumImage(full));
  }
  test('durable handshake establishes and restores both application sessions',
      () async {
    final aliceBackend = _InitialSckaBackend();
    final bobBackend = _InitialSckaBackend();
    var aliceRuntime = await V3ApplicationSessionRuntime.open(
      localIdentity: alice,
      scopeToken: aliceScope,
      sckaBackend: aliceBackend,
    );
    var bobRuntime = await V3ApplicationSessionRuntime.open(
      localIdentity: bob,
      scopeToken: bobScope,
      sckaBackend: bobBackend,
    );

    final aliceDeviceId = aliceRuntime.localDeviceId;
    final bobDeviceId = bobRuntime.localDeviceId;
    final offer = await aliceRuntime.createOffer(
      remoteIdentity: bob.publicIdentity,
      mode: V3HandshakeMode.normal,
    );
    final offerRetry = await aliceRuntime.retryHandshake(
      handshakeId: offer.handshakeId,
      remoteIdentity: bob.publicIdentity,
    );
    expect(offerRetry, isNotNull);
    _expectExactFrames(offer.frames, offerRetry!.frames);
    final pendingOffer = await aliceRuntime.pendingHandshakeForRemoteIdentity(
      remoteIdentity: bob.publicIdentity,
      mode: V3HandshakeMode.normal,
    );
    expect(pendingOffer, isNotNull);
    expect(pendingOffer!.handshakeId, offer.handshakeId);
    expect(pendingOffer.restored, isTrue);
    _expectExactFrames(offer.frames, pendingOffer.frames);

    // Receive half an offer, restart, then finish it out of order.
    for (final frame in offer.frames.skip(3)) {
      final partial = await bobRuntime.receiveHandshakeFrame(
        frame: frame,
        remoteIdentity: alice.publicIdentity,
        expectedMode: V3HandshakeMode.normal,
      );
      expect(partial.isComplete, isFalse);
    }
    await bobRuntime.close();
    bobRuntime = await V3ApplicationSessionRuntime.open(
      localIdentity: bob,
      scopeToken: bobScope,
      sckaBackend: bobBackend,
    );
    expect(bobRuntime.restoreResult.handshakeInbox.deferredFrames, 3);
    V3ApplicationHandshakeExport? reply;
    for (final frame in offer.frames.take(3).toList().reversed) {
      final accepted = await bobRuntime.receiveHandshakeFrame(
        frame: frame,
        remoteIdentity: alice.publicIdentity,
        expectedMode: V3HandshakeMode.normal,
      );
      reply ??= accepted.outbound;
    }
    expect(reply, isNotNull);

    V3ApplicationHandshakeExport? confirmation;
    for (final frame in reply!.frames.reversed) {
      final accepted = await aliceRuntime.receiveHandshakeFrame(
        frame: frame,
        remoteIdentity: bob.publicIdentity,
        expectedMode: V3HandshakeMode.normal,
      );
      confirmation ??= accepted.outbound;
    }
    expect(confirmation, isNotNull);
    final establishedConfirmation = confirmation!;
    expect(establishedConfirmation.session, isNotNull);
    expect(
      establishedConfirmation.session!.role,
      V3SessionRole.initiator,
    );

    V3ApplicationSessionBinding? responderSession;
    for (final frame in establishedConfirmation.frames.reversed) {
      final accepted = await bobRuntime.receiveHandshakeFrame(
        frame: frame,
        remoteIdentity: alice.publicIdentity,
        expectedMode: V3HandshakeMode.normal,
      );
      responderSession ??= accepted.session;
    }
    expect(responderSession, isNotNull);
    final establishedResponder = responderSession!;
    expect(establishedResponder.role, V3SessionRole.responder);
    expect(
      establishedResponder.sessionId,
      establishedConfirmation.session!.sessionId,
    );
    final aliceSessions =
        await aliceRuntime.sessionsForRemoteIdentity(bob.publicIdentity);
    final bobSessions =
        await bobRuntime.sessionsForRemoteIdentity(alice.publicIdentity);
    expect(aliceSessions, hasLength(1));
    expect(bobSessions, hasLength(1));
    expect(aliceSessions.single.mode, V3HandshakeMode.normal);
    expect(
        aliceSessions.single.remoteDeviceId, bobSessions.single.localDeviceId);

    // Normal mode may start another independent device session. A later
    // Maximum handshake is a fresh policy generation while the historical
    // Normal sessions remain available for delayed traffic and recovery.
    final additionalDeviceOffer = await aliceRuntime.createOffer(
      remoteIdentity: bob.publicIdentity,
      mode: V3HandshakeMode.normal,
    );
    expect(additionalDeviceOffer.handshakeId, isNot(offer.handshakeId));
    final bobSecondBackend = _InitialSckaBackend();
    final bobSecondRuntime = await V3ApplicationSessionRuntime.open(
      localIdentity: bob,
      scopeToken: 'bob2-v3-scope000',
      sckaBackend: bobSecondBackend,
    );
    final secondReply = await bobSecondRuntime.receiveOffer(
      frames: additionalDeviceOffer.frames,
      initiatorIdentity: alice.publicIdentity,
      expectedMode: V3HandshakeMode.normal,
    );
    final secondConfirmation = await aliceRuntime.receiveReply(
      frames: secondReply.frames,
      responderIdentity: bob.publicIdentity,
    );
    await bobSecondRuntime.receiveConfirmation(
      frames: secondConfirmation.frames,
      initiatorIdentity: alice.publicIdentity,
    );
    final twoDeviceSessions =
        await aliceRuntime.sessionsForRemoteIdentity(bob.publicIdentity);
    expect(twoDeviceSessions, hasLength(2));
    expect(
      twoDeviceSessions.map((session) => session.remoteDeviceId).toSet(),
      hasLength(2),
    );
    final maximumOffer = await aliceRuntime.createOffer(
      remoteIdentity: bob.publicIdentity,
      mode: V3HandshakeMode.maximum,
    );
    final maximumReply = await bobRuntime.receiveOffer(
      frames: maximumOffer.frames,
      initiatorIdentity: alice.publicIdentity,
      expectedMode: V3HandshakeMode.maximum,
    );
    final maximumConfirmation = await aliceRuntime.receiveReply(
      frames: maximumReply.frames,
      responderIdentity: bob.publicIdentity,
    );
    await bobRuntime.receiveConfirmation(
      frames: maximumConfirmation.frames,
      initiatorIdentity: alice.publicIdentity,
    );
    expect(
      (await aliceRuntime.sessionsForRemoteIdentity(bob.publicIdentity))
          .where((session) => session.mode == V3HandshakeMode.maximum),
      hasLength(1),
    );

    final messageExport = await aliceRuntime.sendApplicationMessageToIdentity(
      remoteIdentity: bob.publicIdentity,
      expectedMode: V3HandshakeMode.normal,
      text: 'hello two devices',
      timestampUnixSeconds: 2000000001,
      deleteAfterRead: true,
      backupExcluded: true,
    );
    expect(messageExport.targets, hasLength(2));
    expect(messageExport.frames, isNotEmpty);
    expect(
      messageExport.textParts,
      everyElement(
        hasLength(
          lessThanOrEqualTo(V3LmfFrameCodec.portableShareCharacterLimit),
        ),
      ),
    );
    await aliceRuntime.markMessageExported(messageExport);

    V3ApplicationMessageInboundResult? firstDeviceDelivery;
    V3ApplicationMessageInboundResult? secondDeviceDelivery;
    var firstDeviceIgnored = 0;
    var secondDeviceIgnored = 0;
    final firstStatuses = <V3ApplicationInboundStatus>[];
    final secondStatuses = <V3ApplicationInboundStatus>[];
    for (final frame in messageExport.frames.reversed) {
      final first = await bobRuntime.receiveApplicationFrame(
        frame: frame,
        nowUnixSeconds: 2000000001,
      );
      firstStatuses.add(first.status);
      if (first.status == V3ApplicationInboundStatus.notForThisInstallation) {
        firstDeviceIgnored++;
      } else if (first.status == V3ApplicationInboundStatus.delivered) {
        firstDeviceDelivery = first;
      }
      final second = await bobSecondRuntime.receiveApplicationFrame(
        frame: frame,
        nowUnixSeconds: 2000000001,
      );
      secondStatuses.add(second.status);
      if (second.status == V3ApplicationInboundStatus.notForThisInstallation) {
        secondDeviceIgnored++;
      } else if (second.status == V3ApplicationInboundStatus.delivered) {
        secondDeviceDelivery = second;
      }
    }
    expect(firstDeviceIgnored, greaterThan(0));
    expect(secondDeviceIgnored, greaterThan(0));
    expect(firstDeviceDelivery, isNotNull, reason: '$firstStatuses');
    expect(secondDeviceDelivery, isNotNull, reason: '$secondStatuses');
    expect(firstDeviceDelivery?.payload?.text, 'hello two devices');
    expect(secondDeviceDelivery?.payload?.text, 'hello two devices');
    expect(firstDeviceDelivery?.payload?.deleteAfterRead, isTrue);
    expect(firstDeviceDelivery?.payload?.backupExcluded, isTrue);
    expect(
      firstDeviceDelivery?.payload?.stableMessageId,
      secondDeviceDelivery?.payload?.stableMessageId,
    );
    expect(firstDeviceDelivery?.acknowledgementFrame, isNotNull);
    expect(secondDeviceDelivery?.acknowledgementFrame, isNotNull);

    expect(
      await aliceRuntime.receiveApplicationCarrier(
        carrier: firstDeviceDelivery!.acknowledgementText!,
      ),
      isA<V3ApplicationMessageInboundResult>().having(
        (result) => result.status,
        'status',
        V3ApplicationInboundStatus.acknowledgementApplied,
      ),
    );
    final afterFirstAck = await aliceRuntime.pendingMessageExports();
    expect(afterFirstAck, hasLength(1));
    expect(afterFirstAck.single.frames, isNotEmpty);
    expect(
      await aliceRuntime.receiveApplicationCarrier(
        carrier: secondDeviceDelivery!.acknowledgementLink!,
      ),
      isA<V3ApplicationMessageInboundResult>().having(
        (result) => result.status,
        'status',
        V3ApplicationInboundStatus.acknowledgementApplied,
      ),
    );
    expect(await aliceRuntime.pendingMessageExports(), isEmpty);
    final firstDeviceAck = firstDeviceDelivery.acknowledgementFrame!;
    await bobSecondRuntime.close();

    final aliceMessages = MessagesRepository();
    await aliceMessages.setActiveContext(
      scopeToken: aliceScope,
      storageKey: SecretKey(_testBytes(32, 0x91)),
    );
    final firstProjection = await aliceRuntime.reconcileMessageRepository(
      messagesRepository: aliceMessages,
      keyTag: 'primary-test',
      nowUnixSeconds: 2000000001,
    );
    expect(firstProjection.insertedMessages, 1);
    expect(firstProjection.exactDeviceDuplicates, 1);
    final projected = (await aliceMessages.getAllMessages()).single;
    expect(projected.isV3Encrypted, isTrue);
    expect(projected.text, isNull);
    expect(
      await aliceRuntime.loadProjectedPlaintext(
        messagesRepository: aliceMessages,
        messageRecordId: projected.id,
        keyTag: 'primary-test',
      ),
      'hello two devices',
    );
    final readProjection = await aliceRuntime.markProjectedMessageRead(
      messagesRepository: aliceMessages,
      messageRecordId: projected.id,
      keyTag: 'primary-test',
      readAt: DateTime.fromMillisecondsSinceEpoch(
        2000000100 * 1000,
        isUtc: true,
      ),
    );
    expect(readProjection.updatedMessages, 1);
    expect(
      (await aliceMessages.getAllMessages()).single.readAt,
      2000000100,
    );

    final aliceSessionId = establishedConfirmation.session!.sessionIdBytes;
    final bobSessionId = establishedResponder.sessionIdBytes;
    final aliceSnapshot = await aliceRuntime.snapshotForSession(aliceSessionId);
    final bobSnapshot = await bobRuntime.snapshotForSession(bobSessionId);
    try {
      expect(aliceSnapshot.revision, 1);
      expect(bobSnapshot.revision, 1);
      expect(aliceSnapshot.role, V3SessionRole.initiator);
      expect(bobSnapshot.role, V3SessionRole.responder);
    } finally {
      aliceSnapshot.wipeSecrets();
      bobSnapshot.wipeSecrets();
      aliceSessionId.fillRange(0, aliceSessionId.length, 0);
      bobSessionId.fillRange(0, bobSessionId.length, 0);
    }

    await aliceRuntime.close();
    await bobRuntime.close();

    aliceRuntime = await V3ApplicationSessionRuntime.open(
      localIdentity: alice,
      scopeToken: aliceScope,
      sckaBackend: aliceBackend,
    );
    bobRuntime = await V3ApplicationSessionRuntime.open(
      localIdentity: bob,
      scopeToken: bobScope,
      sckaBackend: bobBackend,
    );
    expect(aliceRuntime.localDeviceId, orderedEquals(aliceDeviceId));
    expect(bobRuntime.localDeviceId, orderedEquals(bobDeviceId));
    expect(
      aliceRuntime.restoreResult.sessions.sessionRevisions.values
          .where((revision) => revision == 1),
      hasLength(2),
    );
    expect(
      aliceRuntime.restoreResult.sessions.sessionRevisions.values,
      contains(0),
    );
    expect(aliceRuntime.restoreResult.sessions.sessionRevisions, hasLength(3));
    expect(
      bobRuntime.restoreResult.sessions.sessionRevisions.values.toSet(),
      <int>{0, 1},
    );
    final pendingMessageExports = await aliceRuntime.pendingMessageExports();
    expect(pendingMessageExports, isEmpty);
    final restoredProjection = await aliceRuntime.reconcileMessageRepository(
      messagesRepository: aliceMessages,
      keyTag: 'primary-test',
      nowUnixSeconds: 2000000002,
    );
    expect(restoredProjection.insertedMessages, 0);
    expect(restoredProjection.alreadyProjectedMessages, 1);
    expect(
      (await aliceMessages.getAllMessages()).single.readAt,
      2000000100,
    );
    final pendingAcks = await bobRuntime.pendingAcknowledgementFrames();
    expect(pendingAcks, hasLength(1));
    _expectExactFrames(
      <V3LmfFrame>[firstDeviceAck],
      pendingAcks,
    );

    final replay = await bobRuntime.receiveApplicationFrame(
      frame: messageExport.targets
          .singleWhere(
            (target) => target.sessionId == establishedResponder.sessionId,
          )
          .frames
          .first,
      nowUnixSeconds: 2000000002,
    );
    expect(replay.status, V3ApplicationInboundStatus.committedReplay);
    _expectExactFrames(
      <V3LmfFrame>[firstDeviceAck],
      <V3LmfFrame>[replay.acknowledgementFrame!],
    );

    final confirmationRetry = await aliceRuntime.retryHandshake(
      handshakeId: offer.handshakeId,
      remoteIdentity: bob.publicIdentity,
    );
    expect(confirmationRetry, isNotNull);
    expect(
      confirmationRetry!.kind,
      V3HandshakeRecordKind.confirmation,
    );
    _expectExactFrames(
      establishedConfirmation.frames,
      confirmationRetry.frames,
    );

    // A duplicate terminal carrier delivery is idempotent after restart.
    final duplicate = await bobRuntime.receiveConfirmation(
      frames: confirmationRetry.frames,
      initiatorIdentity: alice.publicIdentity,
    );
    expect(duplicate.sessionId, establishedResponder.sessionId);
    expect(duplicate.recovered, isTrue);

    final deletedProjection = await aliceRuntime.deleteProjectedMessage(
      messagesRepository: aliceMessages,
      messageRecordId: projected.id,
      keyTag: 'primary-test',
      deletedAt: DateTime.fromMillisecondsSinceEpoch(
        2000000200 * 1000,
        isUtc: true,
      ),
    );
    expect(deletedProjection.removedMessages, 1);
    expect(await aliceMessages.getAllMessages(), isEmpty);
    expect(
      await aliceRuntime.reconcileMessageRepository(
        messagesRepository: aliceMessages,
        keyTag: 'primary-test',
        nowUnixSeconds: 2000000201,
      ),
      isA<V3ApplicationProjectionResult>().having(
        (result) => result.insertedMessages,
        'insertedMessages',
        0,
      ),
    );
    expect(
      await aliceRuntime.loadProjectedPlaintext(
        messagesRepository: aliceMessages,
        messageRecordId: projected.id,
        keyTag: 'primary-test',
      ),
      isNull,
    );

    aliceDeviceId.fillRange(0, aliceDeviceId.length, 0);
    bobDeviceId.fillRange(0, bobDeviceId.length, 0);
    aliceMessages.dispose();
    await aliceRuntime.close();
    await bobRuntime.close();
  });

  test('missing continuation completes after restart without resending zero',
      () async {
    final aliceBackend = _InitialSckaBackend();
    final bobBackend = _InitialSckaBackend();
    final aliceRuntime = await V3ApplicationSessionRuntime.open(
      localIdentity: alice,
      scopeToken: aliceScope,
      sckaBackend: aliceBackend,
    );
    var bobRuntime = await V3ApplicationSessionRuntime.open(
      localIdentity: bob,
      scopeToken: bobScope,
      sckaBackend: bobBackend,
    );

    try {
      final offer = await aliceRuntime.createOffer(
        remoteIdentity: bob.publicIdentity,
        mode: V3HandshakeMode.normal,
      );
      final reply = await bobRuntime.receiveOffer(
        frames: offer.frames,
        initiatorIdentity: alice.publicIdentity,
        expectedMode: V3HandshakeMode.normal,
      );
      final confirmation = await aliceRuntime.receiveReply(
        frames: reply.frames,
        responderIdentity: bob.publicIdentity,
      );
      await bobRuntime.receiveConfirmation(
        frames: confirmation.frames,
        initiatorIdentity: alice.publicIdentity,
      );

      final plaintext = 'r' * 900;
      final export = await aliceRuntime.sendApplicationMessageToIdentity(
        remoteIdentity: bob.publicIdentity,
        expectedMode: V3HandshakeMode.normal,
        text: plaintext,
        timestampUnixSeconds: 2000003000,
      );
      expect(export.frames.length, greaterThan(2));

      for (final frame in export.frames.skip(2).toList().reversed) {
        final pending = await bobRuntime.receiveApplicationFrame(frame: frame);
        expect(pending.status, V3ApplicationInboundStatus.pending);
      }
      final zero = await bobRuntime.receiveApplicationFrame(
        frame: export.frames.first,
      );
      expect(zero.status, V3ApplicationInboundStatus.pending);

      await bobRuntime.close();
      bobRuntime = await V3ApplicationSessionRuntime.open(
        localIdentity: bob,
        scopeToken: bobScope,
        sckaBackend: bobBackend,
      );
      final completed = await bobRuntime.receiveApplicationFrame(
        frame: export.frames[1],
        nowUnixSeconds: 2000003001,
      );
      expect(completed.status, V3ApplicationInboundStatus.delivered);
      expect(completed.payload?.text, plaintext);
    } finally {
      await aliceRuntime.close();
      await bobRuntime.close();
    }
  });

  test('Normal mode never silently omits an established device', () async {
    final aliceRuntime = await V3ApplicationSessionRuntime.open(
      localIdentity: alice,
      scopeToken: aliceScope,
      sckaBackend: _InitialSckaBackend(),
    );
    final responders = <V3ApplicationSessionRuntime>[];
    try {
      for (var index = 0;
          index <
              V3ApplicationSessionRuntime.maxNormalDeviceTargetsPerMessage + 1;
          index++) {
        final responder = await V3ApplicationSessionRuntime.open(
          localIdentity: bob,
          scopeToken: 'bobdev${index.toString().padLeft(10, '0')}',
          sckaBackend: _InitialSckaBackend(),
        );
        responders.add(responder);
        final offer = await aliceRuntime.createOffer(
          remoteIdentity: bob.publicIdentity,
          mode: V3HandshakeMode.normal,
        );
        final reply = await responder.receiveOffer(
          frames: offer.frames,
          initiatorIdentity: alice.publicIdentity,
          expectedMode: V3HandshakeMode.normal,
        );
        final confirmation = await aliceRuntime.receiveReply(
          frames: reply.frames,
          responderIdentity: bob.publicIdentity,
        );
        await responder.receiveConfirmation(
          frames: confirmation.frames,
          initiatorIdentity: alice.publicIdentity,
        );
      }

      expect(
        await aliceRuntime.sessionsForRemoteIdentity(bob.publicIdentity),
        hasLength(
          V3ApplicationSessionRuntime.maxNormalDeviceTargetsPerMessage + 1,
        ),
      );
      await expectLater(
        aliceRuntime.sendApplicationMessageToIdentity(
          remoteIdentity: bob.publicIdentity,
          expectedMode: V3HandshakeMode.normal,
          text: 'must reach every established device',
        ),
        throwsA(isA<V3LmfPersistenceLimitException>()),
      );
      expect(await aliceRuntime.pendingMessageExports(), isEmpty);
    } finally {
      for (final responder in responders.reversed) {
        await responder.close();
      }
      await aliceRuntime.close();
    }
  });

  test('ACK capacity fails before an inbound session commit', () async {
    final aliceRuntime = await V3ApplicationSessionRuntime.open(
      localIdentity: alice,
      scopeToken: aliceScope,
      sckaBackend: _InitialSckaBackend(),
    );
    final bobRuntime = await V3ApplicationSessionRuntime.open(
      localIdentity: bob,
      scopeToken: bobScope,
      sckaBackend: _InitialSckaBackend(),
      maxAcknowledgementEntries: 1,
    );
    Uint8List? bobSessionId;
    try {
      final offer = await aliceRuntime.createOffer(
        remoteIdentity: bob.publicIdentity,
        mode: V3HandshakeMode.normal,
      );
      final reply = await bobRuntime.receiveOffer(
        frames: offer.frames,
        initiatorIdentity: alice.publicIdentity,
        expectedMode: V3HandshakeMode.normal,
      );
      final confirmation = await aliceRuntime.receiveReply(
        frames: reply.frames,
        responderIdentity: bob.publicIdentity,
      );
      final bobBinding = await bobRuntime.receiveConfirmation(
        frames: confirmation.frames,
        initiatorIdentity: alice.publicIdentity,
      );
      bobSessionId = bobBinding.sessionIdBytes;

      final first = await aliceRuntime.sendApplicationMessageToIdentity(
        remoteIdentity: bob.publicIdentity,
        expectedMode: V3HandshakeMode.normal,
        text: 'first delivery',
      );
      V3ApplicationMessageInboundResult? firstDelivery;
      for (final frame in first.frames) {
        firstDelivery = await bobRuntime.receiveApplicationFrame(
          frame: frame,
          receivedAt: DateTime.utc(2026, 8, 20),
        );
      }
      expect(firstDelivery?.status, V3ApplicationInboundStatus.delivered);
      expect(await bobRuntime.pendingAcknowledgementFrames(), hasLength(1));
      final afterFirst = await bobRuntime.snapshotForSession(bobSessionId);
      final firstRevision = afterFirst.revision;
      afterFirst.wipeSecrets();

      final second = await aliceRuntime.sendApplicationMessageToIdentity(
        remoteIdentity: bob.publicIdentity,
        expectedMode: V3HandshakeMode.normal,
        text: 'second delivery',
      );
      for (final frame in second.frames.take(second.frames.length - 1)) {
        await bobRuntime.receiveApplicationFrame(
          frame: frame,
          receivedAt: DateTime.utc(2026, 8, 21),
        );
      }
      await expectLater(
        bobRuntime.receiveApplicationFrame(
          frame: second.frames.last,
          receivedAt: DateTime.utc(2026, 8, 21),
        ),
        throwsA(isA<V3LmfPersistenceLimitException>()),
      );
      final stillFirst = await bobRuntime.snapshotForSession(bobSessionId);
      expect(stillFirst.revision, firstRevision);
      stillFirst.wipeSecrets();

      await bobRuntime.deleteAcknowledgementsOlderThan(
        DateTime.utc(2026, 8, 21),
      );
      final recovered = await bobRuntime.receiveApplicationFrame(
        frame: second.frames.last,
        receivedAt: DateTime.utc(2026, 8, 21),
      );
      expect(recovered.status, V3ApplicationInboundStatus.delivered);
      final afterRecovery = await bobRuntime.snapshotForSession(bobSessionId);
      expect(afterRecovery.revision, firstRevision + 1);
      afterRecovery.wipeSecrets();
      expect(await bobRuntime.pendingAcknowledgementFrames(), hasLength(1));
    } finally {
      if (bobSessionId != null) {
        bobSessionId.fillRange(0, bobSessionId.length, 0);
      }
      await aliceRuntime.close();
      await bobRuntime.close();
    }
  });

  test('maximum-mode mismatch fails before a reply becomes exportable',
      () async {
    final aliceRuntime = await V3ApplicationSessionRuntime.open(
      localIdentity: alice,
      scopeToken: aliceScope,
      sckaBackend: _InitialSckaBackend(),
    );
    final bobRuntime = await V3ApplicationSessionRuntime.open(
      localIdentity: bob,
      scopeToken: bobScope,
      sckaBackend: _InitialSckaBackend(),
    );
    try {
      final offer = await aliceRuntime.createOffer(
        remoteIdentity: bob.publicIdentity,
        mode: V3HandshakeMode.maximum,
      );
      final retry = await aliceRuntime.createOffer(
        remoteIdentity: bob.publicIdentity,
        mode: V3HandshakeMode.maximum,
      );
      expect(retry.handshakeId, offer.handshakeId);
      _expectExactFrames(retry.frames, offer.frames);
      await expectLater(
        bobRuntime.receiveOffer(
          frames: offer.frames,
          initiatorIdentity: alice.publicIdentity,
          expectedMode: V3HandshakeMode.normal,
        ),
        throwsA(anything),
      );
      expect(
        await bobRuntime.retryHandshake(
          handshakeId: offer.handshakeId,
          remoteIdentity: alice.publicIdentity,
        ),
        isNull,
      );
    } finally {
      await aliceRuntime.close();
      await bobRuntime.close();
    }
  });

  test('policy reset revokes a pending handshake and permits a fresh one',
      () async {
    final runtime = await V3ApplicationSessionRuntime.open(
      localIdentity: alice,
      scopeToken: aliceScope,
      sckaBackend: _InitialSckaBackend(),
    );
    try {
      final oldOffer = await runtime.createOffer(
        remoteIdentity: bob.publicIdentity,
        mode: V3HandshakeMode.normal,
      );
      late Set<String> boundary;
      await runtime.commitContactPolicyBoundary<void>(
        remoteIdentity: bob.publicIdentity,
        persist: (ids) async => boundary = ids,
      );
      expect(boundary, contains(oldOffer.handshakeId));
      expect(
        await runtime.pendingHandshakeForRemoteIdentity(
          remoteIdentity: bob.publicIdentity,
          mode: V3HandshakeMode.normal,
          excludedHandshakeIds: boundary,
        ),
        isNull,
      );

      final fresh = await runtime.createOffer(
        remoteIdentity: bob.publicIdentity,
        mode: V3HandshakeMode.normal,
        excludedHandshakeIds: boundary,
      );
      expect(fresh.handshakeId, isNot(oldOffer.handshakeId));
    } finally {
      await runtime.close();
    }
  });

  test('v3 contact policy restores only inside its effective identity scope',
      () async {
    var runtime = await V3ApplicationSessionRuntime.open(
      localIdentity: alice,
      scopeToken: aliceScope,
      sckaBackend: _InitialSckaBackend(),
    );
    try {
      final initial = await runtime.ensureProtocolV3ContactPolicy(
        remoteIdentity: bob.publicIdentity,
        mode: FsSecurityMode.advanced,
      );
      expect(initial.isValid, isTrue);
      expect(
        runtime.protocolV3ModeForIdentity(bob.publicIdentity),
        FsSecurityMode.advanced,
      );
      await runtime.setProtocolV3ContactMode(
        remoteIdentity: bob.publicIdentity,
        mode: FsSecurityMode.strict,
      );
    } finally {
      await runtime.close();
    }

    final unrelatedRepository = AuxRecordRepository()
      ..setActiveContext(
        scopeToken: aliceScope,
        auxStorageKey: SecretKey(_testBytes(32, 0xe1)),
      );
    for (final entry in unrelatedRepository.getAllAuxRecordIds().entries) {
      expect(
        await unrelatedRepository.read(
          storageId: entry.key,
          recordId: entry.value,
        ),
        isNull,
      );
    }
    unrelatedRepository.setActiveContext(
      scopeToken: null,
      auxStorageKey: null,
    );

    runtime = await V3ApplicationSessionRuntime.open(
      localIdentity: alice,
      scopeToken: aliceScope,
      sckaBackend: _InitialSckaBackend(),
    );
    try {
      expect(
        runtime.protocolV3ModeForIdentity(bob.publicIdentity),
        FsSecurityMode.strict,
      );
      final restored =
          runtime.protocolV3EligibilityForIdentity(bob.publicIdentity);
      expect(restored, isNotNull);
      expect(restored!.isValid, isTrue);
    } finally {
      await runtime.close();
    }
  });

  test('delayed message from an older non-excluded session is accepted',
      () async {
    final aliceRuntime = await V3ApplicationSessionRuntime.open(
      localIdentity: alice,
      scopeToken: aliceScope,
      sckaBackend: _InitialSckaBackend(),
    );
    final bobRuntime = await V3ApplicationSessionRuntime.open(
      localIdentity: bob,
      scopeToken: bobScope,
      sckaBackend: _InitialSckaBackend(),
    );
    try {
      Future<void> completeHandshake() async {
        final offer = await aliceRuntime.createOffer(
          remoteIdentity: bob.publicIdentity,
          mode: V3HandshakeMode.normal,
        );
        final reply = await bobRuntime.receiveOffer(
          frames: offer.frames,
          initiatorIdentity: alice.publicIdentity,
          expectedMode: V3HandshakeMode.normal,
        );
        final confirmation = await aliceRuntime.receiveReply(
          frames: reply.frames,
          responderIdentity: bob.publicIdentity,
        );
        await bobRuntime.receiveConfirmation(
          frames: confirmation.frames,
          initiatorIdentity: alice.publicIdentity,
        );
      }

      await completeHandshake();
      final delayed = await aliceRuntime.sendApplicationMessageToIdentity(
        remoteIdentity: bob.publicIdentity,
        expectedMode: V3HandshakeMode.normal,
        text: 'delayed but still eligible',
        timestampUnixSeconds: 2000002000,
      );
      await completeHandshake();

      V3ApplicationMessageInboundResult? delivered;
      for (final frame in delayed.frames.reversed) {
        final result = await bobRuntime.receiveApplicationFrame(
          frame: frame,
          expectedMode: V3HandshakeMode.normal,
          nowUnixSeconds: 2000002001,
        );
        if (result.status == V3ApplicationInboundStatus.delivered) {
          delivered = result;
        }
      }
      expect(delivered?.payload?.text, 'delayed but still eligible');
    } finally {
      await aliceRuntime.close();
      await bobRuntime.close();
    }
  });

  test('same-device sessions tolerate opposite carrier completion order',
      () async {
    final aliceRuntime = await V3ApplicationSessionRuntime.open(
      localIdentity: alice,
      scopeToken: aliceScope,
      sckaBackend: _InitialSckaBackend(),
    );
    final bobRuntime = await V3ApplicationSessionRuntime.open(
      localIdentity: bob,
      scopeToken: bobScope,
      sckaBackend: _InitialSckaBackend(),
    );
    try {
      final firstOffer = await aliceRuntime.createOffer(
        remoteIdentity: bob.publicIdentity,
        mode: V3HandshakeMode.normal,
        createdAt: DateTime.utc(2026, 1, 1, 0, 0, 1),
      );
      final secondOffer = await aliceRuntime.createOffer(
        remoteIdentity: bob.publicIdentity,
        mode: V3HandshakeMode.normal,
        createdAt: DateTime.utc(2026, 1, 1, 0, 0, 2),
      );
      expect(secondOffer.handshakeId, isNot(firstOffer.handshakeId));

      final firstReply = await bobRuntime.receiveOffer(
        frames: firstOffer.frames,
        initiatorIdentity: alice.publicIdentity,
        expectedMode: V3HandshakeMode.normal,
        createdAt: DateTime.utc(2026, 1, 1, 0, 0, 3),
      );
      final secondReply = await bobRuntime.receiveOffer(
        frames: secondOffer.frames,
        initiatorIdentity: alice.publicIdentity,
        expectedMode: V3HandshakeMode.normal,
        createdAt: DateTime.utc(2026, 1, 1, 0, 0, 4),
      );

      final firstConfirmation = await aliceRuntime.receiveReply(
        frames: firstReply.frames,
        responderIdentity: bob.publicIdentity,
        completedAt: DateTime.utc(2026, 1, 1, 0, 0, 5),
      );
      final secondConfirmation = await aliceRuntime.receiveReply(
        frames: secondReply.frames,
        responderIdentity: bob.publicIdentity,
        completedAt: DateTime.utc(2026, 1, 1, 0, 0, 6),
      );

      // The carrier delivers confirmations in the opposite order, so local
      // completion timestamps disagree across the two installations.
      await bobRuntime.receiveConfirmation(
        frames: secondConfirmation.frames,
        initiatorIdentity: alice.publicIdentity,
        completedAt: DateTime.utc(2026, 1, 1, 0, 0, 7),
      );
      await bobRuntime.receiveConfirmation(
        frames: firstConfirmation.frames,
        initiatorIdentity: alice.publicIdentity,
        completedAt: DateTime.utc(2026, 1, 1, 0, 0, 8),
      );

      final aliceSessions =
          await aliceRuntime.sessionsForRemoteIdentity(bob.publicIdentity);
      final bobSessions =
          await bobRuntime.sessionsForRemoteIdentity(alice.publicIdentity);
      expect(aliceSessions, hasLength(2));
      expect(bobSessions, hasLength(2));

      final selectedHandshakeId = aliceSessions
          .map((session) => session.handshakeId)
          .reduce((left, right) => left.compareTo(right) > 0 ? left : right);
      expect(
        bobSessions
            .map((session) => session.handshakeId)
            .reduce((left, right) => left.compareTo(right) > 0 ? left : right),
        selectedHandshakeId,
      );

      final outbound = await aliceRuntime.sendApplicationMessageToIdentity(
        remoteIdentity: bob.publicIdentity,
        expectedMode: V3HandshakeMode.normal,
        text: 'completion order is transport-local',
        timestampUnixSeconds: 2000002100,
      );
      expect(outbound.targets, hasLength(1));
      final selectedSession = aliceSessions.singleWhere(
        (session) => session.handshakeId == selectedHandshakeId,
      );
      expect(outbound.targets.single.sessionId, selectedSession.sessionId);

      V3ApplicationMessageInboundResult? delivered;
      for (final frame in outbound.frames.reversed) {
        final result = await bobRuntime.receiveApplicationFrame(
          frame: frame,
          expectedMode: V3HandshakeMode.normal,
          nowUnixSeconds: 2000002101,
        );
        if (result.status == V3ApplicationInboundStatus.delivered) {
          delivered = result;
        }
      }
      expect(delivered?.payload?.text, 'completion order is transport-local');
    } finally {
      await aliceRuntime.close();
      await bobRuntime.close();
    }
  });

  test('scope maintenance preserves an unacknowledged outgoing message',
      () async {
    final aliceRuntime = await V3ApplicationSessionRuntime.open(
      localIdentity: alice,
      scopeToken: aliceScope,
      sckaBackend: _InitialSckaBackend(),
    );
    final bobRuntime = await V3ApplicationSessionRuntime.open(
      localIdentity: bob,
      scopeToken: bobScope,
      sckaBackend: _InitialSckaBackend(),
    );
    try {
      final offer = await aliceRuntime.createOffer(
        remoteIdentity: bob.publicIdentity,
        mode: V3HandshakeMode.normal,
      );
      final reply = await bobRuntime.receiveOffer(
        frames: offer.frames,
        initiatorIdentity: alice.publicIdentity,
        expectedMode: V3HandshakeMode.normal,
      );
      final confirmation = await aliceRuntime.receiveReply(
        frames: reply.frames,
        responderIdentity: bob.publicIdentity,
      );
      await bobRuntime.receiveConfirmation(
        frames: confirmation.frames,
        initiatorIdentity: alice.publicIdentity,
      );

      final recordedAt = DateTime.utc(2026, 1, 1);
      await aliceRuntime.sendApplicationMessageToIdentity(
        remoteIdentity: bob.publicIdentity,
        expectedMode: V3HandshakeMode.normal,
        text: 'must remain pending without an acknowledgement',
        timestampUnixSeconds:
            recordedAt.millisecondsSinceEpoch ~/ Duration.millisecondsPerSecond,
        persistedAt: recordedAt,
      );

      final maintenance = await aliceRuntime.maintainRetainedState(
        now: recordedAt.add(const Duration(days: 400)),
      );
      expect(maintenance.compactedSessions, 1);
      expect(maintenance.collectedOutgoingEffects, 0);
      expect(maintenance.examinedReceipts, 1);
      expect(maintenance.retiredReceipts, 0);
      expect(await aliceRuntime.pendingMessageExports(), hasLength(1));
    } finally {
      await aliceRuntime.close();
      await bobRuntime.close();
    }
  });

  test('scope maintenance compacts safely and honors the Normal horizon',
      () async {
    final aliceRuntime = await V3ApplicationSessionRuntime.open(
      localIdentity: alice,
      scopeToken: aliceScope,
      sckaBackend: _InitialSckaBackend(),
    );
    final bobRuntime = await V3ApplicationSessionRuntime.open(
      localIdentity: bob,
      scopeToken: bobScope,
      sckaBackend: _InitialSckaBackend(),
    );
    final aliceMessages = MessagesRepository();
    V3ApplicationSessionRuntime? restoredAlice;
    try {
      final offer = await aliceRuntime.createOffer(
        remoteIdentity: bob.publicIdentity,
        mode: V3HandshakeMode.normal,
      );
      final reply = await bobRuntime.receiveOffer(
        frames: offer.frames,
        initiatorIdentity: alice.publicIdentity,
        expectedMode: V3HandshakeMode.normal,
      );
      final confirmation = await aliceRuntime.receiveReply(
        frames: reply.frames,
        responderIdentity: bob.publicIdentity,
      );
      await bobRuntime.receiveConfirmation(
        frames: confirmation.frames,
        initiatorIdentity: alice.publicIdentity,
      );

      final recordedAt = DateTime.now().toUtc().add(const Duration(seconds: 1));
      final outbound = await aliceRuntime.sendApplicationMessageToIdentity(
        remoteIdentity: bob.publicIdentity,
        expectedMode: V3HandshakeMode.normal,
        text: 'retained until the local horizon',
        timestampUnixSeconds:
            recordedAt.millisecondsSinceEpoch ~/ Duration.millisecondsPerSecond,
        persistedAt: recordedAt,
      );
      V3ApplicationMessageInboundResult? delivered;
      for (final frame in outbound.frames.reversed) {
        final result = await bobRuntime.receiveApplicationFrame(
          frame: frame,
          expectedMode: V3HandshakeMode.normal,
          receivedAt: recordedAt.add(const Duration(seconds: 1)),
        );
        if (result.status == V3ApplicationInboundStatus.delivered) {
          delivered = result;
        }
      }
      expect(delivered?.acknowledgementFrame, isNotNull);
      await aliceRuntime.receiveApplicationFrame(
        frame: delivered!.acknowledgementFrame!,
        receivedAt: recordedAt.add(const Duration(seconds: 2)),
      );
      expect(
        (await aliceRuntime.reconcileMessageRepository(
          messagesRepository: aliceMessages,
          keyTag: 'retention-test',
        ))
            .insertedMessages,
        1,
      );
      final projected = (await aliceMessages.getAllMessages()).single;
      expect(
        (await aliceRuntime.deleteProjectedMessage(
          messagesRepository: aliceMessages,
          messageRecordId: projected.id,
          keyTag: 'retention-test',
          deletedAt: recordedAt.add(const Duration(seconds: 3)),
        ))
            .removedMessages,
        1,
      );

      final early = await aliceRuntime.maintainRetainedState(
        now: recordedAt.add(const Duration(days: 100)),
      );
      expect(early.compactedSessions, 1);
      expect(early.collectedOutgoingEffects, 1);
      expect(early.examinedReceipts, 1);
      expect(early.retiredReceipts, 0);
      expect(early.collectedDeletedApplicationRecords, 0);

      final mature = await aliceRuntime.maintainRetainedState(
        now: recordedAt.add(const Duration(days: 366)),
      );
      expect(mature.compactedSessions, 1);
      expect(mature.examinedReceipts, 1);
      expect(mature.retiredReceipts, 1);
      expect(mature.collectedDeletedApplicationRecords, 1);
      expect(await aliceRuntime.pendingMessageExports(), isEmpty);

      final idempotent = await aliceRuntime.maintainRetainedState(
        now: recordedAt.add(const Duration(days: 367)),
      );
      expect(idempotent.examinedReceipts, 0);
      expect(idempotent.retiredReceipts, 0);
      expect(idempotent.collectedDeletedApplicationRecords, 0);
      await aliceRuntime.close();
      restoredAlice = await V3ApplicationSessionRuntime.open(
        localIdentity: alice,
        scopeToken: aliceScope,
        sckaBackend: _InitialSckaBackend(),
      );
      final afterRestart = await restoredAlice.reconcileMessageRepository(
        messagesRepository: aliceMessages,
        keyTag: 'retention-test',
      );
      expect(afterRestart.insertedMessages, 0);
      expect(await aliceMessages.getAllMessages(), isEmpty);
    } finally {
      aliceMessages.dispose();
      await restoredAlice?.close();
      await aliceRuntime.close();
      await bobRuntime.close();
    }
  });

  test('Maximum mode rejects a reply from a device outside the durable pin',
      () async {
    final aliceRuntime = await V3ApplicationSessionRuntime.open(
      localIdentity: alice,
      scopeToken: aliceScope,
      sckaBackend: _InitialSckaBackend(),
    );
    final bobRuntime = await V3ApplicationSessionRuntime.open(
      localIdentity: bob,
      scopeToken: bobScope,
      sckaBackend: _InitialSckaBackend(),
    );
    final bobSecondRuntime = await V3ApplicationSessionRuntime.open(
      localIdentity: bob,
      scopeToken: 'bob2-v3-scope000',
      sckaBackend: _InitialSckaBackend(),
    );
    try {
      final offer = await aliceRuntime.createOffer(
        remoteIdentity: bob.publicIdentity,
        mode: V3HandshakeMode.maximum,
      );
      final reply = await bobRuntime.receiveOffer(
        frames: offer.frames,
        initiatorIdentity: alice.publicIdentity,
        expectedMode: V3HandshakeMode.maximum,
      );
      final confirmation = await aliceRuntime.receiveReply(
        frames: reply.frames,
        responderIdentity: bob.publicIdentity,
      );
      await bobRuntime.receiveConfirmation(
        frames: confirmation.frames,
        initiatorIdentity: alice.publicIdentity,
      );
      final pinned = (await aliceRuntime.sessionsForRemoteIdentity(
        bob.publicIdentity,
      ))
          .single
          .remoteDeviceId;

      final replacementOffer = await aliceRuntime.createOffer(
        remoteIdentity: bob.publicIdentity,
        mode: V3HandshakeMode.maximum,
      );
      final replacementReply = await bobSecondRuntime.receiveOffer(
        frames: replacementOffer.frames,
        initiatorIdentity: alice.publicIdentity,
        expectedMode: V3HandshakeMode.maximum,
      );
      for (final frame in replacementReply.frames.take(
        replacementReply.frames.length - 1,
      )) {
        await aliceRuntime.receiveHandshakeFrame(
          frame: frame,
          remoteIdentity: bob.publicIdentity,
          expectedMode: V3HandshakeMode.maximum,
          maximumRemoteDeviceId: pinned,
        );
      }
      await expectLater(
        aliceRuntime.receiveHandshakeFrame(
          frame: replacementReply.frames.last,
          remoteIdentity: bob.publicIdentity,
          expectedMode: V3HandshakeMode.maximum,
          maximumRemoteDeviceId: pinned,
        ),
        throwsFormatException,
      );
    } finally {
      await aliceRuntime.close();
      await bobRuntime.close();
      await bobSecondRuntime.close();
    }
  });

  test('rejected complete handshake assemblies are not durable after restart',
      () async {
    final sourceRuntime = await V3ApplicationSessionRuntime.open(
      localIdentity: alice,
      scopeToken: 'aliceSourceReply',
      sckaBackend: _InitialSckaBackend(),
    );
    final targetScope = 'aliceEmptyReply0';
    var targetRuntime = await V3ApplicationSessionRuntime.open(
      localIdentity: alice,
      scopeToken: targetScope,
      sckaBackend: _InitialSckaBackend(),
    );
    final bobRuntime = await V3ApplicationSessionRuntime.open(
      localIdentity: bob,
      scopeToken: bobScope,
      sckaBackend: _InitialSckaBackend(),
    );
    try {
      final offer = await sourceRuntime.createOffer(
        remoteIdentity: bob.publicIdentity,
        mode: V3HandshakeMode.normal,
      );
      final reply = await bobRuntime.receiveOffer(
        frames: offer.frames,
        initiatorIdentity: alice.publicIdentity,
        expectedMode: V3HandshakeMode.normal,
      );
      for (final frame in reply.frames.take(reply.frames.length - 1)) {
        await targetRuntime.receiveHandshakeFrame(
          frame: frame,
          remoteIdentity: bob.publicIdentity,
          expectedMode: V3HandshakeMode.normal,
        );
      }
      await expectLater(
        targetRuntime.receiveHandshakeFrame(
          frame: reply.frames.last,
          remoteIdentity: bob.publicIdentity,
          expectedMode: V3HandshakeMode.normal,
        ),
        throwsFormatException,
      );

      await targetRuntime.close();
      targetRuntime = await V3ApplicationSessionRuntime.open(
        localIdentity: alice,
        scopeToken: targetScope,
        sckaBackend: _InitialSckaBackend(),
      );
      expect(targetRuntime.restoreResult.handshakeInbox.deferredFrames, 0);
      expect(
        targetRuntime.restoreResult.handshakeInbox.completeAssemblies,
        isEmpty,
      );
    } finally {
      await sourceRuntime.close();
      await targetRuntime.close();
      await bobRuntime.close();
    }
  });

  test('Maximum sessions fail closed until the device pin is available',
      () async {
    final aliceRuntime = await V3ApplicationSessionRuntime.open(
      localIdentity: alice,
      scopeToken: aliceScope,
      sckaBackend: _InitialSckaBackend(),
    );
    final bobRuntime = await V3ApplicationSessionRuntime.open(
      localIdentity: bob,
      scopeToken: bobScope,
      sckaBackend: _InitialSckaBackend(),
    );
    final aliceMessages = MessagesRepository();
    await aliceMessages.setActiveContext(
      scopeToken: aliceScope,
      storageKey: SecretKey(_testBytes(32, 0xa5)),
    );
    try {
      final offer = await aliceRuntime.createOffer(
        remoteIdentity: bob.publicIdentity,
        mode: V3HandshakeMode.maximum,
      );
      final reply = await bobRuntime.receiveOffer(
        frames: offer.frames,
        initiatorIdentity: alice.publicIdentity,
        expectedMode: V3HandshakeMode.maximum,
      );
      final confirmation = await aliceRuntime.receiveReply(
        frames: reply.frames,
        responderIdentity: bob.publicIdentity,
      );
      await bobRuntime.receiveConfirmation(
        frames: confirmation.frames,
        initiatorIdentity: alice.publicIdentity,
      );

      await expectLater(
        aliceRuntime.sendApplicationMessageToIdentity(
          remoteIdentity: bob.publicIdentity,
          expectedMode: V3HandshakeMode.maximum,
          text: 'must remain blocked without a durable pin',
        ),
        throwsStateError,
      );

      final aliceBridge = V3ApplicationChatBridge(
        runtime: aliceRuntime,
        messagesRepository: aliceMessages,
        keyTag: 'alice-primary',
      );
      final bobContact = V3IdentityAdapter.toRemoteIdentity(
        bob.publicIdentity,
        verified: true,
      );
      final missingPinPolicy = V3SessionEligibilityPolicy(
        isValid: true,
        revision: 1,
        excludedHandshakeIds: const <String>{},
      );
      expect(
        (await aliceBridge.securityStatus(
          contact: bobContact,
          selectedMode: V3HandshakeMode.maximum,
          eligibilityPolicy: missingPinPolicy,
        ))
            .phase,
        V3ChatContactSecurityPhase.recoveryRequired,
      );
      await expectLater(
        aliceBridge.prepareOutbound(
          contact: bobContact,
          mode: V3HandshakeMode.maximum,
          carrierMode: V3ChatCarrierMode.text,
          text: 'also blocked by the official bridge',
          eligibilityPolicy: missingPinPolicy,
        ),
        throwsStateError,
      );

      final bobSession =
          (await bobRuntime.sessionsForRemoteIdentity(alice.publicIdentity))
              .single;
      final outbound = await bobRuntime.sendApplicationMessageToIdentity(
        remoteIdentity: alice.publicIdentity,
        expectedMode: V3HandshakeMode.maximum,
        text: 'must not be accepted without the local pin',
        maximumRemoteDeviceId: bobSession.remoteDeviceId,
      );
      expect(
        (await aliceRuntime.receiveApplicationFrame(
          frame: outbound.frames.first,
          expectedMode: V3HandshakeMode.maximum,
        ))
            .status,
        V3ApplicationInboundStatus.notForThisInstallation,
      );
    } finally {
      aliceMessages.dispose();
      await aliceRuntime.close();
      await bobRuntime.close();
    }
  });

  test('chat recovery rehydrates handshake message and ACK exports', () async {
    var aliceRuntime = await V3ApplicationSessionRuntime.open(
      localIdentity: alice,
      scopeToken: aliceScope,
      sckaBackend: _InitialSckaBackend(),
    );
    var bobRuntime = await V3ApplicationSessionRuntime.open(
      localIdentity: bob,
      scopeToken: bobScope,
      sckaBackend: _InitialSckaBackend(),
    );
    final aliceMessages = MessagesRepository();
    final bobMessages = MessagesRepository();
    await aliceMessages.setActiveContext(
      scopeToken: aliceScope,
      storageKey: SecretKey(_testBytes(32, 0xa2)),
    );
    await bobMessages.setActiveContext(
      scopeToken: bobScope,
      storageKey: SecretKey(_testBytes(32, 0xc2)),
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
      await aliceRuntime.ensureProtocolV3ContactPolicy(
        remoteIdentity: bob.publicIdentity,
        mode: FsSecurityMode.advanced,
      );
      await bobRuntime.ensureProtocolV3ContactPolicy(
        remoteIdentity: alice.publicIdentity,
        mode: FsSecurityMode.advanced,
      );
      final offer = await aliceRuntime.createOffer(
        remoteIdentity: bob.publicIdentity,
        mode: V3HandshakeMode.normal,
      );
      final reply = await bobRuntime.receiveOffer(
        frames: offer.frames,
        initiatorIdentity: alice.publicIdentity,
        expectedMode: V3HandshakeMode.normal,
      );
      await aliceRuntime.receiveReply(
        frames: reply.frames,
        responderIdentity: bob.publicIdentity,
      );

      await aliceRuntime.close();
      aliceRuntime = await V3ApplicationSessionRuntime.open(
        localIdentity: alice,
        scopeToken: aliceScope,
        sckaBackend: _InitialSckaBackend(),
      );
      var aliceBridge = V3ApplicationChatBridge(
        runtime: aliceRuntime,
        messagesRepository: aliceMessages,
        keyTag: 'alice-recovery',
        preFsBootstrapEnabled: false,
      );
      var bobBridge = V3ApplicationChatBridge(
        runtime: bobRuntime,
        messagesRepository: bobMessages,
        keyTag: 'bob-recovery',
        preFsBootstrapEnabled: false,
      );

      final recoveredHandshake = (await aliceBridge.pendingExportsForContact(
        contact: bobContact,
        carrierMode: V3ChatCarrierMode.link,
      ))
          .firstWhere(
        (export) => export.purpose == V3ChatOutboundPurpose.handshake,
      );
      expect(recoveredHandshake.restored, isTrue);
      expect(
        recoveredHandshake.parts,
        everyElement(startsWith('layergram://m/')),
      );
      expect(
        (await bobBridge.receiveCarrier(
          carrier: recoveredHandshake.bundledText,
          contacts: [aliceContact],
          modeForContact: bobBridge.modeForContact,
          eligibilityForContact: bobBridge.eligibilityForContact,
        ))
            .status,
        V3ChatInboundStatus.sessionEstablished,
      );

      final outgoing = await aliceBridge.prepareOutbound(
        contact: bobContact,
        mode: V3HandshakeMode.normal,
        carrierMode: V3ChatCarrierMode.link,
        text: 'durable restart recovery',
        timestampUnixSeconds: 2000002000,
        eligibilityPolicy: aliceBridge.eligibilityForContact(bobContact),
      );
      final outgoingFrames = outgoing.parts
          .map(V3ApplicationTransport.decodeLink)
          .toList(growable: false);
      await expectLater(
        bobBridge.markExported(outgoing),
        throwsStateError,
      );

      await aliceRuntime.close();
      aliceRuntime = await V3ApplicationSessionRuntime.open(
        localIdentity: alice,
        scopeToken: aliceScope,
        sckaBackend: _InitialSckaBackend(),
      );
      aliceBridge = V3ApplicationChatBridge(
        runtime: aliceRuntime,
        messagesRepository: aliceMessages,
        keyTag: 'alice-recovery',
        preFsBootstrapEnabled: false,
      );
      final recoveredMessage = (await aliceBridge.pendingExportsForContact(
        contact: bobContact,
        carrierMode: V3ChatCarrierMode.link,
      ))
          .firstWhere(
        (export) => export.purpose == V3ChatOutboundPurpose.application,
      );
      _expectExactFrames(
        outgoingFrames,
        recoveredMessage.parts
            .map(V3ApplicationTransport.decodeLink)
            .toList(growable: false),
      );

      final delivered = await bobBridge.receiveCarrier(
        carrier: recoveredMessage.bundledText,
        contacts: [aliceContact],
        modeForContact: bobBridge.modeForContact,
        eligibilityForContact: bobBridge.eligibilityForContact,
        nowUnixSeconds: 2000002001,
      );
      expect(delivered.status, V3ChatInboundStatus.delivered);
      final acknowledgementFrames = delivered.response!.parts
          .map(V3ApplicationTransport.decodeLink)
          .toList(growable: false);

      await bobRuntime.close();
      bobRuntime = await V3ApplicationSessionRuntime.open(
        localIdentity: bob,
        scopeToken: bobScope,
        sckaBackend: _InitialSckaBackend(),
      );
      bobBridge = V3ApplicationChatBridge(
        runtime: bobRuntime,
        messagesRepository: bobMessages,
        keyTag: 'bob-recovery',
      );
      final recoveredAcknowledgement =
          (await bobBridge.pendingExportsForContact(
        contact: aliceContact,
        carrierMode: V3ChatCarrierMode.link,
      ))
              .firstWhere(
        (export) => export.purpose == V3ChatOutboundPurpose.acknowledgement,
      );
      _expectExactFrames(
        acknowledgementFrames,
        recoveredAcknowledgement.parts
            .map(V3ApplicationTransport.decodeLink)
            .toList(growable: false),
      );
    } finally {
      aliceMessages.dispose();
      bobMessages.dispose();
      await aliceRuntime.close();
      await bobRuntime.close();
    }
  });

  test('chat bridge preserves text link and stego carrier workflows', () async {
    final aliceRuntime = await V3ApplicationSessionRuntime.open(
      localIdentity: alice,
      scopeToken: aliceScope,
      sckaBackend: _InitialSckaBackend(),
    );
    final bobRuntime = await V3ApplicationSessionRuntime.open(
      localIdentity: bob,
      scopeToken: bobScope,
      sckaBackend: _InitialSckaBackend(),
    );
    final aliceMessages = MessagesRepository();
    final bobMessages = MessagesRepository();
    await aliceMessages.setActiveContext(
      scopeToken: aliceScope,
      storageKey: SecretKey(_testBytes(32, 0xa1)),
    );
    await bobMessages.setActiveContext(
      scopeToken: bobScope,
      storageKey: SecretKey(_testBytes(32, 0xc1)),
    );
    final aliceBridge = V3ApplicationChatBridge(
      runtime: aliceRuntime,
      messagesRepository: aliceMessages,
      keyTag: 'alice-primary',
      preFsBootstrapEnabled: false,
    );
    final bobBridge = V3ApplicationChatBridge(
      runtime: bobRuntime,
      messagesRepository: bobMessages,
      keyTag: 'bob-primary',
      preFsBootstrapEnabled: false,
    );
    final aliceContact = V3IdentityAdapter.toRemoteIdentity(
      alice.publicIdentity,
      verified: true,
    );
    final bobContact = V3IdentityAdapter.toRemoteIdentity(
      bob.publicIdentity,
      verified: true,
    );
    final cover = 'Ci vediamo domani alle nove. '.padRight(271, 'a');

    try {
      expect(
        (await aliceBridge.securityStatus(
          contact: bobContact,
          selectedMode: V3HandshakeMode.normal,
        ))
            .phase,
        V3ChatContactSecurityPhase.setupRequired,
      );
      await expectLater(
        aliceBridge.prepareOutbound(
          contact: bobContact,
          mode: V3HandshakeMode.normal,
          carrierMode: V3ChatCarrierMode.steganography,
          text: 'must not commit before carrier preflight',
          coverText: 'troppo corto',
        ),
        throwsA(isA<V3ChatCoverCapacityException>()),
      );
      expect(
        await aliceRuntime.pendingHandshakeForRemoteIdentity(
          remoteIdentity: bob.publicIdentity,
          mode: V3HandshakeMode.normal,
        ),
        isNull,
      );

      final offer = await aliceBridge.prepareOutbound(
        contact: bobContact,
        mode: V3HandshakeMode.normal,
        carrierMode: V3ChatCarrierMode.steganography,
        text: 'not sent before setup',
        coverText: cover,
      );
      expect(offer.purpose, V3ChatOutboundPurpose.handshake);
      expect(offer.parts, everyElement(hasLength(lessThanOrEqualTo(4000))));
      expect(
        (await aliceBridge.securityStatus(
          contact: bobContact,
          selectedMode: V3HandshakeMode.normal,
        ))
            .phase,
        V3ChatContactSecurityPhase.setupPending,
      );

      final retriedOffer = await aliceBridge.prepareOutbound(
        contact: bobContact,
        mode: V3HandshakeMode.normal,
        carrierMode: V3ChatCarrierMode.steganography,
        text: 'still not sent before setup',
        coverText: cover,
      );
      expect(retriedOffer.handshakeId, offer.handshakeId);
      expect(retriedOffer.restored, isTrue);
      _expectExactFrames(
        offer.parts
            .map((part) => V3ApplicationTransport.decode(part).frame)
            .toList(growable: false),
        retriedOffer.parts
            .map((part) => V3ApplicationTransport.decode(part).frame)
            .toList(growable: false),
      );

      V3ChatInboundResult? receivedOffer;
      for (final part in offer.parts.reversed) {
        receivedOffer = await bobBridge.receiveCarrier(
          carrier: part,
          contacts: <RemoteIdentity>[aliceContact],
          modeForContact: (_) => V3HandshakeMode.normal,
          responseCarrierMode: V3ChatCarrierMode.text,
        );
      }
      expect(receivedOffer?.status, V3ChatInboundStatus.handshakeResponse);
      expect(
        receivedOffer?.response?.purpose,
        V3ChatOutboundPurpose.handshake,
      );

      final receivedReply = await aliceBridge.receiveCarrier(
        carrier: receivedOffer!.response!.bundledText,
        contacts: <RemoteIdentity>[bobContact],
        modeForContact: (_) => V3HandshakeMode.normal,
        responseCarrierMode: V3ChatCarrierMode.link,
      );
      expect(receivedReply.status, V3ChatInboundStatus.handshakeResponse);
      expect(
        receivedReply.response!.parts,
        everyElement(startsWith('layergram://m/')),
      );

      final receivedConfirmation = await bobBridge.receiveCarrier(
        carrier: receivedReply.response!.bundledText,
        contacts: <RemoteIdentity>[aliceContact],
        modeForContact: (_) => V3HandshakeMode.normal,
      );
      expect(
        receivedConfirmation.status,
        V3ChatInboundStatus.sessionEstablished,
      );
      final activeStatus = await aliceBridge.securityStatus(
        contact: bobContact,
        selectedMode: V3HandshakeMode.normal,
      );
      expect(activeStatus.phase, V3ChatContactSecurityPhase.normalActive);
      expect(activeStatus.activeSessionCount, 1);
      expect(activeStatus.hasSessionsInAnotherMode, isFalse);

      final linkMessage = await aliceBridge.prepareOutbound(
        contact: bobContact,
        mode: V3HandshakeMode.normal,
        carrierMode: V3ChatCarrierMode.link,
        text: 'messaggio quantum-safe via link',
        timestampUnixSeconds: 2000001000,
      );
      expect(linkMessage.purpose, V3ChatOutboundPurpose.application);
      expect(
        linkMessage.parts,
        everyElement(startsWith('layergram://m/')),
      );
      await aliceBridge.markExported(linkMessage, partIndex: 0);
      final bobActiveSessions =
          await bobRuntime.sessionsForRemoteIdentity(alice.publicIdentity);
      expect(bobActiveSessions, hasLength(1));
      expect(
        linkMessage.messageExport!.targets.single.sessionId,
        bobActiveSessions.single.sessionId,
      );
      final deliveredLink = await bobBridge.receiveCarrier(
        carrier: linkMessage.bundledText,
        contacts: <RemoteIdentity>[aliceContact],
        modeForContact: (_) => V3HandshakeMode.normal,
        nowUnixSeconds: 2000001001,
      );
      expect(deliveredLink.status, V3ChatInboundStatus.delivered);
      expect(deliveredLink.payload?.text, 'messaggio quantum-safe via link');
      expect(deliveredLink.response, isNotNull);
      expect(
        deliveredLink.response!.parts,
        everyElement(startsWith('layergram://m/')),
      );
      expect(
        (await aliceBridge.receiveCarrier(
          carrier: deliveredLink.response!.bundledText,
          contacts: <RemoteIdentity>[bobContact],
          modeForContact: (_) => V3HandshakeMode.normal,
        ))
            .status,
        V3ChatInboundStatus.acknowledgementApplied,
      );

      final stegoMessage = await bobBridge.prepareOutbound(
        contact: aliceContact,
        mode: V3HandshakeMode.normal,
        carrierMode: V3ChatCarrierMode.steganography,
        text: 'risposta quantum-safe nascosta',
        coverText: cover,
        timestampUnixSeconds: 2000001002,
      );
      expect(stegoMessage.purpose, V3ChatOutboundPurpose.application);
      expect(
        stegoMessage.parts,
        everyElement(
          allOf(
            startsWith('Ci vediamo'),
            hasLength(lessThanOrEqualTo(4000)),
          ),
        ),
      );
      V3ChatInboundResult? deliveredStego;
      for (final part in stegoMessage.parts.reversed) {
        deliveredStego = await aliceBridge.receiveCarrier(
          carrier: part,
          contacts: <RemoteIdentity>[bobContact],
          modeForContact: (_) => V3HandshakeMode.normal,
          nowUnixSeconds: 2000001003,
        );
      }
      expect(deliveredStego?.status, V3ChatInboundStatus.delivered);
      expect(deliveredStego?.payload?.text, 'risposta quantum-safe nascosta');
      expect(
        deliveredStego!.response!.parts,
        everyElement(startsWith('Ci vediamo domani')),
      );
      expect(
        (await bobBridge.receiveCarrier(
          carrier: deliveredStego.response!.bundledText,
          contacts: <RemoteIdentity>[aliceContact],
          modeForContact: (_) => V3HandshakeMode.normal,
        ))
            .status,
        V3ChatInboundStatus.acknowledgementApplied,
      );

      final policyBoundary = V3SessionEligibilityPolicy(
        isValid: true,
        revision: 1,
        excludedHandshakeIds:
            await aliceBridge.handshakeIdsForContact(bobContact),
      );
      final oldPolicyMessage = await aliceBridge.prepareOutbound(
        contact: bobContact,
        mode: V3HandshakeMode.normal,
        carrierMode: V3ChatCarrierMode.text,
        text: 'messaggio della generazione precedente',
        timestampUnixSeconds: 2000001004,
      );
      expect(
        (await bobBridge.receiveCarrier(
          carrier: oldPolicyMessage.bundledText,
          contacts: <RemoteIdentity>[aliceContact],
          modeForContact: (_) => V3HandshakeMode.normal,
          eligibilityForContact: (_) => policyBoundary,
          nowUnixSeconds: 2000001005,
        ))
            .status,
        V3ChatInboundStatus.notForThisInstallation,
      );
      final acceptedOldPolicy = await bobBridge.receiveCarrier(
        carrier: oldPolicyMessage.bundledText,
        contacts: <RemoteIdentity>[aliceContact],
        modeForContact: (_) => V3HandshakeMode.normal,
        nowUnixSeconds: 2000001005,
      );
      expect(acceptedOldPolicy.status, V3ChatInboundStatus.delivered);
      await aliceBridge.receiveCarrier(
        carrier: acceptedOldPolicy.response!.bundledText,
        contacts: <RemoteIdentity>[bobContact],
        modeForContact: (_) => V3HandshakeMode.normal,
      );

      expect(
        (await aliceBridge.securityStatus(
          contact: bobContact,
          selectedMode: V3HandshakeMode.normal,
          eligibilityPolicy: policyBoundary,
        ))
            .phase,
        V3ChatContactSecurityPhase.setupRequired,
      );
      final rekeyOffer = await aliceBridge.prepareOutbound(
        contact: bobContact,
        mode: V3HandshakeMode.normal,
        carrierMode: V3ChatCarrierMode.text,
        text: 'non esportato finché il nuovo setup non è completato',
        eligibilityPolicy: policyBoundary,
      );
      expect(rekeyOffer.purpose, V3ChatOutboundPurpose.handshake);

      expect(await aliceRuntime.pendingMessageExports(), isEmpty);
      expect(await bobRuntime.pendingMessageExports(), isEmpty);
      final aliceRecords = await aliceMessages.getAllMessages();
      final bobRecords = await bobMessages.getAllMessages();
      expect(aliceRecords, hasLength(3));
      expect(bobRecords, hasLength(3));
      expect(
        await Future.wait(
          aliceRecords.map((record) => aliceBridge.loadPlaintext(record.id)),
        ),
        containsAll(<String>[
          'messaggio quantum-safe via link',
          'risposta quantum-safe nascosta',
          'messaggio della generazione precedente',
        ]),
      );
    } finally {
      aliceMessages.dispose();
      bobMessages.dispose();
      await aliceRuntime.close();
      await bobRuntime.close();
    }
  });
}

void _expectExactFrames(List<V3LmfFrame> left, List<V3LmfFrame> right) {
  expect(right, hasLength(left.length));
  for (var index = 0; index < left.length; index++) {
    expect(
      V3LmfFrameCodec.encodeBinary(right[index]),
      orderedEquals(V3LmfFrameCodec.encodeBinary(left[index])),
    );
  }
}

final class _MlKemPrivateKeyHandle implements MlKem768PrivateKeyHandle {
  _MlKemPrivateKeyHandle(this.publicKey);

  final Uint8List publicKey;

  @override
  bool isClosed = false;

  @override
  Future<void> close() async {
    if (isClosed) return;
    publicKey.fillRange(0, publicKey.length, 0);
    isClosed = true;
  }
}

final class _HandshakeMlKemBackend implements MlKem768Backend {
  int _encapsulationCounter = 0;

  @override
  String get implementationId => 'application-runtime-test-ml-kem';

  @override
  Future<bool> selfTest() async => true;

  @override
  Future<MlKem768KeyPair> keyPairFromSeed(Uint8List seed) async {
    final digest = sha512.convert(seed).bytes;
    final publicKey = Uint8List.fromList(
      List<int>.generate(
        MlKem768.publicKeyBytes,
        (index) => digest[index % digest.length],
      ),
    );
    return MlKem768KeyPair(
      publicKey: publicKey,
      privateKeyHandle: _MlKemPrivateKeyHandle(
        Uint8List.fromList(publicKey),
      ),
    );
  }

  @override
  Future<bool> validatePublicKey(Uint8List publicKey) async =>
      publicKey.length == MlKem768.publicKeyBytes &&
      publicKey.any((byte) => byte != 0);

  @override
  Future<MlKem768Encapsulation> encapsulate(Uint8List publicKey) async {
    _encapsulationCounter++;
    final counter = Uint8List(4);
    ByteData.sublistView(counter).setUint32(0, _encapsulationCounter);
    final block = sha512.convert(<int>[...publicKey, ...counter]).bytes;
    final ciphertext = Uint8List.fromList(
      List<int>.generate(
        MlKem768.ciphertextBytes,
        (index) => block[index % block.length] ^ (index & 0xff),
      ),
    );
    return MlKem768Encapsulation(
      ciphertext: ciphertext,
      sharedSecret: _sharedSecret(publicKey, ciphertext),
    );
  }

  @override
  Future<Uint8List> decapsulate(
    MlKem768PrivateKeyHandle privateKeyHandle,
    Uint8List ciphertext,
  ) async {
    if (privateKeyHandle is! _MlKemPrivateKeyHandle ||
        privateKeyHandle.isClosed ||
        ciphertext.length != MlKem768.ciphertextBytes) {
      throw StateError('invalid test ML-KEM input');
    }
    return _sharedSecret(privateKeyHandle.publicKey, ciphertext);
  }

  Uint8List _sharedSecret(Uint8List publicKey, Uint8List ciphertext) =>
      Uint8List.fromList(
        sha256.convert(<int>[
          ...'application-runtime-test-shared\x00'.codeUnits,
          ...publicKey,
          ...ciphertext,
        ]).bytes,
      );
}

final class _InitialSckaBackend implements V3SckaBackend {
  @override
  String get implementationId => 'layergram-application-runtime-test-scka/1';

  @override
  int get protocolRevision => V3SparsePqRatchet.requiredBackendProtocolRevision;

  @override
  Future<bool> selfTest() async => true;

  @override
  Future<Uint8List> initializeAuthenticatedState({
    required V3SessionRole role,
    required Uint8List sessionId,
    required Uint8List sharedSecret,
    required Uint8List stateSealKey,
  }) async =>
      _state(role, sessionId, 0, 0);

  @override
  Future<void> validateAuthenticatedState({
    required V3SessionRole role,
    required Uint8List sessionId,
    required Uint8List authenticatedState,
    required Uint8List stateSealKey,
    required int expectedStateRevision,
  }) async {
    if (authenticatedState.length != 26 ||
        authenticatedState[0] != role.wireId ||
        !_constantTimeBytesEqual(
          Uint8List.sublistView(authenticatedState, 1, 17),
          sessionId,
        ) ||
        ByteData.sublistView(authenticatedState).getUint64(18, Endian.big) !=
            expectedStateRevision) {
      throw StateError('invalid test SCKA state');
    }
  }

  @override
  Future<V3SckaReceiveCandidate> receiveCandidate({
    required V3SessionRole role,
    required Uint8List sessionId,
    required Uint8List authenticatedState,
    required Uint8List stateSealKey,
    required int expectedStateRevision,
    required V3SckaMessage message,
  }) async {
    final currentEpoch = authenticatedState[17];
    final payload = message.nativePayload;
    if (payload.length != 1 || payload.single < currentEpoch) {
      throw const FormatException('invalid test SCKA message');
    }
    final outputEpoch = payload.single;
    return V3SckaReceiveCandidate(
      nextAuthenticatedState:
          _state(role, sessionId, outputEpoch, expectedStateRevision + 1),
      stateRevision: expectedStateRevision + 1,
      receivingEpoch: message.sendingEpoch,
      epochSecret: outputEpoch == currentEpoch
          ? null
          : V3SckaEpochSecret(
              epoch: outputEpoch,
              secret: _epochSecret(sessionId, outputEpoch),
            ),
    );
  }

  @override
  Future<V3SckaSendCandidate> sendCandidate({
    required V3SessionRole role,
    required Uint8List sessionId,
    required Uint8List authenticatedState,
    required Uint8List stateSealKey,
    required int expectedStateRevision,
  }) async {
    final currentEpoch = authenticatedState[17];
    final outputEpoch = currentEpoch == 0 ? 1 : currentEpoch;
    return V3SckaSendCandidate(
      nextAuthenticatedState:
          _state(role, sessionId, outputEpoch, expectedStateRevision + 1),
      stateRevision: expectedStateRevision + 1,
      sendingEpoch: currentEpoch,
      nativePayload: Uint8List.fromList(<int>[outputEpoch]),
      epochSecret: currentEpoch == outputEpoch
          ? null
          : V3SckaEpochSecret(
              epoch: outputEpoch,
              secret: _epochSecret(sessionId, outputEpoch),
            ),
    );
  }

  static Uint8List _state(
    V3SessionRole role,
    Uint8List sessionId,
    int epoch,
    int revision,
  ) {
    final result = Uint8List.fromList(<int>[
      role.wireId,
      ...sessionId,
      epoch,
      ...List<int>.filled(8, 0),
    ]);
    ByteData.sublistView(result).setUint64(18, revision, Endian.big);
    return result;
  }

  static Uint8List _epochSecret(Uint8List sessionId, int epoch) =>
      Uint8List.fromList(
        sha256.convert(<int>[0x53, ...sessionId, epoch]).bytes,
      );
}

bool _constantTimeBytesEqual(Uint8List left, Uint8List right) {
  if (left.length != right.length) return false;
  var difference = 0;
  for (var index = 0; index < left.length; index++) {
    difference |= left[index] ^ right[index];
  }
  return difference == 0;
}

Uint8List _testBytes(int length, int start) => Uint8List.fromList(
      List<int>.generate(length, (index) => (start + index) & 0xff),
    );

class _ImagePeers extends Fake implements IdentitiesRepository {
  _ImagePeers(this.peer);
  final RemoteIdentity peer;
  @override
  Stream<List<RemoteIdentity>> watchRemote() => Stream.value([peer]);
}
