import 'dart:typed_data';

import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:layergram/core/crypto/models.dart';
import 'package:layergram/core/crypto/v3/application_chat_bridge_v3.dart';
import 'package:layergram/core/images/image_carrier.dart';
import 'package:layergram/core/images/full_image.dart';
import 'package:layergram/core/providers.dart';
import 'package:layergram/features/home/home_controller.dart';
import 'package:layergram/features/home/image_transfer.dart';

const sender = RemoteIdentity(
    identityId: 'peer',
    publicKeyBase64: 'key',
    fingerprint: 'fp',
    displayName: 'Ada');

class _Receiver extends Fake implements HomeController {
  Uint8List? attachment;
  final received = <String>[];
  @override
  Future<DecodeOutcome?> receiveImage(String carrier, RemoteIdentity? contact,
      {Uint8List? body}) async {
    received.add(carrier);
    attachment = body;
    return DecodeOutcome.success(
        const PlaintextPayload(
            senderId: 'peer', recipientId: 'me', text: 'image', timestamp: 1),
        v3Inbound: V3ChatInboundResult(
            status: V3ChatInboundStatus.delivered, contact: sender));
  }
}

void main() {
  testWidgets(
      'copy preserves PNG, paste and shared image use the image receiver after unlock',
      (tester) async {
    final receiver = _Receiver();
    final calls = <String>[];
    Uint8List? clipboard;
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(ImageTransfer.channel, (call) async {
      calls.add(call.method);
      if (call.method == 'copy') {
        clipboard = call.arguments as Uint8List;
        return true;
      }
      return clipboard;
    });
    late Future<bool> Function(bool) receive;
    final opened = <RemoteIdentity>[];
    await tester.pumpWidget(ProviderScope(
        overrides: [
          homeControllerProvider.overrideWithValue(receiver),
        ],
        child: MaterialApp(home: Consumer(builder: (context, ref, _) {
          receive = (shared) =>
              ImageTransfer.receive(context, ref, opened.add, shared: shared);
          return const Scaffold();
        }))));
    final container =
        ProviderScope.containerOf(tester.element(find.byType(Scaffold)));
    container.read(appNeedsUnlockProvider.notifier).state = true;
    expect(await receive(true), isTrue);
    expect(calls, isEmpty);
    container.read(appNeedsUnlockProvider.notifier).state = false;
    expect(await receive(false), isFalse);
    final png = ImageCarrier.render('carrier');
    await ImageTransfer.copy(png);
    expect(clipboard, orderedEquals(png));
    for (final shared in [true, false]) {
      expect(await tester.runAsync(() => receive(shared)), isTrue);
    }
    expect(calls, ['paste', 'copy', 'take', 'paste']);
    expect(receiver.received, ['carrier', 'carrier']);
    expect(opened, [sender, sender]);
    expect(clipboard, orderedEquals(png));
    final body = Uint8List.fromList(List.generate(512, (i) => i % 256));
    await ImageTransfer.copy(
        FullImage.render((sealed: 'full', body: body, source: null)));
    expect(await tester.runAsync(() => receive(true)), isTrue);
    expect(receiver.received.last, 'full');
    expect(receiver.attachment, orderedEquals(body));
    clipboard = Uint8List(0);
    expect(await receive(false), isTrue);
    expect(receiver.received.length, 3);
  });
}
