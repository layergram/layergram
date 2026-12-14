import 'dart:convert';

import 'package:crypto/crypto.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:layergram/core/crypto/models.dart';
import 'package:layergram/features/system_keyboard/keyboard_photo_request.dart';
import 'package:layergram/features/system_keyboard/system_keyboard_app_service.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  const channel = MethodChannel(systemKeyboardChannelName);
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
  const peer = RemoteIdentity(
      identityId: 'test-peer',
      publicKeyBase64: 'public',
      displayName: 'Test',
      fingerprint: 'AA-BB',
      protocolVersion: 3,
      publicIdentityBase64: 'v3');
  final binding =
      base64Encode(sha256.convert(utf8.encode('test-peer\nAA-BB')).bytes);

  tearDown(() => messenger.setMockMethodCallHandler(channel, null));
  for (final source in KeyboardPhotoSource.values) {
    test('only the confirmed v3 contact resolves for ${source.name}', () async {
      messenger.setMockMethodCallHandler(channel, (call) async {
        expect(call.method, 'takePhotoRequest');
        expect(call.arguments, isNull);
        return {'source': source.name, 'contact': binding};
      });
      final request = await KeyboardPhotoRequest.take();
      expect(request!.source, source);
      expect(request.resolve([peer]), same(peer));
      expect(request.resolve([peer.copyWith(protocolVersion: 1)]), isNull);
      expect(
          request.resolve([
            const RemoteIdentity(
                identityId: 'test-peer',
                publicKeyBase64: 'new',
                displayName: 'Test',
                fingerprint: 'CC-DD',
                protocolVersion: 3,
                publicIdentityBase64: 'new')
          ]),
          isNull);
      expect(request.resolve([]), isNull);
    });
  }
  test('unexpected sources and extra payloads never reach a picker', () async {
    for (final value in [
      null,
      {'source': 'other', 'contact': binding},
      {'source': 'camera', 'contact': binding, 'extra': true}
    ]) {
      messenger.setMockMethodCallHandler(channel, (_) async => value);
      expect(await KeyboardPhotoRequest.take(), isNull);
    }
  });
}
