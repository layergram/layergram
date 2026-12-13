import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:image/image.dart' as img;
import 'package:layergram/core/images/image_carrier.dart';
import 'package:layergram/features/home/private_photo.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  const camera = MethodChannel('layergram/private_photo');
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
  tearDown(() => messenger.setMockMethodCallHandler(camera, null));

  test('camera JPEG feeds the photo encoder without a path', () async {
    final photo = img.Image(width: 128, height: 96);
    photo.exif.imageIfd.make = 'private';
    messenger.setMockMethodCallHandler(camera, (call) async {
      expect(call.method, 'capture');
      expect(call.arguments, {'label': 'Scatta foto'});
      return img.encodeJpg(photo);
    });
    final bytes = await PrivatePhoto.capture('Scatta foto');
    final preview = ImagePayload.preview(ImagePayload.prepare(bytes!))!;
    expect(img.decodeJpg(preview)!.exif.imageIfd.make, isNull);
  });

  test('cancel returns no photo, denial never falls back to gallery', () async {
    messenger.setMockMethodCallHandler(camera, (_) async => null);
    expect(await PrivatePhoto.capture('Take photo'), isNull);
    messenger.setMockMethodCallHandler(
        camera, (_) async => throw PlatformException(code: 'denied'));
    await expectLater(
        PrivatePhoto.capture('Take photo'), throwsA(isA<PlatformException>()));
  });

  test('revocation asks the native camera to close', () async {
    final methods = <String>[];
    messenger.setMockMethodCallHandler(camera, (call) async {
      methods.add(call.method);
      return null;
    });
    await PrivatePhoto.cancel();
    expect(methods, ['cancel']);
  });

  test('invalid native response cannot be shared', () async {
    messenger.setMockMethodCallHandler(camera, (_) async => Uint8List(128));
    await expectLater(
        PrivatePhoto.capture('Take photo'), throwsFormatException);
  });
}
