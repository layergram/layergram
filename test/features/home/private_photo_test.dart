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

  test('read-only engine frames can be wiped after capture', () {
    final original = Uint8List.fromList([0xff, 0xd8, 0xff]).asUnmodifiableView();
    final frame = PrivatePhoto.writableFrame(original);
    expect(frame, orderedEquals(original));
    frame.fillRange(0, frame.length, 0);
    expect(frame, everyElement(0));
  });

  test('camera JPEG feeds the photo encoder without a path', () async {
    final photo = img.Image(width: 128, height: 96);
    photo.exif.imageIfd.make = 'private';
    messenger.setMockMethodCallHandler(camera, (call) async {
      expect(call.method, 'capture');
      expect(call.arguments, {'label': 'Scatta foto', 'switchLabel': 'Cambia fotocamera'});
      return img.encodeJpg(photo);
    });
    final bytes = await PrivatePhoto.capture('Scatta foto', switchLabel: 'Cambia fotocamera');
    final preview = ImagePayload.preview(ImagePayload.prepare(bytes!))!;
    expect(img.decodeJpg(preview)!.exif.imageIfd.make, isNull);
  });

  test('scanner forwards the mode and accessible button names', () async {
    messenger.setMockMethodCallHandler(camera, (call) async {
      expect(call.arguments, {
        'label': 'Scansiona documento',
        'switchLabel': 'Cambia fotocamera',
        'closeLabel': 'Chiudi',
        'scan': true,
      });
      return null;
    });
    await PrivatePhoto.capture('Scansiona documento',
        switchLabel: 'Cambia fotocamera', closeLabel: 'Chiudi', scan: true);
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
