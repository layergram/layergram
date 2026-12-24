import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:image/image.dart' as img;
import 'package:layergram/core/images/image_carrier.dart';
import 'package:layergram/features/home/image_transfer.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  // Mountain_Lake_Sunset.jpg encoded with PhotoCover.render (jpeg), then
  // recompressed with JDK 21 ImageIO, progressive mode, quality 0.75.
  test('recovers the exact sealed text after progressive JPEG compression',
      () async {
    final jpeg = File('test/fixtures/lgi2_progressive.jpg').readAsBytesSync();
    final packet = await ImageTransfer.readCarrier(jpeg);
    expect(packet.sealed, 'LGI2-J progressive test');
    expect(packet.body, isNull);
  });

  test('native pixels still require a valid complete LGI2-J packet', () async {
    expect(
        () => ImageCarrier.readCoverRgba(Uint8List(64)), throwsFormatException);
    final plain = img.Image(width: PhotoCover.side, height: PhotoCover.side);
    await expectLater(
        ImageTransfer.readCarrier(img.encodeJpg(plain)), throwsFormatException);
  });
}
