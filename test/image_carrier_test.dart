import 'dart:math';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:image/image.dart' as img;
import 'package:layergram/core/images/image_carrier.dart';

void main() {
  final rng = Random(72);
  final message = String.fromCharCodes(
      List.generate(ImageCarrier.capacity, (_) => 33 + rng.nextInt(90)));
  final png = ImageCarrier.render(message);
  test('maximum payload, lossless and bounded', () {
    expect(ImageCarrier.read(png), message);
    expect(() => ImageCarrier.render('${message}a'), throwsFormatException);
    expect(() => ImageCarrier.read(Uint8List(10)), throwsFormatException);
  });
  for (final size in [1536, 1280, 1024, 960, 768]) {
    test('JPEG 4:2:0 Q75 at $size', () {
      final raster = img.copyResize(img.decodePng(png)!,
          width: size, height: size, interpolation: img.Interpolation.linear);
      final jpeg =
          img.encodeJpg(raster, quality: 75, chroma: img.JpegChroma.yuv420);
      expect(ImageCarrier.read(jpeg) == message, isTrue);
    });
  }
  test('interleaving repairs a local burst and rejects excessive damage', () {
    final raster = img.decodePng(png)!;
    img.fillRect(raster,
        x1: 0, y1: 0, x2: 1535, y2: 35, color: img.ColorRgb8(0, 0, 0));
    expect(ImageCarrier.read(img.encodePng(raster)) == message, isTrue);
    img.fillRect(raster,
        x1: 0, y1: 0, x2: 1535, y2: 800, color: img.ColorRgb8(0, 0, 0));
    expect(
        () => ImageCarrier.read(img.encodePng(raster)), throwsFormatException);
  });
  test('two JPEG passes and resize', () {
    final first = img.encodeJpg(img.decodePng(png)!,
        quality: 82, chroma: img.JpegChroma.yuv420);
    final second = img.copyResize(img.decodeJpg(first)!,
        width: 1280, height: 1280, interpolation: img.Interpolation.average);
    expect(
        ImageCarrier.read(img.encodeJpg(second,
                quality: 75, chroma: img.JpegChroma.yuv420)) ==
            message,
        isTrue);
  });
  test('bounded photo, metadata removed', () {
    final photo = img.Image(width: 720, height: 480);
    for (final p in photo) {
      p.setRgb(rng.nextInt(256), rng.nextInt(256), rng.nextInt(256));
    }
    photo.exif.imageIfd.make = 'private';
    final encoded = ImagePayload.prepare(img.encodeJpg(photo));
    final bytes = ImagePayload.preview(encoded)!;
    expect(bytes.length, lessThanOrEqualTo(ImagePayload.maxBytes));
    expect(img.decodeJpg(bytes)!.exif.imageIfd.make, isNull);
  });
}
