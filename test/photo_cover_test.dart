import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:image/image.dart' as img;
import 'package:layergram/core/images/image_carrier.dart';

void main() {
  final random = Random(87);
  final sealed = String.fromCharCodes(
      List.generate(ImageCarrier.capacity, (_) => 33 + random.nextInt(90)));
  for (final name in ['Mountain_Lake_Sunset', 'Waves_at_beach']) {
    final bytes = File('assets/covers/$name.jpg').readAsBytesSync();
    test('$name recovers full capacity JPEG, including two passes', () {
      final rgb = PhotoCover.prepare(bytes);
      final cover =
          PhotoCover.render((sealed: sealed, rgb: rgb, mode: CoverMode.jpeg));
      final raster = img.decodePng(cover)!;
      expect(raster.exif.imageIfd.isEmpty, isTrue);
      expect(raster.width, 1280);
      final pixels = raster.getBytes(order: img.ChannelOrder.rgb);
      double mse = 0;
      for (var i = 0; i < rgb.length; i++) {
        mse += pow(rgb[i] - pixels[i], 2);
      }
      expect(10 * log(65025 * rgb.length / mse) / ln10, greaterThan(34));
      Uint8List jpeg(img.Image image, int quality) =>
          img.encodeJpg(image, quality: quality, chroma: img.JpegChroma.yuv420);
      for (final quality in [85, 65, 55]) {
        expect(ImageCarrier.read(jpeg(raster, quality)) == sealed, isTrue);
      }
      expect(
          ImageCarrier.read(jpeg(img.decodeJpg(jpeg(raster, 85))!, 75)) ==
              sealed,
          isTrue);
      final resized = img.copyResize(raster, width: 1024);
      expect(() => ImageCarrier.read(jpeg(resized, 75)), throwsFormatException);
    });
    test('$name exact PNG changes channels by at most one', () {
      final rgb = PhotoCover.prepare(bytes);
      final cover =
          PhotoCover.render((sealed: sealed, rgb: rgb, mode: CoverMode.exact));
      final raster = img.decodePng(cover)!;
      final pixels = raster.getBytes(order: img.ChannelOrder.rgb);
      int largest = 0;
      for (var i = 0; i < rgb.length; i++) {
        largest = max(largest, (rgb[i] - pixels[i]).abs());
      }
      expect(largest, 1);
      expect(ImageCarrier.read(img.encodePng(raster)) == sealed, isTrue);
      expect(() => ImageCarrier.read(img.encodeJpg(raster, quality: 90)),
          throwsFormatException);
    });
  }
  test('transparent content cannot leak into a public cover', () {
    final rgba = img.Image(width: 256, height: 256, numChannels: 4);
    img.fill(rgba, color: img.ColorRgba8(211, 7, 86, 0));
    final rgb = PhotoCover.prepare(img.encodePng(rgba));
    expect(rgb.every((value) => value == 255), isTrue);
  });

  test('bounds and plain covers fail closed', () {
    expect(
        () => PhotoCover.prepare(
            img.encodePng(img.Image(width: 200, height: 200))),
        throwsFormatException);
    expect(
        () => PhotoCover.render(
            (sealed: sealed, rgb: Uint8List(42), mode: CoverMode.exact)),
        throwsFormatException);
    final plain = img.Image(width: 1280, height: 1280);
    expect(
        () => ImageCarrier.read(img.encodePng(plain)), throwsFormatException);
    expect(
        () => PhotoCover.render((
              sealed: '${sealed}x',
              rgb: plain.getBytes(),
              mode: CoverMode.jpeg
            )),
        throwsFormatException);
  });
}
