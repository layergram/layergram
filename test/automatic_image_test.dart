import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:image/image.dart' as img;
import 'package:layergram/core/crypto/v3/application_payload_v3.dart';
import 'package:layergram/core/images/full_image.dart';
import 'package:layergram/core/images/image_analysis.dart';
import 'package:layergram/core/images/image_attachment.dart';
import 'package:layergram/core/images/image_carrier.dart';
import 'package:layergram/core/images/image_format.dart';

void main() {
  final lake = File('assets/covers/Mountain_Lake_Sunset.jpg').readAsBytesSync();
  final page = img.Image(width: 480, height: 720);
  img.fill(page, color: img.ColorRgb8(255, 255, 255));
  for (int y = 0; y < 700; y += 36) {
    img.drawString(page, 'Invoice 12345678   total 35.40',
        font: img.arial24, x: 14, y: y, color: img.ColorRgb8(0, 0, 0));
  }
  page.textData = {'author': 'private'};
  final scan = img.encodePng(page);
  test('AP3 hides the attachment key and rejects flag mismatches', () async {
    final encrypted = await ImageAttachment.seal(scan);
    for (final value in [encrypted.manifest, 'hello']) {
      final payload = V3ApplicationPayload(
          messageId: Uint8List(16)..[0] = 1,
          senderIdentityDigest: Uint8List(48)..[0] = 2,
          recipientIdentityDigest: Uint8List(48)..[0] = 3,
          text: value,
          timestampUnixSeconds: 1700000000);
      final wire = V3ApplicationPayloadCodec.encode(payload);
      final parsed = V3ApplicationPayloadCodec.decode(wire);
      expect(parsed.text, value == 'hello' ? 'hello' : ImageManifest.label);
      expect(
          parsed.imageManifest, value == 'hello' ? null : encrypted.manifest);
      wire[4] ^= 8;
      expect(
          () => V3ApplicationPayloadCodec.decode(wire), throwsFormatException);
    }
  });
  test('Automatic preserves text and removes metadata', () {
    final plan = ImageAnalysis.plan((bytes: scan, targets: 0, scan: false));
    expect(plan.kind, ImageKind.document);
    final clean = img.decodePng(plan.full!)!;
    expect(clean.getBytes(), page.getBytes());
    expect(clean.textData, isNot(contains('author')));
    expect(ImageAnalysis.classify(img.Image(width: 400, height: 400)),
        ImageKind.graphics);
    expect(ImageAnalysis.classify(ImageCarrier.decodeStill(lake)),
        ImageKind.photo);
    expect(() => ImageAnalysis.validateSecret(lake), throwsFormatException);
  });
  test('Manual scan exposes a separate crop and preserves the whole input', () {
    final desk = img.Image(width: 600, height: 840);
    img.compositeImage(desk, page, dstX: 60, dstY: 60);
    final plan = ImageAnalysis.plan(
        (bytes: img.encodePng(desk), targets: 1, scan: true));
    expect(img.decodePng(plan.full!)!.width, 600);
    expect(img.decodePng(plan.corrected!)!.width, closeTo(480, 4));
  });
  test('Compact photo can travel in a document without cropping', () {
    final cover = ImageAnalysis.prepareCover((bytes: scan, mode: null));
    expect(cover.mode, CoverMode.jpeg);
    expect(cover.rgb.first, 239);
    expect(cover.rgb.last, 239);
    final png = PhotoCover.render(
        (sealed: 'sealed-photo', mode: cover.mode, rgb: cover.rgb));
    expect(FullImage.read(png), (sealed: 'sealed-photo', body: null));
    final compressed = img.encodeJpg(img.decodePng(png)!,
        quality: 75, chroma: img.JpegChroma.yuv420);
    expect(FullImage.read(compressed).sealed, 'sealed-photo');
    final exact =
        ImageAnalysis.prepareCover((bytes: scan, mode: CoverMode.exact));
    expect(exact.mode, CoverMode.exact);
    expect(exact.rgb.first, 255);
    expect(ImageAnalysis.prepareCover((bytes: lake, mode: null)).mode,
        CoverMode.jpeg);
    expect(FullImage.read(ImageCarrier.render('legacy')).sealed, 'legacy');
  });
  test('Full image rejects wrong keys, damaged bodies and oversized inputs',
      () async {
    final a = await ImageAttachment.seal(scan);
    final b = await ImageAttachment.seal(scan);
    expect(a.manifest, isNot(b.manifest));
    expect(ImageFormatV1.matches(ImageManifest.label), isFalse);
    expect(() => ImageManifest.digest('${a.manifest}x'), throwsFormatException);
    final wrong = a.manifest.substring(0, ImageManifest.prefix.length + 44) +
        b.manifest.substring(ImageManifest.prefix.length + 44);
    await expectLater(ImageAttachment.open(wrong, a.body), throwsA(anything));
    await expectLater(
        ImageAttachment.open(a.manifest, Uint8List.fromList(a.body)..[10] ^= 1),
        throwsFormatException);
    await expectLater(
        ImageAttachment.seal(Uint8List(ImageAttachment.maxBytes + 1)),
        throwsFormatException);
  });
  test('Full color grid preserves a scan and rejects damage', () async {
    final original =
        ImageAnalysis.plan((bytes: scan, targets: 1, scan: false)).full!;
    final encrypted = await ImageAttachment.seal(original);
    final png = FullImage.render(
        (sealed: 'sealed', body: encrypted.body, source: null));
    final packet = FullImage.read(png);
    expect(packet.sealed, 'sealed');
    expect(
        await ImageAttachment.open(encrypted.manifest, packet.body!), original);
    final raster = img.decodePng(png)!;
    expect(raster.width, raster.height);
    expect(raster.data!.toUint8List().toSet(), {40, 215});
    raster.data!.toUint8List()[20] ^= 1;
    expect(() => FullImage.read(img.encodePng(raster)), throwsFormatException);
    expect(() => FullImage.read(img.encodeJpg(raster, quality: 90)),
        throwsFormatException);
  });
  test('Full grid holds the maximum body and envelope in a single PNG',
      () async {
    final encrypted =
        await ImageAttachment.seal(Uint8List(ImageAttachment.maxBytes));
    final body = encrypted.body;
    final sealed = 'A' * ImageCarrier.capacity;
    final png = FullImage.render((sealed: sealed, body: body, source: null));
    expect(png.length, lessThanOrEqualTo(ImageCarrier.maxFile));
    final info = img.PngDecoder().startDecode(png)!;
    expect(info.width, greaterThan(3000));
    expect(info.width, info.height);
    final packet = FullImage.read(png);
    expect(ImageAttachment.digest(packet.body!), ImageAttachment.digest(body));
    expect(packet.sealed, sealed);
  }, timeout: const Timeout(Duration(minutes: 2)));
  for (final pair in [(scan, lake), (lake, scan), (scan, scan)]) {
    test('Exact PNG round trip ${pair.$1.length} inside ${pair.$2.length}',
        () async {
      final secret =
          ImageAnalysis.plan((bytes: pair.$1, targets: 1, scan: false)).full!;
      final a = await ImageAttachment.seal(secret);
      final png =
          FullImage.render((sealed: 'sealed', body: a.body, source: pair.$2));
      final result = FullImage.read(png);
      expect(result.sealed, 'sealed');
      expect(await ImageAttachment.open(a.manifest, result.body!), secret);
      final visible = img.decodePng(png)!;
      final original = ImageCarrier.decodeStill(pair.$2);
      expect(visible.width / visible.height,
          closeTo(original.width / original.height, .005));
      expect(visible.textData, isNot(contains('author')));
      visible.data!.toUint8List()[20] ^= 1;
      expect(
          () => FullImage.read(img.encodePng(visible)), throwsFormatException);
      expect(() => FullImage.read(img.encodeJpg(visible, quality: 90)),
          throwsFormatException);
    });
  }
}
