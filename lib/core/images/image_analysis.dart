import 'dart:math';
import 'dart:typed_data';

import 'package:image/image.dart' as img;

import 'image_attachment.dart';
import 'image_carrier.dart';

enum ImageKind { photo, document, graphics, uncertain }

typedef ImagePlan = ({
  ImageKind kind,
  Uint8List? full,
  Uint8List? corrected,
  Uint8List reduced,
  int width,
  int height
});

abstract final class ImageAnalysis {
  /// Conservative local hint, never a claim about legibility or authenticity.
  static ImageKind classify(img.Image image) {
    final stride = max(1, sqrt(image.width * image.height / 120000).floor());
    int count = 0, paper = 0, ink = 0, edges = 0, flat = 0;
    final palette = <int>{};
    for (int y = 0; y < image.height; y += stride) {
      int last = -1;
      for (int x = 0; x < image.width; x += stride) {
        final p = image.getPixel(x, y);
        final r = p.r.toInt(), g = p.g.toInt(), b = p.b.toInt();
        final grey = (r * 3 + g * 6 + b) ~/ 10;
        final spread = max(r, max(g, b)) - min(r, min(g, b));
        if (grey > 182 && spread < 42) paper++;
        if (grey < 120) ink++;
        if (last >= 0) {
          if ((grey - last).abs() > 60) edges++;
          if ((grey - last).abs() < 4) flat++;
        }
        last = grey;
        palette.add((r >> 4) * 256 + (g >> 4) * 16 + (b >> 4));
        count++;
      }
    }
    if (paper / count > 0.46 && ink / count > 0.002 && edges / count > 0.006) {
      return ImageKind.document;
    }
    if (palette.length < 48 || flat / count > 0.76 || edges / count > 0.13) {
      return ImageKind.graphics;
    }
    if (paper / count > 0.35 || flat / count > 0.65 || palette.length < 85) {
      return ImageKind.uncertain;
    }
    return ImageKind.photo;
  }

  static void validateSecret(Uint8List bytes) {
    if (bytes.isEmpty || bytes.first != 137) throw const FormatException();
    ImagePayload.wipeRaster(ImageCarrier.decodeStill(bytes));
  }

  /// LGI2 has a fixed square raster. Keep the edges of pages and screenshots.
  static ({CoverMode mode, Uint8List rgb}) prepareCover(
      ({Uint8List bytes, CoverMode? mode}) request) {
    final src = img.bakeOrientation(ImageCarrier.decodeStill(request.bytes));
    if (min(src.width, src.height) < 256) throw const FormatException();
    const side = PhotoCover.side;
    if (classify(src) == ImageKind.photo) {
      final square = img.copyResizeCropSquare(src,
          size: side, interpolation: img.Interpolation.linear);
      return (
        mode: request.mode ?? CoverMode.jpeg,
        rgb: square.getBytes(order: img.ChannelOrder.rgb)
      );
    }
    // Classification controls framing only. An automatic cover must never
    // silently switch to a lossless-only carrier.
    final mode = request.mode ?? CoverMode.jpeg;
    final page = img.copyResize(src,
        width: src.width >= src.height ? side : null,
        height: src.height > src.width ? side : null,
        interpolation: img.Interpolation.average);
    final square = img.Image(width: side, height: side);
    img.fill(square, color: img.ColorRgb8(255, 255, 255));
    img.compositeImage(square, page,
        dstX: (side - page.width) ~/ 2, dstY: (side - page.height) ~/ 2);
    final rgb = square.data!.toUint8List();
    if (mode == CoverMode.jpeg) {
      // Leave headroom for frequency modulation near pure white or black.
      for (int i = 0; i < rgb.length; i++) {
        rgb[i] = 16 + (rgb[i] * 223 + 127) ~/ 255;
      }
    }
    return (mode: mode, rgb: rgb);
  }

  static Uint8List? _clean(img.Image image) {
    final copy = img.Image.fromBytes(
        width: image.width,
        height: image.height,
        bytes: image.data!.toUint8List().buffer,
        order: img.ChannelOrder.rgb);
    try {
      final bytes = img.encodePng(copy, level: 6);
      if (bytes.length <= ImageAttachment.maxBytes) return bytes;
      bytes.fillRange(0, bytes.length, 0);
      return null;
    } finally {
      ImagePayload.wipeRaster(copy);
    }
  }

  static ImagePlan plan(({Uint8List bytes, int targets, bool scan}) request) {
    final original = ImageCarrier.decodeStill(request.bytes);
    img.Image? corrected;
    final src = img.bakeOrientation(original);
    try {
      final kind = request.scan ? ImageKind.document : classify(src);
      final budget = ImagePayload.maxBytes ~/ max(1, request.targets) -
          max(0, request.targets - 1) * 180;
      final reduced = ImagePayload.prepareRaster(src, budget: budget);
      corrected = request.scan ? _rectify(src) : null;
      return (
        kind: kind,
        full: _clean(src),
        corrected: corrected == null ? null : _clean(corrected),
        reduced: reduced,
        width: src.width,
        height: src.height
      );
    } finally {
      ImagePayload.wipeRaster(original);
      ImagePayload.wipeRaster(src);
      ImagePayload.wipeRaster(corrected);
    }
  }

  // Offer a separate rectified preview for light sheets on a darker desk.
  // Never apply it silently. Ambiguous borders leave the source untouched.
  static img.Image? _rectify(img.Image src) {
    final w = src.width, h = src.height;
    if (min(w, h) < 300) return null;
    final step = max(1, min(w, h) ~/ 400);
    final points = List.generate(4, (_) => img.Point(0, 0));
    final scores = List.filled(4, double.infinity);
    for (int y = 0; y < h; y += step) {
      for (int x = 0; x < w; x += step) {
        final p = src.getPixel(x, y);
        if (min(p.r, min(p.g, p.b)) < 174) continue;
        final u = x / w, v = y / h;
        final values = [u + v, 1 - u + v, u + 1 - v, 2 - u - v];
        for (int i = 0; i < 4; i++) {
          if (values[i] < scores[i]) {
            points[i] = img.Point(x, y);
            scores[i] = values[i];
          }
        }
      }
    }
    if (scores.any((s) => s > 0.66 || s < 0.03)) return null;
    final [a, b, c, d] = points;
    if (min(b.x - a.x, d.x - c.x) < w * .45 ||
        min(c.y - a.y, d.y - b.y) < h * .45) {
      return null;
    }
    final target = img.Image(
        width: max(b.x - a.x, d.x - c.x).round(),
        height: max(c.y - a.y, d.y - b.y).round());
    return img.copyRectify(src,
        topLeft: a,
        topRight: b,
        bottomLeft: c,
        bottomRight: d,
        toImage: target,
        interpolation: img.Interpolation.linear);
  }
}
