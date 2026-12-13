part of 'image_carrier.dart';

enum CoverMode { jpeg, exact }

/// LGI2 is a transport for an already sealed v3 export. The cover itself is
/// public and unauthenticated. No cryptographic keys or session state here.
abstract final class PhotoCover {
  static const side = 1280;
  static const _exactMagic = 0x4c473250; // LG2P
  static const _jpegMagic = 0x4c47324a; // LG2J
  static const _length = ImageCarrier._blocks * 255;
  static const _step = 20;

  /// Centre crop and copy RGB only. Never copy file metadata into the carrier.
  static Uint8List prepare(Uint8List source) {
    final image = img.bakeOrientation(ImageCarrier.decodeStill(source));
    if (min(image.width, image.height) < 256) {
      throw const FormatException('Cover too small');
    }
    final square = img.copyResizeCropSquare(image,
        size: side, interpolation: img.Interpolation.linear);
    return square.getBytes(order: img.ChannelOrder.rgb);
  }

  static Uint8List render(
      ({String sealed, Uint8List rgb, CoverMode mode}) request) {
    final exact = request.mode == CoverMode.exact;
    if (request.rgb.length != side * side * 3) throw const FormatException();
    final wire =
        ImageCarrier._pack(request.sealed, exact ? _exactMagic : _jpegMagic);
    final cover = img.Image.fromBytes(
        width: side,
        height: side,
        bytes: request.rgb.buffer,
        bytesOffset: request.rgb.offsetInBytes,
        order: img.ChannelOrder.rgb);
    if (exact) {
      _lowBits(cover, wire);
    } else {
      _frequencies(cover, wire);
    }
    final png = img.encodePng(cover, level: 2);
    if (ImageCarrier.read(png) != request.sealed) {
      throw const FormatException('Cover round trip failed');
    }
    if (!exact) {
      final jpeg =
          img.encodeJpg(cover, quality: 75, chroma: img.JpegChroma.yuv420);
      if (ImageCarrier.read(jpeg) != request.sealed) {
        throw const FormatException('JPEG round trip failed');
      }
    }
    return png;
  }

  // Spread bits over the whole RGB raster. Exact PNG transfer only.
  static Uint8List _lowBits(img.Image image, [Uint8List? input]) {
    final out = input ?? Uint8List(_length);
    final bytes = image.data!.toUint8List();
    for (var i = 0; i < _length * 8; i++) {
      final offset = i * bytes.length ~/ (_length * 8);
      if (input == null) {
        out[i >> 3] |= (bytes[offset] & 1) << (i & 7);
      } else {
        bytes[offset] =
            (bytes[offset] & 254) | ((input[i >> 3] >> (i & 7)) & 1);
      }
    }
    return out;
  }

  // Eight orthonormal AC basis vectors per JPEG block, lowest frequencies
  // first. Equal deltas on R,G,B shift luma without changing chroma.
  static final _basis = [
    for (final (u, v) in const [
      (1, 0),
      (0, 1),
      (1, 1),
      (2, 0),
      (0, 2),
      (2, 1),
      (1, 2),
      (3, 0)
    ])
      Float64List.fromList([
        for (var y = 0; y < 8; y++)
          for (var x = 0; x < 8; x++)
            cos(pi * (2 * x + 1) * u / 16) *
                cos(pi * (2 * y + 1) * v / 16) *
                (u == 0 || v == 0 ? sqrt(0.5) : 1) /
                4
      ])
  ];

  static Uint8List _frequencies(img.Image image, [Uint8List? input]) {
    final out = input ?? Uint8List(_length);
    final rgb = image.data!.toUint8List();
    final y = Float64List(64);
    final delta = Float64List(64);
    final rng = Random.secure();
    for (var i = 0; i < _length; i++) {
      // One interleaved RS symbol per block. Distribute unused blocks.
      final block = i * (side * side ~/ 64) ~/ _length;
      final start = (block ~/ (side ~/ 8) * side + block % (side ~/ 8)) * 24;
      for (var j = 0; j < 64; j++) {
        final pos = start + ((j >> 3) * side + (j & 7)) * 3;
        if (input != null) {
          // Reserve headroom at the extremes for the inverse transform.
          for (var c = pos; c < pos + 3; c++) {
            rgb[c] = rgb[c].clamp(6, 249);
          }
        }
        y[j] = 0.299 * rgb[pos] + 0.587 * rgb[pos + 1] + 0.114 * rgb[pos + 2];
        delta[j] = 0;
      }
      for (var k = 0; k < 8; k++) {
        final basis = _basis[k];
        var coefficient = 0.0;
        for (var j = 0; j < 64; j++) {
          coefficient += y[j] * basis[j];
        }
        final scaled = coefficient / _step + 0.5;
        if (input == null) {
          out[i] |= (scaled.round() & 1) << k;
        } else {
          final bit = (input[i] >> k) & 1;
          final lattice = (scaled - bit) / 2;
          var target = lattice.round() * 2 + bit;
          if ((target - scaled).abs() > 0.999999 && rng.nextBool()) {
            target += target > scaled ? -2 : 2;
          }
          final shift = (target - 0.5) * _step - coefficient;
          for (var j = 0; j < 64; j++) {
            delta[j] += shift * basis[j];
          }
        }
      }
      if (input != null) {
        for (var j = 0; j < 64; j++) {
          final pos = start + ((j >> 3) * side + (j & 7)) * 3;
          final shift = delta[j].round();
          for (var c = pos; c < pos + 3; c++) {
            rgb[c] = (rgb[c] + shift).clamp(0, 255);
          }
        }
      }
    }
    return out;
  }
}
