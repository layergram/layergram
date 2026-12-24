import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:image/image.dart' as img;
import 'package:zxing_lib/common.dart';

import 'image_format.dart';

part 'photo_cover.dart';

/// LGI1. Only pass sealed, ASCII v3 carriers to [render].
abstract final class ImageCarrier {
  static const _blocks = 96;
  static const _data = 207;
  static const _parity = 255 - _data;
  static const _side = 256;
  static const _scale = 6;
  static const capacity = ImageFormatV1.capacity;
  static const maxFile = 16 * 1024 * 1024;
  static const _magic = 0x4c474931;

  static Uint8List _pack(String sealed, int magic) {
    if (sealed.isEmpty || sealed.length > capacity) {
      throw const FormatException('Image carrier capacity');
    }
    final packet = Uint8List(_blocks * _data);
    ByteData.sublistView(packet)
      ..setUint32(0, magic)
      ..setUint16(4, sealed.length);
    packet.setAll(6, ascii.encode(sealed));
    final end = 6 + sealed.length;
    packet.setAll(
        end, sha256.convert(Uint8List.sublistView(packet, 0, end)).bytes);
    final random = Random.secure();
    for (var i = end + 32; i < packet.length; i++) {
      packet[i] = random.nextInt(256);
    }
    final encoder = ReedSolomonEncoder(GenericGF.qrCodeField256);
    final wire = Uint8List(_blocks * 255);
    for (var b = 0; b < _blocks; b++) {
      final word = Uint8List(255)..setRange(0, _data, packet, b * _data);
      encoder.encode(word, _parity);
      for (var i = 0; i < 255; i++) {
        wire[i * _blocks + b] = word[i];
      }
    }
    return wire;
  }

  static Uint8List render(String sealed) {
    final wire = _pack(sealed, _magic);
    final raster = img.Image(width: _side, height: _side);
    int level(int bit) => (wire[bit >> 3] & (128 >> (bit & 7))) == 0 ? 16 : 240;
    for (var i = 0; i < wire.length * 8 ~/ 3; i++) {
      raster.setPixelRgb(i % _side, i ~/ _side, level(i * 3), level(i * 3 + 1),
          level(i * 3 + 2));
    }
    return img.encodePng(
        img.copyResize(raster, width: _side * _scale, height: _side * _scale),
        level: 2);
  }

  /// Retry a photographic cover decoded by the platform JPEG codec.
  static String readCoverRgba(Uint8List rgba) {
    const side = PhotoCover.side;
    if (rgba.length != side * side * 4) throw const FormatException();
    final frame = img.Image.fromBytes(
      width: side,
      height: side,
      bytes: rgba.buffer,
      bytesOffset: rgba.offsetInBytes,
      order: img.ChannelOrder.rgba,
    );
    final rgb = frame.convert(numChannels: 3);
    try {
      return _unpack(PhotoCover._frequencies(rgb), PhotoCover._jpegMagic);
    } finally {
      ImagePayload.wipeRaster(rgb);
      ImagePayload.wipeRaster(frame);
    }
  }

  static String read(Uint8List file) {
    final image = decodeStill(file, carrier: true);
    if (image.width == PhotoCover.side) {
      // LGI1 can also arrive resized to this side. Only accept a complete
      // packet after error correction, format and digest validation.
      try {
        return _unpack(PhotoCover._lowBits(image), PhotoCover._exactMagic);
      } on FormatException {
        try {
          return _unpack(PhotoCover._frequencies(image), PhotoCover._jpegMagic);
        } on FormatException {
          // Continue with the original colour grid.
        }
      }
    }
    final wire = Uint8List(_blocks * 255);
    // Odd integral cell widths have one exact center pixel.
    final sampleSize = image.width % (2 * _side) == _side ? 1 : 2;
    for (var i = 0; i < wire.length * 8 ~/ 3; i++) {
      final x = ((i % _side + .5) * image.width / _side).round();
      final y = ((i ~/ _side + .5) * image.height / _side).round();
      var r = 0, g = 0, b = 0;
      for (var dy = -1; dy < sampleSize - 1; dy++) {
        for (var dx = -1; dx < sampleSize - 1; dx++) {
          final p = image.getPixel(x + dx, y + dy);
          r += p.r.toInt();
          g += p.g.toInt();
          b += p.b.toInt();
        }
      }
      void put(int bit, int sum) {
        if (sum >= 128 * sampleSize * sampleSize) {
          wire[bit >> 3] |= 128 >> (bit & 7);
        }
      }

      put(i * 3, r);
      put(i * 3 + 1, g);
      put(i * 3 + 2, b);
    }
    return _unpack(wire, _magic);
  }

  static String _unpack(Uint8List wire, int magic) {
    final packet = Uint8List(_blocks * _data);
    final decoder = ReedSolomonDecoder(GenericGF.qrCodeField256);
    for (var b = 0; b < _blocks; b++) {
      final word = Uint8List(255);
      for (var i = 0; i < 255; i++) {
        word[i] = wire[i * _blocks + b];
      }
      try {
        decoder.decode(word, _parity);
      } on ReedSolomonException {
        throw const FormatException('Unrecoverable image');
      }
      packet.setRange(b * _data, (b + 1) * _data, word);
    }
    final header = ByteData.sublistView(packet);
    final size = header.getUint16(4);
    if (header.getUint32(0) != magic ||
        size == 0 ||
        size > capacity ||
        sha256.convert(packet.sublist(0, 6 + size)) !=
            Digest(packet.sublist(6 + size, 38 + size))) {
      throw const FormatException('Invalid image carrier');
    }
    return ascii.decode(packet.sublist(6, 6 + size));
  }

  static img.Image decodeStill(Uint8List bytes,
      {bool carrier = false, bool allowFull = false}) {
    if (bytes.length < 8 || bytes.length > maxFile) {
      throw const FormatException();
    }
    final img.Decoder decoder =
        bytes[0] == 0xff ? img.JpegDecoder() : img.PngDecoder();
    final info = decoder.startDecode(bytes);
    if (info == null ||
        info.width < 1 ||
        info.height < 1 ||
        info.numFrames > 1 ||
        info.width * info.height > 16000000 ||
        max(info.width, info.height) > 8192 ||
        (carrier &&
            !allowFull &&
            (info.width != info.height ||
                info.width < 768 ||
                info.width > 2048))) {
      throw const FormatException('Unsupported image dimensions');
    }
    final frame = decoder.decodeFrame(0);
    if (frame == null) throw const FormatException();
    if (!frame.hasPalette &&
        frame.format == img.Format.uint8 &&
        frame.numChannels == 3) {
      return frame;
    }
    img.Image? rgba;
    try {
      // Dropping alpha directly can expose RGB content hidden by transparent
      // pixels. Flatten before either the public crop or the private preview.
      if (!carrier && frame.hasAlpha) {
        rgba = frame.convert(format: img.Format.uint8, numChannels: 4);
        for (final p in rgba) {
          final a = p.a.toInt();
          if (a == 255) continue;
          p.setRgba(255 - (255 - p.r) * a ~/ 255, 255 - (255 - p.g) * a ~/ 255,
              255 - (255 - p.b) * a ~/ 255, 255);
        }
        return rgba.convert(numChannels: 3);
      }
      return frame.convert(format: img.Format.uint8, numChannels: 3);
    } finally {
      ImagePayload.wipeRaster(rgba);
      ImagePayload.wipeRaster(frame);
    }
  }
}

/// An authenticated application payload. Never export this string directly.
abstract final class ImagePayload {
  static const prefix = ImageFormatV1.prefix;
  static const maxBytes = ImageFormatV1.maxBytes;
  static String prepare(Uint8List file, {int budget = maxBytes}) {
    if (budget < 1 || budget > maxBytes) throw const FormatException();
    final image = ImageCarrier.decodeStill(file);
    try {
      final bytes = prepareRaster(image, budget: budget);
      try {
        return encodeReduced(bytes);
      } finally {
        bytes.fillRange(0, bytes.length, 0);
      }
    } finally {
      wipeRaster(image);
    }
  }

  static String encodeReduced(Uint8List bytes) => prefix + base64Encode(bytes);
  static void wipeRaster(img.Image? image) {
    final pixels = image?.data?.toUint8List();
    pixels?.fillRange(0, pixels.length, 0);
  }

  static Uint8List prepareRaster(img.Image source, {required int budget}) {
    if (budget < 1 || budget > maxBytes) throw const FormatException();
    final longest = max(source.width, source.height);
    for (var side = min(longest, 640); side >= 1; side = side * 3 ~/ 4) {
      final resized = img.copyResize(source,
          width: max(1, source.width * side ~/ longest),
          height: max(1, source.height * side ~/ longest),
          interpolation: img.Interpolation.average);
      // Copy pixels only. Never transfer EXIF, ICC, comments or thumbnails.
      final clean = img.Image(width: resized.width, height: resized.height);
      try {
        img.compositeImage(clean, resized);
        for (final quality in [82, 62, 42]) {
          final bytes = img.encodeJpg(clean, quality: quality);
          if (bytes.length <= budget) return bytes;
          bytes.fillRange(0, bytes.length, 0);
        }
      } finally {
        wipeRaster(clean);
        if (!identical(resized, source)) wipeRaster(resized);
      }
    }
    throw const FormatException('Photo too large');
  }

  static Uint8List? preview(String text) {
    if (!text.startsWith(prefix) ||
        text.length > prefix.length + maxBytes * 4 ~/ 3) {
      return null;
    }
    try {
      final bytes = base64Decode(text.substring(prefix.length));
      final info = img.JpegDecoder().startDecode(bytes);
      if (info == null ||
          info.width < 1 ||
          info.height < 1 ||
          max(info.width, info.height) > 640) {
        return null;
      }
      return bytes;
    } on Object {
      return null;
    }
  }
}
