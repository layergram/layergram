import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:image/image.dart' as img;

import 'image_attachment.dart';
import 'image_carrier.dart';

typedef ImagePacket = ({String sealed, Uint8List? body});

/// LGI3: a public RGB raster carrying an AP3 envelope and an encrypted
/// attachment. The packet checksum detects transport damage, not forgery.
abstract final class FullImage {
  static const _magic = 0x4c474933;
  static const _header = 10;
  static const _overhead = _header + 32;
  static const _maxPixels = 12500000;

  static Uint8List render(
      ({String sealed, Uint8List body, Uint8List? source}) request) {
    final body = request.body;
    if (body.length <= 28 ||
        body.length > ImageAttachment.maxBytes + 28 ||
        request.sealed.isEmpty ||
        request.sealed.length > ImageCarrier.capacity) {
      throw const FormatException('Unsupported attachment');
    }
    final wire = ascii.encode(request.sealed);
    final packet = Uint8List(_overhead + wire.length + body.length);
    ByteData.sublistView(packet)
      ..setUint32(0, _magic)
      ..setUint16(4, wire.length)
      ..setUint32(6, body.length);
    packet.setAll(_header, wire);
    packet.setAll(_header + wire.length, body);
    packet.setAll(
        packet.length - 32,
        sha256
            .convert(Uint8List.sublistView(packet, 0, packet.length - 32))
            .bytes);
    final source = request.source;
    final grid = source == null;
    final clean = grid ? _grid(packet.length) : _cover(source, body.length);
    final rgb = clean.data!.toUint8List();
    final stride = rgb.length ~/ 8;
    for (var i = 0; i < packet.length; i++) {
      for (var bit = 0; bit < 8; bit++) {
        final pos = bit * stride + i;
        final value = (packet[i] >> bit) & 1;
        // The grid uses two visible levels with matching parity. Both
        // transports therefore use exactly the same LGI3 decoder.
        rgb[pos] = grid ? (value == 0 ? 40 : 215) : (rgb[pos] & 254) | value;
      }
    }
    final png = img.encodePng(clean, level: 3);
    final recovered = read(png);
    if (recovered.sealed != request.sealed ||
        recovered.body == null ||
        ImageAttachment.digest(recovered.body!) !=
            ImageAttachment.digest(body)) {
      throw const FormatException('PNG verification failed');
    }
    return png;
  }

  static img.Image _grid(int length) {
    // Eight bit planes distributed over three RGB channels per pixel.
    final side = max(256, sqrt((length * 8 + 2) ~/ 3).ceil());
    final image = img.Image(width: side, height: side);
    final rgb = image.data!.toUint8List();
    rgb.fillRange(0, rgb.length, 40);
    return image;
  }

  static img.Image _cover(Uint8List source, int bodyLength) {
    final src = img.bakeOrientation(ImageCarrier.decodeStill(source));
    final (w, h) = dimensions(src.width, src.height, bodyLength);
    final resized = w == src.width && h == src.height
        ? src
        : img.copyResize(src,
            width: w, height: h, interpolation: img.Interpolation.linear);
    // Rebuild pixels only. Never transfer EXIF, profiles, or thumbnails.
    return img.Image.fromBytes(
        width: w,
        height: h,
        bytes: resized.data!.toUint8List().buffer,
        order: img.ChannelOrder.rgb);
  }

  /// Keep the entire cover. A small cover can be enlarged but never cropped.
  static (int, int) dimensions(int width, int height, int bodyLength) {
    if (min(width, height) < 256 ||
        bodyLength > ImageAttachment.maxBytes + 28) {
      throw const FormatException('Invalid cover');
    }
    final requiredPixels =
        ((bodyLength + ImageCarrier.capacity + _overhead) * 8 / 3).ceil();
    final ratio =
        min(8192 / max(width, height), sqrt(_maxPixels / (width * height)));
    final factor =
        min(ratio, max(1.0, sqrt(requiredPixels / (width * height))));
    final w = (width * factor).ceil(), h = (height * factor).ceil();
    if (w * h < requiredPixels || w > 8192 || h > 8192) {
      throw const FormatException('Insufficient capacity');
    }
    return (w, h);
  }

  static ImagePacket read(Uint8List file) {
    if (file.isNotEmpty && file[0] == 137) {
      final raster =
          ImageCarrier.decodeStill(file, carrier: true, allowFull: true);
      final rgb = raster.data!.toUint8List();
      final stride = rgb.length ~/ 8;
      int readByte(int index) {
        var value = 0;
        for (var bit = 0; bit < 8; bit++) {
          value |= (rgb[bit * stride + index] & 1) << bit;
        }
        return value;
      }

      if (stride >= _overhead) {
        final header = ByteData.sublistView(
            Uint8List.fromList(List.generate(_header, readByte)));
        if (header.getUint32(0) == _magic) {
          final wire = header.getUint16(4), body = header.getUint32(6);
          final size = _overhead + wire + body;
          if (wire < 1 ||
              wire > ImageCarrier.capacity ||
              body <= 28 ||
              body > ImageAttachment.maxBytes + 28 ||
              size > stride) {
            throw const FormatException('Invalid image packet');
          }
          final packet = Uint8List(size);
          for (var i = 0; i < size; i++) {
            packet[i] = readByte(i);
          }
          if (sha256.convert(Uint8List.sublistView(packet, 0, size - 32)) !=
              Digest(packet.sublist(size - 32))) {
            throw const FormatException('Damaged image packet');
          }
          return (
            sealed: ascii
                .decode(Uint8List.sublistView(packet, _header, _header + wire)),
            body: Uint8List.sublistView(packet, _header + wire, size - 32)
          );
        }
      }
    }
    return (sealed: ImageCarrier.read(file), body: null);
  }
}

void validateFullCover(({Uint8List file, int length}) input) {
  final image = ImageCarrier.decodeStill(input.file);
  FullImage.dimensions(image.width, image.height, input.length);
}
