import 'dart:convert';

abstract final class ImageFormatV1 {
  static const prefix = 'LG-photo-1:';
  static const maxBytes = 5400;
  static const capacity = 96 * 207 - 38;
  static bool matches(String text) =>
      text.startsWith(prefix) || ImageManifest.isManifest(text);
}

/// Reserved AP3 image field. The key must never be rendered or copied as text.
abstract final class ImageManifest {
  static const prefix = 'LG-image-3:';
  static const label = '🖼 [LGI3]';
  static bool isManifest(String text) => text.startsWith(prefix);
  static String digest(String text) {
    if (!isManifest(text) || text.length != prefix.length + 88) {
      throw const FormatException('Invalid image descriptor');
    }
    final encoded = text.substring(prefix.length);
    final bytes = base64Url.decode(encoded);
    if (bytes.length != 64 || base64UrlEncode(bytes) != encoded) {
      throw const FormatException('Invalid image descriptor');
    }
    bytes.fillRange(32, 64, 0);
    return base64UrlEncode(bytes.sublist(0, 32));
  }
}
