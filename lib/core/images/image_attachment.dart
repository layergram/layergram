import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' show sha256;
import 'package:cryptography/cryptography.dart';

import 'image_format.dart';

/// The random per-attachment key and ciphertext digest travel only inside
/// authenticated AP3. The public cover can change without re-encryption.
abstract final class ImageAttachment {
  static const maxBytes = 4 * 1024 * 1024;
  static final _aes = AesGcm.with256bits();
  static final _aad = ascii.encode('Layergram/LGI3/image/v1');

  static String digest(Uint8List body) =>
      base64UrlEncode(sha256.convert(body).bytes);

  static Future<({String manifest, Uint8List body})> seal(
      Uint8List image) async {
    if (image.isEmpty || image.length > maxBytes) {
      throw const FormatException('Image too large');
    }
    final key = await _aes.newSecretKey();
    try {
      final box = await _aes.encrypt(image, secretKey: key, aad: _aad);
      final body = box.concatenation();
      final bytes = Uint8List(64)
        ..setAll(0, sha256.convert(body).bytes)
        ..setAll(32, await key.extractBytes());
      try {
        return (
          manifest: ImageManifest.prefix + base64UrlEncode(bytes),
          body: body
        );
      } finally {
        bytes.fillRange(0, bytes.length, 0);
      }
    } finally {
      key.destroy();
    }
  }

  static Future<Uint8List> open(String manifest, Uint8List body) async {
    if (body.length <= 28 ||
        body.length > maxBytes + 28 ||
        digest(body) != ImageManifest.digest(manifest)) {
      throw const FormatException('Wrong attachment');
    }
    final bytes =
        base64Url.decode(manifest.substring(ImageManifest.prefix.length));
    final key = SecretKeyData(Uint8List.sublistView(bytes, 32),
        overwriteWhenDestroyed: true);
    try {
      final box =
          SecretBox.fromConcatenation(body, nonceLength: 12, macLength: 16);
      final plain = await _aes.decrypt(box, secretKey: key, aad: _aad);
      return plain is Uint8List ? plain : Uint8List.fromList(plain);
    } finally {
      key.destroy();
      bytes.fillRange(0, bytes.length, 0);
    }
  }
}
