import 'dart:convert';
import 'dart:io';
import 'package:cryptography/cryptography.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:layergram/core/crypto/encryption_service.dart';
import 'package:layergram/core/crypto/models.dart';
import 'package:layergram/core/crypto/stego_encoder.dart';
import 'package:layergram/core/crypto/stego_decoder.dart';

void main() {
  test('generate disposable Layergram messages', () async {
    final a = await X25519().newKeyPair(), b = await X25519().newKeyPair();
    for (final n in [1, 300, 1100, 2300, 4600, 5852, 5853]) {
      final enc = await EncryptionService().encrypt(
          senderPrivateKeyBase64:
              base64Encode(await a.extractPrivateKeyBytes()),
          recipientPublicKeyBase64:
              base64Encode((await b.extractPublicKey()).bytes),
          payload: PlaintextPayload(
              senderId: 'alice',
              recipientId: 'bob',
              text: "Prova ${'x' * n}",
              timestamp: 1234567890));
      final bytes = enc.message.toRawBytes();
      final link =
          "layergram://m/${base64Url.encode(bytes).replaceAll('=', '')}";
      if (n >= 5852) {
        expect(link.length, n == 5852 ? 8000 : 8001);
        File('build/wa/assets/link$n').writeAsStringSync(link);
        continue;
      }
      final repetitions =
          StegoEncoder.minCoverLengthForBytes(bytes.length) ~/ 16 + 3;
      final filler = 'Messaggio di prova. ' * repetitions;
      final cover = 'Prova Layergram $n + & % # è 🔐. $filler';
      final hidden = StegoEncoder().encodeBytes(cover, bytes);
      expect(
          StegoDecoder().decodeByteCandidates(hidden), contains(equals(bytes)));
      if (n == 1) {
        for (final size in [4000, 4096, 4097]) {
          final padding = size - utf8.encode(hidden).length;
          final value = hidden.padRight(hidden.length + padding, '.');
          expect(utf8.encode(value), hasLength(size));
          File('build/wa/assets/bytes$size').writeAsStringSync(value);
        }
      }
      // Extend the visible suffix only. Keep the encrypted bytes identical.
      for (final limit in [2000, 4000, 4096, 8192, 16384, 32768]) {
        if (hidden.length > limit) continue;
        final sample = hidden.padRight(limit, '.');
        expect(StegoDecoder().decodeByteCandidates(sample),
            contains(equals(bytes)));
        File('build/wa/assets/limit$limit').writeAsStringSync(sample);
      }
      for (final count in [8000, 8001]) {
        final padding = count - hidden.runes.length;
        if (padding < 1) continue;
        final sample = '${hidden.padRight(hidden.length + padding - 1, '.')}!';
        expect(sample.runes, hasLength(count));
        File('build/wa/assets/points$count').writeAsStringSync(sample);
      }
      for (final e in {'link': link, 'cover': hidden}.entries) {
        File('build/wa/assets/${e.key}$n').writeAsStringSync(e.value);
      }
    }
  });
}
