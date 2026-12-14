import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:cryptography/cryptography.dart';
import 'package:hive_flutter/hive_flutter.dart';

import '../crypto/aux_record_cipher.dart';
import '../crypto/sealed_map_cipher.dart';

typedef ArchiveLocation = ({String root, List<String> pieces});

/// New production addresses require both the effective message key and
/// installation routing material. Owner-only addresses remain readable.
class MessageArchive {
  MessageArchive(this.box, this.scope, this.routingKey, this._messageKey);
  final SecretKeyData _messageKey;
  final Box<Map> box;
  final String scope;
  final Uint8List? routingKey;
  static final _random = Random.secure();
  static final _aes = AesGcm.with256bits();
  static const _limit = 96 * 1024;
  static const _format = 'archivePartsV1';

  String get _prefix => 'm|$scope|';
  String _encode(List<int> bytes) =>
      base64Url.encode(bytes).replaceAll('=', '');
  String _randomId() =>
      'r${_encode(List.generate(16, (_) => _random.nextInt(256)))}';

  // Extract a separate addressing key with the installation routing secret
  // as salt. Never use the archive AES key directly as a MAC key.
  crypto.Digest _tag(String input) {
    final material = Uint8List.fromList(crypto.Hmac(crypto.sha256, routingKey!)
        .convert(_messageKey.bytes)
        .bytes);
    try {
      return crypto.Hmac(crypto.sha256, material).convert(utf8.encode(input));
    } finally {
      material.fillRange(0, material.length, 0);
    }
  }

  String _address(String id, {bool legacy = false}) {
    final key = routingKey;
    if (key == null) return '$_prefix$id';
    final tag = legacy
        ? crypto.Hmac(crypto.sha256, key).convert(utf8.encode(id))
        : _tag('layergram-message-address-v2|$scope|$id');
    return 'm|${_encode(tag.bytes.take(12).toList())}|$id';
  }

  bool _ownerAddress(String address) =>
      routingKey != null &&
      address.length == 42 &&
      address[18] == '|' &&
      address == _address(address.substring(19), legacy: true);

  bool _candidate(dynamic address) {
    if (address is! String || !address.startsWith('m|')) return false;
    if (address.startsWith(_prefix)) return true;
    return routingKey != null &&
        address.length == 42 &&
        address[18] == '|' &&
        (address == _address(address.substring(19)) || _ownerAddress(address));
  }

  String _piece(String seed, int index, {bool legacy = false}) {
    final hash = crypto.sha256.convert(utf8.encode('$seed|$index'));
    return _address('r${_encode(hash.bytes.take(16).toList())}',
        legacy: legacy);
  }

  Uint8List _aad(String root, String seed) =>
      utf8.encode('layergram-archive-v1|$root|$seed');

  List<String> roots() =>
      box.keys.where(_candidate).cast<String>().toList(growable: false);

  Future<({ArchiveLocation location, Map<String, dynamic> state})?> readCurrent(
      String root, SecretKey key) async {
    final entry = await _read(root, key);
    if (entry == null) return null;
    // An interrupted v1 -> owner-routed upgrade can still leave two roots.
    final previous = routingKey != null && root.startsWith(_prefix)
        ? _previousReplacement(root)
        : null;
    final next = previous != null && box.containsKey(previous)
        ? previous
        : replacement(root);
    if (next != root && box.containsKey(next)) {
      if (await _read(next, key) == null) {
        throw StateError('Conflicting archive roots');
      }
      await box.flush();
      await box.deleteAll([root, ...entry.location.pieces]);
      return null;
    }
    return entry;
  }

  Future<({ArchiveLocation location, Map<String, dynamic> state})?> _read(
      String root, SecretKey key) async {
    final raw = box.get(root)?['encryptedRecord'];
    if (raw is! String) return null;
    final header =
        await SealedMapCipher.decrypt(encryptedRecord: raw, key: key);
    if (header == null) return null;
    if (!header.containsKey(_format)) {
      if (header['messages'] is! List) return null;
      return (location: (root: root, pieces: <String>[]), state: header);
    }
    // A valid header commits to one generation. Never open a damaged
    // generation as an empty history, including during identity reset.
    final seed = header[_format];
    final count = header['count'];
    if (seed is! String || count is! int || count < 2 || count >= box.length) {
      throw const FormatException('Incomplete message archive');
    }
    final pieces = <String>[];
    final bytes = BytesBuilder(copy: false);
    for (var i = 0; i < count; i++) {
      final address = _piece(seed, i, legacy: _ownerAddress(root));
      final value = box.get(address)?['encryptedRecord'];
      if (value is! String || value.length > 132000) {
        throw const FormatException('Missing message archive block');
      }
      bytes.add(base64Url.decode(base64Url.normalize(value)));
      pieces.add(address);
    }
    final clear = await _aes.decrypt(
        SecretBox.fromConcatenation(bytes.takeBytes(),
            nonceLength: 12, macLength: 16),
        secretKey: key,
        aad: _aad(root, seed));
    try {
      final state = jsonDecode(utf8.decode(clear)) as Map<String, dynamic>;
      if (state['messages'] is! List) {
        throw const FormatException('Invalid archive');
      }
      return (location: (root: root, pieces: pieces), state: state);
    } finally {
      clear.fillRange(0, clear.length, 0);
    }
  }

  // Quantize the total before choosing random block lengths. Two histories
  // in the same band then have the same size distribution even if an observer
  // can count and sum every block. Include nonce and tag in the calculation.
  static int paddedMinimum(int sealedBytes) {
    if (sealedBytes <= _limit + 44) {
      for (final kib in const [8, 16, 32, 48, 64, 80, 88, 92]) {
        final ceiling = kib * 1024 + 44;
        if (sealedBytes <= ceiling) return ceiling;
      }
      // Keep randomized padding near the single-block limit instead of
      // turning every nearly full envelope into a fixed-size marker.
      return sealedBytes;
    }
    // Eight steps per doubling. Bound the maximum cost on very large stores.
    final step = (1 << (sealedBytes.bitLength - 4)).clamp(32768, 1048576);
    return ((sealedBytes + step - 1) ~/ step) * step;
  }

  // JSON whitespace is inside the authenticated ciphertext and remains
  // compatible with legacy sealed-map readers. Match auxiliary envelope sizes,
  // accounting for their extra 16-byte record ID.
  Future<Uint8List> _seal(Uint8List json, SecretKey key, List<int> sizes,
      {List<int> aad = const []}) async {
    var remaining = paddedMinimum(json.length + 28);
    while (remaining > _limit + 44) {
      final length = AuxRecordCipher.pickPaddingTarget(0) + 44;
      sizes.add(length);
      remaining -= length;
    }
    sizes.add(remaining >= _limit + 43
        ? _limit + 44
        : AuxRecordCipher.pickPaddingTarget(max(0, remaining - 44)) + 44);
    final padded = Uint8List(sizes.reduce((a, b) => a + b) - 28)
      ..setAll(0, json);
    padded.fillRange(json.length, padded.length, 32);
    try {
      final sealed = await _aes.encrypt(padded, secretKey: key, aad: aad);
      return sealed.concatenation();
    } finally {
      padded.fillRange(0, padded.length, 0);
    }
  }

  Future<ArchiveLocation> write(
      Map<String, dynamic> state, SecretKey key, ArchiveLocation? old) async {
    final root = old == null ? _address(_randomId()) : replacement(old.root);
    if (old?.root != root && box.containsKey(root)) {
      throw StateError('Archive address already in use');
    }
    final json = utf8.encode(jsonEncode(state));
    final seed = _randomId();
    final sizes = <int>[];
    final split = json.length + 28 > _limit + 44;
    late final Uint8List sealed;
    try {
      sealed = await _seal(json, key, sizes,
          aad: split ? _aad(root, seed) : const []);
    } finally {
      json.fillRange(0, json.length, 0);
    }
    final pieces = <String>[];
    var header = sealed;
    if (split) {
      final blob = sealed;
      var offset = 0;
      final entries = <String, Map>{};
      for (final size in sizes) {
        final address = _piece(seed, pieces.length);
        if (box.containsKey(address) ||
            entries.containsKey(address) ||
            address == root) {
          throw StateError('Archive block collision');
        }
        entries[address] = {
          'encryptedRecord':
              _encode(Uint8List.sublistView(blob, offset, offset + size))
        };
        offset += size;
        pieces.add(address);
      }
      header = await _seal(
          utf8.encode(jsonEncode({_format: seed, 'count': pieces.length})),
          key, []);
      await box.putAll(entries);
      await box.flush();
    }
    await box.put(root, {'encryptedRecord': _encode(header)});
    if (old != null && (old.pieces.isNotEmpty || old.root != root)) {
      await box.flush();
      await box.deleteAll([if (old.root != root) old.root, ...old.pieces]);
    }
    return (root: root, pieces: pieces);
  }

  // A crash between publishing a replacement and deleting the legacy root
  // can leave both. Only prefer the replacement after authenticating it.
  String replacement(String root) {
    if (routingKey == null ||
        (!root.startsWith(_prefix) && !_ownerAddress(root))) {
      return root;
    }
    final hash = _tag('layergram-message-upgrade-v2|$root');
    return _address('r${_encode(hash.bytes.take(16).toList())}');
  }

  String _previousReplacement(String root) {
    final hash = crypto.Hmac(crypto.sha256, routingKey!)
        .convert(utf8.encode('upgrade|$root'));
    return _address('r${_encode(hash.bytes.take(16).toList())}', legacy: true);
  }
}
