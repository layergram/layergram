import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:cryptography/cryptography.dart';
import 'package:hive_flutter/hive_flutter.dart';

import '../crypto/models.dart';
import '../crypto/sealed_map_cipher.dart';
import 'local_database.dart';
import 'local_identity_vault.dart';
import 'secure_storage.dart';

class LocalStorageContext {
  LocalStorageContext({
    required this.scopeToken,
    required this.contactsKey,
    required this.chatMetaKey,
    this.messageRoutingKey,
  });

  final String scopeToken;
  final SecretKey contactsKey;
  final SecretKey chatMetaKey;
  final Uint8List? messageRoutingKey;

  bool _destroyed = false;

  void destroy() {
    if (_destroyed) return;
    _destroyed = true;
    contactsKey.destroy();
    messageRoutingKey?.fillRange(0, messageRoutingKey!.length, 0);
    chatMetaKey.destroy();
  }
}

class LocalStorageSecurityService {
  LocalStorageSecurityService({
    required SecureStorageService secureStorage,
    required LocalIdentityVault localIdentityVault,
  })  : _secureStorage = secureStorage,
        _localIdentityVault = localIdentityVault;

  static const _layoutVersionKey = 'layergram_storage_layout_version';
  static const _layoutVersion = '2';
  static const _dbMasterKeyKey = 'layergram_db_master_key_v2';

  final SecureStorageService _secureStorage;
  final LocalIdentityVault _localIdentityVault;

  /// Full installation reset only. Do not clear unrelated keychain services.
  Future<void> resetDatabase() async {
    await LocalDatabase.clearAll();
    await _secureStorage.delete(_dbMasterKeyKey);
    await _secureStorage.delete(_layoutVersionKey);
  }

  Future<void> ensureCurrentLayout() async {
    final current = await _secureStorage.read(_layoutVersionKey);
    if (current != null && current != '1' && current != _layoutVersion) {
      throw StateError('Unsupported local storage layout');
    }
    // Resolve and validate the original installation key before any
    // migration. A temporary secure-storage failure must never rotate it.
    final masterKey = await _ensureMasterKeyBytes();
    masterKey.fillRange(0, masterKey.length, 0);
    if (current == _layoutVersion) return;

    final existingLocal = await _localIdentityVault.read();
    if (existingLocal == null) {
      final legacyRaw = Hive.box<Map>(LocalDatabase.identitiesBoxName)
          .get('__local_identity__');
      if (legacyRaw != null) {
        // Never retire the previous identity if secure storage fails.
        final identity = LocalIdentity.fromMap(legacyRaw);
        await _localIdentityVault.save(identity);
        final recovered = await _localIdentityVault.read();
        if (recovered == null ||
            recovered.identityId != identity.identityId ||
            recovered.mnemonic != identity.mnemonic ||
            recovered.derivationVersion != identity.derivationVersion) {
          throw StateError('Could not verify migrated identity');
        }
      }
    }

    // A missing layout marker alone must never wipe a sealed message
    // history. Preserve opaque envelopes in place, including locked domains.
    // The pre-v2 plaintext layout still needs its original cleanup.
    await _removeLegacyPlaintext(LocalDatabase.messagesBoxName,
        RegExp(r'^m\|(?:primary|[A-Za-z0-9_-]{16})\|r[A-Za-z0-9_-]{22}$'),
        allowLegacyAux: true);
    await _removeLegacyPlaintext(
        LocalDatabase.identitiesBoxName, RegExp(r'^r\|[A-Za-z0-9_-]{16}$'));
    await _removeLegacyPlaintext(
        LocalDatabase.chatMetaBoxName, RegExp(r'^t\|[A-Za-z0-9_-]{16}$'));
    await _secureStorage.write(_layoutVersionKey, _layoutVersion);
  }

  Future<void> _removeLegacyPlaintext(String name, RegExp address,
      {bool allowLegacyAux = false}) async {
    final box = Hive.box<Map>(name);
    final obsolete = box.keys.where((id) {
      if (id is! String || !address.hasMatch(id)) return true;
      final row = box.get(id);
      if (row == null || row['encryptedRecord'] is! String) return true;
      if (row.length == 1) return false;
      return !allowLegacyAux ||
          row.keys.any((key) =>
              key != 'encryptedRecord' && key != '_rid' && key != 'a') ||
          (row.containsKey('_rid') && row['_rid'] is! String) ||
          (row.containsKey('a') && row['a'] != true);
    }).toList();
    await box.deleteAll(obsolete);
  }

  Future<LocalStorageContext?> contextForIdentity(String identityId) async {
    if (identityId.isEmpty) return null;
    final masterKey = await _ensureMasterKeyBytes();
    SecretKey? contactsKey;
    try {
      final scopeToken = _scopeToken(masterKey, identityId);
      contactsKey = await SealedMapCipher.deriveKey(
        masterKey,
        scope: identityId,
        info: 'layergram-contacts-v1',
      );
      final chatMetaKey = await SealedMapCipher.deriveKey(
        masterKey,
        scope: identityId,
        info: 'layergram-chat-meta-v1',
      );
      return LocalStorageContext(
        scopeToken: scopeToken,
        contactsKey: contactsKey,
        chatMetaKey: chatMetaKey,
        messageRoutingKey: Uint8List.fromList(crypto.Hmac(
                crypto.sha256, masterKey)
            .convert(utf8.encode('layergram-message-routing-v1|$identityId'))
            .bytes),
      );
    } catch (_) {
      contactsKey?.destroy();
      rethrow;
    } finally {
      masterKey.fillRange(0, masterKey.length, 0);
    }
  }

  Future<String>? _creatingMasterKey;

  bool _hasSealedHistory() {
    for (final name in [
      LocalDatabase.messagesBoxName,
      LocalDatabase.identitiesBoxName,
      LocalDatabase.chatMetaBoxName
    ]) {
      if (Hive.isBoxOpen(name) &&
          Hive.box<Map>(name)
              .values
              .any((row) => row['encryptedRecord'] is String)) {
        return true;
      }
    }
    return false;
  }

  Future<String> _createMasterKey() async {
    final existing = await _secureStorage.read(_dbMasterKeyKey);
    if (existing != null) return existing;
    if (_hasSealedHistory()) {
      throw StateError('Existing storage key unavailable');
    }
    final random = Random.secure();
    final bytes = Uint8List(32);
    try {
      for (var i = 0; i < bytes.length; i++) {
        bytes[i] = random.nextInt(256);
      }
      final encoded = base64Url.encode(bytes).replaceAll('=', '');
      await _secureStorage.write(_dbMasterKeyKey, encoded);
      if (await _secureStorage.read(_dbMasterKeyKey) != encoded) {
        throw StateError('Could not verify the installation key');
      }
      return encoded;
    } finally {
      bytes.fillRange(0, bytes.length, 0);
    }
  }

  Future<Uint8List> _ensureMasterKeyBytes() async {
    var stored = await _secureStorage.read(_dbMasterKeyKey);
    if (stored == null) {
      final creating = _creatingMasterKey ??= _createMasterKey();
      try {
        stored = await creating;
      } finally {
        if (identical(_creatingMasterKey, creating)) _creatingMasterKey = null;
      }
    }
    final bytes = base64Url.decode(_padBase64(stored));
    if (bytes.length == 32) return bytes;
    bytes.fillRange(0, bytes.length, 0);
    throw StateError('Invalid installation key');
  }

  String _scopeToken(Uint8List masterKey, String identityId) {
    final mac = crypto.Hmac(crypto.sha256, masterKey)
        .convert(utf8.encode('scope|$identityId'));
    return base64Url.encode(mac.bytes.sublist(0, 12)).replaceAll('=', '');
  }

  String _padBase64(String input) {
    final rem = input.length % 4;
    if (rem == 0) return input;
    return input.padRight(input.length + (4 - rem), '=');
  }
}
