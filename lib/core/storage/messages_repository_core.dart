import 'dart:async';
import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';
import 'package:hive_flutter/hive_flutter.dart';

import '../crypto/models.dart';
import '../crypto/fs_message_classification.dart';
import '../images/image_format.dart';
import '../crypto/sealed_map_cipher.dart';
import 'local_database.dart';

class MessagesRepositoryCore {
  MessagesRepositoryCore()
      : _box = Hive.box<Map>(LocalDatabase.messagesBoxName) {
    _loadFuture = _reloadFromBox();
    _operationTail = _loadFuture;
  }

  final Box<Map> _box;
  final List<MessageRecord> _messages = [];
  final _controller = StreamController<List<MessageRecord>>.broadcast();

  SecretKey? _storageKey;
  String? _scopeToken;
  Future<void> _loadFuture = Future.value();
  Future<void> _operationTail = Future.value();
  bool _disposeRequested = false;
  int _reloadGeneration = 0;
  String? _visibleRecordKey;
  int _contextLeaseRevision = 0;
  bool _contextLeaseAdmissionReady = false;
  Completer<void> _contextReady = Completer<void>();

  Future<void> waitForReadyContext() async {
    while (!_contextLeaseAdmissionReady) {
      if (_disposeRequested) throw StateError('MessagesRepository is disposed');
      await _contextReady.future;
    }
  }

  static final Random _random = Random.secure();

  Future<void> setActiveContext({
    required String? scopeToken,
    required SecretKey? storageKey,
  }) {
    // The synchronous call is the context boundary: outstanding leases must
    // stop being admissible before any key material is loaded, not when the
    // queued switch eventually runs.
    invalidateContextLeases();
    final admissionRevision = _contextLeaseRevision;
    return _serialized(() async {
      final detachedKey = await _detachStorageKey(storageKey);
      final previousKey = _storageKey;
      _scopeToken = scopeToken;
      _storageKey = detachedKey;
      _destroyStorageKey(previousKey);
      _loadFuture = _reloadFromBox();
      final generation = _reloadGeneration;
      await _loadFuture;
      if (generation != _reloadGeneration) return;
      _controller.add(List.unmodifiable(_messages));
      _markContextLeaseAdmissionReadyIfCurrent(admissionRevision);
    });
  }

  /// Synchronously revokes every outstanding context lease.
  ///
  /// Lease admission stays closed until a subsequent [setActiveContext]
  /// completes for the current revision with a non-empty scope and key.
  void invalidateContextLeases() {
    if (!_contextReady.isCompleted) _contextReady.complete();
    _contextReady = Completer<void>();
    _contextLeaseRevision++;
    _contextLeaseAdmissionReady = false;
  }

  void _markContextLeaseAdmissionReadyIfCurrent(int admissionRevision) {
    if (_disposeRequested) return;
    if (admissionRevision != _contextLeaseRevision) return;
    if (!_hasScope || _storageKey == null) return;
    _contextLeaseAdmissionReady = true;
    if (!_contextReady.isCompleted) _contextReady.complete();
  }

  bool get _hasScope => (_scopeToken ?? '').isNotEmpty;

  String get _keyPrefix => 'm|${_scopeToken!}|';

  String _scopedKey(String storageId) => '$_keyPrefix$storageId';

  bool _isScopedKey(Object? key) =>
      key is String && _hasScope && key.startsWith(_keyPrefix);

  Future<void> _ensureLoaded() async {
    await _loadFuture;
  }

  Future<void> _reloadFromBox() async {
    final generation = ++_reloadGeneration;
    final storageKey = _storageKey;
    final visibleMessages = <MessageRecord>[];
    String? visibleRecordKey;

    if (_hasScope) {
      for (final key in _box.keys) {
        if (!_isScopedKey(key)) continue;
        final raw = _box.get(key);
        if (raw == null) continue;
        final persisted = Map<dynamic, dynamic>.from(raw);
        final scopedKey = key as String;

        if (!_isSealedPersistedRecord(persisted)) {
          continue;
        }

        final decrypted = await _decryptPersistedRecord(
          persisted,
          storageKey: storageKey,
        );
        if (decrypted == null) {
          continue;
        }

        for (final m in _messagesFromState(decrypted)) {
          visibleMessages.add(await _protectImage(m));
        }
        visibleRecordKey ??= scopedKey;
      }
    }

    if (generation != _reloadGeneration) return;

    _messages
      ..clear()
      ..addAll(visibleMessages);
    _visibleRecordKey = visibleRecordKey;
    _sortAndPrune();
  }

  bool _isSealedPersistedRecord(Map<dynamic, dynamic> persisted) {
    return persisted['encryptedRecord'] is String;
  }

  Future<Map<String, dynamic>?> _decryptPersistedRecord(
    Map<dynamic, dynamic> persisted, {
    required SecretKey? storageKey,
  }) async {
    final encryptedRecord = persisted['encryptedRecord'] as String?;
    if (encryptedRecord == null || storageKey == null) return null;
    return SealedMapCipher.decrypt(
      encryptedRecord: encryptedRecord,
      key: storageKey,
    );
  }

  List<MessageRecord> _messagesFromState(Map<String, dynamic> state) {
    final rawMessages = state['messages'];
    if (rawMessages is! List) return const [];
    final messages = <MessageRecord>[];
    for (final item in rawMessages) {
      if (item is! Map) continue;
      try {
        messages.add(MessageRecord.fromMap(item));
      } catch (_) {}
    }
    return messages;
  }

  Map<String, dynamic> _stateToPayload() {
    return {
      'messages': _messages.map((m) => m.toMap()).toList(growable: false),
    };
  }

  int get _now => DateTime.now().millisecondsSinceEpoch ~/ 1000;

  void _sortAndPrune() {
    _messages.removeWhere((m) => m.deletedAt != null);
    _messages
        .removeWhere((m) => m.expireAfter != null && m.expireAfter! < _now);
    _messages.sort(_compareNewestFirst);
  }

  int _compareNewestFirst(MessageRecord a, MessageRecord b) {
    final byTimestamp = b.timestamp.compareTo(a.timestamp);
    if (byTimestamp != 0) return byTimestamp;
    return b.id.compareTo(a.id);
  }

  bool _hasPrunableMessages() {
    return _messages.any(
      (m) =>
          m.deletedAt != null ||
          (m.expireAfter != null && m.expireAfter! < _now),
    );
  }

  bool _isDuplicateIncomingMessage(
      MessageRecord existing, MessageRecord candidate) {
    if (existing.direction != 'incoming' || candidate.direction != 'incoming') {
      return false;
    }
    if (existing.senderId != candidate.senderId ||
        existing.recipientId != candidate.recipientId ||
        existing.keyTag != candidate.keyTag) {
      return false;
    }

    final existingRaw = existing.rawSource?.trim();
    final candidateRaw = candidate.rawSource?.trim();
    if (existingRaw != null &&
        existingRaw.isNotEmpty &&
        candidateRaw != null &&
        candidateRaw.isNotEmpty) {
      return existingRaw == candidateRaw;
    }

    final existingNonce = existing.nonceBase64;
    final candidateNonce = candidate.nonceBase64;
    final existingCiphertext = existing.ciphertextBase64;
    final candidateCiphertext = candidate.ciphertextBase64;
    return existingNonce != null &&
        existingCiphertext != null &&
        existingNonce == candidateNonce &&
        existingCiphertext == candidateCiphertext;
  }

  Future<void> _persistAll() async {
    await _ensureLoaded();
    if (!_hasScope) return;

    // Rewrite only the visible message aggregate. Opaque encrypted residual
    // records in the same scope may be aux records or future archive formats;
    // normal message operations must leave them untouched. Never cache and
    // replay opaque envelopes: another repository may have deleted a custody
    // journal or imported a newer ratchet state since this view was loaded.
    // Keep the previous encrypted state until the replacement is ready.
    final storageKey = _storageKey;
    if (_messages.isEmpty || storageKey == null) {
      if (_visibleRecordKey != null) await _box.delete(_visibleRecordKey);
      _visibleRecordKey = null;
      return;
    }

    final encryptedRecord = await SealedMapCipher.encrypt(
      record: _stateToPayload(),
      key: storageKey,
    );
    final recordKey = _visibleRecordKey ?? _scopedKey(_newOpaqueStorageId());
    await _box.put(recordKey, {
      'encryptedRecord': encryptedRecord,
    });
    _visibleRecordKey = recordKey;
  }

  String _newOpaqueStorageId() {
    final bytes = List<int>.generate(16, (_) => _random.nextInt(256));
    return 'r${base64Url.encode(bytes).replaceAll('=', '')}';
  }

  Future<void> add(MessageRecord message, {SecretKey? storageKey}) =>
      _serialized(() async {
        await _ensureLoaded();
        if (storageKey != null) {
          if (!_hasScope || !await _matchesStorageKey(storageKey)) {
            throw StateError(
              'Message storage key does not match the active scope',
            );
          }
        }
        await _addMessageUnserialized(message);
      });

  /// Serialized write guarded by an ephemeral context lease.
  ///
  /// The lease is validated before any mutation. A write that already passed
  /// that check keeps running to completion in its own context because the
  /// operation queue serializes any context switch after it; it can never
  /// start once the lease revision moved on.
  Future<void> addInContext(
    MessagesRepositoryContextLease lease,
    MessageRecord message,
  ) =>
      _serialized(() async {
        _validateContextLease(lease);
        await _ensureLoaded();
        await _addMessageUnserialized(message);
      });

  Future<void> _addMessageUnserialized(MessageRecord message) async {
    if (_hasScope && _storageKey == null) {
      throw StateError('Storage context not initialized');
    }
    if (_messages.any((m) => _isDuplicateIncomingMessage(m, message))) {
      return;
    }
    final protected = await _protectImage(message);
    _messages.removeWhere((m) => m.id == message.id);
    _messages.add(protected);
    _sortAndPrune();
    await _persistAll();
    _controller.add(List.unmodifiable(_messages));
  }

  // Keep the first-message key or compact JPEG out of the long-lived
  // repository, stream snapshots and chat search results. Also wrap legacy
  // records before publishing them. The next aggregate write persists this.
  static const _sealedImage = 'LG-local-image-1:';
  static final _imageCipher = AesGcm.with256bits();
  Uint8List _imageAad(MessageRecord m) => utf8.encode(jsonEncode([
        _sealedImage,
        m.id,
        m.senderId,
        m.recipientId,
        m.direction,
        m.keyTag,
        m.imageDigest
      ]));

  Future<MessageRecord> _protectImage(MessageRecord m) async {
    if (!m.isV3Encrypted ||
        m.fsClassification != FsMessageClassification.preFs) {
      return m;
    }
    final value = m.preFsImageManifest ?? m.text;
    if (value == null || !ImageFormatV1.matches(value)) return m;
    final plain = utf8.encode(value);
    try {
      final box = await _imageCipher.encrypt(plain,
          secretKey: _storageKey!, aad: _imageAad(m));
      return m.copyWith(
          sealedImage: _sealedImage + base64Encode(box.concatenation()),
          text: m.imageDigest == null
              ? ImageFormatV1.compactLabel
              : ImageManifest.label);
    } finally {
      plain.fillRange(0, plain.length, 0);
    }
  }

  Future<String?> readProtectedImage(
          MessageRecord record, MessagesRepositoryContextLease? lease) =>
      _serialized(() async {
        if (lease != null) _validateContextLease(lease);
        final stored = record.preFsImageManifest;
        if (stored == null ||
            !stored.startsWith(_sealedImage) ||
            !_messages.contains(record) ||
            record.isDeleted ||
            (record.deleteAfterRead && record.readAt != null) ||
            (record.expireAfter != null && record.expireAfter! < _now)) {
          return null;
        }
        final box = SecretBox.fromConcatenation(
            base64Decode(stored.substring(_sealedImage.length)),
            nonceLength: 12,
            macLength: 16);
        final clear = await _imageCipher.decrypt(box,
            secretKey: _storageKey!, aad: _imageAad(record));
        try {
          if (lease != null) _validateContextLease(lease);
          return ascii.decode(clear);
        } finally {
          clear.fillRange(0, clear.length, 0);
        }
      });

  Future<bool> attachImageBody(
          {required String id,
          required String digest,
          required String encrypted,
          MessagesRepositoryContextLease? lease}) =>
      _serialized(() async {
        if (lease != null) _validateContextLease(lease);
        await _ensureLoaded();
        if (!_hasScope || _storageKey == null) return false;
        final index = _messages.indexWhere((m) =>
            m.id == id &&
            m.isV3Encrypted &&
            m.imageDigest == digest &&
            m.imageBody == null &&
            !m.isDeleted &&
            (m.expireAfter == null || m.expireAfter! >= _now) &&
            (!m.deleteAfterRead || m.readAt == null));
        if (index < 0) return false;
        final previous = _messages[index];
        _messages[index] = previous.copyWith(imageBody: encrypted);
        try {
          await _persistAll();
        } catch (_) {
          _messages[index] = previous;
          rethrow;
        }
        _controller.add(List.unmodifiable(_messages));
        return true;
      });

  Future<void> clearAll() => _serialized(() async {
        _messages.clear();
        _visibleRecordKey = null;
        if (!_hasScope) {
          _controller.add(const []);
          return;
        }

        final keysToDelete = _box.keys.where(_isScopedKey).toList();
        for (final key in keysToDelete) {
          await _box.delete(key);
        }
        _controller.add(const []);
      });

  Future<void> markRead(String id) => _serialized(() async {
        await _ensureLoaded();
        final idx = _messages.indexWhere((m) => m.id == id);
        if (idx < 0) return;

        final current = _messages[idx];
        final updated = current.copyWith(readAt: _now);
        _messages[idx] = updated;
        await _persistAll();
        _controller.add(List.unmodifiable(_messages));
      });

  Future<void> delete(String id) => _serialized(() async {
        await _ensureLoaded();
        await _deleteMessageUnserialized(id);
      });

  /// Serialized delete guarded by an ephemeral context lease.
  Future<void> deleteInContext(
    MessagesRepositoryContextLease lease,
    String id,
  ) =>
      _serialized(() async {
        _validateContextLease(lease);
        await _ensureLoaded();
        await _deleteMessageUnserialized(id);
      });

  Future<void> _deleteMessageUnserialized(String id) async {
    _messages.removeWhere((m) => m.id == id);
    _sortAndPrune();
    await _persistAll();
    _controller.add(List.unmodifiable(_messages));
  }

  Future<void> deleteAllForContact(String contactId) => _serialized(() async {
        await _ensureLoaded();
        _messages.removeWhere(
            (m) => m.senderId == contactId || m.recipientId == contactId);
        _sortAndPrune();
        await _persistAll();
        _controller.add(List.unmodifiable(_messages));
      });

  Future<void> deleteForContactByKeyFilter(
    String contactId, {
    required String? effectiveTag,
  }) =>
      _serialized(() async {
        await _ensureLoaded();
        _messages.removeWhere((m) {
          if (m.senderId != contactId && m.recipientId != contactId) {
            return false;
          }
          return _matchesKeyFilter(m, effectiveTag);
        });
        _sortAndPrune();
        await _persistAll();
        _controller.add(List.unmodifiable(_messages));
      });

  Future<void> deleteByKeyFilter({
    required String? effectiveTag,
  }) =>
      _serialized(() async {
        await _ensureLoaded();
        _messages.removeWhere(
          (m) => _matchesKeyFilter(m, effectiveTag),
        );
        _sortAndPrune();
        await _persistAll();
        _controller.add(List.unmodifiable(_messages));
      });

  static bool _matchesKeyFilter(MessageRecord m, String? effectiveTag) {
    if (effectiveTag == null) return true;
    return m.keyTag == effectiveTag;
  }

  Future<void> purgeReadDeleteAfterReadFor(String peerId) =>
      _serialized(() async {
        await _ensureLoaded();
        final hasMatches = _messages.any((m) =>
            m.deleteAfterRead &&
            m.readAt != null &&
            (m.senderId == peerId || m.recipientId == peerId));
        if (!hasMatches) return;
        _messages.removeWhere((m) =>
            m.deleteAfterRead &&
            m.readAt != null &&
            (m.senderId == peerId || m.recipientId == peerId));
        _sortAndPrune();
        await _persistAll();
        _controller.add(List.unmodifiable(_messages));
      });

  Stream<List<MessageRecord>> watchAll() async* {
    final initial = await _serialized(() async {
      await _ensureLoaded();
      final hadPrunableMessages = _hasPrunableMessages();
      _sortAndPrune();
      if (hadPrunableMessages) {
        await _persistAll();
      }
      return List<MessageRecord>.unmodifiable(_messages);
    });
    yield initial;
    yield* _controller.stream;
  }

  Future<List<MessageRecord>> getThread(String contactId) =>
      _serialized(() async {
        await _ensureLoaded();
        _sortAndPrune();
        final thread = _messages
            .where((m) => m.senderId == contactId || m.recipientId == contactId)
            .toList();
        thread.sort(_compareNewestFirst);
        return thread;
      });

  Future<List<MessageRecord>> getAllMessages() =>
      _serialized(_allMessagesUnserialized);

  Future<List<MessageRecord>> _allMessagesUnserialized() async {
    await _ensureLoaded();
    _sortAndPrune();
    return List<MessageRecord>.unmodifiable(_messages);
  }

  /// Serialized read guarded by an ephemeral context lease.
  ///
  /// The lease is validated again after every await so a read that crossed a
  /// context switch fails closed instead of returning data from the context
  /// that replaced the leased one.
  Future<List<MessageRecord>> getAllMessagesInContext(
    MessagesRepositoryContextLease lease,
  ) =>
      _serialized(() async {
        _validateContextLease(lease);
        final messages = await _allMessagesUnserialized();
        _validateContextLease(lease);
        return messages;
      });

  /// Acquires an ephemeral, repository-bound context lease.
  ///
  /// Admission is checked synchronously so an invalidation that happens before
  /// the key material finishes loading cannot be raced by a fresh acquisition.
  /// The queued acquisition re-validates the same state before minting the
  /// lease, so a lease is never handed out for an unready, uninitialized or
  /// disposed context, and there is no nullable success path.
  Future<MessagesRepositoryContextLease> acquireContextLease() {
    if (_disposeRequested || !_contextLeaseAdmissionReady) {
      return Future<MessagesRepositoryContextLease>.error(
        StateError('MessagesRepository context lease admission is not ready'),
      );
    }
    return _serialized(() async {
      _ensureContextLeaseAdmissible();
      return MessagesRepositoryContextLease._(this, _contextLeaseRevision);
    });
  }

  void _ensureContextLeaseAdmissible() {
    if (_disposeRequested) {
      throw StateError('MessagesRepository is disposed');
    }
    if (!_contextLeaseAdmissionReady) {
      throw StateError(
        'MessagesRepository context lease admission is not ready',
      );
    }
    if (!_hasScope || _storageKey == null) {
      throw StateError('Message storage context not initialized');
    }
  }

  void _validateContextLease(MessagesRepositoryContextLease lease) {
    if (_disposeRequested) {
      throw StateError('MessagesRepository is disposed');
    }
    if (!identical(lease._repository, this)) {
      throw StateError(
        'MessagesRepository context lease belongs to another repository',
      );
    }
    if (lease._revision != _contextLeaseRevision) {
      throw StateError('MessagesRepository context lease was invalidated');
    }
    _ensureContextLeaseAdmissible();
  }

  Stream<List<MessageRecord>> watchThread(String contactId,
      {int limit = 50}) async* {
    List<MessageRecord> getFiltered(List<MessageRecord> messages) {
      final thread = messages
          .where((m) => m.senderId == contactId || m.recipientId == contactId)
          .toList()
        ..sort(_compareNewestFirst);
      if (thread.length > limit) {
        return thread.sublist(0, limit);
      }
      return thread;
    }

    final initial = await _serialized(() async {
      await _ensureLoaded();
      final hadPrunableMessages = _hasPrunableMessages();
      _sortAndPrune();
      if (hadPrunableMessages) {
        await _persistAll();
      }
      return List<MessageRecord>.unmodifiable(_messages);
    });
    yield List<MessageRecord>.unmodifiable(getFiltered(initial));

    await for (final messages in _controller.stream) {
      yield List<MessageRecord>.unmodifiable(getFiltered(messages));
    }
  }

  /// Strips persisted plaintext from all encrypted messages (§12.3).
  ///
  /// Called on identity reset to ensure FS messages cannot be read after
  /// the ratchet keys have been destroyed.  We strip ALL encrypted messages
  /// (not just those flagged `isFsEncrypted`) because messages exchanged
  /// before the flag was introduced lack the marker.  After identity restore,
  /// legacy messages will be re-decrypted on demand (same keys), while FS
  /// messages will fail inner-layer decryption (ratchet gone) and show a
  /// placeholder.
  Future<void> stripEncryptedPlaintext() => _serialized(() async {
        await _ensureLoaded();
        if (!_hasScope || _storageKey == null) {
          throw StateError(
            'Cannot strip message plaintext without an active storage scope',
          );
        }
        var changed = false;
        for (var i = 0; i < _messages.length; i++) {
          final m = _messages[i];
          if (m.text != null && m.ciphertextBase64 != null) {
            _messages[i] = m.copyWith(clearText: true);
            changed = true;
          }
        }
        if (changed) {
          await _persistAll();
          _controller.add(List.unmodifiable(_messages));
        }
      });

  /// Strips plaintext from every aggregate decryptable with a known key.
  ///
  /// Opaque aggregates are preserved verbatim: deleting them would reveal
  /// which ciphertext belongs to the identity being reset and would break the
  /// plausible-deniability contract. Callers may supply the primary key while
  /// a passphrase context is active so both currently knowable contexts are
  /// sanitized before identity destruction.
  Future<void> stripEncryptedPlaintextAcrossKnownContexts({
    String? scopeToken,
    Iterable<SecretKey> additionalStorageKeys = const <SecretKey>[],
  }) =>
      _serialized(() async {
        await _ensureLoaded();
        final effectiveScopeToken = scopeToken ?? _scopeToken;
        final activeKey = _storageKey;
        final candidateKeys = <SecretKey>[
          if (activeKey != null && _scopeToken == effectiveScopeToken)
            activeKey,
          ...additionalStorageKeys,
        ];
        if ((effectiveScopeToken ?? '').isEmpty || candidateKeys.isEmpty) {
          throw StateError(
            'Cannot strip message plaintext without a known scope and key',
          );
        }

        final keyPrefix = 'm|$effectiveScopeToken|';
        final scopedKeys = _box.keys
            .where((key) => key is String && key.startsWith(keyPrefix))
            .toList(growable: false);
        for (final boxKey in scopedKeys) {
          final raw = _box.get(boxKey);
          if (raw == null) continue;
          final persisted = Map<dynamic, dynamic>.from(raw);
          if (!_isSealedPersistedRecord(persisted)) continue;

          Map<String, dynamic>? decrypted;
          SecretKey? matchingKey;
          for (final candidateKey in candidateKeys) {
            try {
              decrypted = await _decryptPersistedRecord(
                persisted,
                storageKey: candidateKey,
              );
            } catch (_) {
              decrypted = null;
            }
            if (decrypted != null) {
              matchingKey = candidateKey;
              break;
            }
          }
          final rawMessages = decrypted?['messages'];
          if (decrypted == null ||
              matchingKey == null ||
              rawMessages is! List) {
            continue;
          }

          final sanitizedMessages = <Map<String, dynamic>>[];
          var valid = true;
          var changed = false;
          for (final rawMessage in rawMessages) {
            if (rawMessage is! Map) {
              valid = false;
              break;
            }
            try {
              final message = MessageRecord.fromMap(rawMessage);
              final sanitized =
                  message.text != null && message.ciphertextBase64 != null
                      ? message.copyWith(clearText: true)
                      : message;
              changed = changed || sanitized.text != message.text;
              sanitizedMessages.add(sanitized.toMap());
            } catch (_) {
              valid = false;
              break;
            }
          }
          if (!valid || !changed) continue;

          final sanitizedState = Map<String, dynamic>.from(decrypted)
            ..['messages'] = sanitizedMessages;
          final encryptedRecord = await SealedMapCipher.encrypt(
            record: sanitizedState,
            key: matchingKey,
          );
          await _box.put(boxKey, {'encryptedRecord': encryptedRecord});
        }

        if (_scopeToken == effectiveScopeToken) {
          _loadFuture = _reloadFromBox();
          await _loadFuture;
          _controller.add(List.unmodifiable(_messages));
        }
      });

  void dispose() {
    if (_disposeRequested) return;
    _disposeRequested = true;
    invalidateContextLeases();
    final pending = _operationTail;
    unawaited(
      pending.catchError((_) {}).whenComplete(() async {
        final storageKey = _storageKey;
        _storageKey = null;
        _destroyStorageKey(storageKey);
        if (!_controller.isClosed) await _controller.close();
      }),
    );
  }

  Future<SecretKeyData?> _detachStorageKey(SecretKey? storageKey) async {
    if (storageKey == null) return null;
    final extracted = Uint8List.fromList(await storageKey.extractBytes());
    final owned = Uint8List.fromList(extracted);
    extracted.fillRange(0, extracted.length, 0);
    return SecretKeyData(owned, overwriteWhenDestroyed: true);
  }

  Future<bool> _matchesStorageKey(SecretKey candidate) async {
    final current = _storageKey;
    if (current == null) return false;
    final currentBytes = Uint8List.fromList(await current.extractBytes());
    final candidateBytes = Uint8List.fromList(await candidate.extractBytes());
    try {
      if (currentBytes.length != candidateBytes.length) return false;
      var difference = 0;
      for (var index = 0; index < currentBytes.length; index++) {
        difference |= currentBytes[index] ^ candidateBytes[index];
      }
      return difference == 0;
    } finally {
      currentBytes.fillRange(0, currentBytes.length, 0);
      candidateBytes.fillRange(0, candidateBytes.length, 0);
    }
  }

  void _destroyStorageKey(SecretKey? storageKey) {
    storageKey?.destroy();
  }

  Future<T> _serialized<T>(Future<T> Function() operation) {
    if (_disposeRequested) {
      return Future<T>.error(
        StateError('MessagesRepository is disposed'),
      );
    }
    final completer = Completer<T>();
    final previous = _operationTail;
    final next = previous.catchError((_) {}).then((_) async {
      try {
        completer.complete(await operation());
      } catch (error, stackTrace) {
        completer.completeError(error, stackTrace);
      }
    });
    _operationTail = next;
    return completer.future;
  }
}

/// Opaque proof that one caller observed a ready storage context of one
/// [MessagesRepositoryCore] instance.
///
/// Instances are minted only by [MessagesRepositoryCore.acquireContextLease]
/// and are bound by object identity to that repository plus the monotonic
/// context revision current at acquisition. Any later
/// [MessagesRepositoryCore.invalidateContextLeases], context switch or
/// [MessagesRepositoryCore.dispose] revokes every lease minted for an earlier
/// revision; no lease can be renewed, transferred or serialized.
final class MessagesRepositoryContextLease {
  MessagesRepositoryContextLease._(this._repository, this._revision);

  final MessagesRepositoryCore _repository;
  final int _revision;
}
