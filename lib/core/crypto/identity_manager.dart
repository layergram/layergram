// Copyright 2026 Layergram
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

import 'dart:convert';
import 'dart:typed_data';

import 'package:base32/base32.dart';
import 'package:crypto/crypto.dart';
import 'package:cryptography/cryptography.dart';

import '../storage/local_identity_vault.dart';
import 'models.dart';
import 'seed_service.dart';

class InvalidRecoveryPhrase extends ArgumentError {
  InvalidRecoveryPhrase(this.wordCount) : super('Invalid mnemonic');

  final int wordCount;
}

class IdentityChangeBlocked implements Exception {
  const IdentityChangeBlocked();
}

class IdentityManager {
  IdentityManager({
    required SeedService seedService,
    required LocalIdentityVault localIdentityVault,
    Future<void> Function()? beforeIdentityMutation,
  })  : _seedService = seedService,
        _localIdentityVault = localIdentityVault,
        _beforeIdentityMutation = beforeIdentityMutation;

  final SeedService _seedService;
  final LocalIdentityVault _localIdentityVault;
  final Future<void> Function()? _beforeIdentityMutation;
  final _x25519 = X25519();

  Future<LocalIdentity> createNewIdentity({
    String? displayName,
    IdentityDerivationVersion derivationVersion =
        SeedService.preferredIdentityDerivationVersion,
  }) async {
    final mnemonic = _seedService.generateMnemonic();
    return _persistFromMnemonic(
      mnemonic,
      displayName: displayName,
      derivationVersion: derivationVersion,
    );
  }

  Future<LocalIdentity> restoreIdentityFromMnemonic(
    String mnemonic, {
    String? displayName,
    IdentityDerivationVersion derivationVersion =
        SeedService.preferredIdentityDerivationVersion,
  }) async {
    // Canonicalize at the input boundary only. Validation, key derivation
    // and storage must all use exactly the same sequence of words.
    final normalized =
        mnemonic.toLowerCase().replaceAll(RegExp(r'[\s\u200B]+'), ' ').trim();
    if (!_seedService.validateMnemonic(normalized)) {
      throw InvalidRecoveryPhrase(
          normalized.isEmpty ? 0 : normalized.split(' ').length);
    }
    return _persistFromMnemonic(
      normalized,
      displayName: displayName,
      derivationVersion: derivationVersion,
    );
  }

  Future<LocalIdentity?> getLocalIdentity() {
    return _localIdentityVault.read();
  }

  Future<void> updateDisplayName(String displayName) async {
    await _beforeIdentityMutation?.call();
    final current = await _localIdentityVault.read();
    if (current == null) return;
    final updated = LocalIdentity(
      identityId: current.identityId,
      publicKeyBase64: current.publicKeyBase64,
      fingerprint: current.fingerprint,
      displayName: displayName,
      mnemonic: current.mnemonic,
      derivationVersion: current.derivationVersion,
      derivationAlgorithm: current.derivationAlgorithm,
      protocolVersion: current.protocolVersion,
      publicIdentityBase64: current.publicIdentityBase64,
    );
    await _localIdentityVault.save(updated);
  }

  Future<String?> getRecoveryPhrase() async {
    final current = await _localIdentityVault.read();
    return current?.mnemonic;
  }

  Future<String?> getLocalPrivateKeyBase64() {
    return _deriveLocalPrivateKeyBase64();
  }

  Future<void> clearLocalIdentity() async {
    await _beforeIdentityMutation?.call();
    await _localIdentityVault.clear();
  }

  Future<String?> _deriveLocalPrivateKeyBase64() async {
    final local = await _localIdentityVault.read();
    if (local == null) return null;
    return _withIdentityKey(local.mnemonic, local.derivationVersion,
        (key) async => base64Encode(key));
  }

  Future<T> _withIdentityKey<T>(
      String mnemonic,
      IdentityDerivationVersion version,
      Future<T> Function(Uint8List) use) async {
    final seed = _seedService.mnemonicToSeed(mnemonic);
    Uint8List? privateKey;
    try {
      privateKey =
          await _seedService.deriveIdentityPrivateKey(seed, version: version);
      return await use(privateKey);
    } finally {
      seed.fillRange(0, seed.length, 0);
      privateKey?.fillRange(0, privateKey.length, 0);
    }
  }

  Future<LocalIdentity> _persistFromMnemonic(
    String mnemonic, {
    String? displayName,
    required IdentityDerivationVersion derivationVersion,
  }) async {
    try {
      await _beforeIdentityMutation?.call();
    } catch (_) {
      throw const IdentityChangeBlocked();
    }
    final publicKey =
        await _withIdentityKey(mnemonic, derivationVersion, _publicFromPrivate);
    final hash = sha256.convert(publicKey).bytes;
    final identityId =
        base32.encode(Uint8List.fromList(hash)).replaceAll('=', '');
    final fingerprint = hash
        .take(8)
        .map((e) => e.toRadixString(16).padLeft(2, '0'))
        .join('-')
        .toUpperCase();

    final identity = LocalIdentity(
      identityId: identityId,
      publicKeyBase64: base64Encode(publicKey),
      fingerprint: fingerprint,
      displayName: displayName ?? 'Me',
      mnemonic: mnemonic,
      derivationVersion: derivationVersion,
      derivationAlgorithm: derivationVersion.algorithm,
    );

    await _localIdentityVault.save(identity);
    return identity;
  }

  Future<List<int>> _publicFromPrivate(List<int> privateKey) async {
    final pair = await _x25519.newKeyPairFromSeed(privateKey);
    final public = await pair.extractPublicKey();
    return public.bytes;
  }
}
