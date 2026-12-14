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
import 'package:cryptography/cryptography.dart';

import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../providers.dart';
import 'aux_record_cipher.dart';
import 'fs_double_ratchet.dart';

typedef ProviderReader = T Function<T>(ProviderListenable<T> provider);

/// Restores persisted Forward Secrecy runtime state after the local identity
/// has been loaded and the auxiliary storage key can be derived.
Future<void> restorePersistedFsRuntimeState(ProviderReader read) async {
  try {
    if (read(appNeedsUnlockProvider)) return;
    final session = read(fsRatchetStateCacheProvider.notifier);
    bool current() =>
        !read(appNeedsUnlockProvider) &&
        identical(session, read(fsRatchetStateCacheProvider.notifier));
    final privateKeyB64 =
        await read(identityManagerProvider).getLocalPrivateKeyBase64();
    if (privateKeyB64 == null) {
      return;
    }

    final keyBytes = base64Decode(privateKeyB64);
    late final SecretKey auxKey;
    try {
      auxKey = await AuxRecordCipher.deriveAuxStorageKey(keyBytes);
    } finally {
      keyBytes.fillRange(0, keyBytes.length, 0);
    }
    if (!current()) {
      auxKey.destroy();
      return;
    }

    final auxRepo = read(auxRecordRepositoryProvider);
    auxRepo.releaseOwnedContext();
    auxRepo.setActiveContext(
      scopeToken: 'primary',
      auxStorageKey: auxKey,
    );

    await read(fsStatePersistenceServiceProvider).loadPersistedState();
    if (!current()) return;
    await read(fsSecurityModeServiceProvider).rebuildIndex();

    if (!current()) return;
    final ratchetStates =
        await read(fsRatchetPersistenceServiceProvider).loadAllRatchetStates();
    final cache = <String, RatchetState>{};
    for (final state in ratchetStates) {
      cache[state.sessionId] = state;
    }
    if (current()) {
      session.state = cache;
    }
  } catch (_) {
    // Best-effort restore. If auxiliary records cannot be read with the current
    // identity key, FS will start from the normal non-restored state.
  }
}
