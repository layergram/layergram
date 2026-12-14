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
import 'package:crypto/crypto.dart';
import 'package:flutter/services.dart';

import '../../core/crypto/models.dart';
import 'system_keyboard_app_service.dart';

enum KeyboardPhotoSource { camera, file }

/// Treat the native request only as a navigation hint. Resolve it against
/// this unlocked identity's own contacts and ask again before accessing media.
class KeyboardPhotoRequest {
  const KeyboardPhotoRequest._(this.source, this._binding);
  final KeyboardPhotoSource source;
  final String _binding;

  static Future<KeyboardPhotoRequest?> take() async {
    final raw = await const MethodChannel(systemKeyboardChannelName)
        .invokeMethod<Object?>('takePhotoRequest');
    if (raw is! Map || raw.length != 2) return null;
    final binding = raw['contact'];
    if (binding is! String || binding.length != 44) return null;
    for (final source in KeyboardPhotoSource.values) {
      if (raw['source'] == source.name) {
        return KeyboardPhotoRequest._(source, binding);
      }
    }
    return null;
  }

  RemoteIdentity? resolve(Iterable<RemoteIdentity> contacts) {
    for (final contact in contacts) {
      if (contact.protocolVersion != 3 ||
          (contact.publicIdentityBase64 ?? '').isEmpty) {
        continue;
      }
      final digest = sha256.convert(
          utf8.encode('${contact.identityId}\n${contact.fingerprint}'));
      if (base64Encode(digest.bytes) == _binding) return contact;
    }
    return null;
  }
}
