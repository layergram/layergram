import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../core/crypto/models.dart';
import '../../core/crypto/v3/application_chat_bridge_v3.dart';
import '../../core/images/full_image.dart';
import '../../core/images/image_carrier.dart';
import '../../core/providers.dart';
import '../../utils/app_platform.dart';
import 'home_controller.dart';
import 'photo_label.dart';

class ImageTransfer {
  static const channel = MethodChannel('layergram/images');
  static bool get supported => !AppPlatform.isWeb;

  static Future<void> copy(Uint8List png) async {
    if (png.isEmpty ||
        png.length > ImageCarrier.maxFile ||
        await channel.invokeMethod<bool>('copy', png) != true) {
      throw const FormatException();
    }
  }

  /// False means there was no image and the existing text path should run.
  static Future<bool> receive(
      BuildContext context, WidgetRef ref, void Function(RemoteIdentity) open,
      {bool shared = false, RemoteIdentity? contact}) async {
    if (ref.read(appNeedsUnlockProvider)) return true;
    final owner = ref.read(activeIdentityIdProvider);
    final token = ref.read(identityReloadTokenProvider);
    final lock = ref.read(appLockRequestTokenProvider);
    final key = ref.read(passphraseProvider);
    final folder = ref.read(selectedChatFolderIdProvider);
    bool current() =>
        context.mounted &&
        !ref.read(appNeedsUnlockProvider) &&
        ref.read(activeIdentityIdProvider) == owner &&
        ref.read(identityReloadTokenProvider) == token &&
        ref.read(appLockRequestTokenProvider) == lock &&
        ref.read(selectedChatFolderIdProvider) == folder &&
        ref.read(passphraseProvider).keyTag == key.keyTag &&
        ref.read(passphraseProvider).isActive == key.isActive &&
        ref.read(passphraseProvider).v3IdentityId == key.v3IdentityId;
    Uint8List? bytes;
    try {
      try {
        bytes = await channel
            .invokeMethod<Uint8List>(shared ? 'take' : 'paste')
            .timeout(const Duration(seconds: 15));
      } on MissingPluginException {
        return false;
      }
      if (!current()) return true;
      if (bytes == null) return false;
      if (bytes.isEmpty || bytes.length > ImageCarrier.maxFile) {
        throw const FormatException();
      }
      final carrier = await compute(FullImage.read, bytes);
      if (!current()) return true;
      final outcome = await ref
          .read(homeControllerProvider)
          .receiveImage(carrier.sealed, contact, body: carrier.body);
      if (!context.mounted || !current()) return true;
      final sender = outcome?.v3Inbound?.contact;
      final duplicate =
          outcome?.v3Inbound?.status == V3ChatInboundStatus.committedReplay;
      if (sender == null ||
          (!duplicate && outcome?.kind != DecodeKind.success)) {
        throw const FormatException();
      }
      if (duplicate) {
        ScaffoldMessenger.of(context).showSnackBar(
            SnackBar(content: Text(PhotoLabel.duplicate.of(context))));
      }
      open(sender);
    } on Object {
      if (context.mounted && current()) {
        ScaffoldMessenger.of(context).showSnackBar(
            SnackBar(content: Text(PhotoLabel.unreadable.of(context))));
      }
    } finally {
      bytes?.fillRange(0, bytes.length, 0);
    }
    return true;
  }
}
