import 'dart:ui' as ui;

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
import 'private_photo.dart';

class ImageTransfer {
  static const channel = MethodChannel('layergram/images');
  static bool get supported => !AppPlatform.isWeb;

  // Some progressive JPEGs exported by WhatsApp produce different luma
  // coefficients in the Dart decoder. Retry just LGI2-J with Flutter's codec.
  static Future<ImagePacket> readCarrier(Uint8List bytes) async {
    try {
      return await compute(FullImage.read, bytes);
    } on FormatException {
      if (bytes.length < 8 ||
          bytes.length > ImageCarrier.maxFile ||
          bytes[0] != 0xff ||
          bytes[1] != 0xd8) {
        rethrow;
      }
    }
    final buffer = await ui.ImmutableBuffer.fromUint8List(bytes);
    ui.ImageDescriptor? descriptor;
    ui.Codec? codec;
    ui.Image? image;
    Uint8List? pixels;
    try {
      descriptor = await ui.ImageDescriptor.encoded(buffer);
      if (descriptor.width != PhotoCover.side ||
          descriptor.height != PhotoCover.side) {
        throw const FormatException();
      }
      codec = await descriptor.instantiateCodec();
      if (codec.frameCount != 1) throw const FormatException();
      image = (await codec.getNextFrame()).image;
      final data = await image.toByteData(format: ui.ImageByteFormat.rawRgba);
      if (data == null) throw const FormatException();
      pixels = Uint8List.sublistView(data);
      return (
        sealed: await compute(ImageCarrier.readCoverRgba, pixels),
        body: null
      );
    } finally {
      pixels?.fillRange(0, pixels.length, 0);
      image?.dispose();
      codec?.dispose();
      descriptor?.dispose();
      buffer.dispose();
    }
  }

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
    var invalidated = false;
    bool current() =>
        !invalidated &&
        context.mounted &&
        !ref.read(appNeedsUnlockProvider) &&
        ref.read(activeIdentityIdProvider) == owner &&
        ref.read(identityReloadTokenProvider) == token &&
        ref.read(appLockRequestTokenProvider) == lock &&
        ref.read(selectedChatFolderIdProvider) == folder &&
        ref.read(passphraseProvider).keyTag == key.keyTag &&
        ref.read(passphraseProvider).isActive == key.isActive &&
        ref.read(passphraseProvider).v3IdentityId == key.v3IdentityId;
    void notice(PhotoLabel label) {
      if (!context.mounted || !current()) return;
      ScaffoldMessenger.maybeOf(context)
          ?.showSnackBar(SnackBar(content: Text(label.of(context))));
    }

    Uint8List? bytes;
    OverlayEntry? progress;
    void clearProgress() {
      final entry = progress;
      progress = null;
      // An inserted entry can still be waiting for its first frame.
      entry?.remove();
      entry?.dispose();
    }

    // Revocation is permanent, even if the user unlocks or switches back
    // before native I/O or message persistence finishes.
    final subscriptions = <ProviderSubscription<dynamic>>[];
    void guard<T>(ProviderListenable<T> provider) {
      subscriptions.add(ref.listenManual<T>(provider, (previous, next) {
        if (previous != next) {
          invalidated = true;
          clearProgress();
        }
      }));
    }

    late final RemoteIdentity sender;
    late final bool duplicate;
    try {
      guard(appNeedsUnlockProvider);
      guard(activeIdentityIdProvider);
      guard(identityReloadTokenProvider);
      guard(appLockRequestTokenProvider);
      guard(selectedChatFolderIdProvider);
      guard(passphraseProvider
          .select((p) => (p.keyTag, p.isActive, p.v3IdentityId)));
      try {
        final result = await channel
            .invokeMethod<Uint8List>(shared ? 'take' : 'paste')
            .timeout(const Duration(seconds: 15));
        if (result != null) bytes = PrivatePhoto.writableFrame(result);
      } on MissingPluginException {
        return !current();
      }
      if (!context.mounted || !current()) return true;
      if (bytes == null) return false;
      if (bytes.isEmpty || bytes.length > ImageCarrier.maxFile) {
        notice(PhotoLabel.unreadable);
        return true;
      }
      final overlay = Navigator.of(context).overlay;
      if (overlay != null) {
        final entry = OverlayEntry(builder: (ctx) => const _ReceivingImage());
        overlay.insert(entry);
        progress = entry;
      }
      late final ImagePacket carrier;
      try {
        carrier = await readCarrier(bytes);
      } on FormatException {
        // Only a failed carrier read indicates a potentially damaged PNG.
        notice(PhotoLabel.unreadable);
        return true;
      }
      if (!current()) return true;
      final outcome = await ref
          .read(homeControllerProvider)
          .receiveImage(carrier.sealed, contact, body: carrier.body);
      if (!current()) return true;
      final authenticated = outcome?.v3Inbound?.contact;
      duplicate =
          outcome?.v3Inbound?.status == V3ChatInboundStatus.committedReplay;
      if (authenticated == null ||
          (contact != null && authenticated.identityId != contact.identityId) ||
          (!duplicate && outcome?.kind != DecodeKind.success)) {
        notice(PhotoLabel.receiveFailed);
        return true;
      }
      sender = authenticated;
    } on Object {
      notice(PhotoLabel.receiveFailed);
      return true;
    } finally {
      clearProgress();
      for (final subscription in subscriptions) {
        subscription.close();
      }
      bytes?.fillRange(0, bytes.length, 0);
    }
    if (!current()) return true;
    // A navigation failure must not invalidate an authenticated delivery.
    try {
      open(sender);
    } on Object {
      notice(PhotoLabel.received);
      return true;
    }
    if (duplicate) notice(PhotoLabel.duplicate);
    return true;
  }
}

class _ReceivingImage extends StatelessWidget {
  const _ReceivingImage();

  @override
  Widget build(BuildContext context) => Stack(children: [
        const ModalBarrier(dismissible: false, color: Colors.black38),
        Center(
          child: Card(
            margin: const EdgeInsets.all(24),
            child: Padding(
              padding: const EdgeInsets.all(20),
              child: Row(mainAxisSize: MainAxisSize.min, children: [
                const SizedBox.square(
                  dimension: 22,
                  child: CircularProgressIndicator(strokeWidth: 2.5),
                ),
                const SizedBox(width: 16),
                Flexible(
                    child: Semantics(
                        liveRegion: true,
                        child: Text(PhotoLabel.processing.of(context)))),
              ]),
            ),
          ),
        ),
      ]);
}
