import 'dart:async';
import 'dart:typed_data';
import 'dart:ui' as ui;

import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../core/providers.dart';

/// Bind once during initState. Each transition revokes the preceding scope.
void bindPrivateImageContext(WidgetRef ref, VoidCallback invalidate) {
  void bind<T>(ProviderListenable<T> provider) {
    ref.listenManual<T>(provider, (previous, next) {
      if (previous != next) invalidate();
    });
  }

  bind(activeIdentityIdProvider);
  bind(effectiveKeyTagProvider);
  bind(identityReloadTokenProvider);
  bind(appNeedsUnlockProvider);
  bind(appLockRequestTokenProvider);
  bind(selectedChatFolderIdProvider);
  bind(
      passphraseProvider.select((s) => (s.isActive, s.keyTag, s.v3IdentityId)));
}

/// One chat context. Revocation is permanent, even after switching back.
final class PrivateImageScope {
  final _buffers = <Uint8List>{};
  final _dialogs = <Route<dynamic>>{};
  VoidCallback? cancelCapture;
  bool _revoked = false;
  bool get active => !_revoked;

  void hold(Uint8List? bytes) {
    if (bytes == null) return;
    if (_revoked) {
      release(bytes);
      return;
    }
    _buffers.add(bytes);
  }

  void release(Uint8List? bytes) {
    if (bytes == null) return;
    _buffers.remove(bytes);
    bytes.fillRange(0, bytes.length, 0);
  }

  void revoke() {
    if (_revoked) return;
    _revoked = true;
    cancelCapture?.call();
    cancelCapture = null;
    for (final bytes in _buffers) {
      bytes.fillRange(0, bytes.length, 0);
    }
    _buffers.clear();
    // Never pop the lock screen or an unrelated route above the preview.
    scheduleMicrotask(() {
      for (final route in _dialogs.toList().reversed) {
        if (route.isActive) route.navigator?.removeRoute(route);
      }
    });
  }

  Future<T?> show<T>(
      {required BuildContext context, required WidgetBuilder builder}) async {
    if (_revoked) return null;
    final route = DialogRoute<T>(
        context: context,
        builder: (ctx) => _revoked ? const SizedBox.shrink() : builder(ctx));
    _dialogs.add(route);
    try {
      final result =
          await Navigator.of(context, rootNavigator: true).push(route);
      if (_revoked) {
        if (result is Uint8List) release(result);
        return null;
      }
      return result;
    } finally {
      _dialogs.remove(route);
    }
  }
}

/// Private pixels never enter Flutter's shared ImageCache.
class PrivateImage extends StatefulWidget {
  const PrivateImage(this.bytes, {super.key});
  final Uint8List bytes;
  @override
  State<PrivateImage> createState() => _PrivateImageState();
}

class _PrivateImageState extends State<PrivateImage> {
  ui.Image? _image;
  int _revision = 0;
  bool _failed = false;
  @override
  void initState() {
    super.initState();
    unawaited(_decode());
  }

  @override
  void didUpdateWidget(PrivateImage oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (!identical(oldWidget.bytes, widget.bytes)) {
      _image?.dispose();
      _image = null;
      _failed = false;
      unawaited(_decode());
    }
  }

  Future<void> _decode() async {
    final revision = ++_revision;
    ui.Codec? codec;
    try {
      codec = await ui.instantiateImageCodec(widget.bytes);
      if (!mounted || revision != _revision) return;
      final frame = await codec.getNextFrame();
      if (!mounted || revision != _revision) {
        frame.image.dispose();
        return;
      }
      setState(() => _image = frame.image);
    } on Object {
      if (mounted && revision == _revision) setState(() => _failed = true);
    } finally {
      codec?.dispose();
    }
  }

  @override
  void dispose() {
    _revision++;
    _image?.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) => _failed
      ? const Icon(Icons.broken_image_outlined)
      : RawImage(image: _image, fit: BoxFit.contain);
}
