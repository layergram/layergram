import 'dart:typed_data';

import 'package:flutter/foundation.dart' show compute;
import 'package:flutter/material.dart';
import 'photo_label.dart';
import 'private_image_scope.dart';

import '../../ui/adaptive_dialog.dart';
import '../../core/images/image_carrier.dart';
import '../../core/images/full_image.dart';
import '../../utils/app_platform.dart';

enum CoverSource { file, camera, lake, waves }

Future<({CoverSource source, CoverMode mode})?> showCoverPicker(
  BuildContext context, {
  PrivateImageScope? scope,
  CoverMode? replacing,
  bool original = false,
  bool automatic = false,
}) async {
  var mode = original
      ? CoverMode.exact
      : automatic
          ? CoverMode.jpeg
          : replacing ?? CoverMode.jpeg;
  final source = await (scope ?? PrivateImageScope()).show<CoverSource>(
    context: context,
    builder: (ctx) => StatefulBuilder(
      builder: (ctx, update) {
        Widget sample(CoverSource value, String name, String label) => Expanded(
              child: InkWell(
                onTap: () => Navigator.pop(ctx, value),
                child: Column(
                  children: [
                    ClipRRect(
                      borderRadius: BorderRadius.circular(10),
                      child: Image.asset(
                        'assets/covers/$name.jpg',
                        height: 92,
                        width: 150,
                        fit: BoxFit.cover,
                        cacheWidth: 320,
                      ),
                    ),
                    Text(label),
                  ],
                ),
              ),
            );
        return AdaptiveDialog(
          title: Text(PhotoLabel.cover.of(context)),
          content: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(PhotoLabel.publicCover.of(context)),
              const SizedBox(height: 8),
              if (original)
                Text(PhotoLabel.preserveCover.of(context))
              else if (automatic)
                Text(PhotoLabel.compression.of(context))
              else ...[
                if (replacing == null)
                  Text(
                    PhotoLabel.cropPreview.of(context),
                    style: Theme.of(ctx).textTheme.bodySmall,
                  ),
                const SizedBox(height: 16),
                SegmentedButton<CoverMode>(
                  showSelectedIcon: false,
                  segments: [
                    ButtonSegment(
                      value: CoverMode.jpeg,
                      label: Text(PhotoLabel.jpegTest.of(context)),
                    ),
                    ButtonSegment(
                      value: CoverMode.exact,
                      label: Text(PhotoLabel.pngOnly.of(context)),
                    ),
                  ],
                  selected: {mode},
                  onSelectionChanged: (v) => update(() => mode = v.single),
                ),
                const SizedBox(height: 8),
                Text(
                  mode == CoverMode.jpeg
                      ? PhotoLabel.jpegWarning.of(context)
                      : PhotoLabel.exactWarning.of(context),
                ),
              ],
            ],
          ),
          trailing: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              FilledButton.tonalIcon(
                onPressed: () => Navigator.pop(ctx, CoverSource.file),
                icon: const Icon(Icons.photo_library_outlined),
                label: Text(PhotoLabel.choose.of(context)),
              ),
              if (!AppPlatform.isWeb) ...[
                const SizedBox(height: 4),
                OutlinedButton.icon(
                  onPressed: () => Navigator.pop(ctx, CoverSource.camera),
                  icon: const Icon(Icons.camera_alt_outlined),
                  label: Text(PhotoLabel.takeCover.of(context)),
                ),
              ],
              const SizedBox(height: 16),
              Row(
                children: [
                  sample(
                    CoverSource.lake,
                    'Mountain_Lake_Sunset',
                    PhotoLabel.lake.of(context),
                  ),
                  const SizedBox(width: 12),
                  sample(
                    CoverSource.waves,
                    'Waves_at_beach',
                    PhotoLabel.waves.of(context),
                  ),
                ],
              ),
              const SizedBox(height: 8),
              Text(
                PhotoLabel.publicSamples.of(context),
                style: Theme.of(ctx).textTheme.bodySmall,
              ),
            ],
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.pop(ctx),
              child: Text(MaterialLocalizations.of(ctx).cancelButtonLabel),
            ),
          ],
        );
      },
    ),
  );

  return source == null ? null : (source: source, mode: mode);
}

typedef CoverPixels = ({CoverMode mode, Uint8List rgb});

enum _ReviewAction { change, share, copy, grid }

/// Only the verified PNG is retained while a replacement is being chosen.
/// A cancelled picker returns to that preview without rendering it again.
Future<Uint8List?> reviewCover(
  BuildContext context, {
  PrivateImageScope? scope,
  required String sealed,
  Uint8List? body,
  VoidCallback? inspectSecret,
  required CoverPixels initial,
  required String recipient,
  required String shareLabel,
  VoidCallback? onCopy,
  required bool Function() current,
  required Future<CoverPixels?> Function(CoverMode) choose,
  required Widget Function(Uint8List) preview,
}) async {
  var mode = initial.mode;
  CoverPixels? candidate = initial;
  Uint8List? verified;
  var failed = false;
  while (true) {
    final next = candidate;
    if (next != null) {
      try {
        if (!current()) return null;
        verified = body == null
            ? await compute(PhotoCover.render, (
                sealed: sealed,
                rgb: next.rgb,
                mode: next.mode,
              ))
            : await compute(FullImage.render, (
                sealed: sealed,
                body: body,
                source: next.rgb,
              ));
        mode = next.mode;
        failed = false;
      } on FormatException {
        failed = true;
      } finally {
        next.rgb.fillRange(0, next.rgb.length, 0);
      }
    }
    if (!context.mounted || !current()) return null;
    final png = verified;
    final action = await (scope ?? PrivateImageScope()).show<_ReviewAction>(
      context: context,
      builder: (ctx) => AdaptiveDialog(
        title: Text(PhotoLabel.visible.of(context)),
        leading: png == null ? null : preview(png),
        content: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            if (failed)
              Text(
                png == null
                    ? PhotoLabel.invalidCover.of(context)
                    : PhotoLabel.keepCover.of(context),
              ),
            if (png != null) ...[
              const SizedBox(height: 12),
              Text(recipient),
              if (inspectSecret != null)
                TextButton.icon(
                  onPressed: inspectSecret,
                  icon: const Icon(Icons.zoom_in),
                  label: Text(PhotoLabel.inspectSecret.of(context)),
                ),
              Text(
                mode == CoverMode.exact
                    ? PhotoLabel.verified.of(context)
                    : PhotoLabel.verifiedJpeg.of(context),
              ),
            ],
            Text(
              PhotoLabel.alreadyInChat.of(context),
              style: Theme.of(ctx).textTheme.bodySmall,
            ),
          ],
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(ctx),
            child: Text(MaterialLocalizations.of(ctx).cancelButtonLabel),
          ),
          OutlinedButton(
            onPressed: () => Navigator.pop(ctx, _ReviewAction.change),
            child: Text(PhotoLabel.changeCover.of(context)),
          ),
          if (body == null && png != null)
            OutlinedButton.icon(
              onPressed: () => Navigator.pop(ctx, _ReviewAction.grid),
              icon: const Icon(Icons.grid_on),
              label: Text(PhotoLabel.shareGrid.of(ctx)),
            ),
          if (png != null && onCopy != null)
            OutlinedButton.icon(
              onPressed: () => Navigator.pop(ctx, _ReviewAction.copy),
              icon: const Icon(Icons.copy_outlined, size: 20),
              label: Text(MaterialLocalizations.of(ctx).copyButtonLabel),
            ),
          if (png != null)
            FilledButton.icon(
              onPressed: () => Navigator.pop(ctx, _ReviewAction.share),
              icon: Icon(AppPlatform.isLinux ? Icons.save : Icons.ios_share_outlined, size: 20),
              label: Text(shareLabel),
            ),
        ],
      ),
    );
    if (action == null || !context.mounted || !current()) return null;
    if (action == _ReviewAction.grid && body == null) {
      // Reuse the sealed message. Never advance the ratchet twice.
      return compute(ImageCarrier.render, sealed);
    }
    if (action == _ReviewAction.copy) {
      onCopy?.call();
      return png;
    }
    if (action == _ReviewAction.share) return png;
    try {
      candidate = await choose(mode);
    } on Exception {
      candidate = null;
      failed = true;
    }
  }
}
