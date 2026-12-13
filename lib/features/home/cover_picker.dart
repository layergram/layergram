import 'dart:typed_data';

import 'package:flutter/foundation.dart' show compute;
import 'package:flutter/material.dart';
import 'private_image_scope.dart';

import '../../core/images/image_carrier.dart';
import '../../core/images/full_image.dart';
import '../../utils/app_platform.dart';

enum CoverSource { file, camera, lake, waves }

Future<({CoverSource source, CoverMode mode})?> showCoverPicker(
    BuildContext context,
    {PrivateImageScope? scope,
    CoverMode? replacing,
    bool original = false,
    bool automatic = false}) async {
  final italian = Localizations.localeOf(context).languageCode == 'it';
  String labelFor(String it, String en) => italian ? it : en;
  var mode = original ? CoverMode.exact : replacing ?? CoverMode.jpeg;
  final source = await (scope ?? PrivateImageScope()).show<CoverSource>(
    context: context,
    builder: (ctx) => StatefulBuilder(builder: (ctx, update) {
      Widget sample(CoverSource value, String name, String label) => Expanded(
            child: InkWell(
              onTap: () => Navigator.pop(ctx, value),
              child: Column(children: [
                ClipRRect(
                    borderRadius: BorderRadius.circular(10),
                    child: Image.asset('assets/covers/$name.jpg',
                        height: 92,
                        width: 150,
                        fit: BoxFit.cover,
                        cacheWidth: 320)),
                Text(label),
              ]),
            ),
          );
      return AlertDialog(
        title: Text(labelFor('Foto di copertura', 'Cover photo')),
        content: SizedBox(
            width: 360,
            child: SingleChildScrollView(
                child: Column(
                    mainAxisSize: MainAxisSize.min,
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                  Text(labelFor(
                      'Questa foto sarà visibile a tutti. Scegline una diversa da quella segreta.',
                      'Everyone can see this photo. Choose a different one from the secret photo.')),
                  const SizedBox(height: 8),
                  if (original)
                    Text(labelFor(
                        'Risoluzione completa. Invia il PNG come file senza ridimensionarlo. La copertura rimarrà intera.',
                        'Full resolution. Send the original PNG as a file without resizing. The whole cover is retained.'))
                  else if (automatic)
                    Text(labelFor(
                        'Per le foto proveremo la compressione JPEG. Per le pagine manterremo tutti i margini nel PNG quadrato.',
                        'Photos will be tested with JPEG compression. Pages will keep their margins in a square PNG.'))
                  else ...[
                    if (replacing == null)
                      Text(
                          labelFor(
                              'Scegliendo la copertura prepari il messaggio in chat. Prima della condivisione vedrai il ritaglio quadrato.',
                              'Choosing a cover prepares the message in chat. You will see the square crop before sharing.'),
                          style: Theme.of(ctx).textTheme.bodySmall),
                    const SizedBox(height: 16),
                    SegmentedButton<CoverMode>(
                        segments: [
                          ButtonSegment(
                              value: CoverMode.jpeg,
                              label: Text(labelFor('Test JPEG', 'JPEG test'))),
                          ButtonSegment(
                              value: CoverMode.exact,
                              label: Text(labelFor('Solo PNG', 'PNG only'))),
                        ],
                        selected: {
                          mode
                        },
                        onSelectionChanged: (v) =>
                            update(() => mode = v.single)),
                    const SizedBox(height: 8),
                    Text(mode == CoverMode.jpeg
                        ? labelFor(
                            'Verifica locale con JPEG al 75%. Evita ridimensionamenti e ritagli.',
                            'Local test at JPEG quality 75. Avoid resizing or cropping.')
                        : labelFor(
                            'Alterazioni minime. Allega il PNG originale come file.',
                            'Minimal changes. Attach the original PNG as a file.')),
                  ],
                  const SizedBox(height: 16),
                  Row(children: [
                    sample(CoverSource.lake, 'Mountain_Lake_Sunset',
                        labelFor('Lago', 'Lake')),
                    const SizedBox(width: 12),
                    sample(CoverSource.waves, 'Waves_at_beach',
                        labelFor('Onde', 'Waves')),
                  ]),
                  const SizedBox(height: 8),
                  Text(
                      labelFor(
                          'Le coperture incluse sono pubbliche. Il confronto con gli originali può rivelare le modifiche.',
                          'Built-in covers are public. Comparison with the originals can reveal changes.'),
                      style: Theme.of(ctx).textTheme.bodySmall),
                  ListTile(
                      contentPadding: EdgeInsets.zero,
                      leading: const Icon(Icons.photo_library_outlined),
                      title:
                          Text(labelFor('Scegli una foto', 'Choose a photo')),
                      onTap: () => Navigator.pop(ctx, CoverSource.file)),
                  if (!AppPlatform.isWeb)
                    ListTile(
                        contentPadding: EdgeInsets.zero,
                        leading: const Icon(Icons.camera_alt_outlined),
                        title: Text(labelFor(
                            'Scatta la copertura', 'Take cover photo')),
                        onTap: () => Navigator.pop(ctx, CoverSource.camera)),
                ]))),
        actions: [
          TextButton(
              onPressed: () => Navigator.pop(ctx),
              child: Text(MaterialLocalizations.of(ctx).cancelButtonLabel))
        ],
      );
    }),
  );

  return source == null ? null : (source: source, mode: mode);
}

typedef CoverPixels = ({CoverMode mode, Uint8List rgb});

enum _ReviewAction { change, share }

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
  required bool Function() current,
  required Future<CoverPixels?> Function(CoverMode) choose,
  required Widget Function(Uint8List) preview,
}) async {
  final italian = Localizations.localeOf(context).languageCode == 'it';
  String labelFor(String it, String en) => italian ? it : en;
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
            ? await compute(PhotoCover.render,
                (sealed: sealed, rgb: next.rgb, mode: next.mode))
            : await compute(FullImage.render,
                (sealed: sealed, body: body, source: next.rgb));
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
      builder: (ctx) => AlertDialog(
        title: Text(labelFor('Immagine visibile', 'Visible image')),
        content: SingleChildScrollView(
            child: Column(mainAxisSize: MainAxisSize.min, children: [
          if (failed)
            Text(png == null
                ? labelFor('Copertura non verificata. Scegline un’altra.',
                    'Cover check failed. Choose another cover.')
                : labelFor(
                    'Nuova copertura non valida. Vedi ancora quella precedente.',
                    'New cover unavailable. The previous cover is still shown.')),
          if (png != null) ...[
            preview(png),
            const SizedBox(height: 12),
            Text(recipient),
            if (inspectSecret != null)
              TextButton.icon(
                  onPressed: inspectSecret,
                  icon: const Icon(Icons.zoom_in),
                  label: Text(labelFor(
                      'Verifica immagine segreta', 'Inspect secret image'))),
            Text(mode == CoverMode.exact
                ? labelFor('PNG verificato. Invia come file originale.',
                    'PNG verified. Send as an original file.')
                : labelFor(
                    'PNG e JPEG al 75% verificati in locale. Per evitare ridimensionamenti, allega il PNG originale.',
                    'PNG and JPEG quality 75 verified locally. Attach the original PNG to avoid resizing.')),
          ],
          Text(
              labelFor(
                  'La foto cifrata è già in chat. Puoi cambiare la copertura senza ripetere lo scatto.',
                  'The encrypted photo is already in chat. You can change the cover without retaking it.'),
              style: Theme.of(ctx).textTheme.bodySmall),
        ])),
        actions: [
          TextButton(
              onPressed: () => Navigator.pop(ctx),
              child: Text(MaterialLocalizations.of(ctx).cancelButtonLabel)),
          OutlinedButton(
              onPressed: () => Navigator.pop(ctx, _ReviewAction.change),
              child: Text(labelFor('Cambia copertura', 'Change cover'))),
          if (png != null)
            FilledButton(
                onPressed: () => Navigator.pop(ctx, _ReviewAction.share),
                child: Text(shareLabel)),
        ],
      ),
    );
    if (action == null || !context.mounted || !current()) return null;
    if (action == _ReviewAction.share) return png;
    try {
      candidate = await choose(mode);
    } on Exception {
      candidate = null;
      failed = true;
    }
  }
}
