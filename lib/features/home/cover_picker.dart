import 'package:flutter/material.dart';

import '../../core/images/image_carrier.dart';
import '../../utils/app_platform.dart';

enum CoverSource { file, camera, lake, waves }

Future<({CoverSource source, CoverMode mode})?> showCoverPicker(
    BuildContext context) async {
  final italian = Localizations.localeOf(context).languageCode == 'it';
  String labelFor(String it, String en) => italian ? it : en;
  var mode = CoverMode.jpeg;
  final source = await showDialog<CoverSource>(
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
                  Text(
                      labelFor(
                          'Scegliendo la copertura prepari il messaggio in chat. Prima della condivisione vedrai il ritaglio quadrato.',
                          'Choosing a cover prepares the message in chat. You will see the square crop before sharing.'),
                      style: Theme.of(ctx).textTheme.bodySmall),
                  const SizedBox(height: 16),
                  SegmentedButton<CoverMode>(segments: [
                    ButtonSegment(
                        value: CoverMode.jpeg,
                        label: Text(labelFor('Test JPEG', 'JPEG test'))),
                    ButtonSegment(
                        value: CoverMode.exact,
                        label: Text(labelFor('Solo PNG', 'PNG only'))),
                  ], selected: {
                    mode
                  }, onSelectionChanged: (v) => update(() => mode = v.single)),
                  const SizedBox(height: 8),
                  Text(mode == CoverMode.jpeg
                      ? labelFor(
                          'Verifica locale con JPEG al 75%. Evita ridimensionamenti e ritagli.',
                          'Local test at JPEG quality 75. Avoid resizing or cropping.')
                      : labelFor(
                          'Alterazioni minime. Allega il PNG originale come file.',
                          'Minimal changes. Attach the original PNG as a file.')),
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
