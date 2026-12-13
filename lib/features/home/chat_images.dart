part of 'chat_view.dart';

enum _ImageAction { capture, send, receive, retry }

enum _PhotoTransport { colors, cover }

typedef _Cover = ({CoverMode mode, Uint8List rgb});

String _preparePhoto(({Uint8List bytes, int targets}) request) {
  // Reserve room for the additional per-device LMF and ratchet headers.
  final budget = ImagePayload.maxBytes ~/ max(1, request.targets) -
      max(0, request.targets - 1) * 180;
  return ImagePayload.prepare(request.bytes, budget: budget);
}

extension _ChatImages on ChatViewState {
  String _photoLabel(String it, String en) =>
      Localizations.localeOf(context).languageCode == 'it' ? it : en;

  Widget _imageMenu() => PopupMenuButton<_ImageAction>(
        tooltip: _photoLabel('Immagini cifrate', 'Encrypted images'),
        icon: _exporting
            ? const SizedBox.square(
                dimension: 18, child: CircularProgressIndicator(strokeWidth: 2))
            : const Icon(Icons.image_outlined),
        enabled: !_sending && !_exporting,
        onSelected: _imageAction,
        itemBuilder: (_) => [
          if (!AppPlatform.isWeb)
            PopupMenuItem(
              value: _ImageAction.capture,
              child: Row(mainAxisSize: MainAxisSize.min, children: [
                const Icon(Icons.camera_alt_outlined, size: 20),
                const SizedBox(width: 12),
                Text(_photoLabel('Scatta foto', 'Take photo')),
              ]),
            ),
          PopupMenuItem(
              value: _ImageAction.send,
              child: Text(
                  _photoLabel('Invia foto cifrata', 'Send encrypted photo'))),
          PopupMenuItem(
              value: _ImageAction.receive,
              child: Text(_photoLabel(
                  'Apri immagine cifrata', 'Open encrypted image'))),
        ],
      );

  Future<Uint8List?> _pickImage() async {
    final file = await openFile(acceptedTypeGroups: const [
      XTypeGroup(
          label: 'JPEG / PNG',
          extensions: ['jpg', 'jpeg', 'png'],
          mimeTypes: ['image/jpeg', 'image/png'],
          uniformTypeIdentifiers: ['public.jpeg', 'public.png']),
    ]);
    if (file == null) return null;
    if (await file.length() > ImageCarrier.maxFile) {
      throw const FormatException();
    }
    return file.readAsBytes();
  }

  Future<Uint8List?> _capturePhoto() =>
      AppPlatform.isAndroid || AppPlatform.isIOS
          ? PrivatePhoto.capture(_photoLabel('Scatta foto', 'Take photo'))
          : showWebcamDialog(context);

  Future<_Cover?> _chooseCover(bool Function() current,
      {Uint8List? secret}) async {
    final selection = await showCoverPicker(context);
    if (selection == null || !current() || !mounted) return null;
    final (:source, :mode) = selection;
    final bytes = switch (source) {
      CoverSource.file => await _pickImage(),
      CoverSource.camera => await _capturePhoto(),
      CoverSource.lake =>
        (await rootBundle.load('assets/covers/Mountain_Lake_Sunset.jpg'))
            .buffer
            .asUint8List(),
      CoverSource.waves =>
        (await rootBundle.load('assets/covers/Waves_at_beach.jpg'))
            .buffer
            .asUint8List(),
    };
    if (bytes == null) return null;
    try {
      if (!current()) return null;
      if (secret != null && listEquals(secret, bytes)) {
        _showComposerFailureSnackbar(_photoLabel(
            'La copertura sarebbe identica alla foto segreta. Scegli una foto diversa.',
            'This cover would reveal the secret photo. Choose a different photo.'));
        return null;
      }
      try {
        return (mode: mode, rgb: await compute(PhotoCover.prepare, bytes));
      } on FormatException {
        if (mounted && current()) {
          _showComposerFailureSnackbar(_photoLabel(
              'Scegli una copertura JPEG o PNG di almeno 256 × 256 pixel, fino a 16 MiB e 16 megapixel.',
              'Choose a JPEG or PNG cover of at least 256 × 256 pixels, up to 16 MiB and 16 megapixels.'));
        }
        return null;
      }
    } finally {
      if (source == CoverSource.camera) bytes.fillRange(0, bytes.length, 0);
    }
  }

  Future<void> _imageAction(_ImageAction action, {String? recordId}) async {
    if (_sending || _exporting || !mounted) return;
    final recipient = widget.contact;
    final controller = ref.read(homeControllerProvider);
    bool current() =>
        mounted && widget.contact.identityId == recipient.identityId;
    Uint8List? captured;
    _Cover? cover;
    _setImageBusy(true);
    try {
      late final V3ChatOutboundExport export;
      if (action == _ImageAction.retry) {
        final pending = await controller.restorePendingProtocolV3Exports(
            contact: recipient,
            carrierMode: V3ChatCarrierMode.text,
            imagesOnly: true);
        export = pending.firstWhere((e) {
          final id =
              e.messageExport?.logicalMessageId ?? e.preFsMetadata?.messageId;
          return '${V3ApplicationPayloadCodec.messageRecordIdPrefix}$id' ==
              recordId;
        });
        if (!mounted || !current()) return;
        final transport = await showDialog<_PhotoTransport>(
            context: context,
            builder: (ctx) => SimpleDialog(
                  title: Text(recipient.displayName),
                  children: [
                    SimpleDialogOption(
                        onPressed: () =>
                            Navigator.pop(ctx, _PhotoTransport.cover),
                        child: Text(
                            _photoLabel('Foto di copertura', 'Cover photo'))),
                    SimpleDialogOption(
                        onPressed: () =>
                            Navigator.pop(ctx, _PhotoTransport.colors),
                        child: Text(
                            _photoLabel('Griglia a colori', 'Color grid'))),
                  ],
                ));
        if (transport == null || !mounted || !current()) return;
        if (transport == _PhotoTransport.cover) {
          cover = await _chooseCover(current);
          if (cover == null || !current()) return;
        }
      } else {
        final Uint8List bytes;
        if (action == _ImageAction.capture) {
          try {
            captured = await _capturePhoto();
          } on PlatformException catch (e) {
            if (mounted && current()) {
              _showComposerFailureSnackbar(e.code == 'denied'
                  ? _photoLabel(
                      'Consenti a Layergram di usare la fotocamera nelle impostazioni del dispositivo.',
                      'Allow camera access for Layergram in device settings.')
                  : _photoLabel(
                      'Fotocamera non disponibile.', 'Camera unavailable.'));
            }
            return;
          }
          if (captured == null || !current()) return;
          bytes = captured;
        } else {
          final selected = await _pickImage();
          if (selected == null || !current()) return;
          bytes = selected;
        }
        if (action == _ImageAction.receive) {
          final carrier = await compute(ImageCarrier.read, bytes);
          if (!current()) return;
          final outcome = await controller.receiveImage(carrier, recipient);
          if (!current()) return;
          refreshAfterDecodedMessage();
          if (outcome?.v3Inbound?.status ==
              V3ChatInboundStatus.committedReplay) {
            _showComposerFailureSnackbar(
                _photoLabel('Immagine già ricevuta', 'Image already received'));
            return;
          }
          if (outcome?.kind != DecodeKind.success ||
              ImagePayload.preview(outcome!.payload!.text) == null) {
            throw const FormatException();
          }
          return;
        }
        final status = await controller.protocolV3SecurityStatus(recipient);
        if (!current()) return;
        if (status == null ||
            status.phase == V3ChatContactSecurityPhase.recoveryRequired) {
          throw StateError('Session unavailable');
        }
        if (status.selectedMode == V3HandshakeMode.maximum &&
            !status.isActive) {
          _showComposerFailureSnackbar(_photoLabel(
              'Completa prima la configurazione della modalità Massima.',
              'Complete Maximum mode setup first.'));
          return;
        }
        final payload = await compute(
            _preparePhoto, (bytes: bytes, targets: status.activeSessionCount));
        captured?.fillRange(0, captured.length, 0);
        captured = null;
        if (!mounted || !current()) return;
        final transport = await showDialog<_PhotoTransport>(
            context: context,
            builder: (ctx) => AlertDialog(
                  title: Text(recipient.displayName),
                  content: SingleChildScrollView(
                      child: Column(mainAxisSize: MainAxisSize.min, children: [
                    _PhotoPreview(bytes: ImagePayload.preview(payload)!),
                    const SizedBox(height: 12),
                    Text(status.activeSessionCount > 0
                        ? _photoLabel(
                            'Invierai questa copia ridotta ai dispositivi con ratchet attivo.',
                            'Send this reduced copy to devices with an active ratchet.')
                        : _photoLabel(
                            'ML-KEM protegge questa copia ridotta. Finché lo scambio iniziale non è completo, il ratchet non è attivo.',
                            'ML-KEM protects this reduced copy. The ratchet activates when setup completes.')),
                  ])),
                  actions: [
                    TextButton(
                        onPressed: () => Navigator.pop(ctx),
                        child: Text(
                            MaterialLocalizations.of(ctx).cancelButtonLabel)),
                    OutlinedButton(
                        onPressed: () =>
                            Navigator.pop(ctx, _PhotoTransport.colors),
                        child: Text(_photoLabel(
                            'Esporta griglia a colori', 'Export color grid'))),
                    FilledButton(
                        onPressed: () =>
                            Navigator.pop(ctx, _PhotoTransport.cover),
                        child: Text(
                            _photoLabel('Foto di copertura', 'Cover photo'))),
                  ],
                ));
        if (transport == null || !mounted || !current()) return;
        if (transport == _PhotoTransport.cover) {
          cover = await _chooseCover(current,
              secret: action == _ImageAction.send ? bytes : null);
          if (cover == null || !current()) return;
        }
        final minutes = _selectedExpiryMinutes;
        export = await controller.prepareProtocolV3Outbound(
            recipient: recipient,
            carrierMode: V3ChatCarrierMode.text,
            text: payload,
            expireAfter: minutes == null
                ? null
                : DateTime.now().millisecondsSinceEpoch ~/ 1000 + 60 * minutes,
            deleteAfterRead: _deleteAfterRead,
            backupExcluded: _excludeFromBackups);
      }
      if (!current() || export.remoteIdentityId != recipient.identityId) return;
      final Uint8List png;
      if (cover == null) {
        png = await compute(ImageCarrier.render, export.bundledText);
      } else {
        try {
          png = await compute(PhotoCover.render,
              (sealed: export.bundledText, rgb: cover.rgb, mode: cover.mode));
        } on FormatException {
          if (mounted && current()) {
            _showComposerFailureSnackbar(_photoLabel(
                'Copertura non verificata. Tieni premuta la foto in chat per riprovare con un’altra copertura.',
                'Cover check failed. Long-press the photo in chat to retry with another cover.'));
          }
          return;
        }
        if (!mounted || !current()) return;
        final exact = cover.mode == CoverMode.exact;
        final ok = await showDialog<bool>(
            context: context,
            builder: (ctx) => AlertDialog(
                  title:
                      Text(_photoLabel('Immagine visibile', 'Visible image')),
                  content: SingleChildScrollView(
                      child: Column(mainAxisSize: MainAxisSize.min, children: [
                    _PhotoPreview(bytes: png),
                    const SizedBox(height: 12),
                    Text(recipient.displayName),
                    Text(exact
                        ? _photoLabel(
                            'PNG verificato. Invia come file originale.',
                            'PNG verified. Send as an original file.')
                        : _photoLabel(
                            'PNG e JPEG al 75% verificati in locale. Per evitare ridimensionamenti, allega il PNG originale.',
                            'PNG and JPEG quality 75 verified locally. Attach the original PNG to avoid resizing.')),
                    Text(
                        _photoLabel(
                            'La foto cifrata è già in chat. Puoi condividerla di nuovo da lì.',
                            'The encrypted photo is already in chat. You can share it again from there.'),
                        style: Theme.of(ctx).textTheme.bodySmall),
                  ])),
                  actions: [
                    TextButton(
                        onPressed: () => Navigator.pop(ctx, false),
                        child: Text(
                            MaterialLocalizations.of(ctx).cancelButtonLabel)),
                    FilledButton(
                        onPressed: () => Navigator.pop(ctx, true),
                        child: Text(AppPlatform.isLinux
                            ? _photoLabel('Salva PNG', 'Save PNG')
                            : AppStrings.t(ctx, 'share'))),
                  ],
                ));
        if (ok != true) return;
      }
      if (!mounted || !current()) return;
      final filename = cover == null ? 'layergram.png' : 'photo.png';
      final file = XFile.fromData(png, mimeType: 'image/png');
      Future<bool> saveEncrypted() async {
        final location = await getSaveLocation(
            suggestedName: filename,
            acceptedTypeGroups: const [
              XTypeGroup(label: 'PNG', extensions: ['png'])
            ]);
        if (location == null || !current()) return false;
        await file.saveTo(location.path);
        return true;
      }

      bool exported;
      if (AppPlatform.isLinux) {
        exported = await saveEncrypted();
      } else {
        try {
          final result = await SharePlus.instance.share(ShareParams(
              files: [file],
              fileNameOverrides: [filename],
              sharePositionOrigin: sharePositionOriginForContext(context)));
          exported = result.status == ShareResultStatus.success;
        } on UnimplementedError {
          if (!AppPlatform.isWindows || !current()) rethrow;
          exported = await saveEncrypted();
        }
      }
      if (exported && current()) {
        await controller.markProtocolV3Exported(export);
      }
    } on Object {
      if (mounted && current()) {
        _showComposerFailureSnackbar(action == _ImageAction.receive
            ? _photoLabel(
                'Immagine non leggibile per questa chat. Richiedi il PNG originale.',
                'Cannot read this image in this chat. Ask for the original PNG.')
            : _photoLabel(
                'Invio non riuscito. Verifica la sessione e usa una foto JPEG o PNG fino a 16 MiB.',
                'Could not share. Check the session and use a JPEG or PNG up to 16 MiB.'));
      }
    } finally {
      captured?.fillRange(0, captured.length, 0);
      if (cover != null) cover.rgb.fillRange(0, cover.rgb.length, 0);
      if (mounted) _setImageBusy(false);
    }
  }
}

class _PhotoPreview extends StatefulWidget {
  const _PhotoPreview({required this.bytes});
  final Uint8List bytes;
  @override
  State<_PhotoPreview> createState() => _PhotoPreviewState();
}

class _PhotoPreviewState extends State<_PhotoPreview> {
  late MemoryImage provider = MemoryImage(widget.bytes);
  @override
  void didUpdateWidget(_PhotoPreview oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (!listEquals(oldWidget.bytes, widget.bytes)) {
      unawaited(provider.evict());
      provider = MemoryImage(widget.bytes);
    }
  }

  @override
  void dispose() {
    unawaited(provider.evict());
    super.dispose();
  }

  @override
  Widget build(BuildContext context) => ClipRRect(
        borderRadius: BorderRadius.circular(10),
        child: ConstrainedBox(
            constraints: const BoxConstraints(maxHeight: 320, maxWidth: 320),
            child: Image(
                image: provider,
                fit: BoxFit.contain,
                errorBuilder: (_, __, ___) =>
                    const Icon(Icons.broken_image_outlined))),
      );
}
