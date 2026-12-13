part of 'chat_view.dart';

enum _ImageAction { capture, send, receive, retry }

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

  Future<void> _imageAction(_ImageAction action, {String? recordId}) async {
    if (_sending || _exporting || !mounted) return;
    final recipient = widget.contact;
    final controller = ref.read(homeControllerProvider);
    bool current() =>
        mounted && widget.contact.identityId == recipient.identityId;
    Uint8List? captured;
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
      } else {
        final Uint8List bytes;
        if (action == _ImageAction.capture) {
          try {
            captured = AppPlatform.isAndroid || AppPlatform.isIOS
                ? await PrivatePhoto.capture(
                    _photoLabel('Scatta foto', 'Take photo'))
                : await showWebcamDialog(context);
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
          final file = await openFile(acceptedTypeGroups: const [
            XTypeGroup(
                label: 'JPEG / PNG',
                extensions: ['jpg', 'jpeg', 'png'],
                mimeTypes: ['image/jpeg', 'image/png'],
                uniformTypeIdentifiers: ['public.jpeg', 'public.png']),
          ]);
          if (file == null || !current()) return;
          if (await file.length() > ImageCarrier.maxFile) {
            throw const FormatException();
          }
          bytes = await file.readAsBytes();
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
        final ok = await showDialog<bool>(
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
                        onPressed: () => Navigator.pop(ctx, false),
                        child: Text(
                            MaterialLocalizations.of(ctx).cancelButtonLabel)),
                    FilledButton(
                        onPressed: () => Navigator.pop(ctx, true),
                        child: Text(AppPlatform.isLinux
                            ? _photoLabel(
                                'Salva PNG cifrato', 'Save encrypted PNG')
                            : AppStrings.t(ctx, 'share'))),
                  ],
                ));
        if (ok != true || !current()) return;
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
      final png = await compute(ImageCarrier.render, export.bundledText);
      if (!mounted || !current()) return;
      final file = XFile.fromData(png, mimeType: 'image/png');
      Future<bool> saveEncrypted() async {
        final location = await getSaveLocation(
            suggestedName: 'layergram.png',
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
              fileNameOverrides: ['layergram.png'],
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
