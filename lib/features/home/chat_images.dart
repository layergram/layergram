part of 'chat_view.dart';

enum _ImageQuality { automatic, original, compact }

enum _ImageAction { scan, capture, send, receive, retry }

enum _PhotoTransport { colors, cover }

// Keep only a temporary fingerprint for duplicate checks across cover changes.
Digest _fileFingerprint(Uint8List bytes) => sha256.convert(bytes);

extension _ChatImages on ChatViewState {
  String _photoLabel(String it, String en) =>
      Localizations.localeOf(context).languageCode == 'it' ? it : en;

  Future<void> _inspectImage(Uint8List bytes) async {
    if (!mounted) return;
    await _imageScope.show<void>(
        context: context,
        builder: (ctx) => Dialog.fullscreen(
            child: Scaffold(
                appBar: AppBar(
                    leading: CloseButton(onPressed: () => Navigator.pop(ctx)),
                    title: Text(_photoLabel(
                        'Controlla i dettagli', 'Inspect details'))),
                body: InteractiveViewer(
                    minScale: 1,
                    maxScale: 16,
                    child: Center(child: PrivateImage(bytes))))));
  }

  Future<void> _openAttachment(MessageRecord message) async {
    if (!mounted || _openingImage || _exporting || message.isDeleted) return;
    if ((message.direction == 'incoming'
            ? message.senderId
            : message.recipientId) !=
        widget.contact.identityId) {
      return;
    }
    if (ref.read(appNeedsUnlockProvider) ||
        message.keyTag != ref.read(effectiveKeyTagProvider)) {
      return;
    }
    final scope = _imageScope;
    final expires = message.expireAfter;
    Timer? expiry;
    if (expires != null) {
      final remaining = expires * 1000 - DateTime.now().millisecondsSinceEpoch;
      if (remaining <= 0) return;
      expiry = Timer(Duration(milliseconds: remaining), () {
        if (mounted && scope.active) _invalidatePrivateContent();
      });
    }
    _openingImage = true;
    final recipient = widget.contact.identityId;
    Uint8List? bytes;
    try {
      final controller = ref.read(homeControllerProvider);
      bytes = message.imageDigest == null
          ? await controller.openCompactImage(message.id)
          : await controller.openImageBody(message.id);
      scope.hold(bytes);
      if (!scope.active || !mounted || widget.contact.identityId != recipient) {
        return;
      }
      if (bytes == null) throw const FormatException();
      if (message.imageDigest != null) {
        await compute(ImageAnalysis.validateSecret, bytes);
      }
      if (!scope.active || !mounted || widget.contact.identityId != recipient) {
        return;
      }
      if (message.direction == 'incoming' && message.deleteAfterRead) {
        await controller.markMessageRead(message);
      }
      if (scope.active && mounted && widget.contact.identityId == recipient) {
        await _inspectImage(bytes);
      }
    } on Object {
      if (mounted) {
        _showComposerFailureSnackbar(_photoLabel(
            'Immagine non disponibile. Riapri il PNG originale.',
            'Image unavailable. Reopen the original PNG.'));
      }
    } finally {
      expiry?.cancel();
      scope.release(bytes);
      _openingImage = false;
    }
  }

  Future<
      ({
        Uint8List bytes,
        bool full,
        bool automatic,
        _PhotoTransport transport
      })?> _chooseQuality(ImagePlan plan, String recipient, bool active) {
    var quality = _ImageQuality.automatic;
    var rectify = false;
    final reduced = plan.reduced;
    final kind = switch (plan.kind) {
      ImageKind.document => _photoLabel('Documento', 'Document'),
      ImageKind.graphics =>
        _photoLabel('Grafica o schermata', 'Graphic or screenshot'),
      ImageKind.photo => _photoLabel('Fotografia', 'Photograph'),
      ImageKind.uncertain => _photoLabel('Contenuto misto', 'Mixed content'),
    };
    return _imageScope.show<
            ({
              Uint8List bytes,
              bool full,
              bool automatic,
              _PhotoTransport transport
            })>(
        context: context,
        builder: (ctx) => StatefulBuilder(builder: (ctx, update) {
              final full = quality == _ImageQuality.original ||
                  (quality == _ImageQuality.automatic &&
                      plan.kind != ImageKind.photo);
              final bytes =
                  full ? (rectify ? plan.corrected : plan.full) : reduced;
              void accept(_PhotoTransport transport) {
                if (bytes != null) {
                  Navigator.pop(ctx, (
                    bytes: bytes,
                    full: full,
                    automatic: quality == _ImageQuality.automatic,
                    transport: transport
                  ));
                }
              }

              return AlertDialog(
                title: Text(recipient),
                content: SizedBox(
                    width: 360,
                    child: SingleChildScrollView(
                        child:
                            Column(mainAxisSize: MainAxisSize.min, children: [
                      Text('$kind · ${plan.width} × ${plan.height}'),
                      DropdownButton<_ImageQuality>(
                          isExpanded: true,
                          value: quality,
                          items: [
                            DropdownMenuItem(
                                value: _ImageQuality.automatic,
                                child: Text(
                                    _photoLabel('Automatica', 'Automatic'))),
                            DropdownMenuItem(
                                value: _ImageQuality.original,
                                child: Text(_photoLabel('Risoluzione completa',
                                    'Full resolution'))),
                            DropdownMenuItem(
                                value: _ImageQuality.compact,
                                child: Text(_photoLabel('Ridotta · test JPEG',
                                    'Reduced · JPEG test'))),
                          ],
                          onChanged: (v) {
                            if (v != null) update(() => quality = v);
                          }),
                      if (full && plan.corrected != null)
                        CheckboxListTile(
                            contentPadding: EdgeInsets.zero,
                            value: rectify,
                            onChanged: (v) =>
                                update(() => rectify = v ?? false),
                            title: Text(_photoLabel(
                                'Raddrizza e ritaglia il foglio',
                                'Straighten and crop page'))),
                      if (bytes != null) ...[
                        InkWell(
                            onTap: () => _inspectImage(bytes),
                            child: _PhotoPreview(bytes: bytes)),
                        TextButton.icon(
                            icon: const Icon(Icons.zoom_in),
                            onPressed: () => _inspectImage(bytes),
                            label: Text(_photoLabel('Verifica immagine segreta',
                                'Inspect secret image'))),
                        Text(full
                            ? _photoLabel(
                                'Invia il PNG come file originale. Qualsiasi ricompressione può impedirne il recupero.',
                                'Send the PNG as an original file. Recompression may prevent recovery.')
                            : _photoLabel(
                                'Copia ridotta. Ingrandiscila per verificare che testi e dettagli siano leggibili.',
                                'Reduced copy. Zoom in to check text and details.')),
                      ] else
                        Text(_photoLabel(
                            'L’immagine senza metadati supera 4 MiB. Scegli un file più piccolo o verifica manualmente la copia ridotta.',
                            'The metadata-free image exceeds 4 MiB. Select a smaller file or check the reduced copy manually.')),
                      const SizedBox(height: 10),
                      Text(active
                          ? _photoLabel('Ratchet attivo.', 'Ratchet active.')
                          : _photoLabel(
                              'ML-KEM attivo. Il ratchet si attiva al termine dello scambio iniziale.',
                              'ML-KEM active. Ratchet starts after initial setup.')),
                    ]))),
                actions: [
                  TextButton(
                      onPressed: () => Navigator.pop(ctx),
                      child: Text(
                          MaterialLocalizations.of(ctx).cancelButtonLabel)),
                  OutlinedButton(
                      onPressed: bytes == null
                          ? null
                          : () => accept(_PhotoTransport.colors),
                      child: Text(_photoLabel(
                          'Esporta griglia a colori', 'Export color grid'))),
                  FilledButton(
                      onPressed: bytes == null
                          ? null
                          : () => accept(_PhotoTransport.cover),
                      child: Text(
                          _photoLabel('Scegli copertura', 'Choose cover'))),
                ],
              );
            }));
  }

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
          if (!AppPlatform.isWeb)
            PopupMenuItem(
                value: _ImageAction.scan,
                child: Row(mainAxisSize: MainAxisSize.min, children: [
                  const Icon(Icons.document_scanner_outlined, size: 20),
                  const SizedBox(width: 12),
                  Text(_photoLabel('Scansiona documento', 'Scan document'))
                ])),
          PopupMenuItem(
              value: _ImageAction.send,
              child: Text(_photoLabel(
                  'Invia immagine cifrata', 'Send encrypted image'))),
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

  Future<Uint8List?> _capturePhoto() async {
    final scope = _imageScope;
    if (!AppPlatform.isAndroid && !AppPlatform.isIOS) {
      return showWebcamDialog(context, scope: scope);
    }
    scope.cancelCapture = () => unawaited(PrivatePhoto.cancel());
    try {
      final bytes =
          await PrivatePhoto.capture(_photoLabel('Scatta foto', 'Take photo'));
      if (!scope.active) {
        scope.release(bytes);
        return null;
      }
      return bytes;
    } finally {
      scope.cancelCapture = null;
    }
  }

  Future<CoverPixels?> _chooseCover(bool Function() current,
      {Digest? secret,
      CoverMode? replacing,
      int? fullLength,
      bool automatic = false}) async {
    while (current()) {
      if (!mounted) return null;
      final selection = await showCoverPicker(context,
          scope: _imageScope,
          replacing: replacing,
          original: fullLength != null,
          automatic: automatic);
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
        if (secret != null &&
            secret == await compute(_fileFingerprint, bytes)) {
          if (!mounted || !current()) return null;
          if (replacing != null) throw const FormatException('Duplicate cover');
          _showComposerFailureSnackbar(_photoLabel(
              'La copertura sarebbe identica alla foto segreta. Scegli una foto diversa.',
              'This cover would reveal the secret photo. Choose a different photo.'));
          continue;
        }
        try {
          if (fullLength != null) {
            await compute(validateFullCover, (file: bytes, length: fullLength));
            return (mode: CoverMode.exact, rgb: Uint8List.fromList(bytes));
          }
          return await compute(ImageAnalysis.prepareCover,
              (mode: automatic ? null : mode, bytes: bytes));
        } on FormatException {
          if (replacing != null) rethrow;
          if (mounted && current()) {
            _showComposerFailureSnackbar(_photoLabel(
                'Scegli una copertura JPEG o PNG di almeno 256 × 256 pixel, fino a 16 MiB e 16 megapixel.',
                'Choose a JPEG or PNG cover of at least 256 × 256 pixels, up to 16 MiB and 16 megapixels.'));
          }
          continue;
        }
      } finally {
        if (source == CoverSource.camera) bytes.fillRange(0, bytes.length, 0);
      }
    }
    return null;
  }

  Future<void> _imageAction(_ImageAction action,
      {String? recordId, bool fullRetry = false}) async {
    if (_sending || _exporting || !mounted) return;
    if (ref.read(appNeedsUnlockProvider) ||
        ref.read(effectiveKeyTagProvider) == null) {
      return;
    }
    final scope = _imageScope;
    final recipient = widget.contact;
    final controller = ref.read(homeControllerProvider);
    bool current() =>
        scope.active &&
        mounted &&
        widget.contact.identityId == recipient.identityId;
    Uint8List? captured;
    Uint8List? body;
    Uint8List? inspect;
    Digest? secretFile;
    CoverPixels? cover;
    var automaticCover = false;
    ImagePlan? prepared;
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
        final transport = await scope.show<_PhotoTransport>(
            context: context,
            builder: (ctx) => SimpleDialog(
                  title: Text(recipient.displayName),
                  children: [
                    if (fullRetry)
                      Padding(
                          padding: const EdgeInsets.fromLTRB(24, 0, 24, 12),
                          child: Text(_photoLabel(
                              'Risoluzione completa. Invia il PNG come file originale, senza ricomprimerlo.',
                              'Full resolution. Send the original PNG as a file without recompression.'))),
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
        if (fullRetry) {
          body = await controller.openImageBody(recordId!, forRetry: true);
          if (!mounted || !current() || body == null) return;
        }
        if (transport == _PhotoTransport.cover) {
          if (fullRetry) {
            inspect = await controller.openImageBody(recordId!);
            scope.hold(inspect);
            if (!mounted || !current() || inspect == null) return;
            await compute(ImageAnalysis.validateSecret, inspect);
            if (!mounted || !current()) return;
          }
          cover = await _chooseCover(current, fullLength: body?.length);
          if (cover == null || !current()) return;
        }
      } else {
        final Uint8List bytes;
        if (action == _ImageAction.capture || action == _ImageAction.scan) {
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
          captured = selected;
          if (selected == null || !current()) return;
          bytes = selected;
        }
        scope.hold(captured);
        if (action == _ImageAction.receive) {
          final carrier = await compute(FullImage.read, bytes);
          if (!current()) return;
          final outcome = await controller
              .receiveImage(carrier.sealed, recipient, body: carrier.body);
          if (!current()) return;
          refreshAfterDecodedMessage();
          if (outcome?.v3Inbound?.status ==
              V3ChatInboundStatus.committedReplay) {
            _showComposerFailureSnackbar(
                _photoLabel('Immagine già ricevuta', 'Image already received'));
            return;
          }
          if (outcome?.kind != DecodeKind.success) {
            throw const FormatException();
          }
          if (outcome!.payload!.text != ImageManifest.label) {
            final preview = ImagePayload.preview(outcome.payload!.text);
            if (preview == null) throw const FormatException();
            scope.release(preview);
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
        if (action == _ImageAction.send) {
          secretFile = await compute(_fileFingerprint, bytes);
          if (!current()) return;
        }
        final plan = await compute(ImageAnalysis.plan, (
          bytes: bytes,
          targets: status.activeSessionCount,
          scan: action == _ImageAction.scan
        ));
        prepared = plan;
        scope.hold(plan.full);
        scope.hold(plan.corrected);
        scope.hold(plan.reduced);
        scope.release(captured);
        captured = null;
        if (!mounted || !current()) return;
        final choice = await _chooseQuality(
            plan, recipient.displayName, status.activeSessionCount > 0);
        if (choice == null || !mounted || !current()) return;
        inspect = choice.bytes;
        for (final unused in [plan.full, plan.corrected, plan.reduced]) {
          if (!identical(unused, inspect)) scope.release(unused);
        }
        automaticCover = choice.automatic;
        if (choice.transport == _PhotoTransport.cover) {
          cover = await _chooseCover(current,
              secret: secretFile,
              fullLength: choice.full ? choice.bytes.length + 28 : null,
              automatic: choice.automatic);
          if (cover == null || !current()) return;
        }
        late final String payload;
        if (choice.full) {
          final attachment = await compute(ImageAttachment.seal, choice.bytes);
          payload = attachment.manifest;
          body = attachment.body;
          if (!mounted || !current()) return;
        } else {
          payload = ImagePayload.encodeReduced(choice.bytes);
        }
        final minutes = _selectedExpiryMinutes;
        export = await controller.prepareProtocolV3Outbound(
            recipient: recipient,
            carrierMode: V3ChatCarrierMode.text,
            text: payload,
            imageBody: body,
            expireAfter: minutes == null
                ? null
                : DateTime.now().millisecondsSinceEpoch ~/ 1000 + 60 * minutes,
            deleteAfterRead: _deleteAfterRead,
            backupExcluded: _excludeFromBackups);
      }
      if (!current() || export.remoteIdentityId != recipient.identityId) return;
      final Uint8List png;
      if (cover == null) {
        scope.release(inspect);
        inspect = null;
        png = body == null
            ? await compute(ImageCarrier.render, export.bundledText)
            : await compute(FullImage.render,
                (sealed: export.bundledText, body: body, source: null));
      } else {
        if (!mounted) return;
        // Seal only once. Changing the public image must never create a new
        // journal entry or advance the ratchet again.
        final approved = await reviewCover(
          context,
          scope: scope,
          sealed: export.bundledText,
          initial: cover,
          body: body,
          inspectSecret: inspect == null ? null : () => _inspectImage(inspect!),
          recipient: recipient.displayName,
          current: current,
          choose: (mode) => _chooseCover(current,
              secret: secretFile,
              replacing: mode,
              automatic: automaticCover,
              fullLength: body?.length),
          preview: (bytes) => _PhotoPreview(bytes: bytes),
          shareLabel: AppPlatform.isLinux
              ? _photoLabel('Salva PNG', 'Save PNG')
              : AppStrings.t(context, 'share'),
        );
        if (approved == null) return;
        png = approved;
      }
      scope.release(inspect);
      inspect = null;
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
      for (final pixels in [
        captured,
        prepared?.full,
        prepared?.corrected,
        prepared?.reduced,
        inspect
      ]) {
        scope.release(pixels);
      }
      if (cover != null) cover.rgb.fillRange(0, cover.rgb.length, 0);
      if (mounted) _setImageBusy(false);
    }
  }
}

class _PhotoPreview extends StatelessWidget {
  const _PhotoPreview({required this.bytes});
  final Uint8List bytes;
  @override
  Widget build(BuildContext context) => ClipRRect(
      borderRadius: BorderRadius.circular(10),
      child: ConstrainedBox(
          constraints: const BoxConstraints(maxHeight: 320, maxWidth: 320),
          child: PrivateImage(bytes)));
}
