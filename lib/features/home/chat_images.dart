part of 'chat_view.dart';

enum _ImageQuality { automatic, original, compact }

enum _ImageAction { scan, capture, send, receive, retry }

enum _PhotoTransport { colors, cover }

// Keep only a temporary fingerprint for duplicate checks across cover changes.
Digest _fileFingerprint(Uint8List bytes) => sha256.convert(bytes);

extension _ChatImages on ChatViewState {
  Future<void> _confirmKeyboardPhoto(
      KeyboardPhotoSource source, Future<void> settingsReady) async {
    final scope = _imageScope;
    final contact = widget.contact;
    bool current() =>
        mounted &&
        scope.active &&
        identical(_imageScope, scope) &&
        !ref.read(appNeedsUnlockProvider) &&
        !ref.read(passphraseProvider).isActive &&
        ModalRoute.of(context)?.isCurrent == true;
    await settingsReady;
    if (!mounted || !current()) return;
    final camera = source == KeyboardPhotoSource.camera;
    final accepted = await scope.show<bool>(
        context: context,
        builder: (ctx) => AdaptiveDialog(
              title: Text(PhotoLabel.encrypted.of(context)),
              content: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(contact.displayName,
                        style: Theme.of(ctx).textTheme.titleMedium),
                    Text(contact.fingerprint),
                  ]),
              actions: [
                TextButton(
                    onPressed: () => Navigator.pop(ctx),
                    child:
                        Text(MaterialLocalizations.of(ctx).cancelButtonLabel)),
                FilledButton.icon(
                    onPressed: () => Navigator.pop(ctx, true),
                    icon: Icon(camera
                        ? Icons.camera_alt_outlined
                        : Icons.photo_library_outlined),
                    label: Text(camera
                        ? PhotoLabel.take.of(context)
                        : PhotoLabel.choose.of(context))),
              ],
            ));
    if (accepted != true || !current()) return;
    final saved = await ref
        .read(identitiesRepositoryProvider)
        .getRemoteById(contact.identityId);
    if (!current() ||
        saved == null ||
        saved.fingerprint != contact.fingerprint ||
        saved.publicIdentityBase64 != contact.publicIdentityBase64) {
      return;
    }
    await _imageAction(camera ? _ImageAction.capture : _ImageAction.send);
  }

  Future<void> _inspectImage(Uint8List bytes) async {
    if (!mounted) return;
    await _imageScope.show<void>(
        context: context,
        builder: (ctx) => Dialog.fullscreen(
            child: Scaffold(
                appBar: AppBar(
                    leading: CloseButton(onPressed: () => Navigator.pop(ctx)),
                    title: Text(PhotoLabel.inspect.of(context))),
                body: InteractiveViewer(
                    minScale: 1,
                    maxScale: 16,
                    child: Center(child: PrivateImage(bytes))))));
  }

  Future<void> _openAttachment(MessageRecord message) async {
    if (!mounted || _openingImage || (_exporting && !_receivingImage) || message.isDeleted) {
      return;
    }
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
        _showComposerFailureSnackbar(PhotoLabel.unavailable.of(context));
      }
    } finally {
      expiry?.cancel();
      _openingImage = false;
      scope.release(bytes);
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
    var advanced = false;
    var rectify = false;
    final reduced = plan.reduced;
    final kind = switch (plan.kind) {
      ImageKind.document => PhotoLabel.document.of(context),
      ImageKind.graphics => PhotoLabel.graphic.of(context),
      ImageKind.photo => PhotoLabel.photograph.of(context),
      ImageKind.uncertain => PhotoLabel.mixed.of(context),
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
              final full = quality == _ImageQuality.original;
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

              return AdaptiveDialog(
                title: Text(recipient),
                leading: bytes == null
                    ? null
                    : InkWell(
                        onTap: () => _inspectImage(bytes),
                        child: _PhotoPreview(bytes: bytes)),
                content: Column(mainAxisSize: MainAxisSize.min, children: [
                  if (!advanced)
                    TextButton.icon(
                        icon: const Icon(Icons.tune),
                        onPressed: () => update(() => advanced = true),
                        label: Text(PhotoLabel.options.of(context)))
                  else ...[
                    Text('$kind · ${plan.width} × ${plan.height}'),
                    DropdownButton<_ImageQuality>(
                        isExpanded: true,
                        value: quality,
                        items: [
                          DropdownMenuItem(
                              value: _ImageQuality.automatic,
                              child: Text(PhotoLabel.automatic.of(context))),
                          DropdownMenuItem(
                              value: _ImageQuality.original,
                              child: Text(PhotoLabel.full.of(context))),
                          DropdownMenuItem(
                              value: _ImageQuality.compact,
                              child: Text(PhotoLabel.reduced.of(context))),
                        ],
                        onChanged: (v) {
                          if (v != null) update(() => quality = v);
                        }),
                  ],
                  if (full && plan.corrected != null)
                    CheckboxListTile(
                        contentPadding: EdgeInsets.zero,
                        value: rectify,
                        onChanged: (v) => update(() => rectify = v ?? false),
                        title: Text(PhotoLabel.crop.of(context))),
                  if (bytes != null) ...[
                    TextButton.icon(
                        icon: const Icon(Icons.zoom_in),
                        onPressed: () => _inspectImage(bytes),
                        label: Text(PhotoLabel.inspectSecret.of(context))),
                    Text(full
                        ? PhotoLabel.originalFile.of(context)
                        : PhotoLabel.checkReduced.of(context)),
                  ] else
                    Text(PhotoLabel.tooLarge.of(context)),
                  if (advanced) ...[
                    const SizedBox(height: 10),
                    Text(active
                        ? PhotoLabel.ratchet.of(context)
                        : PhotoLabel.bootstrap.of(context)),
                  ],
                ]),
                actions: [
                  TextButton(
                      onPressed: () => Navigator.pop(ctx),
                      child: Text(
                          MaterialLocalizations.of(ctx).cancelButtonLabel)),
                  OutlinedButton(
                      onPressed: bytes == null
                          ? null
                          : () => accept(_PhotoTransport.cover),
                      child: Text(PhotoLabel.chooseCover.of(context))),
                  FilledButton.icon(
                      icon: const Icon(Icons.grid_on),
                      onPressed: bytes == null
                          ? null
                          : () => accept(_PhotoTransport.colors),
                      label: Text(PhotoLabel.exportGrid.of(context))),
                ],
              );
            }));
  }

  Widget _imageMenu() => PopupMenuButton<_ImageAction>(
        tooltip: PhotoLabel.menu.of(context),
        icon: _exporting
            ? const SizedBox.square(
                dimension: 18, child: CircularProgressIndicator(strokeWidth: 2))
            : const Icon(Icons.image_outlined),
        enabled: !_sending && !_exporting,
        onSelected: _imageAction,
        itemBuilder: (_) => [
          if (!AppPlatform.isWeb) ...[
            _imageItem(_ImageAction.capture, Icons.camera_alt_outlined,
                PhotoLabel.take.of(context)),
            _imageItem(_ImageAction.scan, Icons.document_scanner_outlined,
                PhotoLabel.scan.of(context)),
          ],
          _imageItem(_ImageAction.send, Icons.photo_library_outlined,
              PhotoLabel.send.of(context)),
          _imageItem(_ImageAction.receive, Icons.image_search_outlined,
              PhotoLabel.receive.of(context)),
        ],
      );

  PopupMenuItem<_ImageAction> _imageItem(
          _ImageAction action, IconData icon, String label) =>
      PopupMenuItem(
          value: action,
          child: Row(mainAxisSize: MainAxisSize.min, children: [
            Icon(icon, size: 20),
            const SizedBox(width: 12),
            Flexible(child: Text(label)),
          ]));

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
    return PrivatePhoto.writableFrame(await file.readAsBytes());
  }

  Future<Uint8List?> _capturePhoto({bool scan = false}) async {
    final scope = _imageScope;
    if (!AppPlatform.isAndroid && !AppPlatform.isIOS) {
      return showWebcamDialog(context, scope: scope, scan: scan);
    }
    scope.cancelCapture = () => unawaited(PrivatePhoto.cancel());
    try {
      final bytes = await PrivatePhoto.capture(
        (scan ? PhotoLabel.scan : PhotoLabel.take).of(context),
        scan: scan,
        closeLabel: MaterialLocalizations.of(context).closeButtonLabel,
        switchLabel: PhotoLabel.switchCamera.of(context),
      );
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
      // Cancelling the system picker only abandons this cover. The loop
      // checks the original identity and session before showing another one.
      if (bytes == null) continue;
      try {
        if (!current()) return null;
        if (secret != null &&
            secret == await compute(_fileFingerprint, bytes)) {
          if (!mounted || !current()) return null;
          if (replacing != null) throw const FormatException('Duplicate cover');
          _showComposerFailureSnackbar(PhotoLabel.unsafeCover.of(context));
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
            _showComposerFailureSnackbar(PhotoLabel.coverLimits.of(context));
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
    _setImageBusy(true, receiving: action == _ImageAction.receive);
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
                          child: Text(PhotoLabel.fullRetry.of(context))),
                    SimpleDialogOption(
                        onPressed: () =>
                            Navigator.pop(ctx, _PhotoTransport.cover),
                        child: Text(PhotoLabel.chooseCover.of(context))),
                    SimpleDialogOption(
                        onPressed: () =>
                            Navigator.pop(ctx, _PhotoTransport.colors),
                        child: Text(PhotoLabel.exportGrid.of(context))),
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
          automaticCover = !fullRetry;
          cover = await _chooseCover(current,
              automatic: automaticCover, fullLength: body?.length);
          if (cover == null || !current()) return;
        }
      } else {
        final Uint8List bytes;
        if (action == _ImageAction.capture || action == _ImageAction.scan) {
          try {
            captured = await _capturePhoto(scan: action == _ImageAction.scan);
          } on PlatformException catch (e) {
            if (mounted && current()) {
              _showComposerFailureSnackbar(e.code == 'denied'
                  ? PhotoLabel.permission.of(context)
                  : PhotoLabel.cameraUnavailable.of(context));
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
          late final ImagePacket carrier;
          try {
            carrier = await ImageTransfer.readCarrier(bytes);
          } on FormatException {
            if (mounted && current()) {
              _showComposerFailureSnackbar(PhotoLabel.unreadable.of(context));
            }
            return;
          }
          if (!current()) return;
          final outcome = await controller
              .receiveImage(carrier.sealed, recipient, body: carrier.body);
          if (!mounted || !current()) return;
          refreshAfterDecodedMessage();
          if (outcome?.v3Inbound?.status ==
              V3ChatInboundStatus.committedReplay) {
            _showComposerFailureSnackbar(PhotoLabel.duplicate.of(context));
            return;
          }
          if (outcome?.kind != DecodeKind.success) {
            throw const FormatException();
          }
          return;
        }
        final status = await controller.protocolV3SecurityStatus(recipient);
        if (!mounted || !current()) return;
        if (status == null ||
            status.phase == V3ChatContactSecurityPhase.recoveryRequired) {
          throw StateError('Session unavailable');
        }
        if (status.selectedMode == V3HandshakeMode.maximum &&
            !status.isActive) {
          _showComposerFailureSnackbar(PhotoLabel.maximum.of(context));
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
        var choice = await _chooseQuality(
            plan, recipient.displayName, status.activeSessionCount > 0);
        while (choice != null && choice.transport == _PhotoTransport.cover) {
          if (!current()) return;
          cover = await _chooseCover(current,
              secret: secretFile,
              fullLength: choice.full ? choice.bytes.length + 28 : null,
              automatic: choice.automatic);
          if (!current()) return;
          if (cover != null) break;
          // Back from the cover sheet returns to the original secret preview.
          choice = await _chooseQuality(
              plan, recipient.displayName, status.activeSessionCount > 0);
        }
        if (choice == null || !mounted || !current()) return;
        automaticCover = choice.automatic;
        inspect = choice.bytes;
        for (final unused in [plan.full, plan.corrected, plan.reduced]) {
          if (!identical(unused, inspect)) scope.release(unused);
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
      var copy = false;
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
          onCopy: ImageTransfer.supported ? () => copy = true : null,
          shareLabel: AppPlatform.isLinux
              ? PhotoLabel.save.of(context)
              : AppStrings.t(context, 'share'),
        );
        if (approved == null) return;
        png = approved;
      }
      scope.release(inspect);
      inspect = null;
      if (!mounted || !current()) return;
      if (cover == null && ImageTransfer.supported) {
        final choice = await scope.show<bool>(
          context: context,
          builder: (ctx) => AdaptiveDialog(
            title: Text(PhotoLabel.encrypted.of(ctx)),
            content: Text(recipient.displayName),
            actions: [
              TextButton(
                  onPressed: () => Navigator.pop(ctx),
                  child: Text(MaterialLocalizations.of(ctx).cancelButtonLabel)),
              OutlinedButton.icon(
                  onPressed: () => Navigator.pop(ctx, true),
                  icon: const Icon(Icons.copy_outlined, size: 20),
                  label: Text(AppStrings.t(ctx, 'copy'))),
              FilledButton.icon(
                  onPressed: () => Navigator.pop(ctx, false),
                  icon:
                      Icon(AppPlatform.isLinux ? Icons.save : Icons.ios_share_outlined, size: 20),
                  label: Text(AppPlatform.isLinux
                      ? PhotoLabel.save.of(ctx)
                      : AppStrings.t(ctx, 'share'))),
            ],
          ),
        );
        if (choice == null || !mounted || !current()) return;
        copy = choice;
      }
      if (copy) {
        await ImageTransfer.copy(png);
        if (!mounted || !current()) return;
        await controller.markProtocolV3Exported(export);
        if (mounted && current()) {
          ScaffoldMessenger.of(context).showSnackBar(SnackBar(
              content: Text(AppStrings.t(context, 'messageCopiedClipboard'))));
        }
        return;
      }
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
            ? PhotoLabel.receiveFailed.of(context)
            : PhotoLabel.failed.of(context));
      }
    } finally {
      if (mounted) _setImageBusy(false);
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
