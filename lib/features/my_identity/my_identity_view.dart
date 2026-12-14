// Copyright 2026 Layergram
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

import 'dart:convert';
import 'dart:math' as math;

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:share_plus/share_plus.dart';

import '../../core/providers.dart';
import '../../l10n/app_strings.dart';
import '../../ui/passphrase_button.dart';
import '../../utils/qr_display_brightness_controller.dart';
import '../../utils/sharing.dart';
import 'identity_qr_code.dart';
import 'my_identity_controller.dart';

class MyIdentityView extends ConsumerStatefulWidget {
  const MyIdentityView({super.key});

  @override
  ConsumerState<MyIdentityView> createState() => _MyIdentityViewState();
}

class _MyIdentityViewState extends ConsumerState<MyIdentityView> {
  final _nameCtrl = TextEditingController();
  final _nameFocus = FocusNode();
  String? _originalName;
  String? _identityId;
  final _profileKey = GlobalKey();

  @override
  void dispose() {
    _nameCtrl.dispose();
    _nameFocus.dispose();
    super.dispose();
  }

  @override
  void initState() {
    super.initState();
    _nameFocus.addListener(() {
      if (!_nameFocus.hasFocus) {
        _saveDisplayName();
      }
    });
  }

  Future<void> _saveDisplayName() async {
    final newName = _nameCtrl.text.trim();
    final current = _originalName ?? '';
    if (newName.isEmpty) {
      _nameCtrl.text = current;
      return;
    }
    if (newName == current) return;
    await ref.read(myIdentityControllerProvider).updateDisplayName(newName);
    if (mounted) {
      setState(() {
        _originalName = newName;
      });
    }
  }

  Future<void> _shareQrImage(Object data) async {
    final messenger = ScaffoldMessenger.of(context);
    final isEmpty = switch (data) {
      final String value => value.trim().isEmpty,
      final Uint8List value => value.isEmpty,
      _ => true,
    };
    if (isEmpty) {
      messenger.showSnackBar(
        SnackBar(
          content: Text(AppStrings.t(context, 'identityQrImageUnavailable')),
        ),
      );
      return;
    }

    final container = ProviderScope.containerOf(context);
    container.read(isSharingProvider.notifier).state = true;
    try {
      final bytes = await renderIdentityQrPng(data);
      if (bytes == null || bytes.isEmpty) {
        if (!mounted) return;
        messenger.showSnackBar(
          SnackBar(
            content: Text(AppStrings.t(context, 'identityQrImageShareFailed')),
          ),
        );
        return;
      }
      if (!mounted) return;
      await SharePlus.instance.share(
        ShareParams(
          files: [
            XFile.fromData(
              bytes,
              mimeType: 'image/png',
              name: 'layergram-identity-qr.png',
            ),
          ],
          text: AppStrings.t(context, 'identityQrImageShareText'),
          subject: AppStrings.t(context, 'identityQrImageShareSubject'),
          sharePositionOrigin: sharePositionOriginForContext(context),
        ),
      );
    } catch (_) {
      if (!mounted) return;
      messenger.showSnackBar(
        SnackBar(
          content: Text(AppStrings.t(context, 'identityQrImageShareFailed')),
        ),
      );
    } finally {
      container.read(isSharingProvider.notifier).state = false;
    }
  }

  Future<void> _showQrActions(Object data) async {
    final brightness = QrDisplayBrightnessController();
    await brightness.enhance();
    if (!mounted) {
      await brightness.restore();
      return;
    }
    try {
      await showModalBottomSheet<void>(
        context: context,
        isScrollControlled: true,
        useSafeArea: true,
        constraints: const BoxConstraints(maxWidth: 840),
        showDragHandle: false,
        backgroundColor: Colors.white,
        barrierColor: Colors.white,
        builder: (sheetContext) => SafeArea(
          child: Padding(
            key: const ValueKey('identity-qr-actions-sheet'),
            padding: const EdgeInsets.all(12),
            child: LayoutBuilder(builder: (context, bounds) {
              final side =
                  bounds.maxWidth >= 500 && bounds.maxWidth > bounds.maxHeight;
              final maxQrSize =
                  data is Uint8List ? identityQrV3MaxPreviewSize : 360.0;
              final size = math.min(
                  maxQrSize,
                  math.min(
                    side ? bounds.maxWidth * .6 : bounds.maxWidth,
                    side ? bounds.maxHeight : bounds.maxHeight * .74,
                  ));
              final qr = Semantics(
                image: true,
                label: AppStrings.t(context, 'identityQrActionsTitle'),
                child: IdentityQrCode(
                    data: data,
                    size: size,
                    color: Colors.black,
                    backgroundColor: Colors.white),
              );
              final controls =
                  ListView(shrinkWrap: true, primary: false, children: [
                ListTile(
                  contentPadding: const EdgeInsets.symmetric(horizontal: 8),
                  iconColor: Colors.black,
                  textColor: Colors.black,
                  leading: const Icon(Icons.file_download_outlined),
                  title: Text(AppStrings.t(context, 'shareOrSaveQrImage')),
                  onTap: () async {
                    Navigator.of(sheetContext).pop();
                    await _shareQrImage(data);
                  },
                ),
                TextButton(
                    style: TextButton.styleFrom(foregroundColor: Colors.black),
                    onPressed: () => Navigator.pop(sheetContext),
                    child: Text(
                        MaterialLocalizations.of(context).closeButtonLabel)),
              ]);
              return Flex(
                  direction: side ? Axis.horizontal : Axis.vertical,
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    qr,
                    const SizedBox(width: 12, height: 8),
                    Flexible(child: controls),
                  ]);
            }),
          ),
        ),
      );
    } finally {
      await brightness.restore();
    }
  }

  @override
  Widget build(BuildContext context) {
    final presentedIdentity = ref.watch(presentedLocalIdentityProvider);

    return Scaffold(
      backgroundColor: Colors.transparent,
      appBar: AppBar(
        title: Text(AppStrings.t(context, 'myIdentity')),
        actions: const [PassphraseButton(), SizedBox(width: 8)],
      ),
      body: presentedIdentity.when(
        loading: () => const Center(child: CircularProgressIndicator()),
        error: (error, stackTrace) => _IdentityUnavailable(
          onRetry: () => ref.invalidate(presentedLocalIdentityProvider),
        ),
        data: (local) {
          if (local == null) {
            return _IdentityUnavailable(
              onRetry: () => ref.invalidate(presentedLocalIdentityProvider),
            );
          }

          if (_identityId != local.identityId ||
              _originalName != local.displayName) {
            _identityId = local.identityId;
            _nameCtrl.text = local.displayName;
            _originalName = local.displayName;
          }
          final payload =
              ref.read(myIdentityControllerProvider).identityQrPayload(local);
          final data = payload is Uint8List ? payload : jsonEncode(payload);
          final profile = Card(
            key: _profileKey,
            child: Padding(
              padding: const EdgeInsets.all(16),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Shortcuts(
                    shortcuts: {
                      const SingleActivator(LogicalKeyboardKey.escape):
                          const ActivateIntent(),
                    },
                    child: Actions(
                      actions: {
                        ActivateIntent: CallbackAction<ActivateIntent>(
                          onInvoke: (_) {
                            _nameCtrl.text = _originalName ?? _nameCtrl.text;
                            return null;
                          },
                        ),
                      },
                      child: TextField(
                        controller: _nameCtrl,
                        focusNode: _nameFocus,
                        onSubmitted: (_) => _saveDisplayName(),
                        decoration: InputDecoration(
                          labelText: AppStrings.t(context, 'displayNameLabel'),
                          hintText: AppStrings.t(context, 'displayNameHint'),
                          border: const OutlineInputBorder(),
                          suffixIcon: IconButton(
                            tooltip: AppStrings.t(context, 'saveDisplayName'),
                            icon: const Icon(Icons.check_circle_outline),
                            onPressed: () {
                              _saveDisplayName();
                              _nameFocus.unfocus();
                            },
                          ),
                        ),
                      ),
                    ),
                  ),
                  const SizedBox(height: 12),
                  SelectableText(
                      '${AppStrings.t(context, 'identityIdLabel')}: ${local.identityId}'),
                  const SizedBox(height: 8),
                  SelectableText(
                      '${AppStrings.t(context, 'fingerprintLabel')}: ${local.fingerprint}'),
                ],
              ),
            ),
          );
          return SafeArea(child: LayoutBuilder(builder: (context, bounds) {
            final wide = bounds.maxWidth >=
                580 *
                    (MediaQuery.textScalerOf(context).scale(14) / 14)
                        .clamp(1, 1.5);
            final qr = Card(
                child: Padding(
                    padding: const EdgeInsets.all(12),
                    child: LayoutBuilder(builder: (context, constraints) {
                      final qrSize = math.min(
                          constraints.maxWidth - 16,
                          data is Uint8List
                              ? identityQrV3MaxPreviewSize
                              : 220.0);
                      return Column(
                        mainAxisSize: MainAxisSize.min,
                        children: [
                          Text(AppStrings.t(context, 'shareQrHint'),
                              textAlign: TextAlign.center),
                          const SizedBox(height: 8),
                          Tooltip(
                            message:
                                AppStrings.t(context, 'identityQrActionHint'),
                            child: Semantics(
                              button: true,
                              label:
                                  AppStrings.t(context, 'identityQrActionHint'),
                              child: InkWell(
                                borderRadius: BorderRadius.circular(18),
                                onTap: () => _showQrActions(data),
                                onLongPress: () => _showQrActions(data),
                                child: Padding(
                                  padding: const EdgeInsets.all(8),
                                  child: IdentityQrCode(
                                    data: data,
                                    size: qrSize,
                                    color: data is Uint8List
                                        ? Colors.black
                                        : Theme.of(
                                            context,
                                          ).colorScheme.onSurface,
                                    backgroundColor: data is Uint8List
                                        ? Colors.white
                                        : Colors.transparent,
                                  ),
                                ),
                              ),
                            ),
                          ),
                          const SizedBox(height: 8),
                          TextButton.icon(
                            onPressed: () => _showQrActions(data),
                            icon: const Icon(Icons.file_download_outlined),
                            label: Text(
                                AppStrings.t(context, 'shareOrSaveQrImage')),
                          ),
                        ],
                      );
                    })));
            final actions = Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Row(
                  children: [
                    Expanded(
                      child: FilledButton.tonal(
                        style: FilledButton.styleFrom(
                          padding: const EdgeInsets.symmetric(
                            horizontal: 16,
                            vertical: 16,
                          ),
                        ),
                        onPressed: () async {
                          final messenger = ScaffoldMessenger.of(context);
                          final successMsg =
                              AppStrings.t(context, 'identityLinkCopied');
                          final link = await ref
                              .read(myIdentityControllerProvider)
                              .identityShareLink();
                          await ref
                              .read(clipboardServiceProvider)
                              .writeText(link);
                          if (!context.mounted) return;
                          messenger.showSnackBar(
                            SnackBar(
                              content: Text(successMsg),
                            ),
                          );
                        },
                        child:
                            Text(AppStrings.t(context, 'copyIdentityAsLink')),
                      ),
                    ),
                    const SizedBox(width: 8),
                    Tooltip(
                      message: AppStrings.t(context, 'shareContactTooltip'),
                      child: FilledButton.tonal(
                        style: FilledButton.styleFrom(
                          minimumSize: const Size.square(48),
                          padding: const EdgeInsets.symmetric(
                            horizontal: 12,
                            vertical: 16,
                          ),
                        ),
                        onPressed: () async {
                          final link = await ref
                              .read(myIdentityControllerProvider)
                              .identityShareLink();
                          if (link.isEmpty || !context.mounted) {
                            return;
                          }
                          await shareTextExternally(context, link);
                        },
                        child: const Icon(Icons.ios_share_outlined),
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 8),
                OutlinedButton.icon(
                  onPressed: () async {
                    final messenger = ScaffoldMessenger.of(context);
                    final block = await ref
                        .read(myIdentityControllerProvider)
                        .identityShareBlock();
                    await ref.read(clipboardServiceProvider).writeText(block);
                    if (!context.mounted) return;
                    messenger.showSnackBar(
                      SnackBar(
                        content:
                            Text(AppStrings.t(context, 'identityTextCopied')),
                      ),
                    );
                  },
                  icon: const Icon(Icons.content_copy_outlined),
                  label: Text(AppStrings.t(context, 'copyIdentityAsText')),
                ),
                const SizedBox(height: 8),
                Text(
                  AppStrings.t(context, 'recoveryPhraseWarning1'),
                  textAlign: TextAlign.center,
                ),
                const SizedBox(height: 6),
                Text(
                  AppStrings.t(context, 'recoveryPhraseWarning2'),
                  textAlign: TextAlign.center,
                  style: const TextStyle(fontSize: 13),
                ),
                const SizedBox(height: 6),
                OutlinedButton(
                  onPressed: () async {
                    final t = AppStrings.t;
                    final reason = t(context, 'unlockWithBiometricsPrompt');
                    final lockEnabled =
                        await ref.read(appLockServiceProvider).isEnabled();
                    if (lockEnabled) {
                      if (!context.mounted) return;
                      final ok = await ref
                          .read(appLockServiceProvider)
                          .authenticate(reason: reason);
                      if (!ok) return;
                    }

                    final phrase = await ref
                            .read(identityManagerProvider)
                            .getRecoveryPhrase() ??
                        '';
                    if (!context.mounted) return;
                    await showDialog(
                      context: context,
                      builder: (ctx) => AlertDialog(
                        scrollable: true,
                        title: Text(t(ctx, 'recoveryPhraseLabel')),
                        content: SelectableText(phrase),
                        actions: [
                          FilledButton(
                            onPressed: () => Navigator.of(ctx).pop(),
                            child: Text(t(ctx, 'continueLabel')),
                          ),
                        ],
                      ),
                    );
                  },
                  child: Text(AppStrings.t(context, 'showRecoveryPhrase')),
                ),
              ],
            );

            final share = Card(
                child: Padding(
                    padding: const EdgeInsets.all(16),
                    child: Column(children: [
                      Text(AppStrings.t(context, 'shareLinkHeading'),
                          textAlign: TextAlign.center,
                          style: Theme.of(context).textTheme.titleMedium),
                      const SizedBox(height: 12),
                      actions,
                    ])));
            return ListView(padding: const EdgeInsets.all(12), children: [
              if (wide)
                Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
                  Expanded(child: qr),
                  const SizedBox(width: 12),
                  Expanded(
                      child: Column(children: [
                    profile,
                    const SizedBox(height: 12),
                    share
                  ])),
                ])
              else ...[
                qr,
                const SizedBox(height: 12),
                profile,
                const SizedBox(height: 12),
                share
              ],
            ]);
          }));
        },
      ),
    );
  }
}

class _IdentityUnavailable extends StatelessWidget {
  const _IdentityUnavailable({required this.onRetry});

  final VoidCallback onRetry;

  @override
  Widget build(BuildContext context) {
    final colorScheme = Theme.of(context).colorScheme;
    return Center(
      child: SingleChildScrollView(
        padding: const EdgeInsets.all(24),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            Icon(
              Icons.person_off_outlined,
              size: 44,
              color: colorScheme.error,
            ),
            const SizedBox(height: 12),
            Text(
              AppStrings.t(context, 'noActiveIdentity'),
              textAlign: TextAlign.center,
              style: Theme.of(context).textTheme.titleMedium,
            ),
            const SizedBox(height: 16),
            FilledButton.icon(
              onPressed: onRetry,
              icon: const Icon(Icons.refresh),
              label: Text(AppStrings.t(context, 'retry')),
            ),
          ],
        ),
      ),
    );
  }
}
