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
import 'dart:math';
import 'dart:typed_data';

import 'package:flutter/gestures.dart';
import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:url_launcher/url_launcher.dart';

import '../core/providers.dart';
import '../l10n/app_strings.dart';

/// Standalone passphrase toggle button.
///
/// When tapped while inactive, shows a dialog to enter a passphrase and
/// derives ephemeral keys.  When tapped while active, asks for confirmation
/// and destroys the passphrase-derived keys.
///
/// The button is excluded from keyboard focus traversal so it does not
/// interfere with the existing Tab/Shift+Tab order in the composer.
class PassphraseButton extends ConsumerWidget {
  const PassphraseButton({super.key, this.iconSize = 20});

  final double iconSize;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final isActive = ref.watch(isPassphraseActiveProvider);
    final t = AppStrings.t;
    final theme = Theme.of(context);

    return ExcludeFocus(
      child: Tooltip(
        message: t(context, 'passphrase'),
        child: Material(
          color: Colors.transparent,
          child: InkWell(
            borderRadius: BorderRadius.circular(20),
            onTap: () => isActive
                ? _confirmDeactivate(context, ref)
                : _showActivateDialog(context, ref),
            child: Padding(
              padding: const EdgeInsets.all(8),
              child: Icon(
                Icons.key,
                size: iconSize,
                color: theme.colorScheme.onSurfaceVariant,
              ),
            ),
          ),
        ),
      ),
    );
  }

  Future<void> _showActivateDialog(BuildContext context, WidgetRef ref) async {
    final result = await showDialog<String>(
      context: context,
      builder: (ctx) => const _PassphraseDialog(),
    );

    if (result == null || result.isEmpty) return;
    if (!context.mounted || ref.read(appNeedsUnlockProvider)) return;

    final local = await ref.read(identityManagerProvider).getLocalIdentity();
    if (local == null || !context.mounted || ref.read(appNeedsUnlockProvider)) {
      return;
    }

    await ref.read(passphraseProvider.notifier).activate(
          local.mnemonic,
          result,
          displayName: local.displayName,
        );

    // Start the passphrase timeout controller (§11.3)
    final prefs = ref.read(passphrasePreferencesProvider);
    final tc = ref.read(fsPassphraseTimeoutControllerProvider);
    tc.configure(
      timeout: prefs.timeout,
      expelOnScreenLock: prefs.expelOnScreenLock,
    );
    tc.start();
  }

  Future<void> _confirmDeactivate(BuildContext context, WidgetRef ref) async {
    final t = AppStrings.t;
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Text(t(ctx, 'passphraseDeactivateTitle')),
        content: Text(t(ctx, 'passphraseDeactivateBody')),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(ctx).pop(false),
            child: Text(t(ctx, 'cancel')),
          ),
          TextButton(
            onPressed: () => Navigator.of(ctx).pop(true),
            child: Text(t(ctx, 'confirm')),
          ),
        ],
      ),
    );

    if (confirmed == true) {
      ref.read(fsPassphraseTimeoutControllerProvider).stop();

      // Enforce history mode on manual deactivation (§12.2)
      final pp = ref.read(passphraseProvider);
      final prefs = ref.read(passphrasePreferencesProvider);
      final keyTag = pp.keyTag;
      if (keyTag != null) {
        await ref.read(fsHistoryModeEnforcementProvider).onPassphraseExpelled(
              historyMode: prefs.historyMode,
              fsPersistence: prefs.fsPersistence,
              identityContext: keyTag,
            );
      }

      await ref.read(passphraseProvider.notifier).deactivate();
    }
  }
}

class _PassphraseDialog extends ConsumerStatefulWidget {
  const _PassphraseDialog();

  @override
  ConsumerState<_PassphraseDialog> createState() => _PassphraseDialogState();
}

class _PassphraseDialogState extends ConsumerState<_PassphraseDialog> {
  late final TextEditingController _controller;
  bool _obscureText = true;
  bool _generated = false;
  final _confirmation = TextEditingController();

  void _generate() {
    if (_controller.text.isNotEmpty || ref.read(appNeedsUnlockProvider)) return;
    final random = Random.secure();
    final bytes = Uint8List(16);
    try {
      for (var i = 0; i < bytes.length; i++) {
        bytes[i] = random.nextInt(256);
      }
      _controller.text = base64Url.encode(bytes).replaceAll('=', '');
      setState(() => _generated = true);
    } finally {
      bytes.fillRange(0, bytes.length, 0);
    }
  }

  bool get _confirmed => !_generated || _confirmation.text == _controller.text;

  void _submit() {
    final value = _controller.text.trim();
    if (value.isEmpty || !_confirmed || ref.read(appNeedsUnlockProvider)) {
      return;
    }
    _controller.clear();
    _confirmation.clear();
    Navigator.of(context).pop(value);
  }

  @override
  void initState() {
    super.initState();
    _controller = TextEditingController();
  }

  @override
  void dispose() {
    _confirmation.dispose();
    _controller.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final t = AppStrings.t;
    final theme = Theme.of(context);
    ref.listen<bool>(appNeedsUnlockProvider, (_, locked) {
      if (!locked) return;
      _controller.clear();
      _confirmation.clear();
      setState(() {
        _generated = false;
        _obscureText = true;
      });
    });
    final locked = ref.watch(appNeedsUnlockProvider);
    return AlertDialog(
      title: Text(t(context, 'passphrase')),
      content: SingleChildScrollView(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            TextField(
              autocorrect: false,
              enableSuggestions: false,
              enableIMEPersonalizedLearning: false,
              autofillHints: null,
              smartDashesType: SmartDashesType.disabled,
              smartQuotesType: SmartQuotesType.disabled,
              enabled: !locked,
              controller: _controller,
              onChanged: (value) {
                if (value.isEmpty) {
                  _generated = false;
                  _confirmation.clear();
                }
                setState(() {});
              },
              obscureText: _obscureText,
              autofocus: true,
              decoration: InputDecoration(
                hintText: t(context, 'passphraseHint'),
                suffixIcon: IconButton(
                  icon: Icon(
                    _obscureText ? Icons.visibility : Icons.visibility_off,
                    color: theme.colorScheme.onSurfaceVariant,
                  ),
                  onPressed: () {
                    setState(() {
                      _obscureText = !_obscureText;
                    });
                  },
                ),
              ),
              onSubmitted: (_) => _submit(),
            ),
            if (!locked && _controller.text.isEmpty)
              TextButton.icon(
                  onPressed: _generate,
                  icon: const Icon(Icons.casino_outlined),
                  label: Text(t(context, 'passphraseGenerate'))),
            if (_generated)
              TextField(
                autocorrect: false,
                enableSuggestions: false,
                enableIMEPersonalizedLearning: false,
                autofillHints: null,
                smartDashesType: SmartDashesType.disabled,
                smartQuotesType: SmartQuotesType.disabled,
                controller: _confirmation,
                obscureText: true,
                decoration: InputDecoration(labelText: t(context, 'confirm')),
                onChanged: (_) => setState(() {}),
                onSubmitted: (_) => _submit(),
              ),
            const SizedBox(height: 16),
            RichText(
              text: TextSpan(
                style: theme.textTheme.bodySmall?.copyWith(
                  color: theme.colorScheme.onSurfaceVariant,
                ),
                children: [
                  TextSpan(text: t(context, 'passphraseWarning')),
                  TextSpan(
                    text: t(context, 'passphraseLearnMore'),
                    style: TextStyle(
                      color: theme.colorScheme.primary,
                      decoration: TextDecoration.underline,
                    ),
                    recognizer: TapGestureRecognizer()
                      ..onTap = () {
                        launchUrl(
                          Uri.parse('https://layergram.app/deniability.html'),
                          mode: LaunchMode.externalApplication,
                        );
                      },
                  ),
                ],
              ),
            ),
          ],
        ),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.of(context).pop(),
          child: Text(t(context, 'cancel')),
        ),
        TextButton(
          onPressed: locked || !_confirmed ? null : _submit,
          child: Text(t(context, 'passphraseActivate')),
        ),
      ],
    );
  }
}
