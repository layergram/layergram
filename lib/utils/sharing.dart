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

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:share_plus/share_plus.dart';
import 'package:url_launcher/url_launcher.dart';

import '../core/crypto/stego_alphabet_v2.dart';
import '../core/providers.dart';
import '../l10n/app_strings.dart';
import 'app_platform.dart';
import 'sharing_android.dart' show AndroidShareApp, AndroidAppSelectorDialog;

export 'sharing_io.dart' if (dart.library.html) 'sharing_stub.dart';

typedef ExternalTextShare = Future<ShareResult> Function(
  BuildContext context,
  String text, {
  required bool forceStegoCover,
});

final externalTextShareProvider = Provider<ExternalTextShare>(
  (_) => (context, text, {required forceStegoCover}) => shareTextExternally(
        context,
        text,
        forceStegoCover: forceStegoCover,
      ),
);

/// Returns true if the text contains zero-width characters used for
/// Layergram steganographic encoding.
bool _containsSteganography(String text) {
  final runes = text.runes;
  // Check for both v1 and v2 payload alphabets
  for (final rune in runes) {
    if (StegoAlphabetV2.payloadRuneToValue.containsKey(rune) ||
        StegoAlphabetV2.noiseRunesSet.contains(rune) ||
        _isV1PayloadRune(rune)) {
      return true;
    }
  }
  return false;
}

/// Checks if a rune is from LMF v1 payload alphabet.
bool _isV1PayloadRune(int rune) {
  // LMF v1 payload alphabet: U+200B, U+200C, U+200D, U+2060
  return rune == 0x200B || rune == 0x200C || rune == 0x200D || rune == 0x2060;
}

Rect? sharePositionOriginForContext(BuildContext context) {
  final renderObject = context.findRenderObject();
  if (renderObject is! RenderBox || !renderObject.hasSize) {
    return null;
  }
  return renderObject.localToGlobal(Offset.zero) & renderObject.size;
}

bool isWhatsAppShareActivityType(String rawActivityType) {
  final normalized = rawActivityType.trim().toLowerCase();
  return normalized.isNotEmpty && normalized.contains('whatsapp');
}

@visibleForTesting
bool useAndroidSelector(String text, {required bool forceStegoCover}) {
  if (text.startsWith('layergram://m/') ||
      text.startsWith('m3.') ||
      text.startsWith('b3.')) {
    return true;
  }
  return !text.startsWith('layergram://') &&
      (forceStegoCover || _containsSteganography(text));
}

// SEND truncated invisible text on Android. VIEW leaves a draft for review.
@visibleForTesting
Future<bool> openWhatsAppDraft(String text) async {
  // The Android deep link truncated at 8,000 Unicode code points in
  // self-chat tests. This is separate from the portable v3 frame limit.
  if (text.isEmpty || text.runes.take(8001).length > 8000) return false;
  return _launchWhatsApp(text);
}

Future<bool> _launchWhatsApp(String? text) async {
  try {
    return await const MethodChannel('layergram/whatsapp')
            .invokeMethod<bool>(text == null ? 'open' : 'view', text) ??
        false;
  } on PlatformException {
    return false;
  } on MissingPluginException {
    return false;
  }
}

Future<ShareResult> shareTextExternally(
  BuildContext context,
  String text, {
  bool forceStegoCover = false,
}) async {
  final container = ProviderScope.containerOf(context);
  container.read(isSharingProvider.notifier).state = true;

  final ShareResult result;
  try {
    if (AppPlatform.isAndroid &&
        context.mounted &&
        useAndroidSelector(text, forceStegoCover: forceStegoCover)) {
      return await _shareTextAndroid(context, text);
    }
    result = await SharePlus.instance.share(
      ShareParams(
        text: text,
        sharePositionOrigin: sharePositionOriginForContext(context),
      ),
    );
  } finally {
    container.read(isSharingProvider.notifier).state = false;
  }

  if (AppPlatform.isIOS &&
      result.status == ShareResultStatus.success &&
      isWhatsAppShareActivityType(result.raw)) {
    // On iOS, WhatsApp pre-fills the compose field correctly but we still
    // deep-link to bring the app to foreground after the share sheet closes.
    final whatsappUri = Uri.parse('whatsapp://');
    if (await canLaunchUrl(whatsappUri)) {
      await Future<void>.delayed(const Duration(milliseconds: 250));
      await launchUrl(
        whatsappUri,
        mode: LaunchMode.externalApplication,
      );
    }
  }

  return result;
}

Future<ShareResult> _shareTextAndroid(BuildContext context, String text) async {
  // Show app selector dialog
  final selectedApp = await showDialog<AndroidShareApp>(
    context: context,
    builder: (context) => AndroidAppSelectorDialog(text: text),
  );

  if (selectedApp == null || !context.mounted) {
    // User cancelled
    return const ShareResult('', ShareResultStatus.dismissed);
  }

  if (selectedApp.isWhatsApp) {
    return shareToWhatsAppAndroid(context, text);
  }

  if (selectedApp.packageName == 'clipboard') {
    await Clipboard.setData(ClipboardData(text: text));
    return const ShareResult('clipboard', ShareResultStatus.success);
  }

  if (selectedApp.isStandardShare) {
    // For "Other apps", launch the standard Android share sheet
    return SharePlus.instance.share(
      ShareParams(
        text: text,
      ),
    );
  }

  // For other apps, share directly
  return selectedApp.share(text);
}

@visibleForTesting
Future<ShareResult> shareToWhatsAppAndroid(
    BuildContext context, String text) async {
  if (await openWhatsAppDraft(text)) {
    return const ShareResult('whatsapp', ShareResultStatus.success);
  }
  await Clipboard.setData(ClipboardData(text: text));
  if (context.mounted) await _showWhatsAppAndroidDialog(context);
  return const ShareResult('clipboard', ShareResultStatus.success);
}

Future<void> _showWhatsAppAndroidDialog(BuildContext context) async {
  if (!context.mounted) return;

  final openWhatsApp = await showDialog<bool>(
    context: context,
    barrierDismissible: false,
    builder: (dialogContext) => AlertDialog(
      title:
          Text(AppStrings.t(dialogContext, 'shareAndroidWhatsAppDialogTitle')),
      content: Text(
          AppStrings.t(dialogContext, 'shareAndroidWhatsAppDialogContent')),
      actions: [
        TextButton(
          onPressed: () => Navigator.of(dialogContext).pop(false),
          child: Text(
              AppStrings.t(dialogContext, 'shareAndroidWhatsAppDialogCancel')),
        ),
        TextButton(
          onPressed: () => Navigator.of(dialogContext).pop(true),
          child: Text(
              AppStrings.t(dialogContext, 'shareAndroidWhatsAppDialogOpen')),
        ),
      ],
    ),
  );

  if (openWhatsApp == true) {
    await _launchWhatsApp(null);
  }
}
