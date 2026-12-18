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

import 'package:easy_localization/easy_localization.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'utils/app_platform.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import 'app.dart';
import 'core/legal/layergram_license_registry.dart';
import 'core/storage/ios_installation_boundary.dart';
import 'core/storage/local_database.dart';
import 'core/storage/local_identity_vault.dart';
import 'core/storage/local_storage_security_service.dart';
import 'core/storage/secure_storage.dart';
import 'l10n/app_strings.dart';
import 'features/system_keyboard/system_keyboard_runtime_entry.dart';

Future<void> runLayergramApp({
  List<Override> providerOverrides = const <Override>[],
}) async {
  WidgetsFlutterBinding.ensureInitialized();
  LayergramLicenseRegistry.register();
  await EasyLocalization.ensureInitialized();
  Future<void> start() async {
    bool ready = false;
    try {
      await _prepareStorage();
      ready = true;
    } catch (_) {
      // Never log plugin exceptions (which can include storage values).
    }
    runApp(
      EasyLocalization(
        supportedLocales: AppStrings.supportedLocales,
        path: 'assets/translations',
        fallbackLocale: const Locale('en'),
        useFallbackTranslations: true,
        child: !ready
            ? StorageRetryScreen(retry: start)
            : ProviderScope(
                overrides: providerOverrides,
                child: const LayergramApp(),
              ),
      ),
    );
  }

  await start();
}

Future<void> _prepareStorage() async {
  final secureStorage = SecureStorageService();
  await IosInstallationBoundary.prepareForCurrentPlatform(secureStorage);
  await LocalDatabase.init();
  if (AppPlatform.isIOS) {
    await const MethodChannel('layergram/local_storage')
        .invokeMethod<void>('excludeFromBackup');
    await IosInstallationBoundary.isolateKeyboardOrphanIfEmpty(
      secureStorage: secureStorage,
      isolate: () async {
        await const MethodChannel('layergram/keyboard_custody')
            .invokeMethod<void>('isolateOrphanForEmptyInstall');
      },
    );
  }
  final localIdentityVault = LocalIdentityVault(secureStorage: secureStorage);
  final localStorageSecurity = LocalStorageSecurityService(
    secureStorage: secureStorage,
    localIdentityVault: localIdentityVault,
  );
  await localStorageSecurity.ensureCurrentLayout();
}

class StorageRetryScreen extends StatefulWidget {
  const StorageRetryScreen({super.key, required this.retry});
  final Future<void> Function() retry;
  @override
  State<StorageRetryScreen> createState() => _StorageRetryScreenState();
}

class _StorageRetryScreenState extends State<StorageRetryScreen> {
  bool busy = false;
  @override
  Widget build(BuildContext context) => MaterialApp(
        locale: context.locale,
        supportedLocales: context.supportedLocales,
        localizationsDelegates: context.localizationDelegates,
        home: Builder(builder: _buildRetry),
      );

  Widget _buildRetry(BuildContext context) => Scaffold(
          body: Center(
              child: Column(mainAxisSize: MainAxisSize.min, children: [
        const Icon(Icons.lock_outline),
        Text(context.tr('storageUnavailable')),
        FilledButton(
            onPressed: busy
                ? null
                : () async {
                    setState(() => busy = true);
                    try {
                      await widget.retry();
                    } finally {
                      if (mounted) setState(() => busy = false);
                    }
                  },
            child: Text(context.tr('retry'))),
      ])));
}

void main() async {
  await runLayergramApp();
}

/// Headless AOT entrypoint for the opt-in autonomous system keyboard.
@pragma('vm:entry-point')
void layergramKeyboardMain() {
  runSystemKeyboardRuntime();
}
