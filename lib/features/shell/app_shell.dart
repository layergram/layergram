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

import '../../core/capabilities/chat_folders_capability.dart';
import '../../core/providers.dart';
import '../../l10n/app_strings.dart';
import '../../ui/adaptive_layout.dart';
import '../../utils/app_platform.dart';
import '../home/home_view.dart';
import '../identity_migration_notice/identity_migration_notice_controller.dart';
import '../identity_migration_notice/identity_migration_notice_service.dart';
import '../identities/add_identity_view.dart';
import '../identities/identities_list_view.dart';
import '../my_identity/my_identity_view.dart';
import '../settings/settings_view.dart';
import '../system_keyboard/system_keyboard_app_service.dart';
import '../system_keyboard/system_keyboard_setup_guide.dart';
import 'app_shell_navigation.dart';

class AppShell extends ConsumerStatefulWidget {
  const AppShell({super.key});

  @override
  ConsumerState<AppShell> createState() => _AppShellState();
}

class _AppShellState extends ConsumerState<AppShell> {
  int _index = 0;
  String? _v3MigrationNoticeScheduledFor;
  bool _keyboardGuideScheduled = false;
  final GlobalKey _switcherKey = GlobalKey(debugLabel: 'app_shell_switcher');

  @override
  void initState() {
    super.initState();
    // Check if there's an initial index set from onboarding
    WidgetsBinding.instance.addPostFrameCallback((_) {
      final initialIndex = ref.read(appShellInitialIndexProvider);
      if (initialIndex != null) {
        setState(() => _index = initialIndex);
        // Clear the provider after using it
        ref.read(appShellInitialIndexProvider.notifier).state = null;
      }
    });
  }

  void _selectIndex(int index, List<_ShellItem> items) {
    final target = items[index];
    if (target.chatFolderId != null) {
      ref.read(selectedChatFolderIdProvider.notifier).state =
          target.chatFolderId!;
    }
    setState(() => _index = index);
  }

  Widget _activeView(List<_ShellItem> items) {
    final effectiveIndex =
        _index.clamp(0, items.isEmpty ? 0 : (items.length - 1));
    return AnimatedSwitcher(
      key: _switcherKey,
      duration: MediaQuery.disableAnimationsOf(context)
          ? Duration.zero
          : const Duration(milliseconds: 200),
      switchInCurve: Curves.easeOutCubic,
      switchOutCurve: Curves.easeInCubic,
      transitionBuilder: (child, animation) {
        return FadeTransition(opacity: animation, child: child);
      },
      // Use viewKey so switching between folders keeps the same HomeView state.
      child: KeyedSubtree(
        key: ValueKey(items[effectiveIndex].viewKey),
        child: items[effectiveIndex].view,
      ),
    );
  }

  Future<void> _showV3MigrationNotice(List<_ShellItem> items) async {
    final service = IdentityMigrationNoticeService(
      ref.read(secureStorageProvider),
      isFeatureEnabled: () => ref.read(protocolV3IdentityEnabledProvider),
    );
    final controller = IdentityMigrationNoticeController(
      service: service,
      loadTarget: () async {
        if (ref.read(passphraseProvider).isActive) return null;
        Future<IdentityMigrationNoticeTarget?> legacyOnly(
          IdentityMigrationNoticeTarget target,
        ) async {
          if (target.protocolVersion != 2) return null;
          final contacts = ref.read(identitiesRepositoryProvider);
          final messages = ref.read(messagesRepositoryProvider);
          try {
            await contacts.waitForReadyContext();
            await messages.waitForReadyContext();
            final peers = await contacts.watchRemote().first;
            final history = await messages.getAllMessages();
            if (!mounted ||
                ref.read(passphraseProvider).isActive ||
                ref.read(activeIdentityIdProvider) != target.identityId ||
                !target.hasLegacyHistory(
                    history, peers.map((peer) => peer.protocolVersion))) {
              return null;
            }
            return target;
          } catch (_) {
            // An unavailable or changing scope is not evidence of v2.
            return null;
          }
        }

        final capabilities = ref.read(layergramCapabilitiesProvider).identity;
        if (capabilities.isAvailable) {
          final activeId = ref.read(activeIdentityIdProvider);
          if (activeId == null || activeId.isEmpty) return null;
          final profiles = await capabilities.watchLocalIdentities().first;
          final matches = profiles
              .where((profile) => profile.identityId == activeId)
              .toList(growable: false);
          if (matches.length != 1) return null;
          final profile = matches.single;
          if (profile.protocolVersion != 2) return null;
          return legacyOnly(IdentityMigrationNoticeTarget(
            identityId: profile.identityId,
            protocolVersion: 2,
          ));
        }
        final identity =
            await ref.read(identityManagerProvider).getLocalIdentity();
        return identity == null
            ? null
            : legacyOnly(IdentityMigrationNoticeTarget.fromLocalIdentity(identity));
      },
      presentNotice: (noticeContext) async {
        final openIdentity = await showDialog<bool>(
          context: noticeContext,
          barrierDismissible: false,
          builder: (dialogContext) => AlertDialog(
            title: Text(
              AppStrings.t(
                dialogContext,
                'security.fs.v3.migration_title',
              ),
            ),
            content: Text(
              AppStrings.t(
                dialogContext,
                'security.fs.v3.migration_body',
              ),
            ),
            actions: [
              TextButton(
                onPressed: () => Navigator.of(dialogContext).pop(false),
                child: Text(
                  AppStrings.t(
                    dialogContext,
                    'security.fs.v3.migration_later',
                  ),
                ),
              ),
              FilledButton.icon(
                onPressed: () => Navigator.of(dialogContext).pop(true),
                icon: const Icon(Icons.qr_code_2),
                label: Text(
                  AppStrings.t(
                    dialogContext,
                    'security.fs.v3.migration_view_identity',
                  ),
                ),
              ),
            ],
          ),
        );
        if (openIdentity != true || !mounted) return false;
        final identityIndex =
            items.indexWhere((item) => item.viewKey == 'myIdentity');
        if (identityIndex >= 0) setState(() => _index = identityIndex);
        return true;
      },
    );
    await controller.checkAndShowIfNeeded(context);
  }

  Future<void> _showKeyboardGuideIfNeeded() async {
    if (_keyboardGuideScheduled ||
        !ref.read(systemKeyboardFeatureActiveProvider) ||
        ref.read(appNeedsUnlockProvider)) {
      return;
    }
    _keyboardGuideScheduled = true;
    final storage = ref.read(secureStorageProvider);
    try {
      if (await storage.read('system_keyboard_setup_notice_v1') == 'seen') {
        return;
      }
    } catch (_) {
      return; // Never show a repeated prompt when preference access fails.
    }
    if (!mounted || ModalRoute.of(context)?.isCurrent != true) return;
    final language = Localizations.localeOf(context).languageCode;
    String copy(String it, String es, String en) => language == 'it'
        ? it
        : language == 'es'
            ? es
            : en;
    final open = await showDialog<bool>(
      context: context,
      builder: (dialogContext) => AlertDialog(
        title: Text(copy(
            'Usa Layergram anche nelle altre app',
            'Usa Layergram también en otras apps',
            'Use Layergram in other apps')),
        content: Text(copy(
            'La tastiera di sistema può cifrare e decifrare mentre resti nell’app di messaggistica. Va attivata una volta nelle impostazioni del dispositivo.',
            'El teclado del sistema puede cifrar y descifrar sin salir de la app de mensajería. Debes activarlo una vez en los ajustes del dispositivo.',
            'The system keyboard can encrypt and decrypt while you stay in a messaging app. Enable it once in device settings.')),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(dialogContext).pop(false),
            child: Text(copy('Più tardi', 'Más tarde', 'Later')),
          ),
          FilledButton(
            onPressed: () => Navigator.of(dialogContext).pop(true),
            child:
                Text(copy('Come si attiva', 'Cómo activarlo', 'How to enable')),
          ),
        ],
      ),
    );
    try {
      await storage.write('system_keyboard_setup_notice_v1', 'seen');
    } catch (_) {
      // The guide remains reachable from Settings.
    }
    if (open == true && mounted) {
      await Navigator.of(context).push(MaterialPageRoute<void>(
        builder: (_) => const SystemKeyboardSetupGuide(),
      ));
    }
  }

  @override
  Widget build(BuildContext context) {
    // Aggiungi context.locale per forzare il rebuild della navigation bar quando cambia la lingua
    Localizations.maybeLocaleOf(context);
    final caps = ref.watch(layergramCapabilitiesProvider);
    final extraFolders = caps.chatFolders.isAvailable
        ? (ref.watch(chatFoldersProvider).valueOrNull ?? const [])
        : const <ChatFolder>[];

    final items = [
      _ShellItem(
        AppStrings.t(context, 'home'),
        const Icon(Icons.chat_bubble_outline),
        const HomeView(),
        viewKey: 'home',
        chatFolderId: kAllChatsFolderId,
      ),
      for (final folder in extraFolders)
        _ShellItem(
          folder.label,
          const Icon(Icons.folder_outlined),
          const HomeView(),
          viewKey: 'home',
          chatFolderId: folder.id,
        ),
      _ShellItem(AppStrings.t(context, 'identities'),
          const Icon(Icons.people_alt_outlined), const IdentitiesListView(),
          viewKey: 'identities'),
      _ShellItem(AppStrings.t(context, 'myIdentity'),
          const Icon(Icons.qr_code_2_outlined), const MyIdentityView(),
          viewKey: 'myIdentity'),
      _ShellItem(AppStrings.t(context, 'settings'),
          const Icon(Icons.settings_outlined), const SettingsView(),
          viewKey: 'settings'),
    ];

    final v3IdentityEnabled = ref.watch(protocolV3IdentityEnabledProvider);
    final keyboardFeatureActive =
        ref.watch(systemKeyboardFeatureActiveProvider);
    final needsUnlock = ref.watch(appNeedsUnlockProvider);
    final activeIdentityId = ref.watch(activeIdentityIdProvider);
    final passphraseActive = ref.watch(passphraseProvider).isActive;
    final migrationTarget = passphraseActive
        ? 'passphrase-context'
        : (activeIdentityId?.isNotEmpty ?? false)
            ? activeIdentityId!
            : 'primary';
    if (!v3IdentityEnabled) {
      _v3MigrationNoticeScheduledFor = null;
      if (keyboardFeatureActive && !needsUnlock && !_keyboardGuideScheduled) {
        WidgetsBinding.instance.addPostFrameCallback((_) {
          if (mounted) _showKeyboardGuideIfNeeded();
        });
      }
    } else if (_v3MigrationNoticeScheduledFor != migrationTarget) {
      _v3MigrationNoticeScheduledFor = migrationTarget;
      WidgetsBinding.instance.addPostFrameCallback((_) async {
        if (!mounted) return;
        await _showV3MigrationNotice(items);
        if (mounted) await _showKeyboardGuideIfNeeded();
      });
    } else if (keyboardFeatureActive &&
        !needsUnlock &&
        !_keyboardGuideScheduled) {
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (mounted) _showKeyboardGuideIfNeeded();
      });
    }

    ref.listen<String?>(pendingIdentityImportProvider, (_, initialText) {
      if (initialText == null || initialText.trim().isEmpty) return;
      final contactsIndex =
          items.indexWhere((item) => item.viewKey == 'identities');
      if (contactsIndex < 0) return;

      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (!mounted ||
            ref.read(pendingIdentityImportProvider) != initialText) {
          return;
        }
        setState(() => _index = contactsIndex);
        ref.read(pendingIdentityImportProvider.notifier).state = null;
        Navigator.of(context).push(
          MaterialPageRoute<void>(
            builder: (_) => AddIdentityView(initialText: initialText),
          ),
        );
      });
    });

    if (_index >= items.length) {
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (!mounted) return;
        setState(() => _index = 0);
      });
    }

    final media = MediaQuery.of(context);
    final short = media.size.height < 500;
    final rail = media.size.width >= AdaptiveLayout.splitWidth ||
        (short && media.size.width >= 500);
    final compact = short || media.size.width < 980;
    final selected = _index.clamp(0, items.length - 1);
    final viewKey = items[selected].viewKey;
    final twoPane = AdaptiveLayout.split(context) &&
        (viewKey == 'home' || viewKey == 'identities');
    final maxWidth = twoPane
        ? 1500.0
        : viewKey == 'myIdentity'
            ? 960.0
            : viewKey == 'settings'
                ? 1100.0
                : 780.0;

    return Scaffold(
      body: SafeArea(
        bottom: rail,
        child: Row(
          children: [
            if (rail)
              Padding(
                padding: EdgeInsetsDirectional.fromSTEB(
                    8, short ? 4 : 12, 4, short ? 4 : 12),
                child: _NavigationSurface(
                  child: SizedBox(
                    width: compact ? 64 : 108,
                    child: NavigationRail(
                      backgroundColor: Colors.transparent,
                      minWidth: compact ? 64 : 108,
                      scrollable: true,
                      groupAlignment: short ? 0 : -0.9,
                      selectedIndex: selected,
                      labelType: compact
                          ? NavigationRailLabelType.none
                          : NavigationRailLabelType.all,
                      onDestinationSelected: (i) => _selectIndex(i, items),
                      destinations: [
                        for (final item in items)
                          NavigationRailDestination(
                            icon: compact
                                ? Tooltip(message: item.label, child: item.icon)
                                : item.icon,
                            label: Text(item.label,
                                textAlign: TextAlign.center,
                                maxLines: 2,
                                overflow: TextOverflow.ellipsis),
                          ),
                      ],
                    ),
                  ),
                ),
              ),
            Expanded(
              child: Center(
                child: ConstrainedBox(
                  constraints: BoxConstraints(maxWidth: maxWidth),
                  child: _activeView(items),
                ),
              ),
            ),
          ],
        ),
      ),
      bottomNavigationBar: rail || media.viewInsets.bottom > 0
          ? null
          : SafeArea(
              top: false,
              minimum: const EdgeInsets.fromLTRB(12, 0, 12, 8),
              child: _NavigationSurface(
                child: NavigationBar(
                  elevation: 0,
                  backgroundColor: Colors.transparent,
                  surfaceTintColor: Colors.transparent,
                  height: 68,
                  labelBehavior: (media.size.width - 24) / items.length < 80 ||
                          media.textScaler.scale(12) > 15
                      ? NavigationDestinationLabelBehavior.onlyShowSelected
                      : NavigationDestinationLabelBehavior.alwaysShow,
                  selectedIndex: selected,
                  onDestinationSelected: (i) => _selectIndex(i, items),
                  destinations: [
                    for (final item in items)
                      NavigationDestination(icon: item.icon, label: item.label),
                  ],
                ),
              ),
            ),
    );
  }
}

class _NavigationSurface extends StatelessWidget {
  const _NavigationSurface({required this.child});
  final Widget child;

  @override
  Widget build(BuildContext context) {
    final colors = Theme.of(context).colorScheme;
    final dark = colors.brightness == Brightness.dark;
    final native = AppPlatform.isIOS && !MediaQuery.highContrastOf(context);
    return DecoratedBox(
      decoration: BoxDecoration(
        borderRadius: BorderRadius.circular(30),
        // UIKit supplies the native glass shadow. A Flutter shadow would
        // also paint behind the transparent center of the material.
        boxShadow: native ? null : [
          BoxShadow(
              color: colors.shadow.withValues(alpha: dark ? .18 : .07),
              blurRadius: 18,
              offset: const Offset(0, 4)),
        ],
      ),
      child: ClipRRect(
        borderRadius: BorderRadius.circular(30),
        child: Stack(
          children: [
            Positioned.fill(
                child: native
                    ? IgnorePointer(
                        child: UiKitView(
                        key: ValueKey(dark),
                        viewType: 'layergram/navigation-material',
                        creationParams: dark,
                        creationParamsCodec: const StandardMessageCodec(),
                      ))
                    : ColoredBox(color: colors.surfaceContainerLow)),
            child,
          ],
        ),
      ),
    );
  }
}

class _ShellItem {
  const _ShellItem(
    this.label,
    this.icon,
    this.view, {
    required this.viewKey,
    this.chatFolderId,
  });

  final String label;
  final Icon icon;
  final Widget view;

  /// Which logical section this destination belongs to.
  ///
  /// Multiple destinations can share the same [viewKey] (e.g. chat folders).
  final String viewKey;

  /// If set, selecting this destination updates the selected chat folder.
  final String? chatFolderId;
}
