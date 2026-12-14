import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../core/providers.dart';
import '../../core/storage/aux_record_repository.dart';
import '../../core/storage/messages_repository_core.dart';
import '../home/home_controller.dart';
import '../system_keyboard/system_keyboard_app_service.dart';

enum ResetAction { history, contacts, identity, installation }

final dataResetControllerProvider = Provider((ref) => DataResetController(ref));

/// A confirmation captures the original owner, key domain and repository.
/// It cannot be reused after a lock, passphrase timeout or identity change.
class DataResetController {
  DataResetController(this.ref) {
    ref.listen(appNeedsUnlockProvider, (_, __) => _revision++);
    ref.listen(passphraseProvider, (_, __) => _revision++);
    ref.listen(activeIdentityIdProvider, (_, __) => _revision++);
  }
  int _revision = 0;
  final Ref ref;
  bool _running = false;

  Future<Future<void> Function()> prepare(ResetAction action) async {
    final owner = ref.read(activeIdentityIdProvider);
    final epoch = ref.read(identityReloadTokenProvider);
    final revision = _revision;
    final alternate = ref.read(isPassphraseActiveProvider);
    final tag = alternate
        ? ref.read(effectiveKeyTagProvider)
        : await ref.read(originalKeyTagProvider.future);
    final repo = ref.read(messagesRepositoryProvider);
    if (owner == null ||
        owner.isEmpty ||
        tag == null ||
        tag.isEmpty ||
        (alternate && action != ResetAction.history)) {
      throw StateError('Reset requires the selected identity');
    }
    await repo.waitForReadyContext().timeout(const Duration(seconds: 10));
    final lease = await repo.acquireContextLease();
    void check() {
      if (ref.read(appNeedsUnlockProvider) ||
          !ref.read(appLockStateReadyProvider) ||
          ref.read(activeIdentityIdProvider) != owner ||
          ref.read(identityReloadTokenProvider) != epoch ||
          ref.read(effectiveKeyTagProvider) != tag ||
          revision != _revision ||
          !identical(ref.read(messagesRepositoryProvider), repo)) {
        throw StateError('Reset context changed');
      }
      repo.checkContextLease(lease);
    }

    check();
    var consumed = false;
    return () async {
      if (_running || consumed) throw StateError('Reset already requested');
      check();
      consumed = true;
      _running = true;
      try {
        if (action == ResetAction.contacts) {
          final contacts = ref.read(identitiesRepositoryProvider);
          await contacts.waitForReadyContext();
          check();
          await contacts.clearAll(deleteLocalIdentity: false);
          return;
        }
        await ref.read(systemKeyboardRecoverBeforeContextChangeProvider)();
        check();
        if (action == ResetAction.history) {
          await _history(repo, lease, tag, check);
        } else {
          await _removeIdentity(
              owner, repo, action == ResetAction.installation, check);
        }
      } finally {
        _running = false;
      }
    };
  }

  Future<void> _history(
      MessagesRepositoryCore repo,
      MessagesRepositoryContextLease lease,
      String tag,
      void Function() check) async {
    final enabled = ref.read(protocolV3MessagingEnabledProvider);
    final runtime = enabled
        ? await ref.read(v3ApplicationSessionRuntimeProvider.future)
        : null;
    check();
    if (enabled && runtime == null) throw StateError('Protocol unavailable');
    final messages = await repo.getAllMessagesInContext(lease);
    if (runtime == null && messages.any((m) => m.isV3Encrypted)) {
      throw StateError('Cannot erase v3 history without its session');
    }
    // Older FS plaintext can share an auxiliary repository with other
    // contexts. Remove only entries corresponding to visible messages.
    final legacy = messages.where((m) => !m.isV3Encrypted && m.isFsEncrypted);
    if (legacy.isNotEmpty) {
      final plaintext = ref.read(fsPlaintextPersistenceServiceProvider);
      await plaintext.rebuildIndex();
      for (final message in legacy) {
        check();
        await plaintext.removePlaintext(message.id);
      }
    }
    check();
    if (runtime == null) {
      await repo.clearAll(lease: lease);
    } else {
      await runtime.clearProjectedHistory(
          messagesRepository: repo, lease: lease, keyTag: tag);
    }
    _forgetDisplayedContent();
  }

  void _forgetDisplayedContent() {
    ref.read(fsPlaintextCacheProvider).wipe();
    ref.invalidate(homeControllerProvider);
    ref.invalidate(pendingComposerStateProvider);
    ref.invalidate(encodeRecipientProvider);
  }

  Future<void> _removeIdentity(String owner, MessagesRepositoryCore repo,
      bool all, void Function() check) async {
    final manager = ref.read(identityManagerProvider);
    final local = await manager.getLocalIdentity();
    if (local == null || local.identityId != owner) {
      throw StateError('Identity changed');
    }
    check();
    ref.read(identityRemovalInProgressProvider.notifier).state = true;
    try {
      await ref.read(systemKeyboardAppServiceProvider).setEnabled(false);
      await ref.read(systemKeyboardRecoverBeforeContextChangeProvider)();
      await ref.read(v3ApplicationRuntimeOwnerProvider).closeCurrent();
      check();
      if (!all) {
        await repo.stripEncryptedPlaintextAcrossKnownContexts();
        check();
        if (ref.read(protocolV3IdentityEnabledProvider)) {
          final context = await ref
              .read(localStorageSecurityProvider)
              .contextForIdentity(owner);
          if (context == null) throw StateError('Missing identity scope');
          try {
            final handle =
                await ref.read(v3IdentityRuntimeProvider).primaryHandle(local);
            final key = await handle.deriveAuxStorageKey();
            try {
              check();
              final aux = AuxRecordRepository()
                ..setActiveContext(
                    scopeToken: context.scopeToken, auxStorageKey: key);
              await aux.clearAll();
            } finally {
              key.destroy();
            }
          } finally {
            context.destroy();
          }
        }
        check();
        await ref
            .read(fsStatePersistenceServiceProvider)
            .removeAllStates('primary');
        await ref
            .read(fsRatchetPersistenceServiceProvider)
            .removeAllRatchetStates();
        await ref.read(fsPlaintextPersistenceServiceProvider).removeAll();
      } else {
        await ref.read(localStorageSecurityProvider).resetDatabase();
      }
      check();
      await manager.clearLocalIdentity();
      ref.read(activeIdentityIdProvider.notifier).state = null;
      _forgetDisplayedContent();
      ref.read(fsRatchetStateCacheProvider.notifier).state = {};
      ref.invalidate(fsContactSecurityRegistryProvider);
      ref.invalidate(fsSessionManagerProvider);
      ref.invalidate(fsStrictModeControllerProvider);
      ref.invalidate(fsOpportunisticControllerProvider);
      ref.invalidate(fsStateForContactProvider);
      ref.invalidate(auxRecordRepositoryProvider);
      ref.invalidate(identitiesRepositoryProvider);
      ref.invalidate(chatMetaRepositoryProvider);
      ref.invalidate(messagesRepositoryProvider);
      ref.invalidate(identityManagerProvider);
      ref.invalidate(v3IdentityRuntimeProvider);
      ref.read(fsRegistryVersionProvider.notifier).state++;
      ref.read(identityReloadTokenProvider.notifier).state++;
      if (all) {
        final lock = ref.read(appLockServiceProvider);
        await lock.setEnabled(false);
        await lock.clearPin();
        ref.read(appLockEnabledProvider.notifier).state = false;
        ref.read(appNeedsUnlockProvider.notifier).state = false;
      }
    } finally {
      ref.read(identityRemovalInProgressProvider.notifier).state = false;
    }
  }
}
