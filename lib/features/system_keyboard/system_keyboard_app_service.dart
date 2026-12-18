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

/// App-owner integration for the experimental SYSTEM keyboard.
///
/// This is the only place that decides whether the host keyboard may reach the
/// app owner at all, and the only place that answers the native `request`
/// channel. It owns:
///
/// * the off-by-default mobile compile-time feature gate and the
///   independent user opt-in stored through the existing secure storage;
/// * the admission snapshot consumed by [SystemKeyboardController], including a
///   synchronous "a lock has been requested" flag and an independent monotonic
///   background deadline that does not depend on the app lock's own timer;
/// * a monotonic generation that is bumped on every admission-relevant owner
///   change so a revoked session can never be revived by an event that changes
///   state away and back;
/// * the strict native channel request shape, bounds and operation routing,
///   including monotonic `processingMillis` and a `leaseMillis` that never
///   widens the app-owner background grant.
///
/// Nothing here unlocks the app, starts an engine, prompts for biometry, reads
/// the clipboard or renews an authorization deadline. Every admission failure
/// collapses into the single generic `unavailable` status.
library;

import 'dart:async';
import 'dart:convert';

import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../core/crypto/passphrase_service.dart';
import '../../core/crypto/fs_security_mode.dart';
import '../../core/crypto/v3/public_identity_v3.dart';
import '../../core/crypto/stego_decoder.dart';
import '../../core/providers.dart';
import '../../core/storage/secure_storage.dart';
import '../../utils/app_platform.dart';
import 'system_keyboard_app_backend.dart';
import 'system_keyboard_contact_approval.dart';
import 'system_keyboard_controller.dart';
import 'system_keyboard_custody_coordinator.dart';
import 'system_keyboard_idle_policy.dart';

/// Compile-time gate for the experimental SYSTEM keyboard.
///
/// Ordinary builds compile this to `false`: the settings entry is hidden, the
/// native component is configured off and no key, contact or runtime read can
/// happen from a keyboard request.
const bool systemKeyboardExperimentalEnabled = bool.fromEnvironment(
  'LAYERGRAM_EXPERIMENTAL_SYSTEM_KEYBOARD',
  defaultValue: false,
);

const bool systemKeyboardAutonomousEnabled = bool.fromEnvironment(
  'LAYERGRAM_AUTONOMOUS_SYSTEM_KEYBOARD',
  defaultValue: false,
);

// Validation fixture only. These fixed stage codes never include identity,
// message, key or contact material and disappear from ordinary builds.
void _traceAutonomousPreparation(String stage) {
  if (const bool.fromEnvironment('LAYERGRAM_KEYBOARD_DIAGNOSTICS')) {
    // The physical fixture's stdout is not always present in the device
    // syslog. Pass only fixed stage codes through the already-owned native
    // channel; the ordinary build compiles this branch away.
    unawaited(const MethodChannel(systemKeyboardChannelName)
        .invokeMethod<void>('diagnosticStage', stage)
        .then<void>((_) {}, onError: (Object _) {}));
  }
}

/// Method channel used by the native broker (coordination contract v1).
const String systemKeyboardChannelName = 'layergram/system_keyboard';

/// Monotonic clock shared by the app-owner integration.
final Stopwatch _systemKeyboardStopwatch = Stopwatch()..start();

/// Default monotonic clock, based on [Stopwatch] so it never moves backwards.
Duration systemKeyboardMonotonicNow() => _systemKeyboardStopwatch.elapsed;

// ── channel status codes ────────────────────────────────────────────────────

/// Status strings of the native coordination contract v1.
abstract final class SystemKeyboardChannelStatus {
  /// Success.
  static const String ok = 'ok';

  /// Every lock, passphrase, opt-in, context or engine denial.
  static const String unavailable = 'unavailable';
  static const String busy = 'busy';
  static const String noMessage = 'noMessage';
  static const String invalidSelection = 'invalidSelection';
  static const String oversize = 'oversize';
  static const String unsupportedExport = 'unsupportedExport';
  static const String invalidRequest = 'invalidRequest';
  static const String noPendingExport = 'noPendingExport';
  static const String openAppRequired = 'openAppRequired';
  static const String duplicateRequest = 'duplicateRequest';
  static const String backendError = 'backendError';
}

// ── owner state seam ────────────────────────────────────────────────────────

/// Synchronous, side-effect-free view of the admission-relevant app state.
@immutable
class SystemKeyboardOwnerState {
  /// Creates an owner snapshot.
  const SystemKeyboardOwnerState({
    required this.lockStateReady,
    required this.needsUnlock,
    required this.ordinaryIdentityId,
    required this.passphraseActive,
    required this.ordinaryKeyTagReady,
  });

  /// Fully denied snapshot, also used when the reader throws.
  const SystemKeyboardOwnerState.denied()
      : lockStateReady = false,
        needsUnlock = true,
        ordinaryIdentityId = null,
        passphraseActive = true,
        ordinaryKeyTagReady = false;

  /// App lock state has finished loading.
  final bool lockStateReady;

  /// App lock is currently engaged or being engaged.
  final bool needsUnlock;

  /// Active ordinary identity id, if any.
  final String? ordinaryIdentityId;

  /// A passphrase context is active; the SYSTEM keyboard is ordinary-only.
  final bool passphraseActive;

  /// The ordinary keyTag needed by the V3 storage context is available.
  final bool ordinaryKeyTagReady;
}

/// Reads [SystemKeyboardOwnerState] synchronously.
typedef SystemKeyboardOwnerStateReader = SystemKeyboardOwnerState Function();

// ── opt-in storage ──────────────────────────────────────────────────────────

/// Independent, global (not identity-specific) SYSTEM keyboard preference.
abstract interface class SystemKeyboardOptInStore {
  /// Reads the preference. Missing or failing storage means "disabled".
  Future<bool> read();

  /// Persists the preference. Throws when persistence fails.
  Future<void> write(bool value);
}

/// [SystemKeyboardOptInStore] backed by the existing secure storage service.
class SecureSystemKeyboardOptInStore implements SystemKeyboardOptInStore {
  /// Creates the store.
  SecureSystemKeyboardOptInStore(this._storage);

  final SecureStorageService _storage;

  /// Secure storage key. Global, additive and independent of identity data.
  static const String storageKey = 'system_keyboard_opt_in';

  @override
  Future<bool> read() async {
    try {
      return (await _storage.read(storageKey)) == 'true';
    } catch (_) {
      return false;
    }
  }

  @override
  Future<void> write(bool value) =>
      _storage.write(storageKey, value ? 'true' : 'false');
}

// ── native channel seam ─────────────────────────────────────────────────────

/// Handler for inbound native requests.
typedef SystemKeyboardChannelRequestHandler = Future<Map<String, Object?>>
    Function(Map<Object?, Object?> arguments);

/// Narrow seam over the native method channel, so the service is testable
/// without any platform plugin.
abstract interface class SystemKeyboardNativeChannel {
  /// Registers (or clears, with `null`) the inbound request handler.
  void setRequestHandler(SystemKeyboardChannelRequestHandler? handler);

  /// Reads the persisted native opt-in and component state, never OS selection.
  Future<bool> readEnabled();

  /// Persists the native opt-in flag and flips the permission-bound component.
  Future<bool> configure({required bool enabled});

  /// Clears all native editor/service state. Carries no metadata.
  Future<void> revoke();

  /// Opens the Android input-method settings screen. Explicit user action only.
  Future<bool> openSettings();
}

/// Production [SystemKeyboardNativeChannel] over `layergram/system_keyboard`.
class MethodChannelSystemKeyboardNativeChannel
    implements SystemKeyboardNativeChannel {
  /// Creates the channel adapter, optionally over an injected [channel].
  MethodChannelSystemKeyboardNativeChannel({MethodChannel? channel})
      : _channel = channel ?? const MethodChannel(systemKeyboardChannelName);

  final MethodChannel _channel;

  @override
  void setRequestHandler(SystemKeyboardChannelRequestHandler? handler) {
    if (handler == null) {
      _channel.setMethodCallHandler(null);
      return;
    }
    _channel.setMethodCallHandler((MethodCall call) async {
      if (call.method != 'request') {
        throw MissingPluginException(
          'Unsupported system keyboard channel method: ${call.method}',
        );
      }
      final Object? raw = call.arguments;
      final Map<Object?, Object?> arguments = raw is Map
          ? Map<Object?, Object?>.from(raw)
          : const <Object?, Object?>{};
      return handler(arguments);
    });
  }

  @override
  Future<bool> readEnabled() async {
    try {
      return await _channel.invokeMethod<bool>('readEnabled') ?? false;
    } catch (_) {
      return false;
    }
  }

  @override
  Future<bool> configure({required bool enabled}) async {
    try {
      final bool? accepted = await _channel.invokeMethod<bool>(
        'configure',
        <String, Object?>{
          'enabled': enabled,
          if (AppPlatform.isAndroid)
            'autonomous': systemKeyboardAutonomousEnabled
        },
      );
      return accepted ?? false;
    } catch (_) {
      return false;
    }
  }

  @override
  Future<void> revoke() async {
    try {
      await _channel.invokeMethod<void>('revoke');
    } catch (_) {
      // Detached engine: nothing to revoke.
    }
  }

  @override
  Future<bool> openSettings() async {
    try {
      final bool? opened = await _channel.invokeMethod<bool>('openSettings');
      return opened ?? false;
    } catch (_) {
      return false;
    }
  }
}

// ── service ─────────────────────────────────────────────────────────────────

/// App-owner service for the experimental SYSTEM keyboard.
class SystemKeyboardAppService extends ChangeNotifier
    with WidgetsBindingObserver
    implements SystemKeyboardIntegrationGuard {
  /// Creates the service. All platform and storage access is injected.
  SystemKeyboardAppService({
    required SystemKeyboardNativeChannel nativeChannel,
    required SystemKeyboardOptInStore optInStore,
    required bool platformSupported,
    required bool featureFlagEnabled,
    required SystemKeyboardOwnerStateReader ownerState,
    required bool Function() readScramble,
    required SystemKeyboardMonotonicNow monotonicNow,
    bool observeLifecycle = true,
    Duration? maximumBackgroundDuration,
    Future<int?> Function()? readIdlePreference,
    Future<void> Function(int)? writeIdlePreference,
    Future<bool?> Function()? readScramblePreference,
    Future<void> Function(bool)? writeScramblePreference,
    Future<bool> Function()? readSaveHistoryPreference,
    Future<void> Function(bool)? writeSaveHistoryPreference,
    Future<bool> Function()? readBiometricResumePreference,
    Future<void> Function(bool)? writeBiometricResumePreference,
  })  : _nativeChannel = nativeChannel,
        _optInStore = optInStore,
        _platformSupported = platformSupported,
        _featureFlagEnabled = featureFlagEnabled,
        _ownerState = ownerState,
        _readScramble = readScramble,
        _now = monotonicNow,
        _observeLifecycle = observeLifecycle,
        _maximumBackgroundDuration = maximumBackgroundDuration,
        _readIdlePreference = readIdlePreference,
        _writeIdlePreference = writeIdlePreference,
        _readScramblePreference = readScramblePreference,
        _writeScramblePreference = writeScramblePreference,
        _readSaveHistoryPreference = readSaveHistoryPreference,
        _writeSaveHistoryPreference = writeSaveHistoryPreference,
        _readBiometricResumePreference = readBiometricResumePreference,
        _writeBiometricResumePreference = writeBiometricResumePreference;

  final SystemKeyboardNativeChannel _nativeChannel;
  final SystemKeyboardOptInStore _optInStore;
  final bool _platformSupported;
  final bool _featureFlagEnabled;
  final SystemKeyboardOwnerStateReader _ownerState;
  final bool Function() _readScramble;
  final SystemKeyboardMonotonicNow _now;
  final bool _observeLifecycle;
  final Duration? _maximumBackgroundDuration;
  final Future<int?> Function()? _readIdlePreference;
  final Future<void> Function(int)? _writeIdlePreference;
  final Future<bool?> Function()? _readScramblePreference;
  final Future<void> Function(bool)? _writeScramblePreference;
  final Future<bool> Function()? _readSaveHistoryPreference;
  final Future<void> Function(bool)? _writeSaveHistoryPreference;
  final Future<bool> Function()? _readBiometricResumePreference;
  final Future<void> Function(bool)? _writeBiometricResumePreference;
  bool _biometricResumePreference = false;
  bool get biometricResumePreference => _biometricResumePreference;

  Future<bool> setBiometricResumePreference(bool enabled) async {
    if (_disposed ||
        !isInteractive ||
        _writeBiometricResumePreference == null) {
      return false;
    }
    _revokeEverything();
    final operation = _storeQueue.then((_) async {
      if (_disposed) return false;
      try {
        await _writeBiometricResumePreference(enabled);
      } catch (_) {
        return false;
      }
      if (_disposed) return false;
      _biometricResumePreference = enabled;
      _notify();
      return true;
    });
    _storeQueue = operation.then<void>((_) {}, onError: (Object _) {});
    return operation;
  }

  bool _saveHistoryPreference = true;
  bool get saveHistoryPreference => _saveHistoryPreference;

  Future<bool> setSaveHistoryPreference(bool enabled) async {
    if (_disposed || !isInteractive || _writeSaveHistoryPreference == null) {
      return false;
    }
    _revokeEverything();
    final operation = _storeQueue.then((_) async {
      if (_disposed) return false;
      try {
        await _writeSaveHistoryPreference(enabled);
      } catch (_) {
        return false;
      }
      if (_disposed) return false;
      _saveHistoryPreference = enabled;
      _notify();
      return true;
    });
    _storeQueue = operation.then<void>((_) {}, onError: (Object _) {});
    return operation;
  }

  bool _scramblePreference = false;
  bool get scramblePreference => _scramblePreference;

  Future<bool> setScramblePreference(bool enabled) async {
    if (_disposed || !isInteractive || _writeScramblePreference == null) {
      return false;
    }
    _revokeEverything();
    final operation = _storeQueue.then((_) async {
      if (_disposed) return false;
      try {
        await _writeScramblePreference(enabled);
      } catch (_) {
        return false;
      }
      if (_disposed) return false;
      _scramblePreference = enabled;
      _notify();
      return true;
    });
    _storeQueue = operation.then<void>((_) {}, onError: (Object _) {});
    return operation;
  }

  int _idlePreferenceSeconds = SystemKeyboardIdlePolicy.defaultIdleSeconds;
  int get idlePreferenceSeconds => _idlePreferenceSeconds;
  int? get effectiveIdleSeconds =>
      SystemKeyboardIdlePolicy.effectiveIdleSeconds(
          requestedIdleSeconds: _idlePreferenceSeconds,
          appLockEnabled: _appLockEnabled,
          appLockTimeoutSeconds: _appLockTimeoutSeconds);

  Future<bool> setIdlePreferenceSeconds(int seconds) async {
    if (_disposed ||
        !isInteractive ||
        _writeIdlePreference == null ||
        !SystemKeyboardIdlePolicy.supportedIdleSeconds.contains(seconds)) {
      return false;
    }
    _revokeEverything();
    final operation = _storeQueue.then((_) async {
      if (_disposed) return false;
      try {
        await _writeIdlePreference(seconds);
      } catch (_) {
        return false;
      }
      if (_disposed) return false;
      _idlePreferenceSeconds = seconds;
      _notify();
      return true;
    });
    _storeQueue = operation.then<void>((_) {}, onError: (Object _) {});
    return operation;
  }

  Duration? _platformBackgroundDeadline;

  Duration? get _effectiveBackgroundDeadline {
    final Duration? platform = _platformBackgroundDeadline;
    return platform == null
        ? _backgroundDeadline
        : _earlier(_backgroundDeadline, platform);
  }

  SystemKeyboardController? _controller;
  SystemKeyboardBackend? _backend;
  SystemKeyboardCustodyCoordinator? _custody;
  Future<void> Function(
          int idleMillis, bool scramble, bool Function() stillAdmitted)?
      _prepareAutonomous;
  KeyboardContactIssue? _contactIssue;
  Set<String>? _selectedContactIds;
  Set<String>? get selectedContactIds => _selectedContactIds;

  // A temporary filter, never a source of approval. Revalidate each entry
  // against the current identity and V3 policy before every delegation.
  bool selectKeyboardContacts(int ownerGeneration, Set<String>? ids) {
    if (_disposed ||
        !_ordinaryOwnerReady ||
        _backgroundAt != null ||
        generation != ownerGeneration ||
        (ids != null && (ids.isEmpty || ids.length > keyboardContactLimit))) {
      return false;
    }
    _selectedContactIds = ids == null ? null : Set.unmodifiable(ids);
    _revokeEverything();
    _notify();
    return true;
  }

  bool _attemptedAutonomousDeparture = false;
  bool _autonomousPreparationInFlight = false;
  int _autonomousPreparationToken = 0;
  void Function()? _resumeAutonomous;
  void Function()? _warmAutonomous;
  int? _warmedAutonomousGeneration;

  void attachAutonomousCustody(
      SystemKeyboardCustodyCoordinator custody,
      Future<void> Function(int, bool, bool Function()) prepare,
      void Function() resume,
      {void Function()? warm}) {
    _custody = custody;
    _prepareAutonomous = prepare;
    _resumeAutonomous = resume;
    _warmAutonomous = warm;
  }

  void _startAutonomousPreparation() {
    final prepare = _prepareAutonomous;
    if (prepare == null || _attemptedAutonomousDeparture) {
      _traceAutonomousPreparation('prepareUnavailableOrAttempted');
      return;
    }
    _attemptedAutonomousDeparture = true;
    final captured = generation;
    final identity = ordinaryIdentityId;
    final idle = SystemKeyboardIdlePolicy.effectiveIdleMillis(
        requestedIdleSeconds: _idlePreferenceSeconds,
        appLockEnabled: _appLockEnabled,
        appLockTimeoutSeconds: _appLockTimeoutSeconds);
    bool valid() => identity != null && admits(captured, identity);
    if (idle == null || !valid()) {
      _traceAutonomousPreparation('prepareAdmissionDenied');
      return;
    }
    _traceAutonomousPreparation('prepareStarted');
    _autonomousPreparationInFlight = true;
    final preparationToken = ++_autonomousPreparationToken;
    // The finite parent window is used only for this one bootstrap. A fresh
    // runtime grant has its own native inactivity policy after handoff.
    unawaited(prepare(idle, _safeReadScramble(), valid).then((_) {
      if (preparationToken == _autonomousPreparationToken) {
        _autonomousPreparationInFlight = false;
      }
      _traceAutonomousPreparation('prepareCompleted');
    }).catchError((Object error, StackTrace __) {
      if (preparationToken == _autonomousPreparationToken) {
        _autonomousPreparationInFlight = false;
      }
      if (error is KeyboardContactIssue &&
          preparationToken == _autonomousPreparationToken &&
          valid()) {
        _contactIssue = error;
        return;
      }
      _traceAutonomousPreparation('prepareFailed');
      _traceAutonomousPreparation(switch (error) {
        StateError() => 'prepareFailedState',
        FormatException() => 'prepareFailedFormat',
        PlatformException() => 'prepareFailedPlatform',
        _ => 'prepareFailedOther',
      });
    }));
  }

  bool _started = false;
  bool _disposed = false;
  bool _observing = false;
  bool _optInLoaded = false;
  bool _optIn = false;
  bool _nativeConfigured = false;

  /// Monotonic intent token for every enable/disable/start transition. A
  /// completion that observes a newer token must not assign a preference or
  /// reconfigure the native component.
  int _preferenceIntent = 0;
  Future<void> _storeQueue = Future<void>.value();
  Future<void> _nativeQueue = Future<void>.value();

  bool _appLockEnabled = false;
  int _appLockTimeoutSeconds = 60;
  bool _lockRequested = false;
  Duration? _backgroundAt;
  Duration? _backgroundDeadline;

  int _generation = 0;
  String? _editorNonce;
  int _editorGeneration = 0;
  Duration? _lastNow;

  /// Whether the compile-time feature and platform allow the keyboard at all.
  bool get isSupportedOnThisPlatform =>
      _platformSupported && _featureFlagEnabled;

  bool get _gateActive => _platformSupported && _featureFlagEnabled;

  /// Whether the user preference has been loaded.
  bool get isStarted => _started;

  /// Whether the service has been disposed.
  bool get isDisposed => _disposed;

  /// Whether the native component is currently configured on for this user.
  bool get isEnabled => _optInLoaded && _optIn && _nativeConfigured;

  /// Whether the settings switch may be interacted with.
  bool get isInteractive => _started && !_disposed && _optInLoaded;

  /// Monotonic app-owner generation, bumped on every admission-relevant event.
  @override
  int get generation => _generation;

  @override
  String? get ordinaryIdentityId {
    // The owner state is only sampled while the gate is fully open, so a
    // disabled build never initializes identity-adjacent providers.
    if (!_platformSupported ||
        !_featureFlagEnabled ||
        // A bounded iOS extension session starts only after Flutter observed
        // departure. An early native request cannot race a zero-timeout lock.
        (_maximumBackgroundDuration != null && _backgroundAt == null) ||
        !_optInLoaded ||
        !_optIn ||
        !_nativeConfigured ||
        _disposed) {
      return null;
    }
    try {
      final String? id = _ownerState().ordinaryIdentityId;
      return (id != null && id.isNotEmpty) ? id : null;
    } catch (_) {
      return null;
    }
  }

  @override
  bool admits(int generation, String? identityId) {
    if (_disposed || !_started) return false;
    if (generation != _generation) return false;
    // Full admission, re-evaluated from the live owner: feature and consent and
    // native configuration, lock readiness/unlock/request, passphrase and
    // ordinary keyTag readiness. A timeout can elapse with no provider event at
    // all, so the monotonic deadline is always compared here too.
    final SystemKeyboardAccessSnapshot snapshot = _readAccess();
    if (!snapshot.admitsWithoutDeadline) return false;
    final String? current = snapshot.identityContextGeneration;
    if (current == null || identityId == null || current != identityId) {
      return false;
    }
    final Duration? now = _safeNow();
    if (now == null) return false;
    final Duration? deadline = snapshot.backgroundDeadline;
    return deadline == null || now < deadline;
  }

  // ── lifecycle ─────────────────────────────────────────────────────────────

  /// Loads consent, configures the native component once and starts serving.
  ///
  /// Safe to call more than once; only the first call does work. Every awaited
  /// step is guarded by the monotonic preference intent, so a disable that
  /// happens while startup is still loading can never be overwritten.
  Future<void> start() async {
    if (_started || _disposed) return;
    _started = true;
    final int intent = ++_preferenceIntent;
    if (_observeLifecycle) {
      try {
        WidgetsBinding.instance.addObserver(this);
        _observing = true;
      } catch (_) {
        _observing = false;
      }
    }
    if (!_platformSupported) {
      _optInLoaded = true;
      _notify();
      return;
    }
    if (!_featureFlagEnabled) {
      // Ordinary build: hide the surface and make sure the native component is
      // off. No consent, key, contact or runtime read happens here.
      _optInLoaded = true;
      _selectedContactIds = null;
      _optIn = false;
      _nativeConfigured = false;
      await _applyNativePreference(intent, false);
      if (_isStale(intent)) return;
      _notify();
      return;
    }
    bool stored = false;
    try {
      stored = await _optInStore.read();
    } catch (_) {
      stored = false;
    }
    if (_isStale(intent)) return;
    try {
      _idlePreferenceSeconds =
          SystemKeyboardIdlePolicy.validatedPreferenceSeconds(
              await _readIdlePreference?.call());
    } catch (_) {
      _idlePreferenceSeconds = SystemKeyboardIdlePolicy.defaultIdleSeconds;
    }
    if (_isStale(intent)) return;
    try {
      _scramblePreference = await _readScramblePreference?.call() == true;
    } catch (_) {
      _scramblePreference = false;
    }
    if (_isStale(intent)) return;
    try {
      _saveHistoryPreference = await _readSaveHistoryPreference?.call() ?? true;
    } catch (_) {
      // A failed preference read must not override a prior opt-out.
      _saveHistoryPreference = false;
    }
    if (_isStale(intent)) return;
    try {
      _biometricResumePreference =
          await _readBiometricResumePreference?.call() == true;
    } catch (_) {
      _biometricResumePreference = false;
    }
    if (_isStale(intent)) return;
    // Restoration requires agreement between independent persisted switches.
    // A failed secure-store opt-out must not revive an already disabled native
    // component after a process restart.
    if (stored) {
      try {
        stored = await _nativeChannel.readEnabled();
      } catch (_) {
        stored = false;
      }
      if (_isStale(intent)) return;
    }
    _optIn = stored;
    _optInLoaded = true;
    // The handler must exist before the native side can ever be enabled.
    _nativeChannel.setRequestHandler(handleChannelRequest);
    if (stored) {
      final bool accepted = await _applyNativePreference(intent, true);
      if (_isStale(intent)) return;
      _nativeConfigured = accepted;
    } else {
      await _applyNativePreference(intent, false);
      if (_isStale(intent)) return;
      _nativeConfigured = false;
    }
    _notify();
  }

  @override
  void dispose() {
    if (_disposed) return;
    _disposed = true;
    // Invalidate every in-flight preference completion before tearing down.
    _preferenceIntent++;
    _generation++;
    _controller?.dispose();
    _controller = null;
    _clearEditorBinding();
    _clearSessionScopedBackend();
    if (_observing) {
      try {
        WidgetsBinding.instance.removeObserver(this);
      } catch (_) {
        // Binding already gone.
      }
      _observing = false;
    }
    _nativeChannel.setRequestHandler(null);
    unawaited(_invokeNative(
        (SystemKeyboardNativeChannel channel) => channel.revoke()));
    super.dispose();
  }

  // ── settings / native control ─────────────────────────────────────────────

  /// Applies the user opt-in.
  ///
  /// Disabling revokes synchronously *before* any storage or native call, so a
  /// failed write can never leave the keyboard enabled. Enabling persists the
  /// preference first: a failed write stays disabled. Both directions are
  /// serialized in separate storage/native queues and guarded by an intent
  /// token, so a delayed enable completion can
  /// never re-enable the keyboard after a newer disable.
  Future<bool> setEnabled(bool value) async {
    if (!_platformSupported || !_featureFlagEnabled || _disposed) return false;
    final int intent = ++_preferenceIntent;
    if (!value) {
      // Revoke first: the in-memory and native state is disabled before any
      // asynchronous persistence can fail.
      _selectedContactIds = null;
      _optIn = false;
      _nativeConfigured = false;
      _revokeEverything();
      _notify();
      // Persist native denial independently of a slow or failing secure write.
      final Future<bool> nativeDisabled = _applyNativePreference(intent, false);
      await _persistPreference(intent, false);
      await nativeDisabled;
      return false;
    }
    final bool persisted = await _persistPreference(intent, true);
    if (!persisted || _isStale(intent)) return false;
    _optIn = true;
    _nativeConfigured = false;
    _revokeEverything();
    _notify();
    final bool accepted = await _applyNativePreference(intent, true);
    if (_isStale(intent)) return false;
    if (!accepted) {
      // Native refused: stay disabled, durably as well.
      _selectedContactIds = null;
      _optIn = false;
      _nativeConfigured = false;
      _revokeEverything();
      _notify();
      await _persistPreference(intent, false);
      await _applyNativePreference(intent, false);
      return false;
    }
    _nativeConfigured = true;
    _notify();
    return true;
  }

  /// Opens the Android input-method settings screen on an explicit user click.
  Future<bool> openInputMethodSettings() async {
    if (!_platformSupported || _disposed) return false;
    try {
      return await _nativeChannel.openSettings();
    } catch (_) {
      return false;
    }
  }

  // ── preference serialization ──────────────────────────────────────────────

  bool _isStale(int intent) => _disposed || intent != _preferenceIntent;

  /// Writes run in order. A write already in flight may finish after its intent
  /// is revoked, but can never finish after a newer write has been applied.
  Future<bool> _persistPreference(int intent, bool value) {
    final Future<bool> operation = _storeQueue.then((_) async {
      for (int attempt = 0; attempt < 2; attempt++) {
        if (_isStale(intent)) return false;
        try {
          await _optInStore.write(value);
          return !_isStale(intent);
        } catch (_) {
          // Retry once while current; the live gate is already denied.
        }
      }
      return false;
    });
    _storeQueue = operation.then<void>((_) {}, onError: (Object _) {});
    return operation;
  }

  /// Includes stale-enable cleanup in the same queue as later requests, so
  /// cleanup cannot switch off a subsequent explicitly accepted enable.
  Future<bool> _applyNativePreference(int intent, bool enabled) {
    final Future<bool> operation = _nativeQueue.then((_) async {
      if (_isStale(intent)) return false;
      final bool accepted = await _configureNative(enabled);
      if (_isStale(intent)) {
        if (enabled) await _configureNative(false);
        return false;
      }
      return accepted;
    });
    _nativeQueue = operation.then<void>((_) {}, onError: (Object _) {});
    return operation;
  }

  void _notify() {
    if (_disposed) return;
    _warmAutonomousIfAdmitted();
    notifyListeners();
  }

  bool get _ordinaryOwnerReady {
    if (!_gateActive || !_started || !isEnabled || _lockRequested) return false;
    try {
      final owner = _ownerState();
      return owner.lockStateReady &&
          !owner.needsUnlock &&
          !owner.passphraseActive &&
          owner.ordinaryKeyTagReady &&
          (owner.ordinaryIdentityId?.isNotEmpty ?? false);
    } catch (_) {
      return false;
    }
  }

  // Opening the ordinary app should prepare its runtime while it is visible,
  // rather than making a keyboard bootstrap wait for cold storage and native
  // crypto initialization inside the short mailbox lease. This grants no
  // keyboard authority and never transfers custody: delegation still checks
  // the live owner, generation and deadline when the keyboard actually asks.
  void _warmAutonomousIfAdmitted() {
    if (_warmAutonomous == null ||
        _backgroundAt != null ||
        _warmedAutonomousGeneration == generation ||
        !_ordinaryOwnerReady) {
      return;
    }
    try {
      _warmedAutonomousGeneration = generation;
      _warmAutonomous!();
    } catch (_) {
      _traceAutonomousPreparation('warmUnavailable');
    }
  }

  // ── owner events ──────────────────────────────────────────────────────────

  /// Called synchronously at the start of the app's lock request.
  ///
  /// The flag is cleared only after a real unlock, never by a timeout value.
  void noteAppLockRequested() {
    if (_disposed || !_gateActive) return;
    _selectedContactIds = null;
    _lockRequested = true;
    _revokeEverything();
    _notify();
  }

  /// Observes the app-lock provider. Only an actual unlock clears the request.
  void onAppNeedsUnlockChanged(bool needsUnlock) {
    if (_disposed || !_gateActive) return;
    if (needsUnlock) {
      _selectedContactIds = null;
      _revokeEverything();
      _notify();
      return;
    }
    _lockRequested = false;
    _backgroundAt = null;
    _backgroundDeadline = null;
    _revokeEverything();
    _notify();
  }

  /// Seeds the app-lock configuration from the owner's current values.
  ///
  /// Called once when the service is created, before any listener can fire.
  /// Without this a lock configuration that already existed before the
  /// provider was created (for example enabled with a zero timeout) would leave
  /// the service on its "disabled" default and no background deadline would be
  /// enforced. It neither revokes nor notifies: it only records state.
  void seedAppLockConfig({
    required bool enabled,
    required int timeoutSeconds,
  }) {
    if (_disposed) return;
    _appLockEnabled = enabled;
    _appLockTimeoutSeconds = timeoutSeconds;
    if (!enabled) {
      _backgroundDeadline = null;
    } else {
      final Duration? backgroundAt = _backgroundAt;
      if (backgroundAt != null) {
        final Duration candidate =
            backgroundAt + Duration(seconds: timeoutSeconds);
        _backgroundDeadline = _earlier(_backgroundDeadline, candidate);
      }
    }
  }

  /// Observes app-lock configuration changes (enabled flag, timeout).
  void onAppLockConfigChanged({
    required bool enabled,
    required int timeoutSeconds,
  }) {
    if (_disposed || !_gateActive) return;
    _appLockEnabled = enabled;
    _appLockTimeoutSeconds = timeoutSeconds;
    if (!enabled) {
      _backgroundDeadline = null;
    } else {
      final Duration? backgroundAt = _backgroundAt;
      if (backgroundAt != null) {
        final Duration candidate =
            backgroundAt + Duration(seconds: timeoutSeconds);
        _backgroundDeadline = _earlier(_backgroundDeadline, candidate);
      }
    }
    _revokeEverything();
    _notify();
  }

  /// Bumps the generation and revokes core plus native after any owner change.
  void onOwnerStateChanged() {
    _selectedContactIds = null;
    if (_disposed || !_gateActive) return;
    _revokeEverything();
    _notify();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    onAppLifecycleChanged(state);
  }

  /// Forwarded lifecycle handling. Registered through [WidgetsBindingObserver].
  ///
  /// The first transition away from `resumed` records the background instant
  /// exactly once: a later `paused` never extends it. Resuming revokes the old
  /// editor and clears the timestamp, while the app-lock provider and the
  /// synchronous request flag remain authoritative.
  void onAppLifecycleChanged(AppLifecycleState state) {
    if (_disposed || !_gateActive) return;
    if (state == AppLifecycleState.resumed) {
      final needsRecovery = _custody?.hasUnrecoveredAttempt == true;
      _attemptedAutonomousDeparture = false;
      _platformBackgroundDeadline = null;
      _backgroundAt = null;
      _backgroundDeadline = null;
      // Resuming is a full revocation: the integration generation, the core
      // session, the editor binding and the native editor state all go away.
      // The app-lock provider and the synchronous request flag stay
      // authoritative until an actual unlock clears them.
      _revokeEverything();
      if (needsRecovery) _resumeAutonomous?.call();
      _notify();
      return;
    }
    if (state == AppLifecycleState.detached) {
      // Detached is terminal: deny and revoke, never keep a grant.
      _backgroundDeadline = Duration.zero;
      _revokeEverything();
      _notify();
      return;
    }
    final Duration? now = _safeNow();
    if (now == null) {
      // Without a monotonic instant no deadline can bound the grant: deny and
      // revoke instead of leaving the previous deadline in place.
      _backgroundDeadline = Duration.zero;
      _revokeEverything();
      _notify();
      return;
    }
    _backgroundAt ??= now;
    final Duration? maximum = _maximumBackgroundDuration;
    if (maximum != null) {
      _platformBackgroundDeadline ??= now + maximum;
    }
    if (_appLockEnabled) {
      final Duration candidate =
          _backgroundAt! + Duration(seconds: _appLockTimeoutSeconds);
      _backgroundDeadline = _earlier(_backgroundDeadline, candidate);
    }
    _notify();
  }

  // ── backend wiring ────────────────────────────────────────────────────────

  /// Attaches the controller over [backend]. Called once by the provider.
  void attachBackend(SystemKeyboardBackend backend) {
    if (_disposed) return;
    _backend = backend;
    _controller = SystemKeyboardController(
      backend: backend,
      readAccess: _readAccess,
      monotonicNow: _now,
      composeLimitCodeUnits: systemKeyboardSurfaceOutboundCarrierMaxLength,
      ciphertextLimitCodeUnits: systemKeyboardSurfaceOutboundCarrierMaxLength,
      maxCarrierCodeUnits: StegoDecoder.maxCarrierCodeUnits,
      maxIdentifierLength: systemKeyboardSurfaceIdentifierMaxLength,
    );
  }

  // ── channel request handling ──────────────────────────────────────────────

  /// Handles one native `request` call. Never throws.
  Future<Map<String, Object?>> handleChannelRequest(
    Map<Object?, Object?> arguments,
  ) async {
    final Duration? entry = _safeNow();
    if (entry == null) {
      return _diagnosticFailure(
          SystemKeyboardChannelStatus.unavailable, 'delegateClockUnavailable');
    }
    if (_disposed) {
      return _diagnosticFailure(
          SystemKeyboardChannelStatus.unavailable, 'delegateServiceDisposed');
    }
    if (!_started) {
      return _diagnosticFailure(
          SystemKeyboardChannelStatus.unavailable, 'delegateServiceNotStarted');
    }
    final Object? operationRaw = arguments['operation'];
    final Object? nonceRaw = arguments['editorNonce'];
    final Object? requestIdRaw = arguments['requestId'];
    if (operationRaw is! String ||
        !_isValidIdentifier(nonceRaw) ||
        !_isValidIdentifier(requestIdRaw)) {
      return _diagnosticFailure(
          SystemKeyboardChannelStatus.invalidRequest, 'delegateInvalidRequest');
    }
    final String operation = operationRaw;
    final String editorNonce = nonceRaw! as String;
    final String requestId = requestIdRaw! as String;

    if (operation == 'delegate') {
      if (_custody == null) {
        return _diagnosticFailure(
            SystemKeyboardChannelStatus.unavailable, 'delegateNoCoordinator');
      }
      // UIKit and the IME can observe departure before Flutter. A terminal
      // denial here consumes the native bootstrap. Let the existing bounded
      // poll retry, without preparing custody or starting a Dart deadline.
      if (_backgroundAt == null &&
          _backgroundDeadline == null &&
          effectiveIdleSeconds != null &&
          _ordinaryOwnerReady) {
        return _failure(SystemKeyboardChannelStatus.busy);
      }
      final identity = ordinaryIdentityId;
      if (identity == null) {
        return _diagnosticFailure(
            SystemKeyboardChannelStatus.unavailable, 'delegateNoIdentity');
      }
      // Leaving the app, including for an in-place update, is not a keyboard
      // request. Move V3 custody only when the extension actually asks.
      if (_backgroundAt == null || !admits(generation, identity)) {
        return _diagnosticFailure(
            SystemKeyboardChannelStatus.unavailable, 'delegateAdmissionDenied');
      }
      final issue = _contactIssue;
      if (issue != null) return _failure(issue.name);
      final grant = _custody!.takeGrant(editorNonce);
      if (grant != null) {
        _traceAutonomousPreparation('delegateGranted');
        return grant;
      }
      if (!_attemptedAutonomousDeparture) {
        _startAutonomousPreparation();
      }
      final preparing = _autonomousPreparationInFlight || _custody!.isPreparing;
      return _diagnosticFailure(
          preparing
              ? SystemKeyboardChannelStatus.busy
              : SystemKeyboardChannelStatus.unavailable,
          preparing ? 'delegatePipelinePreparing' : 'delegateGrantMissing');
    }
    if (_custody?.isDelegating == true) {
      return _failure(SystemKeyboardChannelStatus.unavailable);
    }

    // `end` carries no content and must stay able to tear down its own editor
    // even while the app is locked. It must never close a newer editor.
    if (operation == 'end') {
      return _handleEnd(editorNonce, entry);
    }
    if (operation == 'begin') {
      return _handleBegin(editorNonce, entry);
    }
    if (editorNonce != _editorNonce) {
      return _failure(SystemKeyboardChannelStatus.unavailable);
    }
    if (operation == 'heartbeat') {
      return _handleHeartbeat(entry);
    }
    final SystemKeyboardController? controller = _controller;
    if (controller == null) {
      return _failure(SystemKeyboardChannelStatus.unavailable);
    }
    final int editorGeneration = _editorGeneration;
    switch (operation) {
      case 'contacts':
        return _runCore<List<SystemKeyboardContact>>(
          editorGeneration: editorGeneration,
          entry: entry,
          call: () => controller.listContacts(requestId: requestId),
          toData: _contactsData,
        );
      case 'select':
        {
          final Object? contactId = arguments['contactId'];
          final Object? confirm = arguments['confirm'];
          if (contactId is! String || confirm is! bool) {
            return _failure(SystemKeyboardChannelStatus.invalidRequest);
          }
          return _runCore<SystemKeyboardContact>(
            editorGeneration: editorGeneration,
            entry: entry,
            call: () => controller.selectContact(
              requestId: requestId,
              contactId: contactId,
              confirm: confirm,
            ),
            toData: _contactData,
          );
        }
      case 'prepare':
        {
          final Object? text = arguments['text'];
          if (text is! String) {
            return _failure(SystemKeyboardChannelStatus.invalidRequest);
          }
          return _runCore<SystemKeyboardPendingExport>(
            editorGeneration: editorGeneration,
            entry: entry,
            call: () => controller.prepareText(
              requestId: requestId,
              text: text,
            ),
            toData: (SystemKeyboardPendingExport pending) =>
                <String, Object?>{'pendingId': pending.pendingId},
          );
        }
      case 'authorize':
        {
          final Object? pendingId = arguments['pendingId'];
          if (pendingId is! String) {
            return _failure(SystemKeyboardChannelStatus.invalidRequest);
          }
          return _runCore<String>(
            editorGeneration: editorGeneration,
            entry: entry,
            call: () => controller.authorizeInsertion(
              requestId: requestId,
              pendingId: pendingId,
            ),
            toData: (String carrier) => <String, Object?>{'carrier': carrier},
          );
        }
      case 'ack':
        {
          final Object? pendingId = arguments['pendingId'];
          final Object? commitText = arguments['commitText'];
          if (pendingId is! String || commitText is! bool) {
            return _failure(SystemKeyboardChannelStatus.invalidRequest);
          }
          return _runCore<SystemKeyboardAcknowledgement>(
            editorGeneration: editorGeneration,
            entry: entry,
            call: () => controller.acknowledgeInsertion(
              requestId: requestId,
              pendingId: pendingId,
              commitText: commitText,
            ),
            toData: (SystemKeyboardAcknowledgement ack) =>
                <String, Object?>{'exported': ack.exported},
          );
        }
      case 'decode':
        {
          final Object? carrier = arguments['carrier'];
          if (carrier is! String) {
            return _failure(SystemKeyboardChannelStatus.invalidRequest);
          }
          return _runCore<SystemKeyboardDecodedPreview>(
            editorGeneration: editorGeneration,
            entry: entry,
            call: () => controller.decodeCarrier(
              requestId: requestId,
              carrier: carrier,
            ),
            toData: _previewData,
          );
        }
      default:
        return _failure(SystemKeyboardChannelStatus.invalidRequest);
    }
  }

  Map<String, Object?> _handleBegin(String editorNonce, Duration entry) {
    final SystemKeyboardController? controller = _controller;
    if (controller == null) {
      return _failure(SystemKeyboardChannelStatus.unavailable);
    }
    final SystemKeyboardResult<SystemKeyboardSession> result =
        controller.beginSession(editorNonce: editorNonce);
    if (result.isFailure) {
      _clearEditorBinding();
      return _failure(SystemKeyboardChannelStatus.unavailable);
    }
    _editorNonce = editorNonce;
    _editorGeneration++;
    // A new editor generation drops any handle left by the previous session;
    // the durable app-owned export itself is never deleted.
    _clearSessionScopedBackend();
    final bool scramble = _safeReadScramble();
    return _success(
      data: <String, Object?>{
        'scramble': scramble,
        'idleMillis': _idlePreferenceSeconds * 1000,
      },
      entry: entry,
      editorGeneration: _editorGeneration,
      heartbeat: false,
    );
  }

  Map<String, Object?> _handleHeartbeat(Duration entry) {
    final SystemKeyboardController? controller = _controller;
    if (controller == null || !controller.validateSession()) {
      return _failure(SystemKeyboardChannelStatus.unavailable);
    }
    // A heartbeat validates the live session only: no backend I/O, no request
    // id memory and no deadline renewal.
    return _success(
      data: const <String, Object?>{},
      entry: entry,
      editorGeneration: _editorGeneration,
      heartbeat: true,
    );
  }

  Map<String, Object?> _handleEnd(String editorNonce, Duration entry) {
    if (editorNonce != _editorNonce) {
      // End from an older editor: never touch the newer one.
      return _failure(SystemKeyboardChannelStatus.unavailable);
    }
    _controller?.endSession();
    _clearEditorBinding();
    _clearSessionScopedBackend();
    return <String, Object?>{
      'status': SystemKeyboardChannelStatus.ok,
      'processingMillis': _processingMillis(entry),
      'leaseMillis': 1,
      'data': const <String, Object?>{},
    };
  }

  Future<Map<String, Object?>> _runCore<T>({
    required int editorGeneration,
    required Duration entry,
    required Future<SystemKeyboardResult<T>> Function() call,
    required Object? Function(T value) toData,
  }) async {
    SystemKeyboardResult<T> result;
    try {
      result = await call();
    } catch (_) {
      return _failure(SystemKeyboardChannelStatus.unavailable);
    }
    if (_disposed || _editorGeneration != editorGeneration) {
      return _failure(SystemKeyboardChannelStatus.unavailable);
    }
    final SystemKeyboardFailureCode? failure = result.failure;
    if (failure != null) {
      return _failure(_statusFor(failure));
    }
    final T? value = result.value;
    if (value == null) {
      return _failure(SystemKeyboardChannelStatus.unavailable);
    }
    final Object? data = toData(value);
    if (data == null) {
      return _failure(SystemKeyboardChannelStatus.unavailable);
    }
    return _success(
      data: data,
      entry: entry,
      editorGeneration: editorGeneration,
      heartbeat: false,
    );
  }

  Map<String, Object?> _success({
    required Object data,
    required Duration entry,
    required int editorGeneration,
    required bool heartbeat,
  }) {
    final int processingMillis = heartbeat ? 0 : _processingMillis(entry);
    if (!_admissionStillValid(editorGeneration)) {
      return _failure(SystemKeyboardChannelStatus.unavailable);
    }
    final int? leaseMillis = _leaseMillis();
    if (leaseMillis == null) {
      return _failure(SystemKeyboardChannelStatus.unavailable);
    }
    return <String, Object?>{
      'status': SystemKeyboardChannelStatus.ok,
      'processingMillis': processingMillis,
      'leaseMillis': leaseMillis,
      'data': data,
    };
  }

  // ── admission snapshot ────────────────────────────────────────────────────

  SystemKeyboardAccessSnapshot _readAccess() {
    // Fail closed *before* touching the owner state: an unsupported or disabled
    // keyboard must never initialize the passphrase or keyTag providers just
    // because a native request arrived.
    if (!_platformSupported ||
        !_featureFlagEnabled ||
        (_maximumBackgroundDuration != null && _backgroundAt == null) ||
        !_optInLoaded ||
        !_optIn ||
        !_nativeConfigured ||
        _disposed) {
      return SystemKeyboardAccessSnapshot(
        featureOptedIn: false,
        lockInitialized: false,
        lockUnlocked: false,
        lockRequested: true,
        passphraseActive: false,
        disposed: _disposed,
        stateGeneration: _generation,
        identityContextGeneration: null,
        backgroundDeadline: _effectiveBackgroundDeadline,
      );
    }
    SystemKeyboardOwnerState owner;
    try {
      owner = _ownerState();
    } catch (_) {
      owner = const SystemKeyboardOwnerState.denied();
    }
    final String? identity = owner.ordinaryIdentityId;
    final bool identityReady =
        identity != null && identity.isNotEmpty && owner.ordinaryKeyTagReady;
    return SystemKeyboardAccessSnapshot(
      featureOptedIn: true,
      lockInitialized: owner.lockStateReady,
      lockUnlocked: !owner.needsUnlock,
      lockRequested: _lockRequested,
      passphraseActive: owner.passphraseActive,
      disposed: _disposed,
      stateGeneration: _generation,
      identityContextGeneration: identityReady ? identity : null,
      backgroundDeadline: _effectiveBackgroundDeadline,
    );
  }

  bool _admissionStillValid(int editorGeneration) {
    if (_disposed || !_started || _editorGeneration != editorGeneration) {
      return false;
    }
    final SystemKeyboardAccessSnapshot snapshot = _readAccess();
    if (!snapshot.admitsWithoutDeadline) return false;
    final Duration? deadline = snapshot.backgroundDeadline;
    if (deadline != null) {
      final Duration? now = _safeNow();
      if (now == null || now >= deadline) return false;
    }
    return true;
  }

  int? _leaseMillis() {
    final Duration? now = _safeNow();
    if (now == null) return null;
    final Duration? deadline = _effectiveBackgroundDeadline;
    if (deadline == null) return 1000;
    final Duration remaining = deadline - now;
    if (remaining <= Duration.zero) return null;
    final int millis = remaining.inMilliseconds;
    if (millis <= 0) return null;
    return millis > 1000 ? 1000 : millis;
  }

  int _processingMillis(Duration entry) {
    final Duration? now = _safeNow();
    if (now == null) {
      // A non-monotonic clock can no longer bound the grant: report the
      // ceiling, which makes the native deadline expire conservatively.
      return 30000;
    }
    final int millis = (now - entry).inMilliseconds;
    if (millis <= 0) return 0;
    return millis > 30000 ? 30000 : millis;
  }

  // ── data mapping ──────────────────────────────────────────────────────────

  Object? _contactsData(List<SystemKeyboardContact> contacts) {
    final List<Map<String, Object?>> mapped = <Map<String, Object?>>[];
    for (final SystemKeyboardContact contact in contacts) {
      final Map<String, Object?>? entry = _contactMap(
          contact.id, contact.name, contact.fingerprint,
          securityPhase: contact.securityPhase);
      if (entry != null) mapped.add(entry);
    }
    return <String, Object?>{'contacts': mapped};
  }

  Object? _contactData(SystemKeyboardContact contact) =>
      _contactMap(contact.id, contact.name, contact.fingerprint,
          securityPhase: contact.securityPhase);

  Object? _previewData(SystemKeyboardDecodedPreview preview) {
    final Map<String, Object?>? contact = _contactMap(
      preview.contactId,
      preview.contactName,
      preview.fingerprint,
    );
    if (contact == null) return null;
    if (preview.text.isEmpty ||
        preview.text.length > StegoDecoder.maxCarrierCodeUnits) {
      return null;
    }
    return <String, Object?>{
      'contactId': contact['id'],
      'contactName': contact['name'],
      'fingerprint': contact['fingerprint'],
      'text': preview.text,
    };
  }

  static Map<String, Object?>? _contactMap(
      String id, String name, String fingerprint,
      {String? securityPhase}) {
    if (id.isEmpty || id.length > systemKeyboardSurfaceIdentifierMaxLength) {
      return null;
    }
    if (name.isEmpty || name.length > systemKeyboardSurfaceLabelMaxLength) {
      return null;
    }
    if (fingerprint.isEmpty ||
        fingerprint.length > systemKeyboardSurfaceLabelMaxLength) {
      return null;
    }
    return <String, Object?>{
      'id': id,
      'name': name,
      'fingerprint': fingerprint,
      if (securityPhase != null) 'securityPhase': securityPhase,
    };
  }

  // ── internals ─────────────────────────────────────────────────────────────

  void _revokeEverything() {
    _contactIssue = null;
    _autonomousPreparationToken++;
    _autonomousPreparationInFlight = false;
    _custody?.cancel();
    _generation++;
    _controller?.revoke();
    _clearEditorBinding();
    _clearSessionScopedBackend();
    unawaited(_invokeNative(
        (SystemKeyboardNativeChannel channel) => channel.revoke()));
  }

  void _clearEditorBinding() {
    _editorNonce = null;
    _editorGeneration++;
  }

  void _clearSessionScopedBackend() {
    // Typed as `Object?` so the `is` check promotes to the non-nullable
    // session-scoped interface without relying on an intersection promotion.
    final Object? backend = _backend;
    if (backend is SystemKeyboardSessionScopedBackend) {
      backend.clearSessionHandles();
    }
  }

  Future<bool> _configureNative(bool enabled) async {
    try {
      return await _nativeChannel.configure(enabled: enabled);
    } catch (_) {
      return false;
    }
  }

  Future<void> _invokeNative(
    Future<void> Function(SystemKeyboardNativeChannel channel) action,
  ) async {
    try {
      await action(_nativeChannel);
    } catch (_) {
      // Detached engine or absent plugin: nothing to do.
    }
  }

  bool _safeReadScramble() {
    try {
      return _scramblePreference || _readScramble();
    } catch (_) {
      return false;
    }
  }

  Duration? _safeNow() {
    Duration now;
    try {
      now = _now();
    } catch (_) {
      return null;
    }
    final Duration? previous = _lastNow;
    if (previous != null && now < previous) {
      return null;
    }
    _lastNow = now;
    return now;
  }

  static Duration _earlier(Duration? current, Duration candidate) {
    if (current == null) return candidate;
    return candidate < current ? candidate : current;
  }

  static bool _isValidIdentifier(Object? value) =>
      value is String &&
      value.isNotEmpty &&
      value.length <= systemKeyboardSurfaceIdentifierMaxLength;

  static Map<String, Object?> _failure(String status) =>
      <String, Object?>{'status': status};

  static Map<String, Object?> _diagnosticFailure(String status, String stage) {
    _traceAutonomousPreparation(stage);
    return <String, Object?>{
      'status': status,
      if (const bool.fromEnvironment('LAYERGRAM_KEYBOARD_DIAGNOSTICS'))
        'diagnosticStage': stage,
    };
  }

  static String _statusFor(SystemKeyboardFailureCode code) => switch (code) {
        SystemKeyboardFailureCode.unavailable =>
          SystemKeyboardChannelStatus.unavailable,
        SystemKeyboardFailureCode.busy => SystemKeyboardChannelStatus.busy,
        SystemKeyboardFailureCode.duplicateRequest =>
          SystemKeyboardChannelStatus.duplicateRequest,
        SystemKeyboardFailureCode.invalidRequest =>
          SystemKeyboardChannelStatus.invalidRequest,
        SystemKeyboardFailureCode.invalidSelection =>
          SystemKeyboardChannelStatus.invalidSelection,
        SystemKeyboardFailureCode.unsupportedExport =>
          SystemKeyboardChannelStatus.unsupportedExport,
        SystemKeyboardFailureCode.oversize =>
          SystemKeyboardChannelStatus.oversize,
        SystemKeyboardFailureCode.noPendingExport =>
          SystemKeyboardChannelStatus.noPendingExport,
        SystemKeyboardFailureCode.noMessage =>
          SystemKeyboardChannelStatus.noMessage,
        SystemKeyboardFailureCode.openAppRequired =>
          SystemKeyboardChannelStatus.openAppRequired,
        SystemKeyboardFailureCode.backendError =>
          SystemKeyboardChannelStatus.backendError,
      };
}

// ── providers ───────────────────────────────────────────────────────────────

/// Whether the platform can host the native SYSTEM keyboard at all.
final systemKeyboardPlatformSupportedProvider = Provider<bool>(
  (ref) => AppPlatform.isAndroid || AppPlatform.isIOS,
);

/// Whether this build was compiled with the experimental feature.
///
/// Kept behind a provider so the gate is testable without rebuilding, while the
/// production value stays the compile-time constant.
final systemKeyboardFeatureFlagEnabledProvider = Provider<bool>(
  (ref) => systemKeyboardExperimentalEnabled,
);

/// Whether the experimental SYSTEM keyboard surface is active in this build.
final systemKeyboardFeatureActiveProvider = Provider<bool>(
  (ref) =>
      ref.watch(systemKeyboardFeatureFlagEnabledProvider) &&
      ref.watch(systemKeyboardPlatformSupportedProvider),
);

/// Optional test seam for neutral key permutation. Production preference is
/// stored independently by the system-keyboard service.
final systemKeyboardScramblePreferenceProvider = Provider<bool>((ref) => false);

/// Native channel seam.
final systemKeyboardNativeChannelProvider =
    Provider<SystemKeyboardNativeChannel>(
  (ref) => MethodChannelSystemKeyboardNativeChannel(),
);

/// Monotonic clock seam. Production uses the process [Stopwatch]; tests inject
/// a fake clock so deadlines can be advanced without provider notifications.
final systemKeyboardMonotonicNowProvider = Provider<SystemKeyboardMonotonicNow>(
  (ref) => systemKeyboardMonotonicNow,
);

/// Opt-in preference store.
final systemKeyboardOptInStoreProvider = Provider<SystemKeyboardOptInStore>(
  (ref) => SecureSystemKeyboardOptInStore(ref.watch(secureStorageProvider)),
);

/// Builds the owner backend for one service instance.
typedef SystemKeyboardBackendFactory = SystemKeyboardBackend Function(
  Ref ref,
  SystemKeyboardIntegrationGuard guard,
);

/// Default backend factory (real app-owner integration).
final systemKeyboardBackendFactoryProvider =
    Provider<SystemKeyboardBackendFactory>(
  (ref) => (Ref ownerRef, SystemKeyboardIntegrationGuard ownerGuard) =>
      SystemKeyboardAppBackend(ref: ownerRef, guard: ownerGuard),
);

/// A failed FutureProvider retains its error across app switches. Only retry
/// on a fresh, admitted foreground warm-up. Never replace a live runtime or
/// start a second open while recovery is still in progress.
@visibleForTesting
Future<void> warmSystemKeyboardRuntime(Ref ref) async {
  final state = ref.read(v3ApplicationSessionRuntimeProvider);
  if (state.hasError && !state.isLoading) {
    ref.invalidate(v3ApplicationSessionRuntimeProvider);
  }
  try {
    await ref.read(v3ApplicationSessionRuntimeProvider.future);
  } catch (_) {
    _traceAutonomousPreparation('warmRuntimeFailed');
  }
}

/// The single app-owner service instance.
///
/// Created once per container; Riverpod keeps a plain [Provider] alive, so the
/// widget tree can watch it without re-running initialization. In ordinary
/// builds it attaches the disabled backend and never subscribes to identity,
/// passphrase or keyTag providers.
final systemKeyboardAppServiceProvider = Provider<SystemKeyboardAppService>(
  (ref) {
    final bool featureActive = ref.watch(systemKeyboardFeatureActiveProvider);
    final SystemKeyboardAppService service = SystemKeyboardAppService(
      nativeChannel: ref.watch(systemKeyboardNativeChannelProvider),
      optInStore: ref.watch(systemKeyboardOptInStoreProvider),
      platformSupported: ref.watch(systemKeyboardPlatformSupportedProvider),
      featureFlagEnabled: ref.watch(systemKeyboardFeatureFlagEnabledProvider),
      ownerState: () {
        final PassphraseState passphrase = ref.read(passphraseProvider);
        final AsyncValue<String?> keyTagValue =
            ref.read(originalKeyTagProvider);
        final String? keyTag =
            keyTagValue is AsyncData<String?> ? keyTagValue.value : null;
        return SystemKeyboardOwnerState(
          lockStateReady: ref.read(appLockStateReadyProvider),
          needsUnlock: ref.read(appNeedsUnlockProvider),
          ordinaryIdentityId: ref.read(activeIdentityIdProvider),
          passphraseActive: passphrase.isActive,
          ordinaryKeyTagReady:
              !passphrase.isActive && keyTag != null && keyTag.isNotEmpty,
        );
      },
      readScramble: () {
        return ref.read(systemKeyboardScramblePreferenceProvider);
      },
      monotonicNow: ref.watch(systemKeyboardMonotonicNowProvider),
      maximumBackgroundDuration:
          AppPlatform.isIOS ? const Duration(seconds: 20) : null,
      readIdlePreference: AppPlatform.isAndroid ||
              ((AppPlatform.isIOS || AppPlatform.isAndroid) &&
                  systemKeyboardAutonomousEnabled)
          ? () async => int.tryParse(await ref
                  .read(secureStorageProvider)
                  .read('system_keyboard_idle_seconds') ??
              '')
          : null,
      writeIdlePreference: AppPlatform.isAndroid ||
              ((AppPlatform.isIOS || AppPlatform.isAndroid) &&
                  systemKeyboardAutonomousEnabled)
          ? (seconds) => ref
              .read(secureStorageProvider)
              .write('system_keyboard_idle_seconds', '$seconds')
          : null,
      readScramblePreference: (AppPlatform.isIOS || AppPlatform.isAndroid) &&
              systemKeyboardAutonomousEnabled
          ? () async =>
              (await ref
                  .read(secureStorageProvider)
                  .read('system_keyboard_scramble')) ==
              'true'
          : null,
      writeScramblePreference: (AppPlatform.isIOS || AppPlatform.isAndroid) &&
              systemKeyboardAutonomousEnabled
          ? (enabled) => ref
              .read(secureStorageProvider)
              .write('system_keyboard_scramble', enabled ? 'true' : 'false')
          : null,
      readSaveHistoryPreference: (AppPlatform.isIOS || AppPlatform.isAndroid) &&
              systemKeyboardAutonomousEnabled
          ? () async =>
              (await ref
                  .read(secureStorageProvider)
                  .read('system_keyboard_save_history')) !=
              'false'
          : null,
      writeSaveHistoryPreference: (AppPlatform.isIOS ||
                  AppPlatform.isAndroid) &&
              systemKeyboardAutonomousEnabled
          ? (enabled) => ref
              .read(secureStorageProvider)
              .write('system_keyboard_save_history', enabled ? 'true' : 'false')
          : null,
      readBiometricResumePreference:
          (AppPlatform.isIOS || AppPlatform.isAndroid) &&
                  systemKeyboardAutonomousEnabled
              ? () async =>
                  (await ref
                      .read(secureStorageProvider)
                      .read('system_keyboard_biometric_resume')) ==
                  'true'
              : null,
      writeBiometricResumePreference: (AppPlatform.isIOS ||
                  AppPlatform.isAndroid) &&
              systemKeyboardAutonomousEnabled
          ? (enabled) => ref.read(secureStorageProvider).write(
              'system_keyboard_biometric_resume', enabled ? 'true' : 'false')
          : null,
    );

    if (featureActive) {
      if ((AppPlatform.isIOS || AppPlatform.isAndroid) &&
          systemKeyboardAutonomousEnabled) {
        final custody = ref.read(systemKeyboardCustodyCoordinatorProvider);
        service.attachAutonomousCustody(
            custody,
            (idleMillis, scramble, admitted) async {
              if (!admitted()) {
                _traceAutonomousPreparation('closureAdmissionDenied');
                return;
              }
              final ordinaryIdentityId = service.ordinaryIdentityId;
              if (ordinaryIdentityId == null) {
                _traceAutonomousPreparation('closureNoIdentity');
                return;
              }
              _traceAutonomousPreparation('closureRuntimeLoad');
              final runtime =
                  await ref.read(v3ApplicationSessionRuntimeProvider.future);
              if (runtime == null ||
                  !admitted() ||
                  service.ordinaryIdentityId != ordinaryIdentityId) {
                _traceAutonomousPreparation('closureRuntimeUnavailable');
                return;
              }
              _traceAutonomousPreparation('closureRuntimeReady');
              final contactRepository = ref.read(identitiesRepositoryProvider);
              _traceAutonomousPreparation('closureContactContextStart');
              try {
                await contactRepository.waitForReadyContext();
              } catch (_) {
                throw KeyboardContactIssue.checkStorage;
              }
              _traceAutonomousPreparation('closureContactContextReady');
              if (!admitted()) {
                _traceAutonomousPreparation('closureContactsAdmissionDenied');
                return;
              }
              _traceAutonomousPreparation('closureContactReadStart');
              final contacts = await contactRepository
                  .watchRemote()
                  .first
                  .onError((_, __) => throw KeyboardContactIssue.checkStorage);
              _traceAutonomousPreparation('closureContactReadReady');
              if (!admitted()) {
                _traceAutonomousPreparation('closureContactsChanged');
                return;
              }
              if (contactRepository.contactReadIncomplete) {
                throw KeyboardContactIssue.checkStorage;
              }
              if (contacts.isEmpty) throw KeyboardContactIssue.addContact;
              final selected = service.selectedContactIds;
              final rows = await prepareKeyboardCustodyContacts(
                contacts: selected == null
                    ? contacts
                    : contacts.where((c) => selected.contains(c.identityId)),
                modeFor: runtime.protocolV3ModeForIdentity,
                policyFor: runtime.protocolV3EligibilityForIdentity,
                initializeNormalPolicy: (identity) =>
                    runtime.ensureProtocolV3ContactPolicy(
                  remoteIdentity: identity,
                  mode: FsSecurityMode.advanced,
                ),
                admitted: admitted,
              );
              if (!admitted()) return;
              if (rows.isEmpty) throw KeyboardContactIssue.reviewContacts;
              _traceAutonomousPreparation('closureContactsReady');
              final context = await ref
                  .read(localStorageSecurityProvider)
                  .contextForIdentity(ordinaryIdentityId);
              if (context == null) {
                _traceAutonomousPreparation('closureNoContext');
                return;
              }
              final token = context.scopeToken;
              context.destroy();
              if (!admitted()) {
                _traceAutonomousPreparation('closureContextAdmissionDenied');
                return;
              }
              _traceAutonomousPreparation('closureCustodyPrepare');
              await custody.prepare(
                  runtime: runtime,
                  scopeToken: token,
                  closeRuntime:
                      ref.read(v3ApplicationRuntimeOwnerProvider).closeCurrent,
                  stillAdmitted: admitted,
                  configuration: {
                    'v': 2,
                    'publicIdentity': base64Encode(
                        V3PublicIdentityCodec.encodeBinary(
                            runtime.localPublicIdentity)),
                    'localDeviceId': base64Encode(runtime.localDeviceId),
                    'scopeToken': token,
                    'idleMillis': idleMillis,
                    'scramble': scramble,
                    'saveHistory': service.saveHistoryPreference,
                    'biometricResume': service.biometricResumePreference,
                    'contacts': rows
                  });
              _traceAutonomousPreparation('closureCustodyReady');
            },
            () => ref.invalidate(v3ApplicationSessionRuntimeProvider),
            warm: () {
              unawaited(warmSystemKeyboardRuntime(ref));
            });
      }
      service.attachBackend(
        ref.watch(systemKeyboardBackendFactoryProvider)(ref, service),
      );
      // Seed the app-lock configuration that already exists before any
      // listener can fire, so a pre-existing zero/positive timeout is enforced
      // even when the providers never change again.
      service.seedAppLockConfig(
        enabled: ref.read(appLockEnabledProvider),
        timeoutSeconds: ref.read(appLockTimeoutProvider),
      );
      void bump() => service.onOwnerStateChanged();
      ref.listen<String?>(activeIdentityIdProvider, (_, __) => bump());
      ref.listen<int>(identityReloadTokenProvider, (_, __) => bump());
      ref.listen<PassphraseState>(passphraseProvider, (_, __) => bump());
      ref.listen<AsyncValue<String?>>(
          originalKeyTagProvider, (_, __) => bump());
      ref.listen<bool>(appLockStateReadyProvider, (_, __) => bump());
      ref.listen<bool>(
        appNeedsUnlockProvider,
        (_, bool? next) => service.onAppNeedsUnlockChanged(next ?? true),
      );
      ref.listen<bool>(appLockEnabledProvider, (_, bool? next) {
        service.onAppLockConfigChanged(
          enabled: next ?? false,
          timeoutSeconds: ref.read(appLockTimeoutProvider),
        );
      });
      ref.listen<int>(appLockTimeoutProvider, (_, int? next) {
        service.onAppLockConfigChanged(
          enabled: ref.read(appLockEnabledProvider),
          timeoutSeconds: next ?? 0,
        );
      });
    } else {
      service.attachBackend(const SystemKeyboardDisabledBackend());
    }
    ref.onDispose(service.dispose);
    return service;
  },
);
