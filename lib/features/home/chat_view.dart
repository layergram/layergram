import 'dart:async';
import 'dart:math' show max, min;

import 'package:crypto/crypto.dart' show Digest, sha256;
import 'package:flutter/foundation.dart' show compute;
import 'package:file_selector/file_selector.dart'
    show openFile, getSaveLocation, XTypeGroup;
import 'package:share_plus/share_plus.dart';
import 'package:dotted_border/dotted_border.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_linkify/flutter_linkify.dart';
import 'package:url_launcher/url_launcher.dart';

import '../../core/crypto/fs_message_classification.dart';
import '../../core/crypto/fs_security_mode.dart';
import '../../core/crypto/fs_session_manager.dart';
import '../../core/crypto/models.dart';
import '../../core/crypto/stego_encoder.dart';
import '../../core/crypto/v3/application_chat_bridge_v3.dart';
import '../../core/crypto/v3/lmf_v3.dart';
import '../../core/images/image_carrier.dart';
import '../../core/images/image_analysis.dart';
import '../../core/images/image_attachment.dart';
import '../../core/images/image_format.dart';
import '../../core/images/full_image.dart';
import '../../core/crypto/v3/application_payload_v3.dart';
import '../../core/crypto/v3/local_identity_v3.dart' show V3HandshakeMode;
import '../../core/providers.dart';
import '../../l10n/app_strings.dart';
import '../../ui/fs_info_sheet.dart';
import '../../ui/fs_maximum_setup_dialog.dart';
import '../../ui/fs_message_classification_icon.dart';
import '../../ui/fs_status_icon.dart';
import '../../ui/v3_contact_security_card.dart';
import '../../ui/passphrase_button.dart';
import '../../utils/app_platform.dart';
import '../../utils/sharing.dart';
import '../contact_verification/contact_verification_view.dart';
import '../identities/identities_controller.dart';
import '../shell/app_shell_navigation.dart';
import 'cover_picker.dart';
import 'home_controller.dart';
import 'message_output_mode.dart';
import 'private_photo.dart';
import 'private_image_scope.dart';
import 'webcam_dialog.dart';

part 'chat_images.dart';

class ChatView extends ConsumerStatefulWidget {
  const ChatView({
    super.key,
    required this.contact,
    this.initialCover,
    this.initialSecret,
    this.initialExpiry,
    this.initialDeleteAfterRead,
    this.initialExcludeFromBackups,
    this.initialOutputMode,
    this.embedded = false,
    this.initialIsSearching = false,
    this.initialSearchIndex,
    this.initialGlobalSearchQuery,
    this.initialGlobalSearchMessageId,
  });

  final RemoteIdentity contact;
  final String? initialCover;
  final String? initialSecret;
  final int? initialExpiry;
  final bool? initialDeleteAfterRead;
  final bool? initialExcludeFromBackups;
  final MessageOutputMode? initialOutputMode;
  final bool embedded;
  final bool? initialIsSearching;
  final int? initialSearchIndex;
  final String? initialGlobalSearchQuery;
  final String? initialGlobalSearchMessageId;

  @override
  ConsumerState<ChatView> createState() => ChatViewState();
}

enum _ExpiryUnit { minutes, hours, days, weeks, months }

class _ExpiryOption {
  final int? minutes;
  final int? value;
  final _ExpiryUnit? unit;
  const _ExpiryOption({required this.minutes, this.value, this.unit});
}

class ChatViewState extends ConsumerState<ChatView> {
  late final HomeController _homeController;
  static const _coverClearButtonKey =
      ValueKey<String>('chat_composer_clear_cover');
  static const _secretClearButtonKey =
      ValueKey<String>('chat_composer_clear_secret');
  static final RegExp _linkCandidatePattern = RegExp(
    r'(layergram://|https?://|www\.|[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,})',
    caseSensitive: false,
  );

  final _coverCtrl = TextEditingController();
  final _secretCtrl = TextEditingController();
  final _coverFocusNode = FocusNode();
  final _secretFocusNode = FocusNode();
  int? _selectedExpiryMinutes;
  final _revealedIds = <String>{};
  final Map<String, Timer> _revealTimers = {};
  final _composerKey = GlobalKey();

  bool _isSearching = false;
  int _searchIndex = 0;
  final _searchCtrl = TextEditingController();
  late final _searchFocusNode = FocusNode(
    onKeyEvent: (node, event) {
      if (event is KeyDownEvent || event is KeyRepeatEvent) {
        if (event.logicalKey == LogicalKeyboardKey.arrowUp) {
          _navigateSearch(1); // older match
          return KeyEventResult.handled;
        }
        if (event.logicalKey == LogicalKeyboardKey.arrowDown) {
          _navigateSearch(-1); // newer match
          return KeyEventResult.handled;
        }
        if (event.logicalKey == LogicalKeyboardKey.escape) {
          _stopSearch();
          return KeyEventResult.handled;
        }
      }
      return KeyEventResult.ignored;
    },
  );
  String _searchQuery = '';
  List<String> _searchMatchIds =
      []; // message IDs matching search, newest first
  final Map<String, String> _decryptedCache = {}; // messageId -> decrypted text
  final Map<String, Future<String?>> _decryptFutures =
      {}; // messageId -> cached Future
  Map<String, GlobalKey> _searchResultKeys =
      {}; // messageId -> GlobalKey for scrolling
  int _searchGeneration = 0;
  bool _searchInProgress = false;
  bool _needsSearchOnDataLoad = false;
  String? _pendingSearchMessageId;
  List<MessageRecord> _cachedThread = const [];

  Map<String, dynamic> get composerState => {
        'cover': _coverCtrl.text,
        'secret': _secretCtrl.text,
        'expiry': _selectedExpiryMinutes,
        'deleteAfterRead': _deleteAfterRead,
        'excludeFromBackups': _excludeFromBackups,
        'outputMode': _outputMode.storageValue,
        'isSearching': _isSearching,
        'searchQuery': _searchQuery,
        'searchIndex': _searchIndex,
        'searchMessageId': (_isSearching &&
                _searchMatchIds.isNotEmpty &&
                _searchIndex < _searchMatchIds.length)
            ? _searchMatchIds[_searchIndex]
            : null,
      };

  void jumpToGlobalSearchResult(String query, String messageId) {
    setState(() {
      _isSearching = true;
      _searchCtrl.text = query;
      _searchQuery = query.toLowerCase();
      _searchIndex = 0;
      _pendingSearchMessageId = messageId;
    });
    _runSearch();
  }

  final _scrollController = ScrollController();
  int _lastMessageCount = 0;
  int _lastNewestTimestamp = 0;
  double _composerHeight = 240.0;
  bool _deleteAfterRead = false;
  bool _excludeFromBackups = false;
  MessageOutputMode _outputMode = MessageOutputMode.defaultMode;
  String _encryptedOutput = '';
  V3ChatOutboundExport? _v3OutboundExport;
  String? _v3OutboundDraftText;
  int? _v3OutboundDraftRevision;
  int _draftRevision = 0;
  bool _clearingExportedDraft = false;
  int _v3StageRevision = 0;
  List<String> _v3OutputParts = const [];
  int _v3OutputPartIndex = 0;
  bool _dirtySinceEncode = true;
  bool _sending = false;
  bool _exporting = false;
  bool _openingImage = false;
  var _imageScope = PrivateImageScope();
  void _invalidatePrivateContent() {
    _imageScope.revoke();
    _imageScope = PrivateImageScope();
    _cachedThread = const [];
    _searchGeneration++;
    _decryptedCache.clear();
    _decryptFutures.clear();
  }

  @override
  void didUpdateWidget(ChatView oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (widget.contact.identityId != oldWidget.contact.identityId) {
      _invalidatePrivateContent();
    }
  }

  void _setImageBusy(bool busy) => setState(() => _exporting = busy);
  OverlayEntry? _exportToastEntry;
  Timer? _exportToastTimer;
  int? _exactCoverMissingCount;
  bool _handoffScheduled = false;
  bool _decryptionPrimed = false;
  Timer? _decryptionPrimeTimer;
  bool _verifiedThisSession = false;
  bool _bannerDismissed = false;
  bool _maximumFsOutgoingSetupConfirmed = false;
  bool _maximumFsIncomingSetupExplained = false;

  bool get _isContactVerifiedNow =>
      widget.contact.verified || _verifiedThisSession;

  bool get _showUnverifiedBanner => !_isContactVerifiedNow && !_bannerDismissed;

  bool get _isCoverMode => _outputMode == MessageOutputMode.cover;

  bool get _isLinkMode => _outputMode == MessageOutputMode.link;

  bool get _usesProtocolV3 =>
      ref.read(protocolV3MessagingEnabledProvider) &&
      widget.contact.protocolVersion == 3 &&
      (widget.contact.publicIdentityBase64?.isNotEmpty ?? false);

  bool get _hasPreparedOutput => _encryptedOutput.isNotEmpty;

  String _preparedOutputLabel(String baseLabel) {
    if (_v3OutputParts.length <= 1) return baseLabel;
    return '$baseLabel ${_v3OutputPartIndex + 1}/${_v3OutputParts.length}';
  }

  V3ChatCarrierMode get _v3CarrierMode => switch (_outputMode) {
        MessageOutputMode.cover => V3ChatCarrierMode.steganography,
        MessageOutputMode.text => V3ChatCarrierMode.text,
        MessageOutputMode.link => V3ChatCarrierMode.link,
      };

  void _clearPreparedOutput() {
    _v3StageRevision++;
    _encryptedOutput = '';
    _v3OutboundExport = null;
    _v3OutboundDraftText = null;
    _v3OutboundDraftRevision = null;
    _v3OutputParts = const [];
    _v3OutputPartIndex = 0;
  }

  void _stageProtocolV3Output(
    V3ChatOutboundExport export, {
    String? boundDraftText,
    int? boundDraftRevision,
  }) {
    if (!mounted || export.remoteIdentityId != widget.contact.identityId) {
      return;
    }
    setState(() {
      _v3StageRevision++;
      _outputMode = switch (export.carrierMode) {
        V3ChatCarrierMode.steganography => MessageOutputMode.cover,
        V3ChatCarrierMode.text => MessageOutputMode.text,
        V3ChatCarrierMode.link => MessageOutputMode.link,
      };
      _v3OutboundExport = export;
      _v3OutboundDraftText = boundDraftText;
      _v3OutboundDraftRevision = boundDraftRevision;
      _v3OutputParts = export.parts;
      _v3OutputPartIndex = 0;
      _encryptedOutput = export.parts.first;
      _dirtySinceEncode = false;
    });
  }

  Future<void> _recordPreparedOutputExported() async {
    final export = _v3OutboundExport;
    if (export == null) return;
    final stagedDraft = _v3OutboundDraftText;
    final stagedDraftRevision = _v3OutboundDraftRevision;
    final stagedRevision = _v3StageRevision;
    final exportedPartIndex = _v3OutputPartIndex;
    final exportedParts = _v3OutputParts;
    await ref.read(homeControllerProvider).markProtocolV3Exported(
          export,
          partIndex: exportedPartIndex,
        );
    if (!mounted ||
        stagedRevision != _v3StageRevision ||
        !identical(_v3OutboundExport, export)) {
      return;
    }
    final bool completedUserMessage =
        (export.purpose == V3ChatOutboundPurpose.application ||
                export.purpose == V3ChatOutboundPurpose.preFs) &&
            (exportedParts.length <= 1 ||
                exportedPartIndex == exportedParts.length - 1);
    if (completedUserMessage) {
      if (identical(_v3OutboundExport, export) &&
          stagedDraft != null &&
          stagedDraftRevision == _draftRevision &&
          _secretCtrl.text == stagedDraft) {
        // Clear the sent draft without discarding its exact carrier: Copy and
        // Share may both be used for the same message before another edit.
        _clearingExportedDraft = true;
        try {
          _secretCtrl.clear();
        } finally {
          _clearingExportedDraft = false;
        }
        _v3OutboundDraftText = null;
        _v3OutboundDraftRevision = null;
      }
      return;
    }
    if ((export.purpose == V3ChatOutboundPurpose.handshake ||
            export.purpose == V3ChatOutboundPurpose.acknowledgement) &&
        exportedPartIndex == exportedParts.length - 1) {
      setState(_clearPreparedOutput);
      _takePendingProtocolV3Response();
      return;
    }
    if (exportedParts.length <= 1) return;
    setState(() {
      _v3OutputPartIndex = (exportedPartIndex + 1) % exportedParts.length;
      _encryptedOutput = exportedParts[_v3OutputPartIndex];
    });
  }

  void _takePendingProtocolV3Response() {
    // A second installation may send its offer before the first reply was
    // copied. Preserve the visible export, then show the next queued reply
    // after the current one has been copied.
    if (_hasPreparedOutput) return;
    final response = ref
        .read(homeControllerProvider)
        .takePendingProtocolV3Response(widget.contact.identityId);
    if (response != null && response.parts.isNotEmpty) {
      _stageProtocolV3Output(response);
    }
  }

  Future<void> _restorePendingProtocolV3Output() async {
    if (!_usesProtocolV3 || _hasPreparedOutput) return;
    try {
      final exports = await ref
          .read(homeControllerProvider)
          .restorePendingProtocolV3Exports(
            contact: widget.contact,
            carrierMode: _v3CarrierMode,
            coverText: _coverCtrl.text,
          );
      if (!mounted ||
          _hasPreparedOutput ||
          exports.isEmpty ||
          _secretCtrl.text.trim().isNotEmpty) {
        return;
      }
      final userExport = exports.cast<V3ChatOutboundExport?>().firstWhere(
            (export) =>
                export!.purpose == V3ChatOutboundPurpose.application ||
                export.purpose == V3ChatOutboundPurpose.preFs,
            orElse: () => null,
          );
      if (userExport != null) {
        _stageProtocolV3Output(userExport);
      } else {
        final technicalExport =
            exports.cast<V3ChatOutboundExport?>().firstWhere(
                  (export) => export!.parts.isNotEmpty,
                  orElse: () => null,
                );
        if (technicalExport != null) {
          _stageProtocolV3Output(technicalExport);
        }
      }
    } on V3ChatCoverCapacityException {
      // A durable steganographic retry remains available after the user adds
      // a sufficiently long cover message or selects text/link output.
    }
  }

  Future<void> _startContactVerification() async {
    final result =
        await showContactVerificationCeremony(context, ref, widget.contact);
    if (!mounted) return;
    if (result == true) {
      setState(() => _verifiedThisSession = true);
    }
  }

  Widget _buildUnverifiedBanner(BuildContext context) {
    final t = AppStrings.t;
    final theme = Theme.of(context);
    final tileColor =
        theme.colorScheme.tertiaryContainer.withValues(alpha: 0.45);
    final subtitleColor = theme.colorScheme.onSurface.withValues(alpha: 0.85);
    return Material(
      color: tileColor,
      child: Padding(
        padding: const EdgeInsets.fromLTRB(12, 8, 0, 8),
        child: Row(
          crossAxisAlignment: CrossAxisAlignment.center,
          children: [
            const Icon(Icons.error_outline, color: Colors.orange, size: 22),
            const SizedBox(width: 10),
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                mainAxisSize: MainAxisSize.min,
                children: [
                  Text(
                    t(context, 'chatUnverifiedBannerTitle'),
                    style: theme.textTheme.labelLarge
                        ?.copyWith(fontWeight: FontWeight.w600),
                  ),
                  const SizedBox(height: 2),
                  Text(
                    t(context, 'chatUnverifiedBannerBody'),
                    style: theme.textTheme.bodySmall
                        ?.copyWith(color: subtitleColor),
                  ),
                ],
              ),
            ),
            TextButton(
              onPressed: _startContactVerification,
              child: Text(t(context, 'chatUnverifiedBannerCta')),
            ),
            IconButton(
              icon: const Icon(Icons.close, size: 18),
              onPressed: () => setState(() => _bannerDismissed = true),
              visualDensity: VisualDensity.compact,
            ),
          ],
        ),
      ),
    );
  }

  int get _estimatedPayloadBytes {
    return _estimatedPayloadBytesForSecret(_secretCtrl.text);
  }

  int? get _coverLengthLimit {
    return ref.read(coverMessageLengthLimitProvider);
  }

  int _estimatedPayloadBytesForSecret(String secretText) {
    if (_usesProtocolV3) {
      return V3LmfFrameCodec.maxPortableStegoFrameBytes;
    }
    final fsController = ref.read(
      fsOpportunisticControllerProvider(widget.contact.identityId),
    );
    final mode = ref.read(fsSecurityModeServiceProvider).getModeSync(
          contactId: widget.contact.identityId,
          identityContext: fsController.identityContext,
        );
    if (mode == FsSecurityMode.base) {
      return StegoEncoder.estimatedEncryptedPayloadBytes(
        secretText,
        backupExcluded: _excludeFromBackups,
      );
    }
    final activeSessionIds = {
      if (fsController.sessionManager.activeSessionId != null)
        fsController.sessionManager.activeSessionId!,
      ...fsController.allActiveSessionIds,
    };
    final fsActive = _isEstimatedFsActive(
          fsController.sessionManager.state,
        ) ||
        activeSessionIds.isNotEmpty;
    return StegoEncoder.estimatedCoverMessagePayloadBytes(
      secretText,
      fsActive: fsActive,
      fsWrapCount: activeSessionIds.isEmpty ? 1 : activeSessionIds.length,
      backupExcluded: _excludeFromBackups,
    );
  }

  bool _isEstimatedFsActive(FsSessionState state) {
    return state == FsSessionState.fsActive ||
        state == FsSessionState.strictFsActive;
  }

  int _estimatedDirectPayloadLengthForSecret(String secretText) {
    if (secretText.trim().isEmpty) return 0;
    if (_usesProtocolV3) {
      return V3LmfFrameCodec.tokenPrefix.length +
          ((V3LmfFrameCodec.maxPortableStegoFrameBytes * 4 + 2) ~/ 3);
    }
    // Estimate based on typical encrypted message size
    // V2 direct text format: base64url_encoded_data
    final estimatedPayloadBytes = _estimatedPayloadBytesForSecret(secretText);
    // Raw bytes = nonce (12) + ciphertext (~payloadBytes + 16 for GCM tag)
    final rawBytesLength = 12 + estimatedPayloadBytes + 16;
    // Base64url encoding increases size by ~4/3, minus padding removal
    return (rawBytesLength * 4 + 2) ~/ 3; // ceil division
  }

  int _estimatedDirectOutputLengthForSecret(String secretText) {
    final encodedLength = _estimatedDirectPayloadLengthForSecret(secretText);
    if (_isLinkMode && encodedLength > 0) {
      return 'layergram://m/'.length + encodedLength;
    }
    return encodedLength;
  }

  int _minimumStegoCharacterCount({
    String? coverText,
    String? secretText,
  }) {
    final effectiveCover = coverText ?? _coverCtrl.text;
    final effectiveSecret = secretText ?? _secretCtrl.text;
    if (effectiveSecret.trim().isEmpty) {
      return StegoEncoder.visibleCharacterCount(effectiveCover);
    }
    return StegoEncoder.minimumEncodedLengthForBytes(
      effectiveCover,
      _estimatedPayloadBytesForSecret(effectiveSecret),
    );
  }

  bool _fitsWithinCoverLengthLimit({
    String? coverText,
    String? secretText,
  }) {
    final limit = _coverLengthLimit;
    if (limit == null) return true;
    if (!_isCoverMode) {
      final effectiveSecret = secretText ?? _secretCtrl.text;
      return _estimatedDirectOutputLengthForSecret(effectiveSecret) <= limit;
    }
    return _minimumStegoCharacterCount(
          coverText: coverText,
          secretText: secretText,
        ) <=
        limit;
  }

  TextEditingValue _limitStegoFieldEdit(
    TextEditingValue oldValue,
    TextEditingValue newValue, {
    required bool isCoverField,
  }) {
    if (_coverLengthLimit == null || newValue.text == oldValue.text) {
      return newValue;
    }

    final currentCover = _coverCtrl.text;
    final currentSecret = _secretCtrl.text;
    final nextCover = isCoverField ? newValue.text : _coverCtrl.text;
    final nextSecret = isCoverField ? _secretCtrl.text : newValue.text;

    if (_fitsWithinCoverLengthLimit(
      coverText: nextCover,
      secretText: nextSecret,
    )) {
      return newValue;
    }

    final currentFits = _fitsWithinCoverLengthLimit(
      coverText: currentCover,
      secretText: currentSecret,
    );
    final currentLength = !_isCoverMode
        ? _estimatedDirectOutputLengthForSecret(currentSecret)
        : _minimumStegoCharacterCount(
            coverText: currentCover,
            secretText: currentSecret,
          );
    final nextLength = !_isCoverMode
        ? _estimatedDirectOutputLengthForSecret(nextSecret)
        : _minimumStegoCharacterCount(
            coverText: nextCover,
            secretText: nextSecret,
          );

    if (currentFits && nextLength > currentLength) {
      return oldValue;
    }

    if (!_isCoverMode) {
      return nextLength <= currentLength ? newValue : oldValue;
    }

    final limit = _coverLengthLimit!;
    final allowedLength = currentLength + (limit - currentLength);
    if (isCoverField) {
      return newValue.copyWith(
        text: newValue.text.substring(0, allowedLength),
        selection: TextSelection.collapsed(offset: allowedLength),
      );
    } else {
      final maxSecretChars = allowedLength - currentCover.length;
      return newValue.copyWith(
        text: newValue.text.substring(0, maxSecretChars),
        selection: TextSelection.collapsed(offset: maxSecretChars),
      );
    }
  }

  String? _coverLimitCounterText(int? coverLengthLimit) {
    if (coverLengthLimit == null) return null;
    if (!_isCoverMode) {
      return '${_estimatedDirectOutputLengthForSecret(_secretCtrl.text)}/$coverLengthLimit';
    }
    return '${_minimumStegoCharacterCount()}/$coverLengthLimit';
  }

  List<TextInputFormatter> _coverLimitInputFormatters({
    required bool isCoverField,
  }) {
    if (_coverLengthLimit == null) return const [];
    return [
      TextInputFormatter.withFunction(
        (oldValue, newValue) => _limitStegoFieldEdit(
          oldValue,
          newValue,
          isCoverField: isCoverField,
        ),
      ),
    ];
  }

  void _dismissMessageInputFocus(PointerDownEvent _) {
    FocusManager.instance.primaryFocus?.unfocus();
  }

  BoxConstraints _clearButtonConstraints({required bool compact}) {
    return compact
        ? const BoxConstraints.tightFor(width: 32, height: 32)
        : const BoxConstraints.tightFor(width: 40, height: 40);
  }

  Widget? _buildTextFieldClearButton({
    required TextEditingController controller,
    required FocusNode focusNode,
    required Key key,
    required bool compact,
  }) {
    if (controller.text.isEmpty) return null;
    final color = Theme.of(context).colorScheme.onSurfaceVariant;
    return IconButton(
      key: key,
      tooltip: AppStrings.t(context, 'clear'),
      icon: Icon(Icons.close_rounded, size: compact ? 16 : 18),
      color: color,
      visualDensity: VisualDensity.compact,
      padding: EdgeInsets.zero,
      constraints: _clearButtonConstraints(compact: compact),
      onPressed: () {
        controller.clear();
        focusNode.requestFocus();
      },
    );
  }

  static const Map<String, Map<String, String>> _expiryLexicon = {
    'en': {
      'never': 'Never',
      'min': 'min',
      'hour': 'hour',
      'day': 'day',
      'week': 'week',
      'month': 'month'
    },
    'it': {
      'never': 'Mai',
      'min': 'min',
      'hour': 'ora',
      'day': 'giorno',
      'week': 'settimana',
      'month': 'mese'
    },
    'es': {
      'never': 'Nunca',
      'min': 'min',
      'hour': 'hora',
      'day': 'día',
      'week': 'semana',
      'month': 'mes'
    },
    'pt': {
      'never': 'Nunca',
      'min': 'min',
      'hour': 'hora',
      'day': 'dia',
      'week': 'semana',
      'month': 'mês'
    },
    'pt_PT': {
      'never': 'Nunca',
      'min': 'min',
      'hour': 'hora',
      'day': 'dia',
      'week': 'semana',
      'month': 'mês'
    },
    'ru': {
      'never': 'Никогда',
      'min': 'мин',
      'hour': 'час',
      'day': 'день',
      'week': 'неделя',
      'month': 'месяц'
    },
    'id': {
      'never': 'Tidak pernah',
      'min': 'mnt',
      'hour': 'jam',
      'day': 'hari',
      'week': 'minggu',
      'month': 'bulan'
    },
    'ar': {
      'never': 'أبداً',
      'min': 'دقيقة',
      'hour': 'ساعة',
      'day': 'يوم',
      'week': 'أسبوع',
      'month': 'شهر'
    },
    'fr': {
      'never': 'Jamais',
      'min': 'min',
      'hour': 'heure',
      'day': 'jour',
      'week': 'semaine',
      'month': 'mois'
    },
    'de': {
      'never': 'Nie',
      'min': 'Min.',
      'hour': 'Stunde',
      'day': 'Tag',
      'week': 'Woche',
      'month': 'Monat'
    },
    'hi': {
      'never': 'कभी नहीं',
      'min': 'मिन',
      'hour': 'घंटा',
      'day': 'दिन',
      'week': 'सप्ताह',
      'month': 'महीना'
    },
    'nl': {
      'never': 'Nooit',
      'min': 'min',
      'hour': 'uur',
      'day': 'dag',
      'week': 'week',
      'month': 'maand'
    },
    'fa': {
      'never': 'هرگز',
      'min': 'دقیقه',
      'hour': 'ساعت',
      'day': 'روز',
      'week': 'هفته',
      'month': 'ماه'
    },
    'ro': {
      'never': 'Niciodată',
      'min': 'min',
      'hour': 'oră',
      'day': 'zi',
      'week': 'săptămână',
      'month': 'lună'
    },
    'pl': {
      'never': 'Nigdy',
      'min': 'min',
      'hour': 'godz',
      'day': 'dzień',
      'week': 'tydzień',
      'month': 'miesiąc'
    },
    'zh': {
      'never': '永不',
      'min': '分钟',
      'hour': '小时',
      'day': '天',
      'week': '周',
      'month': '月'
    },
    'tr': {
      'never': 'Asla',
      'min': 'dk',
      'hour': 'saat',
      'day': 'gün',
      'week': 'hafta',
      'month': 'ay'
    },
    'ja': {
      'never': 'なし',
      'min': '分',
      'hour': '時間',
      'day': '日',
      'week': '週',
      'month': 'ヶ月'
    },
    'ko': {
      'never': '없음',
      'min': '분',
      'hour': '시간',
      'day': '일',
      'week': '주',
      'month': '개월'
    },
    'vi': {
      'never': 'Không bao giờ',
      'min': 'phút',
      'hour': 'giờ',
      'day': 'ngày',
      'week': 'tuần',
      'month': 'tháng'
    },
    'th': {
      'never': 'ไม่หมดอายุ',
      'min': 'นาที',
      'hour': 'ชั่วโมง',
      'day': 'วัน',
      'week': 'สัปดาห์',
      'month': 'เดือน'
    },
    'el': {
      'never': 'Ποτέ',
      'min': 'λεπτό',
      'hour': 'ώρα',
      'day': 'ημέρα',
      'week': 'εβδομάδα',
      'month': 'μήνας'
    },
    'bn': {
      'never': 'কখনও নয়',
      'min': 'মিনিট',
      'hour': 'ঘন্টা',
      'day': 'দিন',
      'week': 'সপ্তাহ',
      'month': 'মাস'
    },
    'mr': {
      'never': 'कधीही नाही',
      'min': 'मिनिटे',
      'hour': 'तास',
      'day': 'दिवस',
      'week': 'आठवडा',
      'month': 'महिना'
    },
    'ur': {
      'never': 'کبھی نہیں',
      'min': 'منٹ',
      'hour': 'گھنٹہ',
      'day': 'دن',
      'week': 'ہفتہ',
      'month': 'مہینہ'
    },
    'fi': {
      'never': 'Ei koskaan',
      'min': 'min',
      'hour': 'tunti',
      'day': 'päivä',
      'week': 'viikko',
      'month': 'kuukausi'
    },
    'no': {
      'never': 'Aldri',
      'min': 'min',
      'hour': 'time',
      'day': 'dag',
      'week': 'uke',
      'month': 'måned'
    },
    'sv': {
      'never': 'Aldrig',
      'min': 'min',
      'hour': 'timme',
      'day': 'dag',
      'week': 'vecka',
      'month': 'månad'
    },
    'uk': {
      'never': 'Ніколи',
      'min': 'хв',
      'hour': 'год',
      'day': 'день',
      'week': 'тиждень',
      'month': 'місяць'
    },
    'sq': {
      'never': 'Asnjëherë',
      'min': 'min',
      'hour': 'orë',
      'day': 'ditë',
      'week': 'javë',
      'month': 'muaj'
    },
    'ca': {
      'never': 'Mai',
      'min': 'min',
      'hour': 'hora',
      'day': 'dia',
      'week': 'setmana',
      'month': 'mes'
    },
    'sw': {
      'never': 'Kamwe',
      'min': 'dakika',
      'hour': 'saa',
      'day': 'siku',
      'week': 'wiki',
      'month': 'mwezi'
    },
    'ha': {
      'never': 'Babu',
      'min': 'minti',
      'hour': 'awa',
      'day': 'rana',
      'week': 'mako',
      'month': 'wata'
    },
    'tl': {
      'never': 'Kailanman',
      'min': 'min',
      'hour': 'oras',
      'day': 'araw',
      'week': 'linggo',
      'month': 'buwan'
    },
    'ms': {
      'never': 'Tidak pernah',
      'min': 'min',
      'hour': 'jam',
      'day': 'hari',
      'week': 'minggu',
      'month': 'bulan'
    },
    'ta': {
      'never': 'எப்போதுமில்லை',
      'min': 'நிமி',
      'hour': 'மணி',
      'day': 'நாள்',
      'week': 'வாரம்',
      'month': 'மாதம்'
    },
    'te': {
      'never': 'ఎప్పుడూ కాదు',
      'min': 'నిమి',
      'hour': 'గం',
      'day': 'రోజు',
      'week': 'వారం',
      'month': 'నెల'
    },
    'gu': {
      'never': 'ક્યારેય નહીં',
      'min': 'મિનિટ',
      'hour': 'કલાક',
      'day': 'દિવસ',
      'week': 'અઠવાડિયું',
      'month': 'મહિનો'
    },
    'kn': {
      'never': 'ಎಂದಿಗೂ ಇಲ್ಲ',
      'min': 'ನಿಮಿಷ',
      'hour': 'ಗಂಟೆ',
      'day': 'ದಿನ',
      'week': 'ವಾರ',
      'month': 'ತಿಂಗಳು'
    },
    'pa': {
      'never': 'ਕਦੇ ਨਹੀਂ',
      'min': 'ਮਿੰਟ',
      'hour': 'ਘੰਟਾ',
      'day': 'ਦਿਨ',
      'week': 'ਹਫ਼ਤਾ',
      'month': 'ਮਹੀਨਾ'
    },
    'am': {
      'never': 'በፍጹም አይጠናቀቅም',
      'min': 'ደቂቃ',
      'hour': 'ሰዓት',
      'day': 'ቀን',
      'week': 'ሳምንት',
      'month': 'ወር'
    },
    'yo': {
      'never': 'Rárá',
      'min': 'iseju',
      'hour': 'wakati',
      'day': 'ọjọ́',
      'week': 'ọ̀sẹ̀',
      'month': 'osu'
    },
  };

  static const List<_ExpiryOption> _expiryOptions = [
    _ExpiryOption(minutes: null), // never
    _ExpiryOption(minutes: 5, value: 5, unit: _ExpiryUnit.minutes),
    _ExpiryOption(minutes: 10, value: 10, unit: _ExpiryUnit.minutes),
    _ExpiryOption(minutes: 15, value: 15, unit: _ExpiryUnit.minutes),
    _ExpiryOption(minutes: 45, value: 45, unit: _ExpiryUnit.minutes),
    _ExpiryOption(minutes: 60, value: 1, unit: _ExpiryUnit.hours),
    _ExpiryOption(minutes: 120, value: 2, unit: _ExpiryUnit.hours),
    _ExpiryOption(minutes: 180, value: 3, unit: _ExpiryUnit.hours),
    _ExpiryOption(minutes: 300, value: 5, unit: _ExpiryUnit.hours),
    _ExpiryOption(minutes: 720, value: 12, unit: _ExpiryUnit.hours),
    _ExpiryOption(minutes: 1440, value: 1, unit: _ExpiryUnit.days),
    _ExpiryOption(minutes: 2880, value: 2, unit: _ExpiryUnit.days),
    _ExpiryOption(minutes: 10080, value: 1, unit: _ExpiryUnit.weeks),
    _ExpiryOption(minutes: 43200, value: 1, unit: _ExpiryUnit.months),
  ];

  int _messageLimit = 50;

  @override
  void initState() {
    super.initState();
    _homeController = ref.read(homeControllerProvider);
    _decryptionPrimed = widget.embedded;
    _coverCtrl.addListener(_onFieldChanged);
    _secretCtrl.addListener(_onFieldChanged);
    _scrollController.addListener(_onScroll);
    if (widget.initialCover != null) _coverCtrl.text = widget.initialCover!;
    if (widget.initialSecret != null) _secretCtrl.text = widget.initialSecret!;
    if (widget.initialExpiry != null) {
      _selectedExpiryMinutes = widget.initialExpiry;
    }
    if (widget.initialDeleteAfterRead != null) {
      _deleteAfterRead = widget.initialDeleteAfterRead!;
    }
    if (widget.initialExcludeFromBackups != null) {
      _excludeFromBackups = widget.initialExcludeFromBackups!;
    }
    if (widget.initialOutputMode != null) {
      _outputMode = widget.initialOutputMode!;
    }
    _loadPersistedChatSettings();
    // Handle initial search from global search or handoff
    if (widget.initialIsSearching == true) {
      _isSearching = true;
    }
    if (widget.initialGlobalSearchQuery != null &&
        widget.initialGlobalSearchQuery!.isNotEmpty) {
      _isSearching = true;
      _searchCtrl.text = widget.initialGlobalSearchQuery!;
      _searchQuery = widget.initialGlobalSearchQuery!.toLowerCase();
      _pendingSearchMessageId = widget.initialGlobalSearchMessageId;
      _needsSearchOnDataLoad = true;
    }
    // Cleanup any read+deleteAfterRead messages for this contact when entering the chat.
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (!mounted) {
        return;
      }
      _takePendingProtocolV3Response();
      unawaited(_restorePendingProtocolV3Output());
      unawaited(
        ref
            .read(homeControllerProvider)
            .primeDisplayKey(contact: widget.contact),
      );
      if (!_decryptionPrimed) {
        _decryptionPrimeTimer = Timer(const Duration(milliseconds: 120), () {
          if (!mounted) {
            return;
          }
          setState(() {
            _decryptionPrimed = true;
          });
        });
      }
      unawaited(
        _homeController.purgeReadDeleteAfterReadFor(widget.contact.identityId),
      );
    });

    bindPrivateImageContext(ref, _invalidatePrivateContent);
  }

  void _onScroll() {
    if (_scrollController.position.pixels >=
        _scrollController.position.maxScrollExtent - 200) {
      if (_lastMessageCount >= _messageLimit) {
        setState(() {
          _messageLimit += 50;
        });
      }
    }
  }

  void _saveSettings() {
    final metaRepo = ref.read(chatMetaRepositoryProvider);
    metaRepo.saveChatSettings(
      chatId: widget.contact.identityId,
      outputMode: _outputMode.storageValue,
      expiryMinutes: _selectedExpiryMinutes,
      deleteAfterRead: _deleteAfterRead,
      excludeFromBackups: _excludeFromBackups,
    );
  }

  Future<void> _loadPersistedChatSettings() async {
    final metaRepo = ref.read(chatMetaRepositoryProvider);
    final settings =
        await metaRepo.getChatSettings(chatId: widget.contact.identityId);
    if (!mounted || settings == null) return;
    setState(() {
      _outputMode = MessageOutputMode.fromStorageValue(
        settings['outputMode'] as String?,
      );
      _selectedExpiryMinutes =
          settings['expiryMinutes'] as int? ?? _selectedExpiryMinutes;
      _deleteAfterRead =
          settings['deleteAfterRead'] as bool? ?? _deleteAfterRead;
      _excludeFromBackups =
          settings['excludeFromBackups'] as bool? ?? _excludeFromBackups;
    });
  }

  void _onFieldChanged() {
    _draftRevision++;
    if (_clearingExportedDraft) return;
    setState(() {
      _clearPreparedOutput();
      _dirtySinceEncode = true;
      _exactCoverMissingCount = null;
    });
  }

  Future<String?> _getDecryptFuture(MessageRecord m) {
    return _decryptFutures.putIfAbsent(m.id, () async {
      final scope = _imageScope;
      final result = await ref.read(homeControllerProvider).decryptForDisplay(
            message: m,
            contact: widget.contact,
          );
      if (!scope.active) return null;
      if (result != null) {
        _decryptedCache[m.id] = result;
      }
      return result;
    });
  }

  bool _shouldLinkify(String text) {
    return _linkCandidatePattern.hasMatch(text);
  }

  void _startSearch() {
    setState(() {
      _isSearching = true;
    });
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (mounted) _searchFocusNode.requestFocus();
    });
  }

  void _stopSearch() {
    setState(() {
      _isSearching = false;
      _searchQuery = '';
      _searchCtrl.clear();
      _searchMatchIds = [];
      _searchResultKeys = {};
      _searchIndex = 0;
      _searchInProgress = false;
      _pendingSearchMessageId = null;
    });
  }

  Future<void> _runSearch() async {
    final query = _searchQuery;
    final generation = ++_searchGeneration;

    if (query.isEmpty) {
      setState(() {
        _searchMatchIds = [];
        _searchResultKeys = {};
        _searchIndex = 0;
        _searchInProgress = false;
      });
      return;
    }

    setState(() => _searchInProgress = true);

    final thread = _cachedThread;
    final controller = ref.read(homeControllerProvider);
    final matches = <String>[];

    for (final m in thread) {
      if (!mounted || generation != _searchGeneration) return;

      // Check cache first
      String? text = _decryptedCache[m.id];
      if (text == null) {
        text = await controller.decryptForDisplay(
          message: m,
          contact: widget.contact,
        );
        if (!mounted || generation != _searchGeneration) return;
        if (text != null) {
          _decryptedCache[m.id] = text;
        }
      }

      if (text != null && text.toLowerCase().contains(query)) {
        matches.add(m.id);
      }
    }

    if (!mounted || generation != _searchGeneration) return;

    final keys = <String, GlobalKey>{};
    for (final id in matches) {
      keys[id] = _searchResultKeys[id] ?? GlobalKey();
    }

    // Reverse so newest match is index 0 (displayed as 1/N)
    final reversed = matches.reversed.toList();

    setState(() {
      _searchMatchIds = reversed;
      _searchResultKeys = keys;
      _searchInProgress = false;
    });

    // If there's a pending message ID from global search, jump to it
    final pendingId = _pendingSearchMessageId;
    if (pendingId != null) {
      _pendingSearchMessageId = null;
      final idx = reversed.indexOf(pendingId);
      if (idx >= 0) {
        setState(() => _searchIndex = idx);
        _scrollToSearchResult();
      } else if (reversed.isNotEmpty) {
        setState(() => _searchIndex = 0);
        _scrollToSearchResult();
      }
    } else if (reversed.isNotEmpty) {
      // Default to index 0 (newest match)
      setState(() => _searchIndex = 0);
      _scrollToSearchResult();
    }
  }

  void _navigateSearch(int delta) {
    if (_searchMatchIds.isEmpty) return;
    final newIndex =
        (_searchIndex + delta).clamp(0, _searchMatchIds.length - 1);
    if (newIndex == _searchIndex) return;
    setState(() => _searchIndex = newIndex);
    _scrollToSearchResult();
  }

  void _scrollToSearchResult() {
    if (_searchMatchIds.isEmpty) return;
    final id = _searchMatchIds[_searchIndex];
    final key = _searchResultKeys[id];

    // Find the message index in the chronological thread.
    final threadIdx = _cachedThread.indexWhere((m) => m.id == id);
    if (threadIdx < 0) return;

    // In the reverse ListView, item 0 = newest (thread.last).
    final listIdx = _cachedThread.length - 1 - threadIdx;

    // Jump to an approximate position so the target gets rendered.
    if (_scrollController.hasClients && _cachedThread.length > 1) {
      final maxExtent = _scrollController.position.maxScrollExtent;
      final fraction = listIdx / (_cachedThread.length - 1);
      _scrollController.jumpTo((fraction * maxExtent).clamp(0.0, maxExtent));
    }

    // Fine-tune with ensureVisible once the widget is built, retrying a few frames.
    void tryEnsureVisible([int retries = 5]) {
      if (!mounted) return;
      if (key?.currentContext != null) {
        Scrollable.ensureVisible(
          key!.currentContext!,
          duration: const Duration(milliseconds: 300),
          curve: Curves.easeInOut,
          alignment: 0.5,
        );
      } else if (retries > 0) {
        WidgetsBinding.instance.addPostFrameCallback((_) {
          tryEnsureVisible(retries - 1);
        });
      }
    }

    WidgetsBinding.instance.addPostFrameCallback((_) => tryEnsureVisible());
  }

  void _showMessageContextMenu(
      BuildContext menuContext, MessageRecord message, String displayText,
      {Offset? position}) {
    final t = AppStrings.t;

    final RenderBox overlay =
        Overlay.of(context).context.findRenderObject() as RenderBox;
    final menuPosition = position != null
        ? RelativeRect.fromRect(
            Rect.fromLTWH(position.dx, position.dy, 0, 0),
            Offset.zero & overlay.size,
          )
        : const RelativeRect.fromLTRB(100, 100, 100, 100);

    final photo = message.imageDigest != null ||
        displayText == ImageFormatV1.compactLabel;
    final hasCover = message.rawSource != null && message.rawSource!.isNotEmpty;

    showMenu(
      context: context,
      position: menuPosition,
      items: [
        if (hasCover)
          PopupMenuItem(
            value: 'reveal',
            child: Row(
              children: [
                const Icon(Icons.visibility_outlined, size: 20),
                const SizedBox(width: 12),
                Text(t(context, 'revealCover')),
              ],
            ),
          ),
        if (!photo)
          PopupMenuItem(
            value: 'copy',
            child: Row(
              children: [
                const Icon(Icons.copy_outlined, size: 20),
                const SizedBox(width: 12),
                Text(t(context, 'copy')),
              ],
            ),
          ),
        if (!photo || message.direction == 'outgoing')
          PopupMenuItem(
            value: 'share',
            child: Row(
              children: [
                const Icon(Icons.ios_share_outlined, size: 20),
                const SizedBox(width: 12),
                Text(t(context, 'share')),
              ],
            ),
          ),
        PopupMenuItem(
          value: 'delete',
          child: Row(
            children: [
              const Icon(Icons.delete_outline, size: 20),
              const SizedBox(width: 12),
              Text(t(context, 'delete')),
            ],
          ),
        ),
      ],
    ).then((value) async {
      if (value == null) return;

      switch (value) {
        case 'reveal':
          setState(() {
            _revealedIds.add(message.id);
            _revealTimers[message.id]?.cancel();
            _revealTimers[message.id] = Timer(const Duration(seconds: 15), () {
              if (mounted) {
                setState(() {
                  _revealedIds.remove(message.id);
                  _revealTimers.remove(message.id);
                });
              }
            });
          });
          break;
        case 'copy':
          await ref.read(clipboardServiceProvider).writeText(displayText);
          if (!menuContext.mounted) return;
          ScaffoldMessenger.of(menuContext).showSnackBar(
            SnackBar(content: Text(t(menuContext, 'messageCopiedClipboard'))),
          );
          break;
        case 'share':
          if (!mounted) return;
          if (photo) {
            await _imageAction(_ImageAction.retry,
                recordId: message.id, fullRetry: message.imageDigest != null);
          } else {
            await shareTextExternally(context, displayText);
          }
          break;
        case 'delete':
          if (!menuContext.mounted) return;
          final confirmed = await showDialog<bool>(
            context: menuContext,
            builder: (context) => AlertDialog(
              title: Text(t(context, 'delete')),
              content: Text(t(context,
                  'deleteChatConfirm')), // Using existing key for confirmation
              actions: [
                TextButton(
                  onPressed: () => Navigator.of(context).pop(false),
                  child: Text(t(context, 'cancel')),
                ),
                TextButton(
                  onPressed: () => Navigator.of(context).pop(true),
                  child: Text(t(context, 'delete')),
                ),
              ],
            ),
          );
          if (confirmed == true) {
            await ref.read(homeControllerProvider).deleteMessage(message);
          }
          break;
      }
    });
  }

  String _expiryLabel(BuildContext context, _ExpiryOption opt) {
    final locale = Localizations.localeOf(context);
    final lang = locale.languageCode;
    final country = locale.countryCode;
    final lex = _expiryLexicon['${lang}_${country ?? ''}'] ??
        _expiryLexicon[lang] ??
        _expiryLexicon['en']!;
    if (opt.minutes == null) return lex['never'] ?? 'Never';
    final value = opt.value ?? opt.minutes!;
    final unit = opt.unit ?? _ExpiryUnit.minutes;
    switch (unit) {
      case _ExpiryUnit.minutes:
        return '$value ${lex['min'] ?? 'min'}';
      case _ExpiryUnit.hours:
        return '$value ${lex['hour'] ?? 'hour'}';
      case _ExpiryUnit.days:
        return '$value ${lex['day'] ?? 'day'}';
      case _ExpiryUnit.weeks:
        return '$value ${lex['week'] ?? 'week'}';
      case _ExpiryUnit.months:
        return '$value ${lex['month'] ?? 'month'}';
    }
  }

  bool get _shouldShowTouchComposerSnackbars {
    return !AppPlatform.supportsHoverTooltips;
  }

  _ExpiryOption _expiryOptionForMinutes(int? minutes) {
    return _expiryOptions.firstWhere(
      (opt) => opt.minutes == minutes,
      orElse: () => const _ExpiryOption(minutes: null),
    );
  }

  void _showTouchComposerSnackbar(String message) {
    if (!_shouldShowTouchComposerSnackbars || !mounted) {
      return;
    }
    final messenger = ScaffoldMessenger.of(context);
    messenger.hideCurrentSnackBar();
    messenger.showSnackBar(
      SnackBar(
        content: Text(message),
        duration: const Duration(milliseconds: 1400),
      ),
    );
  }

  void _showComposerFailureSnackbar(String message) {
    _showExportToast(message);
  }

  void _showExportToast(
    String message, {
    Duration duration = const Duration(seconds: 4),
  }) {
    if (!mounted) return;
    final overlay = Overlay.maybeOf(context);
    if (overlay == null) return;
    _exportToastTimer?.cancel();
    _exportToastEntry?.remove();

    late final OverlayEntry entry;
    entry = OverlayEntry(
      builder: (overlayContext) {
        final media = MediaQuery.of(overlayContext);
        final theme = Theme.of(overlayContext);
        final toastWidth = min(360.0, max(180.0, media.size.width * 0.55));
        return Positioned(
          left: (media.size.width - toastWidth) / 2,
          bottom: media.viewPadding.bottom + 16,
          width: toastWidth,
          child: IgnorePointer(
            child: Semantics(
              liveRegion: true,
              label: message,
              child: Material(
                elevation: 6,
                color: theme.snackBarTheme.backgroundColor ??
                    theme.colorScheme.inverseSurface,
                borderRadius: BorderRadius.circular(4),
                child: Padding(
                  padding: const EdgeInsets.symmetric(
                    horizontal: 16,
                    vertical: 14,
                  ),
                  child: Text(
                    message,
                    style: theme.snackBarTheme.contentTextStyle ??
                        TextStyle(color: theme.colorScheme.onInverseSurface),
                  ),
                ),
              ),
            ),
          ),
        );
      },
    );
    _exportToastEntry = entry;
    overlay.insert(entry);
    _exportToastTimer = Timer(duration, () {
      if (_exportToastEntry != entry) return;
      entry.remove();
      _exportToastEntry = null;
      _exportToastTimer = null;
    });
  }

  void _setComposerMode(MessageOutputMode mode) {
    if (_outputMode == mode) {
      return;
    }
    setState(() {
      _outputMode = mode;
      _clearPreparedOutput();
      _dirtySinceEncode = true;
      _exactCoverMissingCount = null;
    });
    _saveSettings();
    final t = AppStrings.t;
    _showTouchComposerSnackbar(
      t(context, _composerModeSnackbarKey(mode)),
    );
  }

  String _composerModeSnackbarKey(MessageOutputMode mode) {
    switch (mode) {
      case MessageOutputMode.cover:
        return 'touchComposerCoverModeEnabled';
      case MessageOutputMode.text:
        return 'touchComposerTextModeEnabled';
      case MessageOutputMode.link:
        return 'touchComposerLinkModeEnabled';
    }
  }

  Widget _buildOutputModeToggle({
    required BuildContext context,
    required double minSize,
    required double iconSize,
    required EdgeInsetsGeometry padding,
  }) {
    final t = AppStrings.t;
    final modes = MessageOutputMode.values;
    return ToggleButtons(
      constraints: BoxConstraints(
        minHeight: minSize,
        minWidth: minSize,
      ),
      isSelected: [
        for (final mode in modes) _outputMode == mode,
      ],
      onPressed: (index) {
        _setComposerMode(modes[index]);
      },
      borderRadius: const BorderRadius.all(Radius.circular(12)),
      children: [
        _buildOutputModeButton(
          icon: Icons.chat_bubble_outline,
          label: t(context, 'composerModeCover'),
          iconSize: iconSize,
          padding: padding,
        ),
        _buildOutputModeButton(
          icon: Icons.text_snippet_outlined,
          label: t(context, 'composerModeText'),
          iconSize: iconSize,
          padding: padding,
        ),
        _buildOutputModeButton(
          icon: Icons.link,
          label: t(context, 'composerModeLink'),
          iconSize: iconSize,
          padding: padding,
        ),
      ],
    );
  }

  Widget _buildOutputModeButton({
    required IconData icon,
    required String label,
    required double iconSize,
    required EdgeInsetsGeometry padding,
  }) {
    return Tooltip(
      message: label,
      child: Padding(
        padding: padding,
        child: Icon(icon, size: iconSize, semanticLabel: label),
      ),
    );
  }

  void _setComposerExpiry(int? minutes) {
    if (_selectedExpiryMinutes == minutes) {
      return;
    }
    setState(() {
      _selectedExpiryMinutes = minutes;
      _clearPreparedOutput();
      _dirtySinceEncode = true;
    });
    _saveSettings();
    final t = AppStrings.t;
    final expiryLabel = _expiryLabel(context, _expiryOptionForMinutes(minutes));
    _showTouchComposerSnackbar(
      t(context, 'touchComposerExpiryChanged')
          .replaceAll('{value}', expiryLabel),
    );
  }

  void _setDeleteAfterRead(bool value) {
    if (_deleteAfterRead == value) {
      return;
    }
    setState(() {
      _deleteAfterRead = value;
      _clearPreparedOutput();
      _dirtySinceEncode = true;
    });
    _saveSettings();
    final t = AppStrings.t;
    _showTouchComposerSnackbar(
      t(
        context,
        value
            ? 'touchComposerDeleteAfterReadOn'
            : 'touchComposerDeleteAfterReadOff',
      ),
    );
  }

  void _scrollToBottom() {
    // With reverse: true, offset 0 is the bottom (latest message). Jump there after frame.
    WidgetsBinding.instance.endOfFrame.then((_) {
      if (!mounted) {
        return;
      }
      if (_scrollController.hasClients) {
        try {
          _scrollController.jumpTo(0);
        } catch (_) {
          _scrollController.animateTo(
            0,
            duration: const Duration(milliseconds: 120),
            curve: Curves.easeOut,
          );
        }
      }
    });
  }

  void refreshAfterDecodedMessage() {
    _takePendingProtocolV3Response();
    _decryptFutures.clear();
    if (mounted) {
      setState(() {});
      _scrollToBottom();
    }
  }

  bool get _coverTooShort {
    if (!_isCoverMode || _secretCtrl.text.trim().isEmpty) return false;
    if (_exactCoverMissingCount != null) return true;
    return !StegoEncoder.canEmbedBytes(_coverCtrl.text, _estimatedPayloadBytes);
  }

  int get _coverMissingCount {
    if (!_isCoverMode || _secretCtrl.text.trim().isEmpty) {
      return 0;
    }
    if (_exactCoverMissingCount != null) return _exactCoverMissingCount!;
    return StegoEncoder.missingCoverCapacityForBytes(
      _coverCtrl.text,
      _estimatedPayloadBytes,
    );
  }

  bool get _coverLengthLimitExceeded {
    return !_fitsWithinCoverLengthLimit();
  }

  String _stripZeroWidth(String value) {
    return value.replaceAll(
      RegExp(
        '[\u200B\u200C\u200D\u200E\u200F\u2060\u2061\u2062\u2063\u2064\uFEFF]',
      ),
      '',
    );
  }

  @override
  void dispose() {
    _imageScope.revoke();
    _exportToastTimer?.cancel();
    _exportToastEntry?.remove();
    for (final timer in _revealTimers.values) {
      timer.cancel();
    }
    _revealTimers.clear();
    _decryptionPrimeTimer?.cancel();
    _searchCtrl.dispose();
    _searchFocusNode.dispose();
    _coverCtrl.removeListener(_onFieldChanged);
    _secretCtrl.removeListener(_onFieldChanged);
    _coverCtrl.dispose();
    _secretCtrl.dispose();
    _coverFocusNode.dispose();
    _secretFocusNode.dispose();
    _scrollController.removeListener(_onScroll);
    // Purge messages marked deleteAfterRead that have been read in this thread.
    unawaited(
      _homeController.purgeReadDeleteAfterReadFor(widget.contact.identityId),
    );
    _scrollController.dispose();
    super.dispose();
  }

  bool get _isInputValid {
    if (!_isCoverMode) {
      return !_coverLengthLimitExceeded && _secretCtrl.text.trim().isNotEmpty;
    }
    return !_coverTooShort &&
        !_coverLengthLimitExceeded &&
        _secretCtrl.text.trim().isNotEmpty &&
        _coverCtrl.text.trim().isNotEmpty;
  }

  Future<String?> _encodeAndPersist() async {
    if (!_dirtySinceEncode && _encryptedOutput.isNotEmpty) {
      return _encryptedOutput;
    }
    if (!_isInputValid) return null;
    if (_sending) return null;
    setState(() => _sending = true);
    final recipient = widget.contact;

    try {
      final expiresMinutes = _selectedExpiryMinutes;
      final expireAfter = expiresMinutes == null
          ? null
          : (DateTime.now().millisecondsSinceEpoch ~/ 1000) +
              (expiresMinutes * 60);

      final controller = ref.read(homeControllerProvider);
      if (controller.isProtocolV3Contact(recipient)) {
        final draftText = _secretCtrl.text;
        final coverText = _coverCtrl.text;
        final carrierMode = _v3CarrierMode;
        final draftRevision = _draftRevision;
        final export = await controller.prepareProtocolV3Outbound(
          recipient: recipient,
          carrierMode: carrierMode,
          text: draftText,
          coverText: coverText,
          expireAfter: expireAfter,
          deleteAfterRead: _deleteAfterRead,
          backupExcluded: _excludeFromBackups,
        );
        if (!mounted) return null;
        if (draftRevision != _draftRevision ||
            _secretCtrl.text != draftText ||
            _coverCtrl.text != coverText ||
            _v3CarrierMode != carrierMode) {
          throw StateError('Composer changed while preparing the export');
        }
        _stageProtocolV3Output(
          export,
          boundDraftText: draftText,
          boundDraftRevision: draftRevision,
        );
        _scrollToBottom();
        return _encryptedOutput;
      }

      var maximumSetupOnly = false;
      late ({
        EncryptedMessage message,
        bool isFsEncrypted,
        FsMessageClassification classification
      }) encResult;
      try {
        encResult = await controller.encryptForRecipient(
          secretText: _secretCtrl.text,
          recipient: recipient,
          expireAfter: expireAfter,
          deleteAfterRead: _deleteAfterRead,
          backupExcluded: _excludeFromBackups,
        );
      } on FsSendBlockedException catch (e) {
        if (e.messageKey != HomeController.maximumFsPendingMessageKey) {
          rethrow;
        }
        final confirmed = await _confirmMaximumFsOutgoingSetup();
        if (!confirmed) {
          return null;
        }
        encResult = await controller.encryptMaximumFsSetupForRecipient(
          recipient: recipient,
          backupExcluded: _excludeFromBackups,
        );
        maximumSetupOnly = true;
      }
      final encrypted = encResult.message;
      final rawBytes = encrypted.toRawBytes();
      if (_isCoverMode &&
          !StegoEncoder.canEmbedBytes(_coverCtrl.text, rawBytes.length)) {
        final missing = StegoEncoder.missingCoverCapacityForBytes(
          _coverCtrl.text,
          rawBytes.length,
        );
        if (mounted) {
          setState(() => _exactCoverMissingCount = missing);
          _showComposerFailureSnackbar(
            AppStrings.t(context, 'coverTooShort')
                .replaceAll('{n}', '$missing'),
          );
        }
        return null;
      }

      final output = switch (_outputMode) {
        MessageOutputMode.cover => ref.read(stegoEncoderProvider).encodeBytes(
              _coverCtrl.text,
              rawBytes,
              maxTotalCharacters: _coverLengthLimit,
            ),
        MessageOutputMode.text =>
          ref.read(homeControllerProvider).buildTextPayload(encrypted),
        MessageOutputMode.link =>
          ref.read(homeControllerProvider).buildLinkPayload(encrypted),
      };

      final keyTag = await controller.currentKeyTag();
      final recordId = DateTime.now().microsecondsSinceEpoch.toString();
      final sentText = maximumSetupOnly ? '' : _secretCtrl.text;
      final sentExpireAfter = maximumSetupOnly ? null : expireAfter;
      final sentDeleteAfterRead = maximumSetupOnly ? false : _deleteAfterRead;
      final sentBackupExcluded = _excludeFromBackups;

      // §12.3: FS plaintext stored as encrypted aux record, not in DB.
      if (encResult.isFsEncrypted && sentText.isNotEmpty) {
        await ref.read(fsPlaintextPersistenceServiceProvider).savePlaintext(
              messageId: recordId,
              plaintext: sentText,
              contactId: recipient.identityId,
            );
        // Warm in-memory cache for immediate display
        final fsController = ref.read(
          fsOpportunisticControllerProvider(recipient.identityId),
        );
        fsController.cachePlaintext(
          '${recipient.identityId}|$recordId',
          sentText,
        );
      }

      // Ensure outgoing timestamp is never earlier than the newest message
      // in the thread. Prevents ordering issues when device clocks differ
      // (e.g., incoming message has a future timestamp from the sender).
      final nowSec = DateTime.now().millisecondsSinceEpoch ~/ 1000;
      final latestInThread =
          _cachedThread.isEmpty ? nowSec : _cachedThread.last.timestamp;
      final outgoingTs = max(nowSec, latestInThread);

      await controller.persistMessageRecord(
        MessageRecord(
          id: recordId,
          senderId: 'me',
          recipientId: recipient.identityId,
          direction: 'outgoing',
          timestamp: outgoingTs,
          text: encResult.isFsEncrypted ? null : sentText,
          ciphertextBase64: encrypted.ciphertextBase64,
          nonceBase64: encrypted.nonceBase64,
          rawSource: output,
          expireAfter: sentExpireAfter,
          deleteAfterRead: sentDeleteAfterRead,
          backupExcluded: sentBackupExcluded,
          keyTag: keyTag,
          isFsEncrypted: encResult.isFsEncrypted,
          fsClassification: encResult.classification,
        ),
      );

      if (!mounted) return null;
      setState(() {
        _encryptedOutput = output;
        _dirtySinceEncode = maximumSetupOnly;
      });
      _scrollToBottom();
      return output;
    } on FsSendBlockedException catch (e) {
      if (mounted) {
        _showComposerFailureSnackbar(AppStrings.t(context, e.messageKey));
      }
      return null;
    } on V3ChatCoverCapacityException catch (e) {
      final missing = max(1, e.missingCharacters);
      if (mounted) {
        setState(() => _exactCoverMissingCount = missing);
        _showComposerFailureSnackbar(
          AppStrings.t(context, 'coverTooShort').replaceAll('{n}', '$missing'),
        );
      }
      return null;
    } on ProtocolV3OutboundRequiredException {
      if (mounted) {
        _showComposerFailureSnackbar(
          AppStrings.t(context, 'security.fs.v3.contact_migration_required'),
        );
      }
      return null;
    } on ProtocolV3ContactMigrationRequiredException {
      if (mounted) {
        _showComposerFailureSnackbar(
          AppStrings.t(context, 'security.fs.v3.contact_migration_required'),
        );
      }
      return null;
    } finally {
      if (mounted) setState(() => _sending = false);
    }
  }

  bool get _exportActionDisabled =>
      (!_hasPreparedOutput && !_isInputValid) || _sending || _exporting;

  Future<void> _copyComposerOutput() async {
    if (_exportActionDisabled) return;
    setState(() => _exporting = true);
    try {
      final output = await _encodeAndPersist();
      if (output == null || !mounted) return;
      await ref.read(clipboardServiceProvider).writeText(output);
      await _recordPreparedOutputExported();
      if (!mounted) return;
      _showExportToast(
        AppStrings.t(context, 'messageCopiedClipboard'),
        duration: const Duration(milliseconds: 1800),
      );
    } on Object {
      if (mounted) {
        _showComposerFailureSnackbar(
          AppStrings.t(context, 'messageCopyFailed'),
        );
      }
    } finally {
      if (mounted) setState(() => _exporting = false);
    }
  }

  Future<void> _shareComposerOutput() async {
    if (_exportActionDisabled) return;
    setState(() => _exporting = true);
    try {
      final output = await _encodeAndPersist();
      if (output == null || !mounted) return;
      await ref.read(externalTextShareProvider)(
        context,
        output,
        forceStegoCover: _isCoverMode,
      );
      await _recordPreparedOutputExported();
    } on Object {
      if (mounted) {
        _showComposerFailureSnackbar(
          AppStrings.t(context, 'messageShareFailed'),
        );
      }
    } finally {
      if (mounted) setState(() => _exporting = false);
    }
  }

  Future<bool> _confirmMaximumFsOutgoingSetup() async {
    if (_maximumFsOutgoingSetupConfirmed) return true;
    if (!mounted) return false;
    final confirmed = await showMaximumFsSetupDialog(
      context,
      incoming: false,
    );
    if (confirmed && mounted) {
      _maximumFsOutgoingSetupConfirmed = true;
    }
    return confirmed;
  }

  Future<void> _explainMaximumFsIncomingSetup() async {
    if (_maximumFsIncomingSetupExplained || !mounted) return;
    _maximumFsIncomingSetupExplained = true;
    await showMaximumFsSetupDialog(
      context,
      incoming: true,
    );
  }

  Widget _buildCompactComposer(
    BuildContext context,
    String Function(BuildContext, String) t,
    int? coverLengthLimit,
  ) {
    return SafeArea(
      top: false,
      child: Padding(
        padding: const EdgeInsets.fromLTRB(8, 4, 8, 4),
        child: Card(
          key: _composerKey,
          child: SingleChildScrollView(
            padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
            child: Column(
              mainAxisSize: MainAxisSize.min,
              mainAxisAlignment: MainAxisAlignment.center,
              children: [
                Row(
                  children: [
                    FocusTraversalOrder(
                      order: const NumericFocusOrder(3),
                      child: _buildOutputModeToggle(
                        context: context,
                        minSize: 32,
                        iconSize: 18,
                        padding: const EdgeInsets.symmetric(
                          horizontal: 6,
                          vertical: 2,
                        ),
                      ),
                    ),
                    const SizedBox(width: 8),
                    SizedBox(
                      width: 120,
                      child: Row(
                        children: [
                          Icon(Icons.hourglass_bottom_outlined,
                              size: 16,
                              color: Theme.of(context)
                                  .colorScheme
                                  .onSurfaceVariant),
                          const SizedBox(width: 2),
                          Expanded(
                            child: DropdownButton<int?>(
                              isExpanded: true,
                              isDense: true,
                              value: _selectedExpiryMinutes,
                              items: _expiryOptions
                                  .map(
                                    (opt) => DropdownMenuItem<int?>(
                                      value: opt.minutes,
                                      child: Text(
                                        _expiryLabel(context, opt),
                                        overflow: TextOverflow.ellipsis,
                                        style: const TextStyle(fontSize: 12),
                                      ),
                                    ),
                                  )
                                  .toList(),
                              onChanged: (val) {
                                _setComposerExpiry(val);
                              },
                            ),
                          ),
                        ],
                      ),
                    ),
                    const SizedBox(width: 4),
                    SizedBox(
                      width: 20,
                      child: Column(
                        mainAxisSize: MainAxisSize.min,
                        children: [
                          Icon(Icons.visibility_outlined,
                              size: 12,
                              color: Theme.of(context)
                                  .colorScheme
                                  .onSurfaceVariant),
                          Row(
                            mainAxisSize: MainAxisSize.min,
                            children: [
                              Icon(Icons.arrow_right_alt,
                                  size: 8,
                                  color: Theme.of(context)
                                      .colorScheme
                                      .onSurfaceVariant),
                              Icon(Icons.delete_outline,
                                  size: 8,
                                  color: Theme.of(context)
                                      .colorScheme
                                      .onSurfaceVariant),
                            ],
                          ),
                        ],
                      ),
                    ),
                    Switch.adaptive(
                      value: _deleteAfterRead,
                      onChanged: (v) {
                        _setDeleteAfterRead(v);
                      },
                    ),
                    const Spacer(),
                    const PassphraseButton(iconSize: 18),
                    IconButton(
                      icon: const Icon(Icons.copy_outlined, size: 20),
                      tooltip: _preparedOutputLabel(t(context, 'copy')),
                      onPressed:
                          _exportActionDisabled ? null : _copyComposerOutput,
                    ),
                    IconButton(
                      icon: const Icon(Icons.ios_share_outlined, size: 20),
                      tooltip: _preparedOutputLabel(t(context, 'share')),
                      onPressed:
                          _exportActionDisabled ? null : _shareComposerOutput,
                    ),
                  ],
                ),
                const SizedBox(height: 4),
                Row(
                  children: [
                    if (_isCoverMode) ...[
                      Expanded(
                        child: TextField(
                          controller: _coverCtrl,
                          maxLines: 1,
                          focusNode: _coverFocusNode,
                          onTapOutside: _dismissMessageInputFocus,
                          inputFormatters: _coverLimitInputFormatters(
                            isCoverField: true,
                          ),
                          style: const TextStyle(fontSize: 13),
                          decoration: InputDecoration(
                            isDense: true,
                            contentPadding: const EdgeInsets.symmetric(
                                horizontal: 8, vertical: 4),
                            labelText: t(context, 'coverText'),
                            labelStyle: const TextStyle(fontSize: 12),
                            suffixIcon: _buildTextFieldClearButton(
                              controller: _coverCtrl,
                              focusNode: _coverFocusNode,
                              key: _coverClearButtonKey,
                              compact: true,
                            ),
                            suffixIconConstraints:
                                _clearButtonConstraints(compact: true),
                            helperText: _coverTooShort
                                ? t(context, 'coverTooShort')
                                    .replaceAll('{n}', '$_coverMissingCount')
                                : null,
                            helperStyle: _coverTooShort
                                ? TextStyle(
                                    color: Theme.of(context).colorScheme.error,
                                    fontSize: 10)
                                : null,
                          ),
                        ),
                      ),
                      const SizedBox(width: 8),
                    ],
                    Expanded(
                      child: TextField(
                        controller: _secretCtrl,
                        maxLines: 1,
                        focusNode: _secretFocusNode,
                        onTapOutside: _dismissMessageInputFocus,
                        inputFormatters: _coverLimitInputFormatters(
                          isCoverField: false,
                        ),
                        style: const TextStyle(fontSize: 13),
                        decoration: InputDecoration(
                          isDense: true,
                          contentPadding: const EdgeInsets.symmetric(
                              horizontal: 8, vertical: 4),
                          labelText: t(context, 'secretText'),
                          labelStyle: const TextStyle(fontSize: 12),
                          suffixIcon: _buildTextFieldClearButton(
                            controller: _secretCtrl,
                            focusNode: _secretFocusNode,
                            key: _secretClearButtonKey,
                            compact: true,
                          ),
                          suffixIconConstraints:
                              _clearButtonConstraints(compact: true),
                          counterText: _coverLimitCounterText(coverLengthLimit),
                          counterStyle: _coverLengthLimitExceeded
                              ? TextStyle(
                                  color: Theme.of(context).colorScheme.error,
                                  fontSize: 10,
                                )
                              : const TextStyle(fontSize: 10),
                        ),
                      ),
                    ),
                  ],
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final t = AppStrings.t;
    final coverLengthLimit = ref.watch(coverMessageLengthLimitProvider);

    final isWide = MediaQuery.of(context).size.width >= 980;
    if (isWide && !_handoffScheduled && !widget.embedded) {
      _handoffScheduled = true;
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (!mounted) {
          return;
        }
        Navigator.of(context).pop({
          'contact': widget.contact,
          ...composerState,
        });
      });
      // Do not return SizedBox.shrink() here, let it render normally while popping to avoid a black flash
    }

    // Detect tight mobile landscape – sacrifice message list for composer space.
    // Do NOT include viewInsets (keyboard) in this condition: the keyboard
    // opening must not flip the layout, otherwise TextFields lose focus and
    // the keyboard immediately closes again (oscillation).
    final mqData = MediaQuery.of(context);
    final tightLandscape =
        mqData.size.width > mqData.size.height && mqData.size.height < 500;
    final portraitComposerMaxHeight = mqData.size.height >= 780
        ? 320.0
        : mqData.size.height >= 640
            ? 300.0
            : 280.0;
    final showComposer = !_isSearching;
    final showMessageList = !tightLandscape || _isSearching;

    // Schedule composer height measurement after layout to avoid querying size during build.
    WidgetsBinding.instance.addPostFrameCallback((_) {
      final renderBox =
          _composerKey.currentContext?.findRenderObject() as RenderBox?;
      final measured = renderBox?.size.height;
      if (measured != null &&
          measured > 0 &&
          measured != _composerHeight &&
          mounted) {
        setState(() => _composerHeight = measured);
      }
    });

    return Scaffold(
      backgroundColor: Colors.transparent,
      appBar: AppBar(
        title: Row(
          mainAxisSize: MainAxisSize.min,
          children: [
            Flexible(
              child: Text(
                widget.contact.displayName,
                overflow: TextOverflow.ellipsis,
              ),
            ),
            const SizedBox(width: 6),
            if (_usesProtocolV3)
              V3ContactStatusButton(contact: widget.contact)
            else if (ref.watch(protocolV3MessagingEnabledProvider))
              const V3LegacyContactStatusButton()
            else
              GestureDetector(
                behavior: HitTestBehavior.opaque,
                onTap: () {
                  final fsState = ref.read(
                    fsStateForContactProvider(widget.contact.identityId),
                  );
                  showFsInfoSheet(context, fsState);
                },
                child: FsStatusIcon(
                  fsState: ref.watch(
                    fsStateForContactProvider(widget.contact.identityId),
                  ),
                  size: 14,
                ),
              ),
          ],
        ),
        actions: [
          if (_usesProtocolV3) _imageMenu(),
          IconButton(
            tooltip: t(context, 'search'),
            icon: Icon(_isSearching ? Icons.search_off : Icons.search),
            onPressed: () {
              if (_isSearching) {
                _stopSearch();
              } else {
                _startSearch();
              }
            },
          ),
          IconButton(
            tooltip: t(context, 'pasteDecode'),
            icon: const Icon(Icons.paste),
            onPressed: () async {
              final source =
                  await ref.read(clipboardServiceProvider).readText();
              if (!context.mounted) {
                return;
              }
              try {
                ref
                    .read(identitiesControllerProvider)
                    .parseIdentityImport(source);
                final navigator = Navigator.of(context);
                if (!widget.embedded && navigator.canPop()) {
                  navigator.pop();
                }
                ref.read(pendingIdentityImportProvider.notifier).state =
                    source.trim();
                return;
              } catch (_) {
                // Not an identity: continue through the message decoder.
              }

              final outcome = await ref
                  .read(homeControllerProvider)
                  .decodeHiddenMessage(source,
                      hintContactId: widget.contact.identityId);
              if (!context.mounted) {
                return;
              }
              if (outcome.v3Inbound?.contact?.identityId ==
                  widget.contact.identityId) {
                _takePendingProtocolV3Response();
              }

              switch (outcome.kind) {
                case DecodeKind.success:
                  final senderId = outcome.payload?.senderId;
                  final sender = senderId == null
                      ? null
                      : await ref
                          .read(identitiesRepositoryProvider)
                          .getRemoteById(senderId);
                  if (!context.mounted) {
                    return;
                  }
                  if (sender != null) {
                    final isMaximumSetup = outcome.isMaximumFsSetupOnly;
                    if (sender.identityId == widget.contact.identityId) {
                      refreshAfterDecodedMessage();
                      if (isMaximumSetup) {
                        await _explainMaximumFsIncomingSetup();
                      } else {
                        ScaffoldMessenger.of(context).showSnackBar(
                          SnackBar(content: Text(t(context, 'messageDecoded'))),
                        );
                      }
                    } else {
                      if (isMaximumSetup) {
                        await _explainMaximumFsIncomingSetup();
                        if (!mounted || !context.mounted) {
                          return;
                        }
                      }
                      await Navigator.of(context).pushReplacement(
                        MaterialPageRoute(
                          builder: (_) => ChatView(contact: sender),
                        ),
                      );
                    }
                  } else {
                    ScaffoldMessenger.of(context).showSnackBar(
                      SnackBar(content: Text(t(context, 'unknownSender'))),
                    );
                  }
                  break;
                case DecodeKind.v3Control:
                  final contact = outcome.v3Inbound?.contact;
                  if (contact == null) {
                    ScaffoldMessenger.of(context).showSnackBar(
                      SnackBar(content: Text(t(context, 'noMessageFoundDesc'))),
                    );
                    break;
                  }
                  if (contact.identityId == widget.contact.identityId) {
                    _takePendingProtocolV3Response();
                    refreshAfterDecodedMessage();
                    // A handshake/ACK changes FS state but contains no user
                    // message. Calling it "message decoded" hides failures in
                    // the application part of a mixed carrier.
                  } else {
                    await Navigator.of(context).pushReplacement(
                      MaterialPageRoute(
                        builder: (_) => ChatView(contact: contact),
                      ),
                    );
                  }
                  break;
                case DecodeKind.expired:
                  if (!context.mounted) {
                    return;
                  }
                  ScaffoldMessenger.of(context).showSnackBar(
                    SnackBar(content: Text(t(context, 'messageExpired'))),
                  );
                  break;
                case DecodeKind.noData:
                  if (!context.mounted) {
                    return;
                  }
                  ScaffoldMessenger.of(context).showSnackBar(
                    SnackBar(content: Text(t(context, 'noMessageFoundDesc'))),
                  );
                  break;
                case DecodeKind.notForMe:
                  if (!context.mounted) {
                    return;
                  }
                  ScaffoldMessenger.of(context).showSnackBar(
                    SnackBar(content: Text(t(context, 'noMessageFoundDesc'))),
                  );
                  break;
                case DecodeKind.unknownSender:
                  if (!context.mounted) {
                    return;
                  }
                  ScaffoldMessenger.of(context).showSnackBar(
                    SnackBar(content: Text(t(context, 'unknownSender'))),
                  );
                  break;
                case DecodeKind.error:
                  if (!context.mounted) {
                    return;
                  }
                  ScaffoldMessenger.of(context).showSnackBar(
                    SnackBar(content: Text(t(context, 'decodeError'))),
                  );
                  break;
                case DecodeKind.fsLost:
                  if (!context.mounted) {
                    return;
                  }
                  ScaffoldMessenger.of(context).showSnackBar(
                    SnackBar(
                      content: Text(t(context, 'security.fs.message_lost')),
                    ),
                  );
                  break;
              }
            },
          ),
        ],
      ),
      body: Column(
        children: [
          if (_isSearching)
            Material(
              elevation: 1,
              child: Padding(
                padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
                child: Row(
                  children: [
                    Expanded(
                      child: TextField(
                        controller: _searchCtrl,
                        focusNode: _searchFocusNode,
                        decoration: InputDecoration(
                          isDense: true,
                          contentPadding: const EdgeInsets.symmetric(
                              horizontal: 12, vertical: 8),
                          hintText: t(context, 'search'),
                          prefixIcon: const Icon(Icons.search, size: 20),
                          border: OutlineInputBorder(
                            borderRadius: BorderRadius.circular(20),
                          ),
                        ),
                        onTapOutside: (_) => FocusScope.of(context).unfocus(),
                        onChanged: (val) {
                          _searchQuery = val.trim().toLowerCase();
                          _runSearch();
                        },
                        onSubmitted: (_) => _navigateSearch(1),
                      ),
                    ),
                    const SizedBox(width: 4),
                    if (_searchInProgress)
                      const SizedBox(
                        width: 20,
                        height: 20,
                        child: CircularProgressIndicator(strokeWidth: 2),
                      )
                    else if (_searchMatchIds.isNotEmpty)
                      Text(
                        '${_searchIndex + 1}/${_searchMatchIds.length}',
                        style: Theme.of(context).textTheme.bodySmall,
                      )
                    else if (_searchQuery.isNotEmpty)
                      Text(
                        '0/0',
                        style: Theme.of(context).textTheme.bodySmall,
                      ),
                    IconButton(
                      icon: const Icon(Icons.keyboard_arrow_up, size: 20),
                      onPressed: _searchMatchIds.isEmpty
                          ? null
                          : () => _navigateSearch(1),
                      visualDensity: VisualDensity.compact,
                      padding: EdgeInsets.zero,
                      constraints:
                          const BoxConstraints(minWidth: 32, minHeight: 32),
                    ),
                    IconButton(
                      icon: const Icon(Icons.keyboard_arrow_down, size: 20),
                      onPressed: _searchMatchIds.isEmpty
                          ? null
                          : () => _navigateSearch(-1),
                      visualDensity: VisualDensity.compact,
                      padding: EdgeInsets.zero,
                      constraints:
                          const BoxConstraints(minWidth: 32, minHeight: 32),
                    ),
                    IconButton(
                      icon: const Icon(Icons.close, size: 20),
                      onPressed: _stopSearch,
                      visualDensity: VisualDensity.compact,
                      padding: EdgeInsets.zero,
                      constraints:
                          const BoxConstraints(minWidth: 32, minHeight: 32),
                    ),
                  ],
                ),
              ),
            ),
          if (_showUnverifiedBanner) _buildUnverifiedBanner(context),
          if (showMessageList)
            Expanded(
              child: StreamBuilder<List<MessageRecord>>(
                key: ObjectKey(_imageScope),
                stream: ref.read(messagesRepositoryProvider).watchThread(
                    widget.contact.identityId,
                    limit: _isSearching ? 999999 : _messageLimit),
                builder: (context, snapshot) {
                  final all = snapshot.data ?? const <MessageRecord>[];
                  final effectiveTag = ref.watch(effectiveKeyTagProvider);
                  final locked = ref.watch(appNeedsUnlockProvider);
                  final thread = all.where((m) {
                    if (locked ||
                        (m.isV3Encrypted && m.keyTag != effectiveTag)) {
                      return false;
                    }
                    if (effectiveTag == null) return true;
                    return m.keyTag == effectiveTag;
                  }).toList()
                    ..sort((a, b) {
                      final byTs = a.timestamp.compareTo(b.timestamp);
                      if (byTs != 0) return byTs;
                      return a.id.compareTo(b.id);
                    });

                  _cachedThread = thread;

                  if (_needsSearchOnDataLoad && thread.isNotEmpty) {
                    _needsSearchOnDataLoad = false;
                    WidgetsBinding.instance.addPostFrameCallback((_) {
                      if (mounted) _runSearch();
                    });
                  }

                  final newestTs = thread.isEmpty ? 0 : thread.last.timestamp;
                  if (newestTs > _lastNewestTimestamp &&
                      _lastNewestTimestamp > 0) {
                    _scrollToBottom();
                  }
                  _lastNewestTimestamp = newestTs;
                  _lastMessageCount = thread.length;

                  if (thread.isEmpty) {
                    return Center(child: Text(t(context, 'noMessagesYet')));
                  }

                  final media = MediaQuery.of(context);
                  final bottomInset = media.viewInsets.bottom;
                  final safeBottom = media.padding.bottom;
                  const basePad = 8.0;
                  final bottomPadding = basePad + bottomInset + safeBottom;
                  return ListView.builder(
                    controller: _scrollController,
                    reverse: true,
                    physics: const ClampingScrollPhysics(),
                    padding: EdgeInsets.fromLTRB(12, bottomPadding, 12, 12),
                    itemCount: thread.length,
                    itemBuilder: (context, index) {
                      final m = thread[thread.length - 1 - index];
                      final incoming = m.direction == 'incoming';
                      final when = DateTime.fromMillisecondsSinceEpoch(
                          m.timestamp * 1000);
                      final nowSec =
                          DateTime.now().millisecondsSinceEpoch ~/ 1000;
                      final expired =
                          m.expireAfter != null && m.expireAfter! < nowSec;
                      final isEncrypted = m.isV3Encrypted ||
                          (m.ciphertextBase64 != null && m.nonceBase64 != null);

                      return FutureBuilder<String?>(
                        future: _decryptionPrimed ? _getDecryptFuture(m) : null,
                        builder: (context, snapshot) {
                          final decrypted =
                              snapshot.data ?? _decryptedCache[m.id];

                          if (isEncrypted && !_decryptionPrimed) {
                            return Align(
                              alignment: incoming
                                  ? Alignment.centerLeft
                                  : Alignment.centerRight,
                              child: Padding(
                                padding:
                                    const EdgeInsets.symmetric(vertical: 4),
                                child: Container(
                                  width: 132,
                                  height: 44,
                                  decoration: ShapeDecoration(
                                    color: incoming
                                        ? Theme.of(context)
                                            .colorScheme
                                            .surfaceContainerHighest
                                        : Theme.of(context)
                                            .colorScheme
                                            .primary
                                            .withValues(alpha: 0.14),
                                    shape: ContinuousRectangleBorder(
                                      borderRadius: BorderRadius.circular(28),
                                    ),
                                  ),
                                ),
                              ),
                            );
                          }

                          if (isEncrypted &&
                              decrypted == null &&
                              snapshot.connectionState ==
                                  ConnectionState.done) {
                            // Encrypted message whose plaintext could not be
                            // recovered (FS ratchet gone, or old FS message
                            // without the isFsEncrypted flag).
                            return Align(
                              alignment: incoming
                                  ? Alignment.centerLeft
                                  : Alignment.centerRight,
                              child: Padding(
                                padding: const EdgeInsets.symmetric(
                                    vertical: 4, horizontal: 8),
                                child: Container(
                                  padding: const EdgeInsets.symmetric(
                                      horizontal: 12, vertical: 8),
                                  decoration: ShapeDecoration(
                                    color: Theme.of(context)
                                        .colorScheme
                                        .surfaceContainerHighest
                                        .withValues(alpha: 0.5),
                                    shape: ContinuousRectangleBorder(
                                      borderRadius: BorderRadius.circular(28),
                                    ),
                                  ),
                                  child: Row(
                                    mainAxisSize: MainAxisSize.min,
                                    children: [
                                      Icon(Icons.lock_outline,
                                          size: 14,
                                          color: Theme.of(context)
                                              .colorScheme
                                              .onSurfaceVariant),
                                      const SizedBox(width: 6),
                                      Flexible(
                                        child: Text(
                                          t(context,
                                              'security.fs.message_expired_fs'),
                                          style: TextStyle(
                                            fontStyle: FontStyle.italic,
                                            fontSize: 13,
                                            color: Theme.of(context)
                                                .colorScheme
                                                .onSurfaceVariant,
                                          ),
                                        ),
                                      ),
                                    ],
                                  ),
                                ),
                              ),
                            );
                          }
                          if (isEncrypted && decrypted == null) {
                            return const SizedBox.shrink();
                          }

                          final revealed = _revealedIds.contains(m.id);
                          final decryptedText =
                              decrypted ?? (isEncrypted ? null : m.text);
                          final displayTextRaw = expired
                              ? t(context, 'messageExpired')
                              : revealed
                                  ? (m.rawSource ??
                                      decryptedText ??
                                      t(context, 'decryptError'))
                                  : (decryptedText ??
                                      (isEncrypted
                                          ? t(context, 'decryptError')
                                          : (m.text ?? '')));
                          final strippedDisplayText =
                              _stripZeroWidth(displayTextRaw.trimRight());
                          final displayText = strippedDisplayText.isEmpty &&
                                  m.effectiveClassification ==
                                      FsMessageClassification.fsNegotiation
                              ? t(context, 'security.fs.cls.negotiation')
                              : strippedDisplayText;

                          final compact = m.isV3Encrypted &&
                              displayText == ImageFormatV1.compactLabel;
                          final isSearchMatch =
                              _isSearching && _searchMatchIds.contains(m.id);
                          final isCurrentMatch = isSearchMatch &&
                              _searchIndex < _searchMatchIds.length &&
                              _searchMatchIds[_searchIndex] == m.id;
                          final searchKey =
                              isSearchMatch ? _searchResultKeys[m.id] : null;

                          return Align(
                            key: searchKey,
                            alignment: incoming
                                ? Alignment.centerLeft
                                : Alignment.centerRight,
                            child: GestureDetector(
                              onTap: revealed
                                  ? () {
                                      setState(() {
                                        _revealedIds.remove(m.id);
                                        _revealTimers[m.id]?.cancel();
                                        _revealTimers.remove(m.id);
                                      });
                                    }
                                  : null,
                              onLongPressStart: (details) {
                                _showMessageContextMenu(context, m, displayText,
                                    position: details.globalPosition);
                              },
                              onSecondaryTapDown: (details) {
                                _showMessageContextMenu(context, m, displayText,
                                    position: details.globalPosition);
                              },
                              child: LayoutBuilder(
                                builder: (context, constraints) {
                                  final maxWidth = constraints.maxWidth;
                                  final bubbleMaxWidth = maxWidth < 600
                                      ? maxWidth * 0.8
                                      : maxWidth < 520
                                          ? maxWidth
                                          : 520.0;

                                  final baseBubbleColor = incoming
                                      ? Theme.of(context)
                                          .colorScheme
                                          .surfaceContainerHighest
                                      : Theme.of(context)
                                          .colorScheme
                                          .primary
                                          .withValues(alpha: 0.22);
                                  final bubbleColor = isCurrentMatch
                                      ? Theme.of(context)
                                          .colorScheme
                                          .primaryContainer
                                      : baseBubbleColor;

                                  final bubbleShape = ContinuousRectangleBorder(
                                    borderRadius: BorderRadius.circular(28),
                                    side: isCurrentMatch
                                        ? BorderSide(
                                            color: Theme.of(context)
                                                .colorScheme
                                                .primary,
                                            width: 2,
                                          )
                                        : BorderSide.none,
                                  );

                                  Widget bubbleContent = Container(
                                    padding: const EdgeInsets.all(12),
                                    constraints: BoxConstraints(
                                        maxWidth: bubbleMaxWidth),
                                    decoration: ShapeDecoration(
                                      color: bubbleColor,
                                      shape: bubbleShape,
                                    ),
                                    child: Column(
                                      crossAxisAlignment: incoming
                                          ? CrossAxisAlignment.start
                                          : CrossAxisAlignment.end,
                                      children: [
                                        if (!expired &&
                                            (m.imageDigest != null || compact))
                                          TextButton.icon(
                                              icon: const Icon(
                                                  Icons.image_outlined),
                                              onPressed: (!compact &&
                                                          m.imageBody ==
                                                              null) ||
                                                      (m.deleteAfterRead &&
                                                          m.readAt != null)
                                                  ? null
                                                  : () => _openAttachment(m),
                                              label: Text(!compact &&
                                                      m.imageBody == null
                                                  ? _photoLabel(
                                                      'Riapri il PNG originale',
                                                      'Reopen original PNG')
                                                  : _photoLabel('Apri immagine',
                                                      'Open image')))
                                        else
                                          _shouldLinkify(displayText)
                                              ? Linkify(
                                                  onOpen: (link) async {
                                                    final url =
                                                        Uri.parse(link.url);
                                                    if (await canLaunchUrl(
                                                        url)) {
                                                      await launchUrl(url,
                                                          mode: LaunchMode
                                                              .externalApplication);
                                                    }
                                                  },
                                                  text: displayText,
                                                  style: Theme.of(context)
                                                      .textTheme
                                                      .bodyMedium,
                                                  linkStyle: TextStyle(
                                                    color: Theme.of(context)
                                                        .colorScheme
                                                        .primary,
                                                    decoration: TextDecoration
                                                        .underline,
                                                  ),
                                                  options: const LinkifyOptions(
                                                      humanize: false),
                                                )
                                              : Text(
                                                  displayText,
                                                  style: Theme.of(context)
                                                      .textTheme
                                                      .bodyMedium,
                                                ),
                                        const SizedBox(height: 6),
                                        Row(
                                          mainAxisSize: MainAxisSize.min,
                                          children: [
                                            FsMessageClassificationIcon(
                                              classification:
                                                  m.effectiveClassification,
                                              size: 11,
                                            ),
                                            const SizedBox(width: 4),
                                            Text(
                                              '${when.hour.toString().padLeft(2, '0')}:${when.minute.toString().padLeft(2, '0')}',
                                              style: Theme.of(context)
                                                  .textTheme
                                                  .bodySmall,
                                            ),
                                          ],
                                        ),
                                      ],
                                    ),
                                  );

                                  if (revealed) {
                                    bubbleContent = DottedBorder(
                                      options: CustomPathDottedBorderOptions(
                                        color: Theme.of(context)
                                            .colorScheme
                                            .outline,
                                        strokeWidth: 2,
                                        dashPattern: const [6, 4],
                                        customPath: (size) => bubbleShape
                                            .getOuterPath(Offset.zero & size),
                                      ),
                                      child: bubbleContent,
                                    );
                                  }

                                  return Padding(
                                    padding:
                                        const EdgeInsets.symmetric(vertical: 4),
                                    child: bubbleContent,
                                  );
                                },
                              ),
                            ),
                          );
                        },
                      );
                    },
                  );
                },
              ),
            ),
          if (showComposer)
            if (tightLandscape)
              Expanded(
                  child: _buildCompactComposer(context, t, coverLengthLimit))
            else
              SafeArea(
                top: false,
                child: Padding(
                  padding: const EdgeInsets.fromLTRB(12, 8, 12, 8),
                  child: Card(
                    key: _composerKey,
                    child: Padding(
                      padding: const EdgeInsets.all(12),
                      child: FocusScope(
                        child: FocusTraversalGroup(
                          policy: OrderedTraversalPolicy(),
                          child: SingleChildScrollView(
                            child: Column(
                              mainAxisSize: MainAxisSize.min,
                              crossAxisAlignment: CrossAxisAlignment.center,
                              children: [
                                ConstrainedBox(
                                  constraints: BoxConstraints(
                                      maxHeight: portraitComposerMaxHeight),
                                  child: SingleChildScrollView(
                                    child: Column(
                                      children: [
                                        LayoutBuilder(
                                          builder: (context, constraints) {
                                            final singleRow =
                                                constraints.maxWidth >= 360;
                                            final compactControls =
                                                constraints.maxWidth < 400;
                                            final optionSpacing =
                                                compactControls ? 8.0 : 12.0;
                                            final toggleMinSize =
                                                compactControls ? 32.0 : 36.0;
                                            final togglePadding =
                                                compactControls
                                                    ? const EdgeInsets
                                                        .symmetric(
                                                        horizontal: 6,
                                                        vertical: 3,
                                                      )
                                                    : const EdgeInsets
                                                        .symmetric(
                                                        horizontal: 8,
                                                        vertical: 4,
                                                      );
                                            final toggleIconSize =
                                                compactControls ? 18.0 : 20.0;
                                            final expiryWidth =
                                                compactControls ? 122.0 : 140.0;
                                            final expiryIconSize =
                                                compactControls ? 18.0 : 20.0;
                                            final deleteIconColumnWidth =
                                                compactControls ? 18.0 : 20.0;
                                            final deletePrimaryIconSize =
                                                compactControls ? 12.0 : 14.0;
                                            final deleteSecondaryIconSize =
                                                compactControls ? 8.0 : 10.0;
                                            final toggle = FocusTraversalOrder(
                                              order: const NumericFocusOrder(5),
                                              child: _buildOutputModeToggle(
                                                context: context,
                                                minSize: toggleMinSize,
                                                iconSize: toggleIconSize,
                                                padding: togglePadding,
                                              ),
                                            );

                                            final expiry = FocusTraversalOrder(
                                              order: const NumericFocusOrder(6),
                                              child: SizedBox(
                                                width: expiryWidth,
                                                child: Row(
                                                  children: [
                                                    Icon(
                                                      Icons
                                                          .hourglass_bottom_outlined,
                                                      size: expiryIconSize,
                                                      color: Theme.of(context)
                                                          .colorScheme
                                                          .onSurfaceVariant,
                                                    ),
                                                    SizedBox(
                                                        width: compactControls
                                                            ? 2
                                                            : 4),
                                                    Expanded(
                                                      child:
                                                          DropdownButton<int?>(
                                                        isExpanded: true,
                                                        isDense: true,
                                                        value:
                                                            _selectedExpiryMinutes,
                                                        items: _expiryOptions
                                                            .map(
                                                              (opt) =>
                                                                  DropdownMenuItem<
                                                                      int?>(
                                                                value:
                                                                    opt.minutes,
                                                                child: Text(
                                                                  _expiryLabel(
                                                                      context,
                                                                      opt),
                                                                  overflow:
                                                                      TextOverflow
                                                                          .ellipsis,
                                                                  style:
                                                                      TextStyle(
                                                                    fontSize:
                                                                        compactControls
                                                                            ? 13
                                                                            : null,
                                                                  ),
                                                                ),
                                                              ),
                                                            )
                                                            .toList(),
                                                        onChanged: (val) {
                                                          _setComposerExpiry(
                                                              val);
                                                        },
                                                      ),
                                                    ),
                                                  ],
                                                ),
                                              ),
                                            );

                                            final deleteSwitch =
                                                FocusTraversalOrder(
                                              order: const NumericFocusOrder(7),
                                              child: Row(
                                                mainAxisSize: MainAxisSize.min,
                                                mainAxisAlignment:
                                                    MainAxisAlignment.end,
                                                children: [
                                                  SizedBox(
                                                    width:
                                                        deleteIconColumnWidth,
                                                    child: Column(
                                                      mainAxisSize:
                                                          MainAxisSize.min,
                                                      children: [
                                                        Icon(
                                                          Icons
                                                              .visibility_outlined,
                                                          size:
                                                              deletePrimaryIconSize,
                                                          color: Theme.of(
                                                                  context)
                                                              .colorScheme
                                                              .onSurfaceVariant,
                                                        ),
                                                        Row(
                                                          mainAxisSize:
                                                              MainAxisSize.min,
                                                          mainAxisAlignment:
                                                              MainAxisAlignment
                                                                  .center,
                                                          children: [
                                                            Icon(
                                                              Icons
                                                                  .arrow_right_alt,
                                                              size:
                                                                  deleteSecondaryIconSize,
                                                              color: Theme.of(
                                                                      context)
                                                                  .colorScheme
                                                                  .onSurfaceVariant,
                                                            ),
                                                            Icon(
                                                              Icons
                                                                  .delete_outline,
                                                              size:
                                                                  deleteSecondaryIconSize,
                                                              color: Theme.of(
                                                                      context)
                                                                  .colorScheme
                                                                  .onSurfaceVariant,
                                                            ),
                                                          ],
                                                        ),
                                                      ],
                                                    ),
                                                  ),
                                                  SizedBox(
                                                      width: compactControls
                                                          ? 2
                                                          : 4),
                                                  Switch.adaptive(
                                                    value: _deleteAfterRead,
                                                    materialTapTargetSize:
                                                        MaterialTapTargetSize
                                                            .shrinkWrap,
                                                    onChanged: (v) {
                                                      _setDeleteAfterRead(v);
                                                    },
                                                  ),
                                                ],
                                              ),
                                            );

                                            if (singleRow) {
                                              return Row(
                                                crossAxisAlignment:
                                                    CrossAxisAlignment.center,
                                                children: [
                                                  toggle,
                                                  const Spacer(),
                                                  expiry,
                                                  SizedBox(
                                                      width: optionSpacing),
                                                  deleteSwitch,
                                                ],
                                              );
                                            }

                                            return Wrap(
                                              spacing: optionSpacing,
                                              runSpacing: 8,
                                              crossAxisAlignment:
                                                  WrapCrossAlignment.center,
                                              alignment:
                                                  WrapAlignment.spaceBetween,
                                              children: [
                                                toggle,
                                                expiry,
                                                deleteSwitch,
                                              ],
                                            );
                                          },
                                        ),
                                        const SizedBox(height: 8),
                                        if (_isCoverMode) ...[
                                          FocusTraversalOrder(
                                            order: const NumericFocusOrder(1),
                                            child: TextField(
                                              controller: _coverCtrl,
                                              maxLines: 2,
                                              focusNode: _coverFocusNode,
                                              onTapOutside:
                                                  _dismissMessageInputFocus,
                                              inputFormatters:
                                                  _coverLimitInputFormatters(
                                                isCoverField: true,
                                              ),
                                              decoration: InputDecoration(
                                                labelText:
                                                    t(context, 'coverText'),
                                                suffixIcon:
                                                    _buildTextFieldClearButton(
                                                  controller: _coverCtrl,
                                                  focusNode: _coverFocusNode,
                                                  key: _coverClearButtonKey,
                                                  compact: false,
                                                ),
                                                suffixIconConstraints:
                                                    _clearButtonConstraints(
                                                  compact: false,
                                                ),
                                                helperText: _coverTooShort
                                                    ? t(context,
                                                            'coverTooShort')
                                                        .replaceAll('{n}',
                                                            '$_coverMissingCount')
                                                    : null,
                                                helperStyle: _coverTooShort
                                                    ? TextStyle(
                                                        color: Theme.of(context)
                                                            .colorScheme
                                                            .error,
                                                      )
                                                    : null,
                                              ),
                                            ),
                                          ),
                                          const SizedBox(height: 8),
                                        ],
                                        FocusTraversalOrder(
                                          order: const NumericFocusOrder(2),
                                          child: TextField(
                                            controller: _secretCtrl,
                                            maxLines: 2,
                                            focusNode: _secretFocusNode,
                                            onTapOutside:
                                                _dismissMessageInputFocus,
                                            inputFormatters:
                                                _coverLimitInputFormatters(
                                              isCoverField: false,
                                            ),
                                            decoration: InputDecoration(
                                              labelText:
                                                  t(context, 'secretText'),
                                              suffixIcon:
                                                  _buildTextFieldClearButton(
                                                controller: _secretCtrl,
                                                focusNode: _secretFocusNode,
                                                key: _secretClearButtonKey,
                                                compact: false,
                                              ),
                                              suffixIconConstraints:
                                                  _clearButtonConstraints(
                                                compact: false,
                                              ),
                                              counterText:
                                                  _coverLimitCounterText(
                                                coverLengthLimit,
                                              ),
                                              counterStyle:
                                                  _coverLengthLimitExceeded
                                                      ? TextStyle(
                                                          color:
                                                              Theme.of(context)
                                                                  .colorScheme
                                                                  .error,
                                                        )
                                                      : null,
                                            ),
                                          ),
                                        ),
                                      ],
                                    ),
                                  ),
                                ),
                                const SizedBox(height: 8),
                                Row(
                                  children: [
                                    const PassphraseButton(),
                                    const SizedBox(width: 8),
                                    Expanded(
                                      child: Align(
                                        alignment: Alignment.centerRight,
                                        child: ConstrainedBox(
                                          constraints: const BoxConstraints(
                                              maxWidth: 260),
                                          child: Row(
                                            mainAxisAlignment:
                                                MainAxisAlignment.end,
                                            children: [
                                              Expanded(
                                                child: FocusTraversalOrder(
                                                  order:
                                                      const NumericFocusOrder(
                                                          3),
                                                  child: OutlinedButton.icon(
                                                    onPressed:
                                                        _exportActionDisabled
                                                            ? null
                                                            : _copyComposerOutput,
                                                    icon: const Icon(
                                                        Icons.copy_outlined,
                                                        size: 18),
                                                    label: FittedBox(
                                                        fit: BoxFit.scaleDown,
                                                        child: Text(
                                                          _preparedOutputLabel(
                                                            t(context, 'copy'),
                                                          ),
                                                        )),
                                                  ),
                                                ),
                                              ),
                                              const SizedBox(width: 8),
                                              Expanded(
                                                child: FocusTraversalOrder(
                                                  order:
                                                      const NumericFocusOrder(
                                                          4),
                                                  child: OutlinedButton.icon(
                                                    onPressed:
                                                        _exportActionDisabled
                                                            ? null
                                                            : _shareComposerOutput,
                                                    icon: const Icon(
                                                        Icons
                                                            .ios_share_outlined,
                                                        size: 18),
                                                    label: FittedBox(
                                                        fit: BoxFit.scaleDown,
                                                        child: Text(
                                                          _preparedOutputLabel(
                                                            t(context, 'share'),
                                                          ),
                                                        )),
                                                  ),
                                                ),
                                              ),
                                            ],
                                          ),
                                        ),
                                      ),
                                    ),
                                  ],
                                ),
                              ],
                            ),
                          ),
                        ),
                      ),
                    ),
                  ),
                ),
              ),
        ],
      ),
    );
  }
}
