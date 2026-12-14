import 'dart:async';

import 'package:flutter/material.dart';
import 'package:hive_flutter/hive_flutter.dart';

import '../../core/storage/local_database.dart';
import 'photo_label.dart';

/// Only mounted for a chat that actually has the image action.
class PhotoHint extends StatefulWidget {
  const PhotoHint({super.key, required this.child});

  final Widget child;

  @override
  State<PhotoHint> createState() => _PhotoHintState();
}

class _PhotoHintState extends State<PhotoHint> {
  static const _flag = 'chat_images_v1';
  static const _duration = Duration(seconds: 8);
  final _tooltip = GlobalKey<TooltipState>();
  Timer? _timer;
  bool _eligible = false;

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    if (ModalRoute.isCurrentOf(context) == false ||
        !TickerMode.valuesOf(context).enabled) {
      return;
    }
    if (_eligible || !Hive.isBoxOpen(LocalDatabase.hintsBoxName)) return;
    final box = Hive.box<bool>(LocalDatabase.hintsBoxName);
    if (box.get(_flag) == true) return;
    _eligible = true;
    WidgetsBinding.instance.addPostFrameCallback((_) async {
      if (!mounted) return;
      if (!box.isOpen ||
          box.get(_flag) == true ||
          ModalRoute.isCurrentOf(context) == false ||
          !TickerMode.valuesOf(context).enabled ||
          _tooltip.currentState?.ensureTooltipVisible() != true) {
        _dismiss();
        return;
      }
      _timer = Timer(_duration, _dismiss);
      try {
        // Hive exposes the new value synchronously to concurrent chats.
        await box.put(_flag, true);
      } catch (_) {
        // The image menu remains usable even on a storage failure.
      }
    });
  }

  void _dismiss() {
    _timer?.cancel();
    if (mounted && _eligible) setState(() => _eligible = false);
  }

  @override
  void dispose() {
    _timer?.cancel();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    if (!_eligible) return widget.child;
    // The app disables hover tooltips on phones. Only the one-off manual
    // introduction needs to be visible; preserve the menu's own setting.
    final hoverEnabled = TooltipVisibility.of(context);
    return TooltipVisibility(
      visible: true,
      child: Tooltip(
        key: _tooltip,
        message: PhotoLabel.hint.of(context),
        triggerMode: TooltipTriggerMode.manual,
        preferBelow: true,
        showDuration: _duration,
        constraints: const BoxConstraints(maxWidth: 280),
        margin: const EdgeInsets.symmetric(horizontal: 12),
        padding: const EdgeInsets.all(12),
        child: Listener(
          onPointerUp: (_) => _dismiss(),
          child: DecoratedBox(
            decoration: BoxDecoration(
              shape: BoxShape.circle,
              color: Theme.of(context).colorScheme.primaryContainer,
            ),
            child: TooltipVisibility(
              visible: hoverEnabled,
              child: widget.child,
            ),
          ),
        ),
      ),
    );
  }
}
