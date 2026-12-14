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

/// Use the same decision for route handoff and layout, even with the IME open.
abstract final class AdaptiveLayout {
  static const splitWidth = 720.0;

  static bool split(BuildContext context) {
    final size = MediaQuery.sizeOf(context);
    return size.width >= splitWidth && size.height >= 520;
  }

  static double listWidth(BuildContext context) =>
      (MediaQuery.sizeOf(context).width * .31).clamp(284.0, 400.0);
}

/// Keep the entire navigator (including dialogs and pushed routes) on a
/// contiguous display. A flat, non-occluding crease leaves the full canvas.
class FoldViewport extends StatelessWidget {
  const FoldViewport({super.key, required this.child});

  final Widget child;

  @override
  Widget build(BuildContext context) {
    final media = MediaQuery.of(context);
    final full = Offset.zero & media.size;
    final panels = DisplayFeatureSubScreen.subScreensInBounds(
      full,
      DisplayFeatureSubScreen.avoidBounds(media),
    );
    // The top/leading panel wins ties. Ignore keyboard animation when choosing.
    var panel = full;
    var area = 0.0;
    for (final candidate in panels) {
      final score = candidate.width * candidate.height;
      if (score > area) {
        area = score;
        panel = candidate;
      }
    }
    final insets = EdgeInsets.fromLTRB(panel.left, panel.top,
        full.right - panel.right, full.bottom - panel.bottom);
    final local = media.removeDisplayFeatures(panel);
    return ColoredBox(
      color: Theme.of(context).colorScheme.surface,
      child: Padding(
        padding: insets,
        child: MediaQuery(
          data: local.copyWith(size: panel.size),
          child: child,
        ),
      ),
    );
  }
}
