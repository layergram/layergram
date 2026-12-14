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

/// Give media its own column when possible. Keep actions reachable even
/// when the keyboard or large type leaves too little room for a footer.
class AdaptiveDialog extends StatelessWidget {
  const AdaptiveDialog(
      {super.key,
      required this.title,
      required this.content,
      this.leading,
      this.trailing,
      required this.actions});

  final Widget title;
  final Widget content;
  final Widget? leading;
  final Widget? trailing;
  final List<Widget> actions;

  @override
  Widget build(BuildContext context) => Dialog(
        insetPadding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
        constraints: BoxConstraints(
            maxWidth: leading != null || trailing != null ? 840 : 560),
        child: LayoutBuilder(builder: (context, bounds) {
          final scale = MediaQuery.textScalerOf(context).scale(16) / 16;
          final split = bounds.maxWidth >= 540 * scale.clamp(1, 1.4) &&
              (leading != null || trailing != null);
          final fixed =
              bounds.maxHeight > (actions.length == 1 ? 180 : 420) * scale;
          final parts = [
            if (leading != null) leading!,
            content,
            if (trailing != null) trailing!
          ];
          final footer = Padding(
              padding: const EdgeInsets.fromLTRB(12, 4, 12, 10),
              child: OverflowBar(
                  alignment: MainAxisAlignment.end,
                  spacing: 8,
                  overflowSpacing: 4,
                  overflowAlignment: OverflowBarAlignment.end,
                  children: actions));
          return Column(mainAxisSize: MainAxisSize.min, children: [
            Flexible(
                child: SingleChildScrollView(
                    child: Column(mainAxisSize: MainAxisSize.min, children: [
              Padding(
                  padding: const EdgeInsets.fromLTRB(18, 16, 18, 12),
                  child: Column(
                      crossAxisAlignment: CrossAxisAlignment.stretch,
                      children: [
                        DefaultTextStyle(
                            style: Theme.of(context).textTheme.titleLarge!,
                            child: title),
                        const SizedBox(height: 12),
                        if (split)
                          Row(
                              crossAxisAlignment: CrossAxisAlignment.start,
                              children: [
                                for (final part in parts) ...[
                                  if (part != parts.first)
                                    const SizedBox(width: 20),
                                  Expanded(child: part),
                                ],
                              ])
                        else
                          for (final part in parts) ...[
                            if (part != parts.first) const SizedBox(height: 12),
                            part,
                          ],
                      ])),
              if (!fixed) footer,
            ]))),
            if (fixed) footer,
          ]);
        }),
      );
}
