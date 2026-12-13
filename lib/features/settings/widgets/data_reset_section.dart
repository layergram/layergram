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
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../../core/providers.dart';
import '../../../l10n/app_strings.dart';
import '../data_reset_controller.dart';

class DataResetSection extends ConsumerWidget {
  const DataResetSection({super.key});

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final active = ref.watch(isPassphraseActiveProvider);
    return Column(children: [
      for (final action in ResetAction.values)
        if (!active || action == ResetAction.history)
          ListTile(
            key: ValueKey('reset-${action.name}'),
            leading: Icon(
                switch (action) {
                  ResetAction.history => Icons.forum_outlined,
                  ResetAction.contacts => Icons.contacts_outlined,
                  ResetAction.identity => Icons.person_remove_outlined,
                  ResetAction.installation => Icons.delete_forever_outlined,
                },
                color: Theme.of(context).colorScheme.error),
            title: Text(AppStrings.t(context, 'reset_${action.name}')),
            subtitle:
                Text(AppStrings.t(context, 'reset_${action.name}_detail')),
            onTap: () => _confirm(context, ref, action),
          ),
    ]);
  }

  Future<void> _confirm(
      BuildContext context, WidgetRef ref, ResetAction action) async {
    final title = AppStrings.t(context, 'reset_${action.name}');
    final detail = AppStrings.t(context, 'reset_${action.name}_detail');
    final all = action == ResetAction.installation;
    final failure = AppStrings.t(context, 'reset_failed');
    final messenger = ScaffoldMessenger.of(context);
    try {
      final execute =
          await ref.read(dataResetControllerProvider).prepare(action);
      if (!context.mounted) return;
      var accepted = false;
      var busy = false;
      final done = await showDialog<bool>(
        context: context,
        barrierDismissible: false,
        builder: (ctx) => StatefulBuilder(
            builder: (ctx, update) => PopScope(
                  canPop: !busy,
                  child: AlertDialog(
                    title: Text(title),
                    content: SingleChildScrollView(
                        child:
                            Column(mainAxisSize: MainAxisSize.min, children: [
                      Text(detail),
                      const SizedBox(height: 12),
                      if (all)
                        TextField(
                          key: const ValueKey('reset-confirm-text'),
                          enabled: !busy,
                          enableSuggestions: false,
                          autocorrect: false,
                          decoration: InputDecoration(
                              labelText: AppStrings.t(ctx, 'reset_type')),
                          onChanged: (s) =>
                              update(() => accepted = s == 'RESET'),
                        )
                      else
                        CheckboxListTile(
                          contentPadding: EdgeInsets.zero,
                          title: Text(AppStrings.t(
                              ctx, 'security.cleanup.confirm_checkbox')),
                          value: accepted,
                          onChanged: busy
                              ? null
                              : (v) => update(() => accepted = v == true),
                        ),
                      if (busy) const LinearProgressIndicator(),
                    ])),
                    actions: [
                      TextButton(
                          onPressed: busy ? null : () => Navigator.pop(ctx),
                          child: Text(AppStrings.t(ctx, 'cancel'))),
                      FilledButton(
                        key: const ValueKey('reset-commit'),
                        style: FilledButton.styleFrom(
                            backgroundColor: Theme.of(ctx).colorScheme.error),
                        onPressed: !accepted || busy
                            ? null
                            : () async {
                                if (busy) return;
                                update(() => busy = true);
                                var ok = false;
                                try {
                                  await execute();
                                  ok = true;
                                } catch (_) {
                                  // Report no exception details or profile information.
                                }
                                if (ctx.mounted) Navigator.pop(ctx, ok);
                              },
                        child: Text(AppStrings.t(
                            ctx, all ? 'confirmResetFinalYes' : 'delete')),
                      )
                    ],
                  ),
                )),
      );
      if (done != null && messenger.mounted && context.mounted) {
        messenger.showSnackBar(SnackBar(
            content:
                Text(done ? AppStrings.t(context, 'reset_done') : failure)));
      }
    } catch (_) {
      if (messenger.mounted) {
        messenger.showSnackBar(SnackBar(content: Text(failure)));
      }
    }
  }
}
