import 'dart:typed_data';

import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:image/image.dart' as img;
import 'package:layergram/core/providers.dart';
import 'package:layergram/core/crypto/passphrase_service.dart';
import 'package:layergram/core/crypto/seed_service.dart';
import 'package:layergram/features/home/private_image_scope.dart';

class _Host extends ConsumerStatefulWidget {
  const _Host(this.scope);
  final PrivateImageScope scope;
  @override
  ConsumerState<_Host> createState() => _HostState();
}

class _HostState extends ConsumerState<_Host> {
  @override
  void initState() {
    super.initState();
    bindPrivateImageContext(ref, widget.scope.revoke);
  }

  @override
  Widget build(BuildContext context) => const SizedBox();
}

void main() {
  final keyTag = StateProvider<String?>((_) => 'first-tag');

  final changes = <String, void Function(ProviderContainer)>{
    'key tag': (c) => c.read(keyTag.notifier).state = 'other',
    'passphrase': (c) {},
    'deactivate': (c) {},
    'lock': (c) => c.read(appNeedsUnlockProvider.notifier).state = true,
    'lock request': (c) => c.read(appLockRequestTokenProvider.notifier).state++,
    'identity': (c) =>
        c.read(activeIdentityIdProvider.notifier).state = 'second',
    'reload': (c) => c.read(identityReloadTokenProvider.notifier).state++,
    'folder': (c) =>
        c.read(selectedChatFolderIdProvider.notifier).state = 'folder2',
  };
  for (final entry in changes.entries) {
    testWidgets('revoke image, spare unrelated lock route on ${entry.key}',
        (tester) async {
      final pass = PassphraseNotifier(seedService: SeedService());
      Future<void> activate() => pass.activate(
          'zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong', 'fixture');
      if (entry.key == 'deactivate') await tester.runAsync(activate);
      final scope = PrivateImageScope();
      final bytes = Uint8List.fromList([1, 2, 3]);
      var cancelled = 0;
      scope.hold(bytes);
      scope.cancelCapture = () => cancelled++;
      await tester.pumpWidget(ProviderScope(overrides: [
        effectiveKeyTagProvider.overrideWith((ref) => ref.watch(keyTag)),
        passphraseProvider.overrideWith((ref) => pass),
      ], child: MaterialApp(home: _Host(scope))));
      final ctx = tester.element(find.byType(_Host));
      final container = ProviderScope.containerOf(ctx, listen: false);
      final pending = scope.show<bool>(
          context: ctx,
          builder: (_) => const AlertDialog(title: Text('secret')));
      await tester.pumpAndSettle();
      expect(find.text('secret'), findsOneWidget);
      final above = showDialog<void>(
          context: ctx, builder: (_) => const AlertDialog(title: Text('lock')));
      await tester.pumpAndSettle();
      if (entry.key == 'passphrase') {
        await tester.runAsync(activate);
      } else if (entry.key == 'deactivate') {
        await pass.deactivate();
      } else {
        entry.value(container);
        // Derived providers refresh during the next Riverpod flush.
        if (entry.key == 'key tag') await tester.pump();
      }
      expect(bytes, everyElement(0));
      expect(cancelled, 1);
      await tester.pumpAndSettle();
      expect(await pending, isNull);
      expect(find.text('lock'), findsOneWidget);
      Navigator.of(ctx).pop();
      await tester.pumpAndSettle();
      await above;
      expect(find.text('secret'), findsNothing);
      final late = Uint8List.fromList([9, 8]);
      scope.hold(late);
      expect(late, everyElement(0));
      scope.revoke();
      expect(cancelled, 1);
    });
  }
  testWidgets('private decoder bypasses image cache and releases pixels',
      (tester) async {
    final bytes = img.encodePng(img.Image(width: 20, height: 30));
    final cache = PaintingBinding.instance.imageCache;
    final before = cache.currentSize;
    await tester.pumpWidget(MaterialApp(home: PrivateImage(bytes)));
    for (var i = 0;
        i < 30 && tester.widget<RawImage>(find.byType(RawImage)).image == null;
        i++) {
      await tester.runAsync(
          () => Future<void>.delayed(const Duration(milliseconds: 10)));
      await tester.pump();
    }
    final image = tester.widget<RawImage>(find.byType(RawImage)).image!;
    expect(image.width, 20);
    expect(cache.currentSize, before);
    expect(cache.containsKey(MemoryImage(bytes)), isFalse);
    await tester.pumpWidget(const SizedBox());
    await tester.pump();
    expect(image.debugDisposed, isTrue);
  });
}
