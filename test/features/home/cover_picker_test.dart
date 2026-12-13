import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:layergram/core/images/image_carrier.dart';
import 'package:layergram/features/home/cover_picker.dart';

void main() {
  for (final size in [const Size(360, 640), const Size(1200, 800)]) {
    testWidgets('cover selection and cancellation at $size', (tester) async {
      await tester.binding.setSurfaceSize(size);
      addTearDown(() => tester.binding.setSurfaceSize(null));
      ({CoverSource source, CoverMode mode})? result;
      await tester.pumpWidget(MaterialApp(
          home: Scaffold(
              body: Builder(
                  builder: (ctx) => TextButton(
                      onPressed: () async {
                        result = await showCoverPicker(ctx);
                      },
                      child: const Text('open'))))));
      await tester.tap(find.text('open'));
      await tester.pumpAndSettle();
      expect(find.text('JPEG test'), findsOneWidget);
      await tester.ensureVisible(find.text('PNG only'));
      await tester.tap(find.text('PNG only'));
      await tester.pumpAndSettle();
      await tester.ensureVisible(find.text('Waves'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Waves'));
      await tester.pumpAndSettle();
      expect(result, (source: CoverSource.waves, mode: CoverMode.exact));
      await tester.tap(find.text('open'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Cancel'));
      await tester.pumpAndSettle();
      expect(result, isNull);
    });
  }
}
