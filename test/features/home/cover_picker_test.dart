import 'dart:typed_data';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:layergram/core/images/image_carrier.dart';
import 'package:layergram/features/home/cover_picker.dart';

void main() {
  for (final original in [true, false]) {
    testWidgets('automatic cover picker original=$original', (tester) async {
      ({CoverSource source, CoverMode mode})? result;
      await tester.pumpWidget(MaterialApp(
          home: Builder(
              builder: (ctx) => TextButton(
                  onPressed: () async {
                    result = await showCoverPicker(ctx,
                        original: original, automatic: true);
                  },
                  child: const Text('choose')))));
      await tester.tap(find.text('choose'));
      await tester.pumpAndSettle();
      expect(find.text('JPEG test'), findsNothing);
      expect(
          find.textContaining(
              original ? 'Full resolution' : 'survives compression'),
          findsOneWidget);
      await tester.ensureVisible(find.text('Lake'));
      await tester.tap(find.text('Lake'));
      await tester.pumpAndSettle();
      expect(result?.source, CoverSource.lake);
      expect(result?.mode, original ? CoverMode.exact : CoverMode.jpeg);
    });
  }

  testWidgets('automatic replacement never inherits a file-only mode',
      (tester) async {
    ({CoverSource source, CoverMode mode})? result;
    await tester.pumpWidget(MaterialApp(
        home: Builder(
            builder: (ctx) => TextButton(
                onPressed: () async {
                  result = await showCoverPicker(ctx,
                      replacing: CoverMode.exact, automatic: true);
                },
                child: const Text('choose')))));
    await tester.tap(find.text('choose'));
    await tester.pumpAndSettle();
    expect(find.byType(SegmentedButton<CoverMode>), findsNothing);
    await tester.ensureVisible(find.text('Waves'));
    await tester.tap(find.text('Waves'));
    await tester.pumpAndSettle();
    expect(result, (source: CoverSource.waves, mode: CoverMode.jpeg));
  });

  for (final size in [
    const Size(360, 640),
    const Size(568, 320),
    const Size(678, 466),
    const Size(951, 669),
    const Size(1200, 800)
  ]) {
    testWidgets('cover selection and cancellation at $size', (tester) async {
      await tester.binding.setSurfaceSize(size);
      addTearDown(() => tester.binding.setSurfaceSize(null));
      ({CoverSource source, CoverMode mode})? result;
      await tester.pumpWidget(MaterialApp(
          home: Scaffold(
              body: Builder(
                  builder: (ctx) => TextButton(
                      onPressed: () async {
                        result =
                            await showCoverPicker(ctx, replacing: result?.mode);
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
      expect(find.textContaining('Minimal changes'), findsOneWidget);
      await tester.tap(find.text('Cancel'));
      await tester.pumpAndSettle();
      expect(result, isNull);
    });
  }

  testWidgets('choose or capture a cover after opening the inner display',
      (tester) async {
    addTearDown(() => tester.binding.setSurfaceSize(null));
    ({CoverSource source, CoverMode mode})? picked;
    await tester.pumpWidget(MaterialApp(
        home: Scaffold(
            body: Builder(
                builder: (context) => TextButton(
                    onPressed: () async {
                      picked = await showCoverPicker(context);
                    },
                    child: const Text('pick'))))));
    for (final entry in {
      'Take cover photo': CoverSource.camera,
      'Choose a photo': CoverSource.file
    }.entries) {
      await tester.binding.setSurfaceSize(const Size(466, 678));
      await tester.pumpAndSettle();
      await tester.tap(find.text('pick'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('PNG only'));
      await tester.binding.setSurfaceSize(const Size(951, 669));
      await tester.pumpAndSettle();
      await tester.tap(find.text(entry.key));
      await tester.pumpAndSettle();
      expect(picked, (source: entry.value, mode: CoverMode.exact));
    }
  });

  for (final grid in [false, true]) {
    testWidgets('review preserves sealed message on change, grid=$grid',
        (tester) async {
      await tester.binding.setSurfaceSize(const Size(360, 640));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      const sealed = 'same-sealed-v3-message';
      CoverPixels pixels(int color, CoverMode mode) {
        final rgb = Uint8List(PhotoCover.side * PhotoCover.side * 3);
        rgb.fillRange(0, rgb.length, color);
        return (rgb: rgb, mode: mode);
      }

      final first = pixels(80, CoverMode.exact);
      final second = pixels(180, CoverMode.jpeg);
      Uint8List? visible;
      Uint8List? shared;
      var picks = 0;
      await tester.pumpWidget(MaterialApp(
          home: Scaffold(
              body: Builder(
                  builder: (ctx) => TextButton(
                      onPressed: () async {
                        shared = await reviewCover(ctx,
                            sealed: sealed,
                            initial: first,
                            recipient: 'Bob',
                            shareLabel: 'Share',
                            onCopy: () {},
                            current: () => true,
                            preview: (bytes) {
                              visible = bytes;
                              return const Text('Preview');
                            },
                            choose: (mode) async {
                              expect(mode, CoverMode.exact);
                              picks++;
                              if (picks == 1) return null;
                              if (picks == 2) {
                                return (
                                  rgb: Uint8List(3),
                                  mode: CoverMode.jpeg
                                );
                              }
                              return second;
                            });
                      },
                      child: const Text('open'))))));
      Future<void> waitForPreview() async {
        await tester.pumpAndSettle();
        for (var i = 0;
            i < 200 && find.text('Change cover').evaluate().isEmpty;
            i++) {
          await tester.runAsync(
              () => Future<void>.delayed(const Duration(milliseconds: 50)));
          await tester.pump();
        }
        await tester.pumpAndSettle();
        expect(find.text('Change cover'), findsOneWidget);
        expect(shared, isNull);
      }

      await tester.tap(find.text('open'));
      await waitForPreview();
      expect(find.byIcon(Icons.copy_outlined), findsOneWidget);
      expect(find.byIcon(Icons.ios_share_outlined), findsOneWidget);
      final original = visible!;
      expect(ImageCarrier.read(original), sealed);
      for (var i = 0; i < 3; i++) {
        await tester.tap(find.text('Change cover'));
        await waitForPreview();
        if (i < 2) expect(visible, same(original));
        if (i == 1) {
          expect(find.textContaining('previous cover'), findsOneWidget);
        }
      }
      expect(visible, isNot(same(original)));
      expect(find.textContaining('Compression test passed'), findsOneWidget);
      final action = find.text(grid ? 'Share as a grid instead' : 'Share');
      await tester.ensureVisible(action);
      await tester.tap(action);
      await tester.pumpAndSettle();
      for (var i = 0; i < 100 && shared == null; i++) {
        await tester.runAsync(
            () => Future<void>.delayed(const Duration(milliseconds: 50)));
        await tester.pump();
      }
      expect(shared, grid ? isNot(same(visible)) : same(visible));
      expect(ImageCarrier.read(shared!), sealed);
      expect(picks, 3);
      expect(first.rgb.every((v) => v == 0), isTrue);
      expect(second.rgb.every((v) => v == 0), isTrue);
    });
  }
}
