import 'dart:io';
import 'dart:typed_data';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:layergram/features/home/webcam_dialog.dart';
import 'package:layergram/core/images/image_carrier.dart';

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();
  // Explicit opt-in only. This opens the first camera on the target.
  const enabled = bool.fromEnvironment('LG_TEST_WEBCAM');
  final desktop = Platform.isLinux || Platform.isWindows || Platform.isMacOS;
  testWidgets('native webcam frame to Layergram preview twice', (tester) async {
    await tester
        .pumpWidget(const MaterialApp(home: Scaffold(body: Text('start'))));
    for (var n = 0; n < 2; n++) {
      Uint8List? bytes;
      final context = tester.element(find.text('start'));
      showWebcamDialog(context).then((value) {
        bytes = value;
      });
      for (var i = 0; i < 100 && find.byType(Texture).evaluate().isEmpty; i++) {
        await tester.pump(const Duration(milliseconds: 100));
      }
      expect(find.byType(Texture), findsOneWidget);
      await tester.pump(const Duration(milliseconds: 800));
      await tester.tap(find.byIcon(Icons.camera_alt_outlined));
      for (var i = 0; i < 150 && bytes == null; i++) {
        await tester.pump(const Duration(milliseconds: 100));
      }
      expect(bytes != null, isTrue);
      final frame = bytes!;
      try {
        final encoded = ImagePayload.prepare(frame);
        expect(ImagePayload.preview(encoded)!.length,
            inInclusiveRange(1, ImagePayload.maxBytes));
      } finally {
        frame.fillRange(0, frame.length, 0);
      }
      await tester.pumpAndSettle();
    }
  }, skip: !enabled || !desktop);
}
