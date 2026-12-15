import 'dart:async';
import 'dart:typed_data';

import 'package:camera_platform_interface/camera_platform_interface.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:image/image.dart' as img;
import 'package:layergram/core/images/image_carrier.dart';
import 'package:layergram/features/home/webcam_dialog.dart';

CameraImageData _frame({int stride = 68, String format = 'BGRA'}) {
  final bytes = Uint8List(16 * 68 + 12);
  for (var y = 0; y < 16; y++) {
    for (var x = 0; x < 16; x++) {
      bytes[12 + 68 * y + 4 * x + (format == 'BGRA' ? 2 : 0)] = 255;
    }
  }
  return CameraImageData(
      format: CameraImageFormat(ImageFormatGroup.bgra8888, raw: format),
      width: 16,
      height: 16,
      planes: [
        CameraImagePlane(
            bytes: Uint8List.sublistView(bytes, 12), bytesPerRow: stride)
      ]);
}

class _Camera extends CameraPlatform {
  int devices = 2;
  final opened = <int>[];
  final disposed = <int>[];
  final frame = _frame();
  bool denied = false;
  bool audio = false;
  int snaps = 0;
  @override
  Future<List<CameraDescription>> availableCameras() async => [
        for (var i = 0; i < devices; i++)
          CameraDescription(
              name: '$i',
              lensDirection: CameraLensDirection.external,
              sensorOrientation: 0)
      ];
  @override
  Future<int> createCamera(
      CameraDescription cameraDescription, ResolutionPreset? resolutionPreset,
      {bool enableAudio = false}) async {
    audio = enableAudio;
    opened.add(int.parse(cameraDescription.name));
    return opened.last;
  }

  @override
  Future<void> initializeCamera(int cameraId,
      {ImageFormatGroup imageFormatGroup = ImageFormatGroup.unknown}) async {
    if (denied) throw CameraException('denied', '');
  }

  @override
  Stream<CameraInitializedEvent> onCameraInitialized(int cameraId) =>
      StreamController<Never>.broadcast().stream;
  @override
  Stream<CameraClosingEvent> onCameraClosing(int cameraId) =>
      StreamController<Never>.broadcast().stream;
  @override
  Stream<CameraErrorEvent> onCameraError(int cameraId) =>
      StreamController<Never>.broadcast().stream;
  @override
  Widget buildPreview(int cameraId) => Text('preview $cameraId');
  @override
  Stream<CameraImageData> onStreamedFrameAvailable(int cameraId,
      {CameraImageStreamOptions? options}) {
    snaps++;
    return Stream.value(frame);
  }

  @override
  Future<void> dispose(int cameraId) async {
    disposed.add(cameraId);
  }
}

Future<void> _launch(
    WidgetTester tester, _Camera camera, void Function(Uint8List?) receive,
    {bool scan = false}) async {
  await tester.pumpWidget(MaterialApp(
      home: Scaffold(
          body: Builder(
              builder: (context) => TextButton(
                  onPressed: () async => receive(await showWebcamDialog(context,
                      camera: camera, scan: scan)),
                  child: const Text('open'))))));
  await tester.tap(find.text('open'));
  await tester.pumpAndSettle();
}

void main() {
  test('webcam colors survive padded BGRA and RGBA with unused alpha', () {
    for (final format in ['BGRA', 'RGBA']) {
      final jpeg = webcamJpeg(_frame(format: format));
      final preview = ImagePayload.preview(ImagePayload.prepare(jpeg))!;
      final image = img.decodeJpg(preview)!;
      for (final pixel in image) {
        expect(pixel.r, greaterThan(235));
        expect(pixel.b, lessThan(16));
        expect(pixel.g, lessThan(16));
      }
    }
    expect(() => webcamJpeg(_frame(stride: 63)), throwsFormatException);
    expect(() => webcamJpeg(_frame(stride: 69)), throwsFormatException);
  });

  testWidgets('switch and cancel release both cameras without a photo',
      (tester) async {
    final api = _Camera();
    await tester.binding.setSurfaceSize(const Size(568, 320));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    bool cancelled = false;
    await _launch(tester, api, (value) => cancelled = value == null);
    expect(find.text('preview 0'), findsOneWidget);
    await tester.tap(find.byIcon(Icons.cameraswitch_outlined));
    await tester.pumpAndSettle();
    expect(find.text('preview 1'), findsOneWidget);
    expect(api.disposed, [0]);
    await tester.tap(find.byTooltip('Close'));
    await tester.pumpAndSettle();
    expect(api.disposed, [0, 1]);
    expect(api.snaps, 0);
    expect(cancelled, isTrue);
  });

  testWidgets('portrait scanner has a centered shutter and no button text',
      (tester) async {
    await tester.binding.setSurfaceSize(const Size(320, 568));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    await _launch(tester, _Camera(), (_) {}, scan: true);
    final shutter = find.byTooltip('Scan document');
    expect(shutter, findsOneWidget);
    expect(find.text('Scan document'), findsNothing);
    expect(tester.getCenter(shutter).dx, 160);
    expect(find.byIcon(Icons.document_scanner_outlined), findsOneWidget);
    expect(tester.takeException(), isNull);
    await tester.tap(find.byTooltip('Close'));
    await tester.pumpAndSettle();
  });

  testWidgets('permission failure and missing camera allow retry',
      (tester) async {
    final api = _Camera()..devices = 0;
    await _launch(tester, api, (_) {});
    expect(find.byTooltip('Retry'), findsOneWidget);
    api
      ..devices = 1
      ..denied = true;
    await tester.tap(find.byTooltip('Retry'));
    await tester.pumpAndSettle();
    expect(api.disposed, [0]);
    api.denied = false;
    await tester.tap(find.byTooltip('Retry'));
    await tester.pumpAndSettle();
    expect(find.text('preview 0'), findsOneWidget);
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
    await tester.pumpAndSettle();
    expect(api.disposed, [0, 0]);
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
  });

  testWidgets('shutter requests one in-memory frame without audio',
      (tester) async {
    final api = _Camera();
    Uint8List? result;
    await _launch(tester, api, (value) => result = value);
    await tester.tap(find.byTooltip('Take photo'));
    await tester.pump();
    for (var i = 0; i < 100 && result == null; i++) {
      await tester.runAsync(
          () => Future<void>.delayed(const Duration(milliseconds: 20)));
      await tester.pump(const Duration(milliseconds: 20));
    }
    await tester.pumpAndSettle();
    expect(api.audio, isFalse);
    expect(api.snaps, 1);
    expect(img.decodeJpg(result!)!.width, 16);
    expect(api.frame.planes.single.bytes.every((v) => v == 0), isTrue);
    expect(api.disposed, [0]);
  });
}
