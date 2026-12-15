import 'dart:async';

import 'package:camera_platform_interface/camera_platform_interface.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';
import 'photo_label.dart';
import 'private_image_scope.dart';
import 'package:image/image.dart' as img;

/// Keep the raw frame out of the route result and avoid the file-based
/// takePicture API. The native stream can include padding at row boundaries.
Uint8List webcamJpeg(CameraImageData frame) {
  final width = frame.width;
  final height = frame.height;
  if (frame.format.group != ImageFormatGroup.bgra8888 ||
      frame.planes.length != 1 ||
      width < 1 ||
      height < 1 ||
      width > 4096 ||
      height > 4096 ||
      width * height > 9000000) {
    throw const FormatException('Unsupported webcam frame');
  }
  final plane = frame.planes.single;
  if ((plane.bytesPerPixel ?? 4) != 4 ||
      plane.bytesPerRow < width * 4 ||
      plane.bytesPerRow * height > plane.bytes.length) {
    throw const FormatException('Invalid webcam stride');
  }
  final pixels = img.Image.fromBytes(
    width: width,
    height: height,
    bytes: plane.bytes.buffer,
    bytesOffset: plane.bytes.offsetInBytes,
    rowStride: plane.bytesPerRow,
    order: frame.format.raw == 'RGBA'
        ? img.ChannelOrder.rgba
        : img.ChannelOrder.bgra,
  );
  // RGB32 devices may leave the fourth byte unset. A webcam is opaque.
  final rgba = pixels.data!.toUint8List();
  for (var i = 3; i < rgba.length; i += 4) {
    rgba[i] = 255;
  }
  try {
    return img.encodeJpg(pixels, quality: 92);
  } finally {
    rgba.fillRange(0, rgba.length, 0);
  }
}

Future<Uint8List?> showWebcamDialog(
  BuildContext context, {
  CameraPlatform? camera,
  bool scan = false,
  PrivateImageScope? scope,
}) =>
    (scope ?? PrivateImageScope()).show<Uint8List>(
      context: context,
      builder: (_) => _WebcamDialog(camera ?? CameraPlatform.instance, scan),
    );

class _WebcamDialog extends StatefulWidget {
  const _WebcamDialog(this.camera, this.scan);
  final bool scan;
  final CameraPlatform camera;
  @override
  State<_WebcamDialog> createState() => _WebcamDialogState();
}

class _WebcamDialogState extends State<_WebcamDialog>
    with WidgetsBindingObserver {
  late final _api = widget.camera;
  List<CameraDescription> _devices = const [];
  int _selected = 0;
  int? _id;
  double _aspect = 4 / 3;
  bool _busy = true;
  bool _capturing = false;
  bool _failed = false;
  bool _closing = false;
  final _events = <StreamSubscription<CameraEvent>>[];

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    unawaited(_open(0));
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    // Permission prompts can briefly take focus while initializing.
    if (state == AppLifecycleState.hidden ||
        state == AppLifecycleState.paused ||
        (state == AppLifecycleState.inactive &&
            _id != null &&
            (!_busy || _capturing))) {
      _finish(null);
    }
  }

  @override
  void dispose() {
    _closing = true;
    WidgetsBinding.instance.removeObserver(this);
    unawaited(_release());
    super.dispose();
  }

  Future<void> _release() async {
    final id = _id;
    _id = null;
    final subscriptions = _events.toList();
    _events.clear();
    for (final event in subscriptions) {
      unawaited(event.cancel());
    }
    if (id != null) await _api.dispose(id);
  }

  void _finish(Uint8List? bytes) {
    if (_closing || !mounted) return;
    _closing = true;
    unawaited(_release());
    if (ModalRoute.of(context)?.isCurrent == true) {
      Navigator.of(context).pop(bytes);
    }
  }

  void _error() {
    if (!mounted || _closing) return;
    setState(() {
      _capturing = false;
      _failed = true;
      _busy = false;
    });
    unawaited(_release());
  }

  Future<void> _open(int index) async {
    setState(() {
      _busy = true;
      _failed = false;
      _selected = index;
    });
    try {
      await _release();
      if (_closing) return;
      if (_devices.isEmpty) _devices = await _api.availableCameras();
      if (_closing) return;
      if (_devices.isEmpty) return _error();
      final id = await _api.createCamera(
        _devices[index],
        ResolutionPreset.high,
        enableAudio: false,
      );
      if (_closing) {
        await _api.dispose(id);
        return;
      }
      _id = id;
      _events.add(
        _api.onCameraInitialized(id).listen((event) {
          if (!_closing &&
              _id == id &&
              event.previewWidth > 0 &&
              event.previewHeight > 0) {
            setState(() => _aspect = event.previewWidth / event.previewHeight);
          }
        }),
      );
      _events.add(
        _api.onCameraError(id).listen((_) {
          if (_id == id) _error();
        }),
      );
      _events.add(
        _api.onCameraClosing(id).listen((_) {
          if (_id == id) _error();
        }),
      );
      await _api.initializeCamera(
        id,
        imageFormatGroup: ImageFormatGroup.bgra8888,
      );
      if (!_closing && _id == id) setState(() => _busy = false);
    } on Object {
      _error();
    }
  }

  Future<void> _capture() async {
    final id = _id;
    if (_closing || _busy || id == null) return;
    _capturing = true;
    setState(() => _busy = true);
    try {
      final frame = await _api
          .onStreamedFrameAvailable(id)
          .timeout(const Duration(seconds: 5))
          .first;
      try {
        if (_closing || _id != id) return;
        final jpeg = await compute(webcamJpeg, frame);
        if (!_closing &&
            mounted &&
            _id == id &&
            ModalRoute.of(context)?.isCurrent == true) {
          _finish(jpeg);
        } else {
          jpeg.fillRange(0, jpeg.length, 0);
        }
      } finally {
        for (final plane in frame.planes) {
          plane.bytes.fillRange(0, plane.bytes.length, 0);
        }
      }
    } on Object {
      if (_id == id) _error();
    }
  }

  @override
  Widget build(BuildContext context) {
    final id = _id;
    final preview = ColoredBox(
      color: Colors.black,
      child: Center(
        child: _failed
            ? SingleChildScrollView(
                child: Padding(
                    padding: const EdgeInsets.all(16),
                    child: Text(PhotoLabel.webcamUnavailable.of(context),
                        textAlign: TextAlign.center,
                        style: const TextStyle(color: Colors.white))))
            : _busy || id == null
                ? const CircularProgressIndicator(color: _accent)
                : AspectRatio(
                    aspectRatio: _aspect,
                    child: CustomPaint(
                      foregroundPainter:
                          widget.scan ? const _ScanGuide() : null,
                      child: _api.buildPreview(id),
                    )),
      ),
    );
    final fill = widget.scan ? _accent : Colors.white;
    final secondary = IconButton.styleFrom(
      backgroundColor: const Color(0xff26333f),
      foregroundColor: Colors.white,
      fixedSize: const Size.square(48),
      shape: const CircleBorder(),
    );
    final controls = [
      IconButton(
        tooltip: MaterialLocalizations.of(context).closeButtonLabel,
        style: secondary,
        onPressed: () => _finish(null),
        icon: const Icon(Icons.close),
      ),
      if (_failed)
        IconButton(
          tooltip: PhotoLabel.retry.of(context),
          style: secondary,
          onPressed: () {
            _devices = const [];
            _open(0);
          },
          icon: const Icon(Icons.refresh),
        )
      else
        AnimatedOpacity(
          opacity: _busy ? .38 : 1,
          duration: const Duration(milliseconds: 150),
          child: Container(
            padding: const EdgeInsets.all(4),
            decoration: BoxDecoration(
                shape: BoxShape.circle,
                border: Border.all(color: fill, width: 3)),
            child: IconButton(
              tooltip:
                  (widget.scan ? PhotoLabel.scan : PhotoLabel.take).of(context),
              style: IconButton.styleFrom(
                  backgroundColor: fill,
                  disabledBackgroundColor: fill,
                  foregroundColor: _rail,
                  shape: const CircleBorder(),
                  fixedSize: const Size.square(62)),
              onPressed: _busy ? null : _capture,
              icon: widget.scan
                  ? const Icon(Icons.document_scanner_outlined)
                  : const SizedBox.shrink(),
            ),
          ),
        ),
      if (_devices.length > 1 && !_failed)
        IconButton(
          tooltip: PhotoLabel.switchWebcam.of(context),
          style: secondary,
          onPressed:
              _busy ? null : () => _open((_selected + 1) % _devices.length),
          icon: const Icon(Icons.cameraswitch_outlined),
        )
      else
        const SizedBox.square(dimension: 48),
    ];
    return Dialog(
      insetPadding: const EdgeInsets.all(12),
      backgroundColor: _rail,
      surfaceTintColor: Colors.transparent,
      shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(26)),
      clipBehavior: Clip.antiAlias,
      constraints: const BoxConstraints(maxWidth: 760, maxHeight: 540),
      child: LayoutBuilder(builder: (context, bounds) {
        final side =
            bounds.maxWidth > bounds.maxHeight && bounds.maxWidth >= 460;
        final axis = side ? Axis.vertical : Axis.horizontal;
        return Flex(
          direction: side ? Axis.horizontal : Axis.vertical,
          children: [
            Expanded(child: preview),
            SizedBox(
              width: side ? 112 : null,
              height: side ? null : 112,
              child: Center(
                  child: FittedBox(
                fit: BoxFit.scaleDown,
                child: Flex(
                  direction: axis,
                  mainAxisSize: MainAxisSize.min,
                  spacing: 48,
                  children: controls,
                ),
              )),
            ),
          ],
        );
      }),
    );
  }
}

const _rail = Color(0xff0d1720);
const _accent = Color(0xff48e0ee);

class _ScanGuide extends CustomPainter {
  const _ScanGuide();

  @override
  void paint(Canvas canvas, Size size) {
    final inset = size.shortestSide * .075;
    final arm = (size.shortestSide * .11).clamp(0.0, 36.0);
    final corner = Path()
      ..moveTo(0, arm)
      ..lineTo(0, arm / 3)
      ..quadraticBezierTo(0, 0, arm / 3, 0)
      ..lineTo(arm, 0);
    final stroke = Paint()
      ..style = PaintingStyle.stroke
      ..strokeCap = StrokeCap.round;
    for (final dx in [1.0, -1.0]) {
      for (final dy in [1.0, -1.0]) {
        canvas.save();
        canvas.translate(dx > 0 ? inset : size.width - inset,
            dy > 0 ? inset : size.height - inset);
        canvas.scale(dx, dy);
        canvas.drawPath(
            corner,
            stroke
              ..strokeWidth = 5
              ..color = Colors.black38);
        canvas.drawPath(
            corner,
            stroke
              ..strokeWidth = 3
              ..color = _accent);
        canvas.restore();
      }
    }
  }

  @override
  bool shouldRepaint(_ScanGuide oldDelegate) => false;
}
