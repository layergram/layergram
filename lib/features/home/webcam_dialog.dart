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
  PrivateImageScope? scope,
}) =>
    (scope ?? PrivateImageScope()).show<Uint8List>(
      context: context,
      builder: (_) => _WebcamDialog(camera ?? CameraPlatform.instance),
    );

class _WebcamDialog extends StatefulWidget {
  const _WebcamDialog(this.camera);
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
    final title = Row(
      children: [
        const Expanded(child: Text('Webcam')),
        if (_devices.length > 1)
          IconButton(
            tooltip: PhotoLabel.switchWebcam.of(context),
            onPressed:
                _busy ? null : () => _open((_selected + 1) % _devices.length),
            icon: const Icon(Icons.cameraswitch_outlined),
          ),
      ],
    );
    final preview = Center(
      child: _failed
          ? Text(PhotoLabel.webcamUnavailable.of(context))
          : _busy || id == null
              ? const CircularProgressIndicator()
              : AspectRatio(aspectRatio: _aspect, child: _api.buildPreview(id)),
    );
    final actions = <Widget>[
      TextButton(
        onPressed: () => _finish(null),
        child: Text(MaterialLocalizations.of(context).cancelButtonLabel),
      ),
      if (_failed)
        FilledButton(
          onPressed: () {
            _devices = const [];
            _open(0);
          },
          child: Text(PhotoLabel.retry.of(context)),
        )
      else
        FilledButton.icon(
          onPressed: _busy ? null : _capture,
          icon: const Icon(Icons.camera_alt_outlined),
          label: Text(PhotoLabel.take.of(context)),
        ),
    ];
    return Dialog(
      insetPadding: const EdgeInsets.all(12),
      constraints: const BoxConstraints(maxWidth: 760, maxHeight: 540),
      child: Padding(
        padding: const EdgeInsets.all(12),
        child: LayoutBuilder(
          builder: (context, bounds) {
            if (bounds.maxWidth >= 460 && bounds.maxHeight < 410) {
              return Row(
                children: [
                  Expanded(child: preview),
                  const SizedBox(width: 12),
                  SizedBox(
                    width: 180,
                    child: SingleChildScrollView(
                      child: Column(
                        children: [
                          title,
                          const SizedBox(height: 12),
                          ...actions,
                        ],
                      ),
                    ),
                  ),
                ],
              );
            }
            return Column(
              children: [
                title,
                Expanded(child: preview),
                Flexible(
                  fit: FlexFit.loose,
                  child: SingleChildScrollView(
                    child: OverflowBar(children: actions),
                  ),
                ),
              ],
            );
          },
        ),
      ),
    );
  }
}
