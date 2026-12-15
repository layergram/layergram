import 'package:flutter/foundation.dart' show visibleForTesting;
import 'package:flutter/services.dart';

import '../../core/images/image_carrier.dart';

/// The native preview returns JPEG bytes or null on cancellation. It never
/// hands the caller a path or a Photos / MediaStore identifier.
abstract final class PrivatePhoto {
  static const _camera = MethodChannel('layergram/private_photo');

  static Future<void> cancel() async {
    try {
      await _camera.invokeMethod<void>('cancel');
    } on PlatformException {
      // The Dart caller still drops late frames after scope revocation.
    } on MissingPluginException {
      // The engine may already have detached.
    }
  }

  static Future<Uint8List?> capture(String label,
      {String? switchLabel, String? closeLabel, bool scan = false}) async {
    final bytes = await _camera.invokeMethod<Uint8List>('capture', {
      'label': label,
      if (scan) 'scan': true,
      if (closeLabel != null) 'closeLabel': closeLabel,
      if (switchLabel != null) 'switchLabel': switchLabel,
    });
    if (bytes == null) return null;
    if (bytes.length < 3 ||
        bytes.length > ImageCarrier.maxFile ||
        bytes[0] != 0xff ||
        bytes[1] != 0xd8 ||
        bytes[2] != 0xff) {
      // Engine-owned buffers can be read-only on physical devices.
      try {
        bytes.fillRange(0, bytes.length, 0);
      } on UnsupportedError {
        // No writable view is available for this rejected response.
      }
      throw const FormatException('Invalid camera frame');
    }
    return writableFrame(bytes);
  }

  // The chat wipes owned frames on completion and cancellation.
  @visibleForTesting
  static Uint8List writableFrame(Uint8List bytes) {
    try {
      bytes[0] = bytes[0];
      return bytes;
    } on UnsupportedError {
      return Uint8List.fromList(bytes);
    }
  }
}
