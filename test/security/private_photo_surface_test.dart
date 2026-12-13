import 'dart:io';
import 'package:flutter_test/flutter_test.dart';

void main() {
  const android = 'android/app/src/main/kotlin/app/layergram';
  test('Android preview follows screen protection before first display', () {
    final activity = File('$android/MainActivity.kt').readAsStringSync();
    final camera = File('$android/PrivatePhotoCamera.kt').readAsStringSync();
    expect(activity, contains('photoCamera.setProtection(enabled)'));
    expect(camera, contains('WindowManager.LayoutParams.FLAG_SECURE'));
    expect(
        camera,
        contains(
            'if (enabled) window.addFlags(flag) else window.clearFlags(flag)'));
    expect(camera, contains('setProtection(protectPreview)'));
    expect(camera.indexOf('setProtection(protectPreview)'),
        lessThan(camera.indexOf('screen.show()')));
    expect(
        camera,
        isNot(matches(RegExp(
            r'MediaStore|FileOutputStream|ACTION_IMAGE_CAPTURE|EXTRA_OUTPUT|cacheDir'))));
  });
  test('iOS preview stays under the protected root with no library export', () {
    final scene = File('ios/Runner/SceneDelegate.swift').readAsStringSync();
    final camera =
        File('ios/Runner/PrivatePhotoCamera.swift').readAsStringSync();
    expect(scene, contains('host.contentViewController === controller'));
    expect(scene, contains('camera.open(in: controller'));
    expect(camera, contains('host.view.addSubview(view)'));
    expect(
        camera,
        isNot(matches(RegExp(
            r'UIImageWriteToSavedPhotosAlbum|PHPhotoLibrary|PHAsset|\.write\(to:|UIWindow\('))));
  });
}
