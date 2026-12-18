import 'package:flutter_test/flutter_test.dart';
import 'package:layergram/core/images/image_format.dart';
import 'package:layergram/core/crypto/fs_message_classification.dart';
import 'package:layergram/core/crypto/models.dart';
import 'package:layergram/features/home/home_controller.dart';

void main() {
  test('only already projected images from the active scope are immediate', () {
    const record = MessageRecord(
        id: 'v3m:first',
        senderId: 'peer',
        recipientId: 'owner',
        direction: 'incoming',
        timestamp: 5,
        keyTag: 'active',
        protocolVersion: 3,
        preFsImageManifest: 'sealed',
        fsClassification: FsMessageClassification.preFs,
        text: ImageFormatV1.compactLabel);
    for (final tag in [null, 'different']) {
      expect(DecryptedMessagePreview.projectedImage(record, tag), isNull);
    }
    for (final excluded in [
      record.copyWith(deletedAt: 6),
      record.copyWith(expireAfter: 6),
      record.copyWith(deleteAfterRead: true),
      record.copyWith(clearText: true),
      record.copyWith(text: 'ordinary'),
      record.copyWith(fsClassification: FsMessageClassification.strictFs),
    ]) {
      expect(
          DecryptedMessagePreview.projectedImage(excluded, 'active'), isNull);
    }
    expect(
        DecryptedMessagePreview.projectedImage(record, 'active')?.chatListText,
        '🖼');
  });

  test('chat list shows just the picture icon for image labels', () {
    for (final label in [
      ImageFormatV1.compactLabel,
      ImageManifest.label,
      '🖼 [LG1]'
    ]) {
      final preview = DecryptedMessagePreview(text: label, timestamp: 42);
      expect(preview.chatListText, '🖼');
      expect(preview.text, label);
      expect(preview.timestamp, 42);
    }
  });

  test('ordinary messages containing protocol-like text stay intact', () {
    for (final text in ['[LGI3]', '🖼 [LGI1] prova', 'ciao 🖼']) {
      expect(DecryptedMessagePreview(text: text, timestamp: 42).chatListText,
          text);
    }
  });
}
