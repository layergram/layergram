import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:xml/xml.dart';

void main() {
  const main = 'android/app/src/main';
  test(
    'Android opts out of legacy backup and excludes all transfer domains',
    () {
      final manifest = XmlDocument.parse(
        File('$main/AndroidManifest.xml').readAsStringSync(),
      );
      final app = manifest.rootElement.findElements('application').single;
      expect(app.getAttribute('android:allowBackup'), 'false');
      expect(app.getAttribute('android:fullBackupContent'), 'false');
      expect(
        app.getAttribute('android:dataExtractionRules'),
        '@xml/data_extraction_rules',
      );

      final rules = XmlDocument.parse(
        File('$main/res/xml/data_extraction_rules.xml').readAsStringSync(),
      ).rootElement;
      expect(rules.name.local, 'data-extraction-rules');
      for (final channel in ['cloud-backup', 'device-transfer']) {
        final section = rules.findElements(channel).single;
        expect(section.findElements('include'), isEmpty);
        final excluded = section
            .findElements('exclude')
            .where((node) => node.getAttribute('path') == '.')
            .map((node) => node.getAttribute('domain'));
        expect(
          excluded,
          unorderedEquals([
            'root',
            'file',
            'database',
            'sharedpref',
            'external',
            'device_root',
            'device_file',
            'device_database',
            'device_sharedpref',
          ]),
          reason: channel,
        );
      }
    },
  );
}
