#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
sdk="${ANDROID_HOME:?Set ANDROID_HOME}"
export PATH="${JAVA_HOME:?Set JAVA_HOME}/bin:$sdk/build-tools/${LAYERGRAM_QA_BUILD_TOOLS:-36.0.0}:$PATH"
jar="$sdk/platforms/android-35/android.jar"
src="$PWD/tool/qa/whatsapp"
mkdir -p build/wa/{assets,classes}
flutter test --no-pub "$src/fixtures_test.dart"
cd build/wa
javac --release 8 -classpath "$jar" -d classes "$src/Probe.java"
d8 --min-api 26 --lib "$jar" --output . classes/app/layergram/waprobe/*.class
aapt2 link -I "$jar" --manifest "$src/AndroidManifest.xml" -A assets -o unsigned.apk
zip -q unsigned.apk classes.dex
zipalign -f 4 unsigned.apk aligned.apk
if ! test -f test.jks; then
  keytool -genkeypair -alias probe -keyalg RSA -keystore test.jks -storepass android -dname CN=Probe -validity 365
fi
apksigner sign --ks test.jks --ks-pass pass:android --out probe.apk aligned.apk
apksigner verify probe.apk
