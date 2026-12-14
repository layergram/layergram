#!/usr/bin/env bash
# Build the app from a checkout without changing the user's Rust default.
set -euo pipefail
cd "$(dirname "$0")/.."
for dependency in flutter rustup cargo java; do
  command -v "$dependency" >/dev/null || { echo "Missing $dependency. See the Android build section in README.md." >&2; exit 1; }
done
export ANDROID_HOME="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
[[ -d "$ANDROID_HOME/ndk" ]] || { echo "Set ANDROID_HOME and install the Android NDK." >&2; exit 1; }
export RUSTUP_TOOLCHAIN=1.87.0
rustup run "$RUSTUP_TOOLCHAIN" rustc --version >/dev/null || {
  echo "Run rustup toolchain install 1.87.0 --profile minimal" >&2; exit 1;
}
targets=(aarch64-linux-android armv7-linux-androideabi x86_64-linux-android)
installed=$(rustup target list --installed)
for target in "${targets[@]}"; do
  grep -Fxq "$target" <<<"$installed" || {
    echo "Run rustup target add --toolchain 1.87.0 ${targets[*]}" >&2; exit 1;
  }
done
flutter pub get --enforce-lockfile
cargo fetch --locked --manifest-path native/layergram_scka/Cargo.toml
tool/pq/prepare_scka_packaged_android.sh
export ORG_GRADLE_PROJECT_layergramSckaCandidatePackage=true
flutter build apk --release --target lib/main.dart
apk=build/app/outputs/flutter-apk/app-release.apk
test -s "$apk"
echo "Built $apk"
