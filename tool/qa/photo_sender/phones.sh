#!/usr/bin/env bash
# Run with both offline probes installed, on the host running photo_relay_test.
set -euo pipefail
: "${PHOTO_RELAY:?Use a fresh private directory for each run}"
: "${IOS_DEVICE:?Select an iPhone}"
: "${ANDROID_SERIAL:?Select an Android phone}"
here=$(cd "$(dirname "$0")" && pwd)
cd "$PHOTO_RELAY"
test -f ready && test ! -f done || exit 1
probe=app.layergram.keyboardprobe
devices=(--device "$IOS_DEVICE" --domain-type appDataContainer --domain-identifier "$probe")
names=(full grid cover exact)
relay_ios() {
  local source=$1 target=$2 prefix=$3 name file
  xcrun devicectl device copy to "${devices[@]}" --source "$PWD/$source" --destination Library/Caches/qa-in --quiet
  DEVICECTL_CHILD_LAYERGRAM_QA_PHOTOS=1 xcrun devicectl device process launch --terminate-existing --device "$IOS_DEVICE" "$probe"
  sleep 5
  xcrun devicectl device copy from "${devices[@]}" --source Library/Caches/qa-out --destination "$PWD/$target" --quiet
  for name in "${names[@]}"; do
    cmp "$source/$name.png" "$target/$name-copy.bin"
  done
  if [[ "$source" == back ]]; then
    cmp back/twice.jpg "$target/twice-copy.bin"
  fi
  for file in "$target"/*-*; do
    if [[ "$source" == in && "$file" == */twice-* ]]; then continue; fi
    cp "$file" "out/$prefix-$(basename "$file")"
  done
}
relay_ios in ios1 ios
python3 "$here/relay.py" "$ANDROID_SERIAL" "$PWD"
mkdir back
for name in "${names[@]}"; do
  cp "out/android-$name-lossless.png" "back/$name.png"
done
cp out/android-cover-q85.jpg back/twice.jpg
relay_ios back ios2 back
touch done
