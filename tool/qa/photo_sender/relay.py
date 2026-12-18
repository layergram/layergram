"""Relay only synthetic iOS transport output to the Android share target."""
from pathlib import Path
import argparse
import re
import subprocess
import time

parser = argparse.ArgumentParser()
parser.add_argument('serial')
parser.add_argument('root', type=Path)
args = parser.parse_args()
probe = 'app.layergram.keyboardprobe'
source = 'app.layergram.photosender'


def adb(*cmd, data=None):
    return subprocess.run(['adb', '-s', args.serial, *cmd], input=data,
                          capture_output=True, check=True, timeout=30).stdout


def folders():
    result = adb('shell', f'run-as {probe} ls cache/transport 2>/dev/null || true')
    return {f for f in result.decode().split() if re.fullmatch('[a-f0-9-]{36}', f)}


for name in ['full', 'cover', 'grid', 'exact']:
    before = folders()
    png = (args.root / 'ios1' / (name + '-copy.bin')).read_bytes()
    assert png == (args.root / 'in' / (name + '.png')).read_bytes()
    adb('shell', '-T', 'run-as', source, 'sh', '-c', "'mkdir -p cache && cat > cache/carrier.png'", data=png)
    adb('shell', 'am', 'start', '-W', '-f', '0x10008000', '-n', source + '/.Send')
    for _ in range(60):
        time.sleep(.5)
        fresh = folders() - before
        if len(fresh) != 1:
            continue
        path = 'cache/transport/' + next(iter(fresh))
        if adb('shell', f'run-as {probe} test -f {path}/ready && echo OK || true').strip() == b'OK':
            break
    else:
        raise RuntimeError('No unique ready share for ' + name)
    for variant in ['original.png', 'lossless.png', 'q95.jpg', 'q85.jpg', 'q75.jpg',
                    'q50.jpg', 'q25.jpg', 'half.png', 'half75.jpg']:
        image = adb('exec-out', 'run-as', probe, 'cat', path + '/' + variant)
        if variant == 'original.png' and image != png:
            raise RuntimeError('Share changed bytes')
        (args.root / 'out' / ('android-' + name + '-' + variant)).write_bytes(image)
    print(name, 'shared and verified', len(png), flush=True)
