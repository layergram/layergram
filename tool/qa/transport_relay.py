#!/usr/bin/env python3
"""Offline macOS test relay. No Layergram imports, secrets or network access."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import unicodedata


def relay(source, target):
    target.mkdir(mode=0o700, parents=True, exist_ok=False)
    manifest = {}
    for item in sorted(source.iterdir()):
        if item.is_symlink() or not item.is_file() or item.suffix not in {'.png', '.txt'}:
            continue
        if not 0 < item.stat().st_size <= 16 * 1024 * 1024:
            raise ValueError('Unexpected fixture size')
        folder = target / item.stem
        folder.mkdir(mode=0o700)
        original = folder / ('original' + item.suffix)
        shutil.copyfile(item, original)
        if item.suffix == '.txt':
            text = item.read_bytes().decode('utf-8')
            variants = {
                'nfc': unicodedata.normalize('NFC', text),
                'trim': text.strip(),
                'crlf': text.replace('\r\n', '\n').replace('\n', '\r\n'),
                'noformat': ''.join(c for c in text if unicodedata.category(c) != 'Cf'),
                'truncated': text[:len(text) // 2],
            }
            for label, value in variants.items():
                (folder / (label + '.txt')).write_bytes(value.encode('utf-8'))
        else:
            def convert(src, name, *options):
                subprocess.run(['/usr/bin/sips', *options, str(src), '--out', str(folder / name)],
                               check=True, stdout=subprocess.DEVNULL)
            convert(original, 'lossless.png', '-s', 'format', 'png')
            for quality in (95, 85, 75, 50, 25):
                convert(original, f'q{quality}.jpg', '-s', 'format', 'jpeg',
                        '-s', 'formatOptions', str(quality))
            convert(folder / 'q85.jpg', 'twice.jpg', '-s', 'format', 'jpeg',
                    '-s', 'formatOptions', '75')
            convert(original, 'resized.jpg', '-Z', '480', '-s', 'format', 'jpeg',
                    '-s', 'formatOptions', '75')
        for outgoing in sorted(folder.iterdir()):
            data = outgoing.read_bytes()
            manifest[str(outgoing.relative_to(target))] = {
                'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest()}
    if not manifest:
        raise ValueError('No PNG or UTF-8 test carriers')
    (target / 'manifest.json').write_text(json.dumps(manifest, indent=2) + '\n')
    print(f'{len(manifest)} offline deliveries prepared')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    parser.add_argument('target', type=Path)
    args = parser.parse_args()
    relay(args.source.resolve(), args.target.resolve())
