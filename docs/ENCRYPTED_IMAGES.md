# Encrypted photos • experimental LGI1, LGI2 and LGI3

The [protocol specification](../specs/IMAGE_CARRIERS_V3.md) distinguishes
message authentication, attachment encryption and cover encoding. The image
button is highlighted once per installation when an eligible chat first
opens. The reminder is shared across contacts and identities. Closing the
chat or updating the app keeps the local flag. Clearing application data
can reset it. The separate v3 migration notice follows the
[migration rules](../specs/PROTOCOL_V3_MIGRATION.md).

Both peers need a v3 identity and a client supporting this format. Open the
contact's chat and use the image menu to select a JPEG or PNG file. Check
the secret preview before sharing. **Share** and **Copy** export the encrypted
PNG, including any public cover. The original secret stays in Layergram.
Paste into a messaging app that accepts images. Clipboard managers and other
apps with clipboard access may retain the exported PNG.

On Android and iOS, share a single received image to Layergram. If needed,
open Layergram and unlock it to complete the import. Alternatively, copy the
received image and tap **Paste & Decode** in Layergram. From Home, Layergram
looks up the authenticated sender among saved contacts. Inside a chat, paste
checks that contact only. The same button still accepts text and identities.
On macOS, Linux and Windows you can also copy and paste images. Linux and
Windows require PNG clipboard support in the other app. Linux offers Save PNG
instead of a system share sheet.

You can still save the file and open it from the image menu in the sender's
chat. Long-press an outgoing photo to share its pending sealed
message again while the journal retains it. Sharing does not prove delivery.

For reliable transfer use the original PNG as an attachment. A messaging
service may resize or recompress it. Keep the whole image, without markup,
rotation, filters or cropping. If import fails, request the original PNG.
The pattern is recognizable and does not conceal that data is being sent.
The transport can also observe participants, timing and file size.

## Automatic selection and scans

Choose an image or take a picture. **Automatic** estimates the content locally
from brightness, contrast, edges and colour diversity. Photos default to a
reduced JPEG. Pages, graphics and uncertain results default to full resolution.
This heuristic can misclassify images. Inspect the secret at zoom and override
the choice if needed. **Scan document** requests the page path and offers a
separate optional crop when a light sheet has four clear corners on a dark
background. There is no OCR or automatic text substitution.

**Full resolution** requires LGI3 support at both ends. The sender flattens
transparency onto white, applies orientation and encodes an 8-bit RGB PNG
without source metadata. The 4 MiB limit applies to this normalized PNG.
Larger inputs require an explicit choice of reduced quality or another image.

Choose **Export color grid** to send without a cover, or **Choose cover**
to use a photo or page. The full-resolution grid sizes itself to the
encrypted packet. It uses eight colors, with channel levels 40 and 215,
so the same LGI3 decoder reads both formats. The cover option retains the
whole visible image and resamples it if necessary. Check it before sharing.
You can choose again when retrying a pending message. Both choices reuse
the same ciphertext and journal entry.

For either full-resolution option send the **original PNG as a file**.
Recompression, resizing or editing can destroy the data.
Tap **Open image** in the receiving chat to inspect the secret.

LGI3 encrypts the normalized PNG with a fresh AES-256-GCM key, a 12-byte
nonce, a 16-byte tag and ASCII associated data `Layergram/LGI3/image/v1`.
AP3 flag 0x08 reserves `LG-image-3:` followed by padded Base64URL of the
32-byte SHA-256 digest of nonce || ciphertext || tag and the 32-byte key.
Only the authenticated v3 message carries this descriptor. The chat displays
a placeholder. The encrypted body is retained in the encrypted message
aggregate, which increases storage and rewrite cost. An interrupted receive
can reattach a matching body to a surviving message by importing the PNG again.

The public packet is ASCII LGI3, big-endian uint16 sealed-text length and
uint32 encrypted body length, sealed ASCII, encrypted body and SHA-256 of
the preceding bytes. Each bit plane uses one low bit per RGB channel, starting
at bit zero, with stride floor(channel count / 8). The sender decodes the
export to check recovery. The packet checksum detects damage. A public cover
can be identified or replaced. It provides no sender authentication or
guarantee of concealment.

## Share a reduced photo inside a cover

Both clients need LGI2 support. Choose the **secret** first, check the
reduced preview and recipient, then choose **Cover photo**. Select a built-in
picture, a different file or a separate camera shot. The cover is public.
The picker rejects an identical input file on initial send. Similar photos,
re-encoded copies and retries still require visual review. Input must be a
still JPEG or PNG of at least 256 × 256 pixels within the usual decoder limits.
Layergram centre-crops photographic covers and fits other covers within a
1280 × 1280 white square, then exports RGB PNG without the original metadata.
Automatic selection uses the JPEG test for photographic covers and PNG only
for other covers. Manual reduced quality exposes both choices.

* **JPEG test** embeds one interleaved byte per selected 8 × 8 block in eight
  low-frequency luma AC coefficients. The parity of the nearest quantization
  index carries each bit (step 20, half-step offset). The sender verifies the
  full exported PNG and a local JPEG quality 75, 4:2:0 re-encoding against
  the sealed text before offering the share sheet.
* **PNG only** changes selected RGB channel values by at most one compared
  with the normalized square. The sender checks PNG recovery. Send the
  original file unchanged.
* **Reduced color grid** uses LGI1. Prefer it when the transport resizes images.

Selecting a cover prepares the v3 message. The last preview shows the public
image. Choose **Change cover** to replace it as often as needed without
retaking or selecting the secret again. Automatic selection checks the new cover again. Cancelling the picker or failing a
replacement check keeps the last verified preview. Only explicit confirmation
exports that preview. Cancelling the preview leaves the encrypted message
in the normal chat journal. Long-press the pending photo to retry later.
Both paths reuse the same ciphertext without another ratchet step. On receipt use **Open
encrypted image** in the sender's chat. Decoding selects the transport before
handing the recovered message to the same authenticated v3 receive path.

LG2J and LG2P use distinct four-byte tags and reuse LGI1 framing, SHA-256
damage checks, 96 interleaved RS(255,207) codewords and the 19,834-byte
sealed-text limit. Neither the digest nor the cover authenticates the
sender. The cover can be replaced without changing the encrypted message.
Its presence is detectable, especially by comparison with a known original.
Do not use the visible picture as evidence of who sent the message.

Local trials on the two bundled photographs recovered full-capacity test
data after JPEG at quality 85, 75, 65 and 55 (Dart and macOS sips) and two
successive Dart JPEG passes at 85 and 75 at the original dimensions.
Resizing to 1152, 1024 or 960 before JPEG broke recovery in trials. No
guarantee is made for messaging apps, screenshots, crops or filters.

### Offline cover credits

The bundled 1280-pixel Wikimedia Commons previews are available under
[CC0 1.0](https://creativecommons.org/publicdomain/zero/1.0/).

* [Mountain Lake Sunset](https://commons.wikimedia.org/wiki/File:Mountain_Lake_Sunset.jpg) by 420 Photography
* [Waves at beach](https://commons.wikimedia.org/wiki/File:Waves_at_beach.jpg) by Shitansh.dr

## Take a photo on Android or iOS

Choose **Take photo** in the image menu. On phones with front and rear
cameras, tap the rotating arrows to switch. Wait for the new preview before
pressing the shutter. A single-camera device hides the switch. If the preview
stays black, check permission, uncover the lens, close other camera apps and
reopen the preview. The shutter is disabled while switching or processing.
The front preview can be mirrored. Check the actual image in the quality
screen before export. Allow camera access, take the shot,
check the recipient and secret preview, then confirm sharing. Cancel at the secret
preview to discard the shot before the send journal is created. The app captures in
memory and does not request a gallery write, launch an external camera or
create a plaintext photo file. Android uses the current CameraX preview frame.
iOS uses AVFoundation. Ordinary chat retention still applies to the selected
photo after confirmation. A receiving share target can store the encrypted PNG.

The camera follows Layergram screen protection. Android sets the secure
window flag before displaying the camera dialog and updates it with the
activity preference. On iOS the view lives inside the existing protected
content hierarchy and shares its recording and background shield. Screenshot
prevention on iOS is best effort. The confirmation preview uses the existing
chat window. Physical-device checks should cover screenshots with protection
on and off, screen recording, switching apps, permission denial, cancellation
and checking the photo library after both cancellation and sharing.

## Webcam on macOS, Windows and Linux

Use **Take photo** in the same menu. Switch cameras before taking the shot
if needed. The preview stays inside the chat window. The desktop camera
streams a single frame to the encoder on request with audio disabled.
Layergram creates no plaintext photo file and makes no photo library write.
The secret preview, confirmation, encryption and chat retention rules are
the same as on mobile. On Linux, save the encrypted PNG and attach it in
your transport app. Windows also offers file export if sharing is unimplemented.

A live preview closes on focus loss. With screen protection enabled, Windows
requests capture exclusion for the app window. Support depends on Windows
and the capture tool. macOS inherits the existing partial window protection.
Linux has no guaranteed screenshot blocking. Test the actual capture tools
on each target before relying on protection.

Linux requires a V4L2 webcam and GStreamer. On Debian-based build hosts
install `libgstreamer1.0-dev`, `libgstreamer-plugins-base1.0-dev` and
`gstreamer1.0-plugins-good` for the camera backend. Check camera permissions,
changing devices, unplugging, cancellation, focus loss and import of the
exported PNG on each desktop target.

The native integration test is disabled by default. It opens the first
camera twice and checks the reduced image in memory. Use a dedicated test
machine with a virtual camera or explicit permission to capture. On Ubuntu
with the kernel vivid test driver as the only camera, the build also needs
the Flutter Linux toolchain including LLVM and LLD. Run the following in a
graphical session with read/write access to the virtual camera.

```sh
flutter test -d linux --dart-define=LG_TEST_WEBCAM=true integration_test/webcam_native_test.dart
```

## Private image lifetime

The chat shows a placeholder for both reduced and full images. Opening the
image explicitly starts display and applies the read policy. The private
viewer owns its codec and decoded image. It disposes them without registering
the secret with the shared Flutter image cache. Selected input, camera data,
unused variants and inspected pixels have bounded lifetimes. Before opening
the share sheet the sender releases the inspected bytes.

Lock, identity reload, profile, passphrase, key tag and selected folder
changes revoke the image dialogs and pending camera result. Revocation wipes
the registered buffers and rejects late results even after switching back.
The image bridge acquires a repository lease for the current profile and
key context. The shared folder selector is a UI boundary. Only a separate
Premium integration test can verify the folder implementation.

The pre-session reduced payload or full image descriptor is wrapped under
the active message storage key with AES-GCM and record-specific associated
data before entering repository snapshots. Older records are wrapped on
load and persisted on the next aggregate write. The encrypted body remains
in history under the message retention settings. Established sessions
continue to use the canonical v3 records.

These measures limit retention. Managed strings, worker and platform channel
copies, native camera and graphics buffers, OS snapshots and third-party file
pickers may outlive the app's handles. No guarantee of complete memory
erasure or protection from a compromised endpoint is made.

## Security boundary

* Normal mode before session readiness uses a dedicated hybrid image suite.
  Ordinary pre-session text stays on its existing classical suite. The gray
  shield continues to indicate lack of session forward secrecy. Anyone who
  subsequently obtains the recipient's long-term private identity can decrypt
  recorded bootstrap images. This includes other installations with those keys.
  Verify the contact's public identity through a trusted channel.
* Once ready, Normal and Maximum use the existing v3 application path,
  device policy, EC Double Ratchet, sparse PQ ratchet, authenticated LMF
  fragments, replay state and send journal. Newly negotiating devices may
  have to wait. If the combined ciphertext exceeds one carrier, the send
  fails before committing an application ratchet step. Maximum requires
  completed setup and its device pin. No classical fallback is used for images.
* The first Normal image can carry handshake frames. Exchanges in both
  directions complete setup. The first message cannot claim an established
  bidirectional ratchet. A stronger initial forward secrecy requirement needs
  a separate protocol design, for example authenticated single-use prekeys
  provisioned before sending.
* This custom composition needs independent review before production.
  [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) specifies ML-KEM.
  ML-KEM alone does not authenticate a sender. Bootstrap sender authentication
  relies on classical identity DH. There is no post-quantum signature.
  The [ratchet specification](https://signal.org/docs/specifications/doubleratchet/)
  describes the distinction between initial key agreement and ratcheting.
* The app retains the selected image under ordinary v3 history policy.
  File pickers, system previews, in-memory buffers and the original source
  file are beyond the transport's erasure guarantees. The selected file is
  decoded locally. Review decoder resource limits and platform file caches
  before release.

## Wire format

For reduced images the AP3 text field reserves the prefix `LG-photo-1:` followed by standard
Base64 of a JPEG. Inputs are limited to 16 MiB, 16 million pixels and 8192
pixels per side. The pixel-only re-encode removes source metadata. The
longest side is at most 640 pixels and the JPEG budget is at most 5400 bytes,
reduced for multiple sessions. Textured photos can become small thumbnails.
Neither original quality nor original bytes are preserved.

The Normal bootstrap uses `i1.` and canonical padded Base64URL of LP1
version 2, suite 2, single data fragment, flags zero, up to 9216 bytes.
Append a fresh 1088-byte ML-KEM-768 ciphertext to the ordinary header. Use
the entire extended header as AES-256-GCM associated data and its SHA-256
digest as HKDF salt. HKDF-SHA256 takes the 32-byte identity X25519 shared
secret followed by the 32-byte KEM secret and the ASCII info string
`layergram/v3/image-bootstrap/v1`. Its 32-byte result encrypts the combined
AP3 payload with the header nonce. Companion handshake frames retain their
own authentication. Established sessions use ordinary v3 application tokens.

LGI1 packs the sealed ASCII bundle into 19,872 bytes. Write ASCII LGI1,
a big-endian unsigned 16-bit length, up to 19,834 bytes of bundle, SHA-256
of that prefix including the bundle, then random padding. The checksum
detects damage. Only v3 cryptography authenticates the content.

Encode 96 consecutive 207-byte blocks with Reed–Solomon RS(255,207) over
the QR GF(256) field. Transmit column first across blocks to spread bursts.
Each codeword can correct up to 24 erroneous bytes. Map three bits at a
time, most significant first, to R, G and B levels 16 or 240 in row-major
order. A 256 by 256 grid uses 65,280 cells and one unused black row. Each
cell occupies six by six pixels in a 1536 by 1536 PNG. Decode the central
samples of each cell and threshold each channel at 128.

## Local verification

Run the following with Flutter dependencies installed.

```sh
flutter test test/automatic_image_test.dart test/image_carrier_test.dart test/core/crypto/v3 test/features/home test/security
```

The photo runtime tests accept `LG_IMAGE_TEST_MLKEM` pointing to the native
ML-KEM library and `LAYERGRAM_SCKA_CANDIDATE_LIBRARY` pointing to the native
SCKA candidate. Without them the runtime tests use test backends.

A full-capacity synthetic payload survived JPEG quality 75 at square sides
1536, 1280, 1024, 960 and 768 in local Dart and macOS sips trials. The test
suite also covers two JPEG passes, a damaged strip, excessive damage,
metadata removal, tampering, replay, retries and session transition.
These are test points. They do not establish a minimum supported quality.
Real WhatsApp, mail and device share-sheet paths still need qualification.
