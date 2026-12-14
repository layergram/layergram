# Protocol v3 image carriers

Experimental extension for two image-capable clients. V3 identity support alone
does not imply image support. An older client can still exchange supported text
formats. Never silently send the source picture as a fallback.

## What travels

1. The sender selects a JPEG or PNG or takes a picture. A scan is an image of
   a page. It is not a PDF, OCR result or general file transfer.
2. The app creates an [AP3 message](APPLICATION_MESSAGE_V3.md) with one of
   the two representations below. The v3 layer authenticates the message,
   including its logical identifier and sender and recipient bindings.
3. The sender wraps the sealed ASCII bundle in a grid or a visible cover. A
   public cover can be replaced without changing the authenticated message.
4. The receiver decodes the carrier, validates bounds and damage checks, then
   authenticates the v3 message against the selected contact. For an attachment,
   verify the digest and AEAD tag before decoding the secret image. A checksum
   match by itself never authorizes delivery. Reject replays without adding a
   second chat item. Retrying a missing body can repair the existing item.

## Session state

In Normal mode a new pair can send an image without waiting for the first
ratchet round trip. The pre-session image token uses `i1.` and canonical
padded Base64URL of an LP1 version 2, suite 2 envelope. Its 213-byte header
is extended by a fresh 1,088-byte ML-KEM-768 ciphertext. The extended header
is AES-256-GCM associated data. HKDF-SHA256 uses its SHA-256 digest as salt,
the identity X25519 shared secret followed by the KEM secret as input key
material and ASCII `layergram/v3/image-bootstrap/v1` as info. The 32-byte
result protects the payload with the header nonce. The envelope is limited
to 9,216 bytes, one data fragment and zero flags. See the
[envelope codec](../lib/core/crypto/v3/prefs_envelope_v3.dart) and
[application bridge](../lib/core/crypto/v3/application_chat_bridge_v3.dart).

This path **does not provide session forward secrecy**. Compromise of the
recipient's long-term keys can expose recorded initial images. Initial sender
authentication relies on classical identity DH. Initial text uses its own
classical suite. Once ready, the conversation uses the established v3 session.
There is no fixed message count that proves activation. Check authenticated
session state, including replies, per device. Maximum requires a completed
session and device pin. No image downgrade to an ordinary text envelope.

## AP3 payload

| Form | AP3 text field | Flag 0x08 | Body outside AP3 |
|---|---|---|---|
| Reduced | `LG-photo-1:` + standard Base64 of the reduced JPEG | clear | none |
| Full resolution | `LG-image-3:` + padded Base64URL of SHA-256(body) followed by the 32-byte key | set | encrypted normalized PNG |

The reduced JPEG budget is at most 5,400 bytes and can be smaller with
multiple devices. The long edge is at most 640 pixels. Compare the prepared
JPEG, not the source camera bytes. Full resolution preserves the normalized
pixels after orientation, transparency flattening and metadata removal.
Encrypt the resulting PNG (at most 4 MiB) with a fresh AES-256-GCM key and
ASCII AAD `Layergram/LGI3/image/v1`. The body concatenates a 12-byte nonce,
ciphertext and 16-byte tag. Keep the key and descriptor inside authenticated
encryption. Never log the descriptor. See [attachment code](../lib/core/images/image_attachment.dart).

## Public carrier layout

All lengths below are unsigned big-endian byte counts. The sealed ASCII bundle
is 1–19,834 bytes. Export a PNG in every mode.

| Format | Magic | Encoding | Transport guidance |
|---|---|---|---|
| Reduced grid | LGI1 | Eight-color grid with error correction | Original file preferred |
| Reduced cover | LG2J | Interleaved quantized luminance coefficients | Sender checks a local JPEG 75 round trip |
| Reduced cover | LG2P | Selected low RGB bits | Original PNG only |
| Full grid or cover | LGI3 | Eight planes of bits in RGB channels | Original PNG only |

LGI1 and both LGI2 variants use four magic bytes, a uint16 bundle length,
the bundle and SHA-256 of those preceding bytes. Random padding fills 19,872
bytes. Encode 96 blocks with RS(255,207) over QR GF(256), interleaved by
column. Each codeword corrects up to 24 erroneous bytes. LG2J and LG2P are
the actual wire tags for the two LGI2 variants.

LGI3 uses four magic bytes, uint16 bundle length, uint32 body length, bundle,
body and SHA-256 of all preceding packet bytes. For packet byte i and bit b
(least significant first), channel index is b × floor(RGB length / 8) + i.
A cover uses channel parity. A grid uses levels 40 and 215. Reject truncation,
inconsistent lengths, oversized data or an invalid digest. Do not equate the
visible cover with proof of origin or plausible deniability.

See [encoding details and limits](../docs/ENCRYPTED_IMAGES.md),
[compact codec](../lib/core/images/image_carrier.dart),
[cover codec](../lib/core/images/photo_cover.dart),
[full codec](../lib/core/images/full_image.dart) and the
[physical test matrix](../tool/qa/TRANSPORT_FIXTURES.md#physical-camera-round-trips-before-release).
