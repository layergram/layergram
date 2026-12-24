# Android WhatsApp interoperability check

Run `bash tool/qa/whatsapp/build.sh` from the repository root with Flutter dependencies resolved, JAVA_HOME and ANDROID_HOME set. The offline probe APK is written to `build/wa/probe.apk`. Its signing key is disposable. The app has no network or contacts permission. It launches only com.whatsapp. Use a self-chat and synthetic data.

For each trial select VIEW or SEND. Confirm only the self-chat. VIEW opens the draft. SEND may submit immediately on recipient confirmation. Copy the last sent message in WhatsApp, return to the probe and compare. A collapsed bubble can display only a prefix and “Continua a leggere”. Use a fresh copy for each trial. The comparator checks the entire string and the ordered sequences of payload and noise symbols. Lengths shown in the probe count UTF-16 code units. The points samples include a supplementary emoji and a final visible marker. The link samples and hidden bytes are generated with disposable keys by EncryptionService, outside the v3 portable part limit.

## Local observations on 2026-12-23

Redmi Note 8 Pro, Android 11, WhatsApp 2.26.49.97. Base commit 88c0cdb028931f23f49e829ac061477a4a4fddd2 plus working changes. Results apply to this installation and self-chat. No second device or other messenger was measured.

| Trial | Result |
| --- | --- |
| VIEW, ASCII encrypted link | 198, 3,264, 6,330 and 8,000 intact |
| VIEW, covered | 1,004, 4,000, 4,096 and 7,479 UTF-16 units intact |
| VIEW, 8,000 Unicode code points | All 8,001 UTF-16 units intact including 4,948 payload and 2,022 noise symbols |
| VIEW, 8,001 Unicode code points | Final visible marker lost, both invisible sequences still exact |
| VIEW, 8,192 / 16,384 / 32,768 UTF-16 units | All truncated. At 16,384 and 32,768 the missing suffix included payload symbols |
| SEND, covered | 1,004 intact. At 4,000 and 4,096 only 1,504 UTF-16 units were copied in repeat checks |
| SEND, links | 198 and 3,264 intact |

One initial expanded-bubble observation of SEND at 4,000 appeared intact. A repeat with a direct clipboard comparison failed. Avoid SEND for WhatsApp text. The 8,000 code point guard applies only to handing off existing messages. Preserve v3 portable framing and keyboard limits.

## Images

Retrieve the processed file from WhatsApp Images/Sent or WhatsApp Documents/Sent. Check the actual type and size. For each transport compare the entire recovered sealed carrier with the original. Deliver the first unique packet to the disposable v3 receiver. Repeated copies of the same packet trigger replay handling. For full resolution verify the decrypted body against the source bytes.

| Input | As photo | As document with .lgi test filename |
| --- | --- | --- |
| Compact grid PNG or JPEG | Recovered from 1536 × 1536 JPEG | PNG byte-identical |
| Compact LGI2-J photographic cover, PNG or JPEG | Recovered with Flutter retry on two different covers, 1280 × 1280 JPEG | PNG and JPEG byte-identical |
| LGI2-P exact cover | Rejected after JPEG conversion | PNG byte-identical |
| LGI3 full resolution | Rejected after JPEG conversion | PNG byte-identical, decrypted image verified |

Merely setting application/octet-stream on a PNG still led to a JPEG photo. The .lgi suffix was used for testing only. Check the document preview. The probe handles text only. Image transport used separate QA tools. The primary evidence is the sender-side processed copy, not a remote receipt.

Local JPEG 4:2:0 controls with the first cover recovered at quality 46 and failed at 45. Resizing it to 1024 failed at 75 and 90. The grid passed at quality 15 and failed at 10 at original size, and passed at 768 but failed at 640 at qualities 75 and 90. These encoder-specific observations are not WhatsApp quality settings.

Run `flutter test test/progressive_carrier_test.dart test/photo_cover_test.dart test/automatic_image_test.dart test/features/home/image_transfer_test.dart test/utils/whatsapp_android_test.dart`. The progressive fixture uses a dummy string and a repository asset. The previous decoder rejects that fixture. The fallback handles only the JPEG-resistant format and retains error correction, checksum and v3 validation.
