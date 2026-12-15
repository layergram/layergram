# Layergram

**Privacy-first encrypted messaging — transport agnostic, fully local, with no Layergram message relay.**

Layergram is the official open-source Layergram app built with Flutter.
It lets users encrypt sensitive content locally and share it through an existing text-based communication channel — WhatsApp, Telegram, Signal, iMessage, email, social networks, or any other platform that preserves Unicode text.

The **Layergram system keyboard for Android and iOS** brings this workflow into
the apps you already use: compose an encrypted message or read an incoming one
from the keyboard, with fewer switches between Layergram and your conversation.

Layergram can carry encrypted payloads inside ordinary-looking cover text using
zero-width Unicode steganography. This can make the protected payload less
obvious to a casual reader, but it is not intended to defeat technical
detection, normalization, or filtering by the transport platform. The
cryptographic workflow remains local to the device.

For transport channels that do not support invisible Unicode characters (or when steganography fails), Layergram also supports sending messages as **direct text payloads** (`<payload>`) or **direct deep links** (`layergram://m/<payload>`). Direct text payloads are not clickable, but they avoid exposing the Layergram URI scheme. Deep links are useful where custom URI schemes are interpreted, but make the presence of a Layergram message visibly obvious to anyone seeing the link.

## A keyboard for the apps you already use

The system keyboard makes local encryption part of the usual messaging flow:

1. Enable it in Layergram and in your phone's keyboard settings.
2. Choose a saved contact and write your private message inside the keyboard.
3. Insert the encrypted message into the conversation and use the app's normal
   send button.
4. To read a received Layergram message, copy it and use the keyboard's
   paste-and-decrypt control.

Private text stays inside the Layergram keyboard; the conversation's text field
receives the encrypted message. Optional biometric reopening lets you resume
after an idle session expires, while the current authorization remains valid.

The keyboard is currently an opt-in experimental feature on **both Android and
iOS**. The official Android APKs attached to
[v2.0.6+33](https://github.com/layergram/layergram/releases/tag/v2.0.6%2B33)
include it. Ordinary source builds keep it disabled; enabling it requires the
documented build flags. Every keyboard-enabled build still requires the user's
consent and system setup. See the [system keyboard guide](SYSTEM_KEYBOARD.md)
for setup, supported operations, and platform requirements.

## Official Project Links

- **Website:** https://layergram.app
- **Latest release:** https://github.com/layergram/layergram/releases/latest
- **Verified Android APKs:** https://layergram.app/apk/
- **GitHub organization:** https://github.com/layergram

## Protocol v3 Post-Quantum Protection

Layergram 2.0 activates the intentionally incompatible protocol v3 with hybrid
post-quantum protection. It combines X25519 with ML-KEM-768, keeps Layergram
serverless and transport-agnostic, and supports direct text, deep links,
zero-width text steganography and encrypted image carriers.

In Normal mode, initial text messages can use an explicitly classified identity-key
bootstrap while the hybrid session is negotiated through ordinary messages.
These initial messages are classically encrypted and authenticated, but have
**neither forward secrecy nor post-quantum protection**. Their gray message
shield remains gray after the conversation becomes active. Maximum mode still
requires its hybrid session before application data can be sent.

**Encrypted photos and document scans** are an experimental v3 extension.
Open a compatible chat and tap the image icon. Choose an image, scan a page,
or take a new photo with either available camera. Review the secret, choose
a grid or a public cover, then share or copy the encrypted PNG. On Android
and iOS, share the received image to Layergram or use **Paste & Decode**.
If the messaging app alters the image, send the PNG as a **file** and open
it from the image menu in the sender's chat.
Use a client with image support on both sides. A v3 identity by itself is
insufficient. Clients without the extension can still exchange text.

Normal mode can send a first photo without waiting for a reply. This uses
identity X25519 and fresh ML-KEM-768 encapsulation, without session forward
secrecy. Maximum requires an established session and confirmed device.
Read the [photo guide](docs/ENCRYPTED_IMAGES.md), [wire specification](specs/IMAGE_CARRIERS_V3.md)
and [transport checks](tool/qa/TRANSPORT_FIXTURES.md#physical-camera-round-trips-before-release).

**Protocol v3 is active in Layergram 2.0 and later.** Its security design,
implementation, test evidence, migration contract, and release tooling remain
public so researchers can inspect and audit the complete protocol boundary.
The custom composition has not yet received an independent cryptographic
audit; the published tests and release evidence are not a substitute for one.

The migration is deliberately explicit:

- users keep their existing 24-word recovery phrase and optional passphrase;
- those secrets deterministically derive new v3 X25519 and ML-KEM-768 key
  material, so the v3 public identity, ID, fingerprint, contacts, and sessions
  are different from v2;
- every user must share their complete new public identity by text, deep link,
  or one branded static QR code and verify contacts again;
- v2 identities and sessions are not silently treated as v3, and v2 message
  sending will be blocked after a contact migrates.

Read the [Protocol v3 migration guide](specs/PROTOCOL_V3_MIGRATION.md) for the
user and compatibility consequences. Keeping the same recovery phrase does
not mean reusing the old cryptographic keys, and the recovery phrase must never
be shared with a contact.

## Release and Distribution Model

- This repository contains the public source code for the official Layergram app.
- Anyone may inspect, compile, modify, and run the app under the terms of the [Apache License 2.0](LICENSE).
- Official Layergram builds may also be distributed free of charge by Layergram through the Apple App Store, Google Play, and Microsoft Store.
- This repository does **not** ship a web distribution target.
- This public release ships without premium functionality enabled.
- Future optional paid add-ons may be developed separately and are **not** part of this repository.

## Supported Platforms

| Platform | Status |
|----------|--------|
| Android  | Ready |
| iOS      | Ready, including iPhone Duo (inner and outer displays) |
| macOS    | Ready |
| Windows  | Ready |
| Linux    | Compilable from source |
| Web      | Not distributed in this release |

### iPhone Duo

Build with Xcode 27.1 or later for native fold handling. Layergram uses the
iPhone device family, all four orientations, and a resizable scene. The app
uses the full window when open. During a partial fold, the messaging UI and
camera stay within one continuous region. Check the built app with
`python3 tool/check_iphone_duo.py build/ios/iphonesimulator/Runner.app`.

The [App Store Connect screenshot requirements](https://developer.apple.com/help/app-store-connect/reference/app-information/screenshot-specifications/)
describe the separate submission step for the iPhone Duo badge. Capture the
shipping UI on the inner and outer displays with test data.

## Key Features

### Security
- **Hybrid post-quantum end-to-end encryption (active protocol v3)** — X25519 + ML-KEM-768 authenticated sessions, EC Double Ratchet, and sparse post-quantum ratcheting; Normal-mode initial messages use a separately classified classical bootstrap, never a fallback for a lost established session
- **Forward Secrecy** — Normal multi-device and Maximum device-bound session policies, without a Layergram server
- **Passphrase identities and plausible deniability** — an optional passphrase derives a separate identity and encrypted keyspace that remain unavailable while the passphrase is inactive, providing practical but limited plausible deniability (not a guarantee against coercion, forensic correlation, or a compromised device)
- **Steganographic encoding** — encrypted payloads hidden inside zero-width Unicode characters, with direct text and deep-link fallbacks for transports that don't support invisible characters
- **App lock** — biometric unlock with PIN fallback support
- **Secure local storage** — sensitive state protected at rest
- **Screen protection** — optional privacy shielding where supported

### Core Functionality
- **System keyboard on Android and iOS** — compose and decrypt inside your existing messaging apps, with explicit contact selection and optional biometric reopening; see the [keyboard guide](SYSTEM_KEYBOARD.md) for its current build status
- **Compose and share** encrypted messages over any text-based channel
- **Decode** received messages by pasting them into the app
- **Identity management** — create, export, and import complete public identities via a single branded static QR code, deep link, or text block; the enlarged QR temporarily improves display brightness and restores the previous setting when closed
- **Local chat history** — encrypted archive of sent and received messages
- **Pin / search / delete** conversations
- **Self-destructing messages** — optional expiration and delete-after-read
- **Backup exclusion contract** — per-contact setting marks new messages so official Layergram clients exclude them from official backups and exports
- **42 languages** included

### Identity recovery on iOS

Normal app updates preserve the local identity and data. After a complete iOS
uninstall and fresh installation, Layergram opens onboarding and requires an
explicit choice to create or restore an identity. Keep your 24-word recovery
phrase and any optional passphrase before uninstalling. Restoring the identity
does not restore deleted conversations or device-specific session state.

### Architecture
- **Capability interfaces** — clean extension points for future optional add-ons
- **Riverpod** state management
- **Hive + secure storage** for local persistence
- **Clear separation of concerns** between crypto, storage, UI, and capability boundaries

## What This Repository Includes

- The public Layergram Flutter application
- The open **Layergram Message Format (LMF)** specification
- The Forward Secrecy specification and implementation notes
- Local identity, encryption, steganography, and secure storage logic
- No-op capability implementations for features that are intentionally outside the public repository scope

## What This Repository Does Not Include

- A proprietary messaging network, relay, or backend
- Hosted user accounts or cloud message storage
- Closed-source premium implementations or billing logic

## Project Structure

```text
lib/
├── core/
│   ├── capabilities/     # Capability interfaces + no-op stubs
│   ├── crypto/           # Encryption, key management, message format
│   ├── domain/           # Domain types (IdentityId, etc.)
│   ├── security/         # App lock, biometrics, screen protection
│   └── storage/          # Hive repositories, secure storage
├── features/
│   ├── home/             # Chat list, message composer/viewer
│   ├── settings/         # Settings & about screens
│   └── premium/          # Optional entry points kept inactive in the public OSS release
├── app.dart              # App entry point
└── main.dart             # Bootstrap
```

## Capability Interfaces

Layergram uses capability interfaces to keep the public repository clean while preserving extension points for future official add-ons.

| Capability | Description |
|------------|-------------|
| `IdentityCapability` | Multi-identity management |
| `BackupCapability` | Encrypted backup and restore |
| `CoverGeneratorCapability` | AI-assisted cover message generation |
| `ChatFoldersCapability` | Custom chat folder organization |
| `MediaLightCapability` | Lightweight media attachments |
| `SecureKeyboardCapability` | In-app touch keyboard with multilingual layouts and optional key scrambling |

In this public repository, these optional capabilities default to **safe no-op implementations**. Any future official paid add-ons will live outside this repository and are intentionally excluded from the public codebase.

A future optional add-on may provide an in-app secure keyboard for touch devices so sensitive input can avoid the system IME and optionally use scrambled key layouts per supported locale. This is intended as defense in depth only: it can reduce exposure to third-party keyboard telemetry and learned suggestions, but it does not protect against a compromised OS, screen recording, abusive accessibility tooling, or direct visual observation.

The separate **Android and iOS system keyboards** are part of this open-source repository. Their experimental V3 builds, source, settings, native components and tests are described in [SYSTEM_KEYBOARD.md](SYSTEM_KEYBOARD.md). The in-app keyboard remains an optional capability.

## Getting Started

### Prerequisites
- Flutter SDK 3.41.1 (the version pinned by this repository's CI)
- Dart SDK 3.11.0 (included with Flutter 3.41.1)
- Rust 1.87.0 and Cargo for protocol-v3 native builds
- Platform-specific tooling (Xcode for iOS/macOS, Android SDK, Visual Studio for Windows, Linux toolchain as needed)

Start from the public source, including its committed lockfiles:

```bash
git clone https://github.com/layergram/layergram.git
cd layergram
```

To build a particular release, check out its tag before resolving dependencies.
No application account, release signing key, private repository, or generated
native library is needed to build the open-source application.

The committed dependency lock currently requires Dart 3.11.0 and Flutter
3.41.0 or newer. Using Flutter 3.41.1 reproduces the toolchain used for release
verification and avoids resolving a different dependency graph.

For iOS and macOS builds with Xcode 27, use Flutter 3.44.9. This includes
the [upstream correction for Xcode 27's `lipo` behavior](https://github.com/flutter/flutter/blob/3.44.9/CHANGELOG.md).
Flutter 3.41.1 can fail during `debug_unpack_ios` or `release_unpack_macos`,
even when the framework contains both requested architectures. The iOS
simulator path has been verified on this project. The Runner Debug target
builds only the active simulator architecture so its local Swift package
uses the same architecture.

### Fetch Dependencies and Run Checks

```bash
flutter pub get
flutter analyze
flutter test
```

For changes to the v3 messaging path or a release candidate, use the
[simulator acceptance protocol](docs/QA_V3_SIMULATOR_PROTOCOL.md) after the
automated checks. It specifies when the three-device manual matrix is needed.

### Build a Functional Android App

Protocol v3 uses a native Rust SCKA backend. The default native ABI is
deliberately fail-closed, so a plain `flutter run` is not a functional
protocol-v3 build. To compile the active backend from this repository and
package it into an Android build, use JDK 17 or 21 and install Android SDK
Platform 36, NDK 28.2.13676358 and CMake 3.22.1 in Android Studio's SDK Manager.
Set `ANDROID_HOME` to your own SDK location and make `sdkmanager` available on
`PATH`. The equivalent SDK Manager command is:

```bash
sdkmanager "platform-tools" "platforms;android-36" \
  "build-tools;36.0.0" "ndk;28.2.13676358" "cmake;3.22.1"
sdkmanager --licenses
```

For a local APK, run the following in Bash from the repository root after
installing the SDK components above. The helper selects Rust only for this
process, checks the lockfiles, prepares the native backend and builds the app.
The first build needs internet access to populate package and Gradle caches.

```bash
rustup toolchain install 1.87.0 --profile minimal
rustup target add --toolchain 1.87.0 aarch64-linux-android armv7-linux-androideabi x86_64-linux-android
bash tool/build_android.sh
```

If you want to run the individual steps instead, use the following commands
after `flutter pub get --enforce-lockfile`. Let Flutter register release
plugins during the APK build. Using `--no-pub` after a development build can
leave a reference to the test-only integration plugin.


```bash
rustup toolchain install 1.87.0 --profile minimal
export RUSTUP_TOOLCHAIN=1.87.0
rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android
cargo fetch --locked --manifest-path native/layergram_scka/Cargo.toml
tool/pq/prepare_scka_packaged_android.sh
ORG_GRADLE_PROJECT_layergramSckaCandidatePackage=true \
  flutter build apk --release --target lib/main.dart
```

The installable result is `build/app/outputs/flutter-apk/app-release.apk`.
Without your own `android/key.properties`, local release builds use the Android
debug signing certificate. They are functional local builds, but cannot update
an official APK signed with Layergram's distribution certificate. Official
download checksums do not apply to independently compiled binaries.

To run on a connected device after the native preparation step, replace
`flutter build apk --release --target lib/main.dart` with
`flutter run -d <android-device>`. To include the opt-in autonomous keyboard,
add both `--dart-define=LAYERGRAM_EXPERIMENTAL_SYSTEM_KEYBOARD=true` and
`--dart-define=LAYERGRAM_AUTONOMOUS_SYSTEM_KEYBOARD=true` to either Flutter
command, then complete the app and system consent steps in
[the keyboard guide](SYSTEM_KEYBOARD.md).

The `cargo fetch` command populates the cache from the exact lockfile; the
packaging step then runs offline. This path also requires Android NDK tooling
and the Android Rust targets checked by the preparation script. Generated
native libraries stay under the ignored `.dart_tool/` directory. The complete
release-container and cross-platform verification commands are documented in
[the post-quantum packaging guide](tool/pq/README.md).

### Generate API Docs

```bash
dart doc
```

## Specifications

- [Encrypted image carriers](specs/IMAGE_CARRIERS_V3.md)

- [Layergram Message Format (LMF)](specs/LAYERGRAM_MESSAGE_FORMAT.md)
- [Forward Secrecy](specs/FORWARD_SECRECY.md)
- [Protocol v3 migration guide](specs/PROTOCOL_V3_MIGRATION.md)
- [Protocol v3 security goals](specs/PROTOCOL_V3_SECURITY_GOALS.md)
- [Protocol v3 identity and protocol specification](specs/PROTOCOL_V3_DRAFT.md)
- [LMF v3 canonical framing specification](specs/LMF_V3_DRAFT.md)
- [Protocol v3 handshake](specs/PROTOCOL_V3_HANDSHAKE.md)
- [Protocol v3 key schedule and ratchet](specs/PROTOCOL_V3_KEY_SCHEDULE.md)
- [Protocol v3 application messages](specs/APPLICATION_MESSAGE_V3.md)
- [Protocol v3 audit package](specs/PROTOCOL_V3_AUDIT_PACKAGE.md)
- [Cryptography Export Compliance Notes](specs/CRYPTOGRAPHY_EXPORT_COMPLIANCE.md)

### Forward Secrecy Status

Forward Secrecy is an integrated Layergram feature. New contacts default to Advanced FS, which
upgrades compatible conversations opportunistically as messages are exchanged. Maximum FS provides
stricter device-bound sending for contacts that explicitly request it.

The implementation preserves Layergram's core model: no Layergram server, no accounts, no key
directory, and no contact public-key redistribution. FS control messages are carried inside
ordinary encrypted Layergram messages, and older clients can ignore them while continuing to use
the base identity-key encryption model. Advanced FS is therefore an automatic compatibility upgrade,
not a guarantee that an active transport attacker cannot suppress whole negotiation messages before
the first FS session is confirmed. Maximum FS does not make those control messages deliverable, but
it makes the pending/not-active state explicit: while Maximum FS is pending or being repaired,
Layergram can exchange setup/control messages but does not send the user's plaintext. This prevents
silent legacy fallback for Maximum contacts; the remaining transport limitation is documented in
the threat model.

## Contributing

Layergram is a maintainer-led open-source project. Reproducible bug reports and
focused change proposals are welcome, but pull requests require explicit scope
approval in a linked issue before they are opened. Unsolicited or
unapproved pull requests may be closed without a complete review, and there is
no guaranteed review or merge timeline.

Read [CONTRIBUTING.md](CONTRIBUTING.md) before proposing work, especially for
cryptography, storage, protocol behavior, or the boundary between the public
app and future optional add-ons. Independent experimentation remains welcome
in personal forks under the project license.

## Security

If you believe you have found a security vulnerability, **please do not open a public issue**.
Report it privately to **security@layergram.app** and see [SECURITY.md](SECURITY.md) for the reporting policy.

For general project information, see https://layergram.app.

## License

### Apache License 2.0

Layergram is released under the [Apache License, Version 2.0](LICENSE).
You may use, modify, and redistribute this code — including in commercial and closed-source products — as long as you comply with the license conditions.

### Trademark Notice

The name **Layergram**, the Layergram logo, the official Layergram store listings, and related brand assets remain the property of **Simone Riccetti**.
Additional legal and trademark information is available at https://layergram.app/legal.
This repository's open-source license does **not** grant permission to ship your own fork under the Layergram name or branding.

### Forks and Derivative Works

If you create a fork or derivative application based on this repository, you must:

- Use your own product name, logo, and branding.
- Clearly disclose that your project is derived from Layergram and is **not** an official Layergram release.
- Use your own URI scheme and application identifiers unless you have explicit written permission from **Simone Riccetti**. See https://layergram.app/legal for additional legal and trademark guidance.

### URI Scheme

The custom URI scheme `layergram://` is reserved for official Layergram applications and explicitly authorized interoperable clients.
Forks and derivative projects must use their own URI schemes (for example `yourapp://`) unless they have obtained prior written permission from **Simone Riccetti**. See https://layergram.app/legal for additional legal and trademark guidance.
