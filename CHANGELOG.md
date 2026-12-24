# Changelog

All notable changes to this project are documented in this file.

The format is inspired by Keep a Changelog and reflects the public GitHub Releases published for this repository.

## [Unreleased]

## [2.1.3+38] - 2026-12-24

### Changed
- Choose whether to use a cover when sharing an encrypted photo. Automatic
  mode handles compact delivery, including retries and replacement covers.
  Manual quality settings are available under Advanced options.

## [2.1.2+37] - 2026-12-24

### Changed
- Open encrypted Android messages in a WhatsApp draft for review. Above
  8,000 Unicode code points, copy the complete text and offer to open
  WhatsApp for manual paste. Existing message creation limits still apply.
- Recover JPEG-resistant photographic covers from progressive JPEGs
  using a second decoder when the original read fails. Exact covers and
  full-resolution images still require lossless document transfer.

## [2.1.0+35] - 2026-12-14

### Added
- Encrypted v3 photos and page scans, grid and photographic carriers,
  reduced and normalized full-resolution delivery, and public cover review.
- Front and rear camera switching on supported phones and camera handoff
  from the optional system keyboard.
- A one-time introduction to the image menu, an Android source-build helper
  and a physical transport test matrix with compression and replay checks.

### Changed
- Keep composer actions aligned on compact phones, preserve drafts across
  foldable layouts and localize image controls and onboarding.
- Suppress migration reminders without eligible v2 history. Separate local
  history clearing, identity removal and installation reset.
- Protect stored history with segmented, padded encrypted records and
  invalidate stale access when the active context changes.

## [2.0.6+34] - 2026-10-01

### Fixed
- Preserved the exact encrypted output after Copy clears the sent draft, so
  Share can immediately reuse that output without preparing another message.
- Kept user edits invalidating the previous output before the next export.

### Testing
- Added compact and desktop Copy-to-Share regressions for direct text and cover
  messages, both before and after Normal forward secrecy is established. Each
  initial Normal message is delivered in one carrier with the exact plaintext.

## [2.0.6+33] - 2026-09-30

### Fixed
- Kept the iOS keyboard session usable after biometric reopening and rapid
  subsequent touches.
- Preserved full navigation labels in unfolded and wide layouts.
- Required explicit identity creation or restoration after a complete iOS
  uninstall, while preserving the identity during in-place updates.

### Security
- Restricted QA transport helpers to fixed executables and validated device
  selection, keeping carrier data out of shell syntax.

### Documentation
- Gave the Android and iOS system keyboards a prominent practical guide,
  including their opt-in build and user-consent requirements.
- Made the Android source-build prerequisites and native preparation explicit.

## [2.0.5+32] - 2026-09-29

### Fixed
- Kept startup and My Identity in a recoverable loading/error state until
  secure identity storage is known, preventing a misleading create-identity
  action for an existing installation.
- Preserved queued storage operations across identity-context changes and
  hardened restart, import, copy, share, and contact-verification paths.
- Kept release-only diagnostic logging out of production Android builds and
  restored the required Android network declarations.

### Security
- Retained protocol v3 hybrid X25519 + ML-KEM-768 post-quantum identity and
  handshake protection, combined classical/post-quantum ratcheting, and
  explicit Normal and Maximum forward-secrecy modes.
- Hardened opt-in system-keyboard custody, biometric resume, update recovery,
  screen-capture response, and fail-closed state transitions.

### Testing
- Added regression tests for identity loading and retry, production logging,
  release manifests, locked native dependencies, multi-ABI Android packaging,
  and public/private release-boundary disclosures.
- Expanded protocol, storage, message-carrier, keyboard, lifecycle, and
  cross-platform packaging coverage.

## [2.0.4+31] - 2026-09-12

### Security
- Applied screen protection before Flutter content is attached on Android and
  retained the secure-window policy while the protection setting is active.
- Rejected fully and partially obscured Android touch gestures, hid application
  overlays where the platform supports it, and marked sensitive host content on
  supported Android versions.
- Hardened the iOS privacy shield during capture and inactive states while
  preserving and restoring the prior window state.
- Kept protected Flutter content out of semantics, pointer input, focus, and
  tickers while the privacy shield is visible.

### Documentation and testing
- Clarified the platform limits of screen protection in the threat model and
  localized settings text.
- Added Android instrumentation, iOS native, Flutter lifecycle, and privacy
  shield regression coverage.
- Verified the documented Android build path from a fresh public clone with the
  pinned Flutter 3.41.1 and Rust 1.87.0 toolchains.

## [2.0.3+30] - 2026-08-28

### Changed
- Completed strict Gradle dependency verification metadata for Android release
  builds.
- Added CI coverage for the Android release APK dependency graph.

### Notes
- Includes the identity-loading and tablet-layout fixes introduced in
  2.0.2+29.

## [2.0.2+29] - 2026-08-28

### Fixed
- Waited for secure identity storage before routing startup or showing the
  create-identity action.
- Added recoverable loading, error, and retry states when identity storage
  cannot be read.
- Kept contact-link import controls reachable above the on-screen keyboard on
  tablet layouts.

### Testing
- Added regression coverage for identity loading, storage errors, retry,
  startup routing, and keyboard-constrained contact import.

## [2.0.1+28] - 2026-08-27

### Fixed
- Restored reliable message copying and sharing across all supported platforms.
  The production incident was reproduced on macOS, but the failure was in the
  shared export path used by macOS, Windows, Linux, Android, and iOS.
- Made message-export failures visible instead of silently ignoring them,
  including migration, forward-secrecy, cover-capacity, clipboard, and
  native-sharing failures. This is especially important on hover-based desktop
  platforms, where the previous touch-only feedback was suppressed.
- Prevented copy feedback from intercepting an immediate Share action.

### Testing
- Added shared compact and desktop regression coverage for Copy and Share in
  direct text and cover modes, including exact output parity and visible
  failures.
- Added a native macOS clipboard round-trip test for generated cover messages;
  the shared export-path tests protect every supported platform.

## [2.0.0+27] - 2026-08-24

### Added
- Activated Layergram protocol v3 with hybrid
  X25519 + ML-KEM-768 identity and handshake, LMF v3 framing, and combined EC +
  sparse post-quantum ratcheting.
- Added durable, retryable v3 message processing for an unreliable external
  transport where parts may be lost, delayed, duplicated, or reordered.
- Added v3 carriage through direct text, deep links, and zero-width
  steganography, plus complete public-identity exchange through text, deep link,
  and one static QR code.
- Added public specifications, vectors, platform checks, native dependency
  notices, audit-package tooling, and a user migration guide.

### Changed
- Introduced an explicit v2-to-v3 migration using the existing 24-word recovery
  phrase (and optional passphrase) to derive new v3 cryptographic keys.
- Activated Normal multi-device and Maximum single-device security modes for the
  v3 runtime without adding a Layergram server or account system.

### Migration
- V3 intentionally has a different public identity, fingerprint, contact
  binding, and session state from v2. Users must share their complete v3 public
  identity and verify contacts again; old v2 messaging is not silently accepted
  as v3.

### Security
- Protocol v3 is active in Layergram 2.0.0. Identity sharing, messaging, and
  production approval use one fail-closed all-or-nothing selector. Official
  packages require the exact allowlisted native backend on every shipped ABI.

## [1.4.0+20] - 2026-06-29

### Added
- Integrated Forward Secrecy support with Advanced opportunistic FS and Maximum device-bound FS.
- Added LMF v2.1 Forward Secrecy envelope fields, control extensions, and multi-envelope support.
- Added text-only payload output mode alongside cover text and deep-link output modes.

### Changed
- Active Forward Secrecy messages are ratchet-only and no longer include legacy identity-key content fallback.
- Updated Forward Secrecy documentation and localized security copy for the integrated no-fallback behavior.
- Improved onboarding flow guidance for create and restore paths.
- Improved message composer ergonomics, default output behavior, and clear-button handling.
- Hardened mnemonic input fields against autocorrect, suggestions, smart quotes, and automatic capitalization.

### Fixed
- Hardened Maximum Forward Secrecy negotiation, startup restore, disable confirmation, and setup messaging.
- Improved Forward Secrecy startup and multi-device edge-case handling.

## [1.3.0+19] - 2026-04-23

### Added
- Introduced Layergram Message Format (LMF) v2.
- Added full steganography compatibility with Telegram.
- Added search and contact-related improvements.

### Changed
- Updated the public message format specification to document LMF v2.

### Fixed
- Fixed cryptographic and identity restoration issues.
- Reintroduced the previously removed Share button for messages on Android, with corrected WhatsApp share intent handling.

## [1.2.2+18] - 2026-04-17

### Changed
- Dismiss the keyboard before parsing identity input in the Add Identity view.
- Added a dismissible close button to the unverified contact banner in the chat view.

### Fixed
- Fixed iOS native asset platform detection to prevent false matches.

## [1.2.1+17] - 2026-04-17

### Changed
- Improved the onboarding flow for new users.

## [1.2.0+15] - 2026-04-16

### Added
- Added onboarding mode.
- Added SAS ceremony support documentation and introduced `THREAT_MODEL.md`.

### Changed
- Introduced versioned identity passphrase derivation.

### Fixed
- Fixed the missing macOS camera privacy description.
- Hardened app lock PIN handling.

## [1.1.1+14] - 2026-04-07

### Removed
- Removed the Share button for messages on Android, since messages cannot be large enough there for a Layergram cover + secret message workflow.

## [1.1.1+13] - 2026-04-06

### Changed
- Version bump release only.

## [1.1.0+12] - 2026-04-03

### Changed
- Display both version and build number as `v1.1.0 (12)` instead of only `1.1.0`.
- Updated the main About view and `LicensePage` for consistency.
- Improved build visibility so users can distinguish between different builds such as `+10`, `+11`, and `+12`.

### Fixed
- Fixed macOS publishing parameters.

## [1.1.0+11] - 2026-04-03

### Changed
- Public release version bump to `1.1.0+11`.

## [1.1.0+10] - 2026-04-02

### Changed
- Bumped Android `versionCode` for Play Store compatibility.

### Notes
- No functional changes.

## [1.1.0+1] - 2026-04-01

### Added
- First official public open-source release of the Layergram Flutter application.
- Privacy-first local encryption with no required backend.
- Steganographic message exchange over ordinary Unicode text.
- Official public documentation.
- Contribution guidelines.
- Code of conduct.
- Security policy.
- Support for 42 included languages.

### Changed
- Published the official public Layergram app repository and public specifications.

### Notes
- This public OSS release shipped without premium functionality enabled.
- The repository does not include premium add-ons, billing logic, private hosted services, or a distributed web release target.
- Official store builds were to be published after approval by the respective app stores.
