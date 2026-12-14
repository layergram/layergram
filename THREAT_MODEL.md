# Layergram Threat Model

> Protocol v3 is active in Layergram 2.0.0 and later. Its hybrid post-quantum
> properties and release invariants are defined in
> [Protocol v3 Security Goals](specs/PROTOCOL_V3_SECURITY_GOALS.md). Earlier
> Layergram releases remain protocol v2 and are not post-quantum protected.

This document describes, in plain language, what Layergram is designed to protect against and — just as importantly — what it does **not** protect against. It is written for users, integrators and security researchers evaluating whether Layergram fits their threat model.

Layergram is an end-to-end encrypted messaging tool that is transport-agnostic: encrypted payloads travel as opaque text (steganographic cover messages, direct text payloads, or direct deep links) over an untrusted transport of the user's choice (WhatsApp, Telegram, email, handwritten notes, etc.). This framing drives every decision below.

**Note on transport compatibility:** Steganographic embedding uses invisible Unicode characters and requires a transport that preserves them. For transports that strip or normalize zero-width characters, Layergram supports alternative **direct text payload** (`<payload>`) and **direct message link** (`layergram://m/<payload>`) formats. Direct text payloads avoid the Layergram URI scheme but still expose an opaque ciphertext-sized blob; direct links make the presence of encrypted communication more visually obvious to anyone who sees the link.

## Design goals

- **Content confidentiality over untrusted transports.** Message content must not be readable by the transport operator, by anyone observing transport traffic, or by any intermediary between sender and recipient.
- **Pairwise authenticity.** If Alice imports what she believes to be Bob's public key and verifies it out-of-band, only Bob can produce messages that decrypt successfully with that key.
- **Deniable wire format.** An encrypted payload in isolation carries no sender or recipient identifiers, so no party in the transport chain can attribute it on a per-message basis.
- **Minimal infrastructure.** Layergram does not operate a server. There is no account, no key directory, no backend under Layergram's control. The absence of a server is itself part of the threat model — Layergram cannot be compelled to hand over data it never has.
- **Readable, auditable source.** All client code is public. Protocol v3 uses
  X25519, ML-KEM-768, HKDF, AES-256-GCM, AES-GCM-SIV, a classical Double
  Ratchet, and the documented sparse-PQ/SCKA construction. The custom
  composition is intentionally published for independent review and is not
  described as externally approved. The simpler X25519 + AES-GCM legacy model
  remains documented below for historical data and older releases.

## What Layergram protects against

- **Transport operators reading message content.** Message bodies are encrypted end-to-end with an AEAD (AES-256-GCM) using a key derived via HKDF-SHA256 from an X25519 shared secret. The transport only sees ciphertext (or a cover message that looks innocuous).
- **Passive network observers reading message content.** Same as above: ciphertext is indistinguishable from random bytes.
- **Integrity tampering of message content.** AES-GCM's 16-byte authentication tag is verified on decryption. Any modified byte causes decryption to fail cleanly; it does not produce a silently corrupted plaintext.
- **Per-message attribution in the wire format.** The serialized encrypted payload contains no sender or recipient identifier, no version byte, and no protocol marker. Attribution is only possible by someone who already holds one of the private keys involved.
- **Casual impersonation of a known contact.** When a contact has been verified via the in-app SAS (Short Authentication String) ceremony, any mismatch between the locally-stored public key and the key an attacker tries to substitute will cause the decrypt path to fail and the SAS code to change visibly.
- **At-rest disclosure from a locked device.** Identity material, contacts and messages are held in the OS secure storage (Keychain / Keystore) and in an app-lock-gated local database. The app lock uses a KDF-derived PIN hash (not plaintext), with a constant-time comparison, random per-install salt, rate limiting, and exponential backoff on failed attempts.
- **Silent identity-format drift.** Identity derivation is explicitly versioned (`v1` legacy sha256, `v2` HKDF-SHA256 with domain separation). Legacy identities are never silently upgraded, and a one-time localized notice informs users with `v1` identities that they should migrate.
- **Silent v2-to-v3 trust promotion.** Reusing the same 24-word recovery phrase
  derives different v3 X25519 and ML-KEM-768 keys. The resulting public
  identity, fingerprint, contact binding, and sessions are new and require an
  explicit complete-identity exchange and SAS/fingerprint verification. A v2
  verification badge is never silently promoted to v3.
- **Recovery-phrase-only compromise.** Knowledge of the mnemonic alone is enough to recreate identity keys by design — Layergram inherits the BIP39 semantics — but identity-scoped data in the encrypted vault and in session caches is never exposed until the device is unlocked.
- **Limited deniability for passphrase-protected data.** When the optional passphrase feature is used, Layergram derives a separate identity/keyspace from the mnemonic+passphrase and keeps the passphrase-derived keys in memory only while active. If the user unlocks the app without activating the passphrase, the base vault remains visible while passphrase-scoped messages stay absent. This can provide a practical, limited form of plausible deniability against casual inspection.

## iOS installation and identity recovery

On an in-place update, Layergram preserves its identity and local data. After a
complete uninstall and fresh installation, an empty app container causes the
app's secure-storage service to be cleared before any identity is loaded, then
onboarding requires explicit creation or restoration. A container witness and
existing database files distinguish this boundary from a normal update.

The cleanup is scoped to the app's own secure-storage service and default
Keychain access group. It does not clear shared keyboard custody services or
change device passcodes and biometric enrollment. Failed cleanup or an invalid
witness stops startup rather than loading a retained identity. This is an app
lifecycle policy, not a guarantee that uninstall securely erases every copy
held by the OS or in backups. A recovery phrase restores identity keys, not
deleted chat history or device-specific FS state.

## Screen protection and local access

Screen protection is enabled by default on supported mobile platforms and can
be disabled in Settings. It is defense in depth for content displayed inside
Layergram. It does not change message encryption or the app-lock timeout, and
does not protect plaintext that the user copies or shares into another app.

| Layer | Protection and limits |
| --- | --- |
| Android screen capture | `FLAG_SECURE` asks Android to exclude the app window from ordinary screenshots, recordings and non-secure displays. Enforcement depends on Android and the device; ordinary capture permission is not equivalent to control of the OS. |
| Android keyboard biometric resume | This separate opt-in wraps the exclusive keyboard custody key with an authentication-per-use Android Keystore key invalidated by biometric enrollment changes. A new ticket may remain sealed during long app suspension on the same device boot; it is not a live session. Every deliberate reopening needs a fresh strong biometric CryptoObject, current FS custody, visible editor and a new inactivity grant. App revocation or reboot denies reuse. Older issued tickets retain their ten-minute bound. |
| Android overlays and touch | On Android 12 and later, Layergram asks the system to hide non-system overlay windows. While protection is enabled, it rejects touches marked as obscured; partially obscured touches are also rejected on Android 10 and later. These controls depend on the system supplying the correct flags and do not block every trusted/system window or input path. |
| Android accessibility | On Android 14 and later, the window and Flutter host are marked as sensitive. Android can restrict access by services that do not declare themselves accessibility tools. This is not a trust check on a service: declared accessibility tools retain access, and Flutter's virtual accessibility nodes are not individually marked sensitive. Do not assume this control revokes information or node references obtained before protection was enabled. |
| iOS capture and backgrounding | Layergram uses an opaque native shield when its scene is inactive or its screen reports active capture. It also retains its secure-text-entry host as a best-effort screenshot mitigation. iOS does not offer a general app-wide guarantee that arbitrary UI cannot be captured; detection, notification timing and secure-host behavior depend on the OS. |
| iOS system keyboard capture | When app screen protection is enabled, the keyboard's own content is placed in a secure-text-entry canvas as a best-effort mitigation. This is not a documented keyboard screenshot-protection API and may change across OS releases or device classes. The host application's pixels are unaffected. The still-screenshot callback retains a draft only after revalidating the live editor, custody and session; recording or invalidation clears it. |
| iOS keyboard biometric resume | This separate opt-in stores a custody recovery capability under `WhenUnlockedThisDeviceOnly` and `biometryCurrentSet`. A new capability may remain sealed while the app stays suspended; its presence is not an active session. Each deliberate reopening requires a fresh biometric Keychain read and current exclusive FS custody, an uncaptured visible editor and a new inactivity grant. The app revokes the item on custody return or disabling the option. A user with access to the device and enrolled biometrics can reopen the keyboard until that revocation; disabling the preference or changing the biometric set prevents future recovery. Older issued capabilities retain their ten-minute expiry. |
| Inactive app content | The Flutter privacy shield is opaque and excludes the underlying UI from accessibility, pointer input and focus while it is shown, including during external sharing. The native iOS shield also hides and disables its underlying root view and restores its prior state on return. |

The app preserves its normal accessibility content while active and unlocked;
Android's sensitive-data policy determines which services can access it. App
lock remains a separate access boundary: covering a screen is not the same as
locking the app or expelling keys. Neither screen protection nor app lock can
guarantee confidentiality against an attacker who controls the OS or can
inspect the app process. External cameras, an untrusted accessibility service
with sufficient access, and plaintext already observed or copied remain risks.

Platform references: [Android secure activities](https://developer.android.com/security/fraud-prevention/activities),
[Android tapjacking guidance](https://developer.android.com/privacy-and-security/risks/tapjacking),
[Android accessibility sensitivity](https://developer.android.com/reference/android/view/View#setAccessibilityDataSensitive(int)),
and [Apple screen-capture detection](https://developer.apple.com/library/archive/qa/qa1970/_index.html).

## What Layergram does *not* protect against

Layergram is honest about its limits. The following concerns are explicitly out of scope or only partially mitigated, and users who require these protections should combine Layergram with additional tools or choose a different solution.

- **Transport metadata.** WhatsApp, Telegram, email and similar channels always see *who* is communicating with *whom*, *when*, *how often*, and *how much*. Layergram encrypts content but does not conceal the social graph or the timing pattern of messages over the chosen transport. This is intrinsic to delegating delivery to a third party.
- **Active traffic analysis.** Message timing, message size after encoding, and typing patterns on the transport may allow correlation attacks. Layergram does not pad messages to a fixed size or randomize their timing.
- **Detection of a hidden message.** The zero-width steganography used to embed ciphertext into cover text is designed to resist casual observation and rendering issues. It is not designed to resist an adversary who explicitly looks for hidden codepoints. If your threat model requires hiding the *existence* of encrypted communication from a motivated adversary, zero-width stego alone is not sufficient. Direct text payloads and direct message links do not hide the existence of an opaque encrypted blob; links additionally expose the Layergram URI scheme.
- **Cover-message content inspection.** Layergram does not generate cover messages for you in the open-source build. The authenticity and innocence of the cover text are the user's responsibility.
- **Man-in-the-middle during the *initial* key exchange.** When Alice and Bob exchange identity links over a non-trusted transport (WhatsApp, Telegram, email), an attacker on that channel can substitute a key. Layergram mitigates this with an explicit, localized **SAS verification ceremony** that must be performed out-of-band (voice call, in person, or another channel believed to be MITM-free). Until that ceremony is completed, the contact is clearly marked "not verified" in the contact list and a persistent banner is shown in the chat view warning the user of this state.
- **Authentication merely by publishing a v3 identity.** A text token, deep
  link, static QR, social-profile post, sticker, or business card can carry the
  complete public identity but cannot prove who controls it. V3 still requires
  verification through an independent channel.
- **Rubber-hose / coercion.** Layergram does not provide a formal duress PIN, panic mode, or a cryptographically separate decoy vault with strong anti-forensic guarantees. The optional passphrase can create a limited deniability layer because passphrase-derived keys are not present unless the user activates them, but this should not be treated as a strong guarantee against coercion, repeated questioning, device seizure, side-channel observation, or forensic correlation.
- **Compromised or rooted device.** Layergram relies on the platform to enforce process isolation and on OS secure storage. An attacker who controls the OS or can inspect or modify the app process can read plaintext or influence operations while the relevant content and keys are available. Ordinary screen-recording permission alone does not imply that capability: platform screen protection can still block capture. Abusive accessibility services and input injection are separate risks with the partial mitigations described above.
- **Compromised recipient.** If the recipient's device is compromised, or if they share their recovery phrase, the content you sent them can be recovered. End-to-end encryption protects the transport, not the endpoint.
- **Future compromise of long-term keys in legacy data (partial forward
  secrecy).** Base v1/v2 message encryption uses static–static X25519 between
  identity keys; if a long-term identity key is later compromised, past
  legacy messages for that peer can be decrypted. V2 opportunistic Forward
  Secrecy protects only messages sent under a confirmed FS session. Protocol
  v3 has its separate mandatory hybrid ratchet and no silent v2 fallback, with
  its exact guarantees and review status defined in the v3 security goals.
  See the "Forward Secrecy" section below and
  [specs/FORWARD_SECRECY.md](specs/FORWARD_SECRECY.md).
- **Recovery of messages without device state.** Messages are stored locally and are not automatically backed up anywhere. Loss or wipe of the device (without a user-managed backup) means loss of access to previously received messages, even if the recovery phrase is known.
- **Android system backup.** The app opts out of automatic backup and explicitly excludes app data from cloud backup and device transfer on Android 12 and later. Use an explicit, supported export for migration. These settings cannot guarantee how every manufacturer or privileged backup tool handles device data.
- **Backup exclusion limits.** When a message is marked `backupExcluded`, official Layergram clients must exclude it from official Layergram backups and exports. This is an interoperability contract between official clients, not remote deletion control: it cannot prevent screenshots, screen recordings, modified clients, operating-system or device-level backups, or external copies.
- **Anonymity of the user on the underlying transport.** If the transport requires a phone number or account, that identity is visible to the transport operator. Layergram does not anonymize the user at the transport layer.
- **Legal or regulatory compulsion against the user or the transport.** Layergram cannot protect against an adversary who can compel the user (or the transport operator) to reveal information they hold. Layergram's contribution is to minimize the information actually held by the transport (content is encrypted; attribution is not present in the wire format).

## Normal-mode initial messages

Normal mode permits an explicitly classified pre-session envelope so users can
exchange text while the hybrid handshake is carried incrementally by ordinary
messages. This bootstrap derives an authenticated-encryption key from the
long-term identity X25519 keys. It provides **no forward secrecy and no
post-quantum protection**. A later identity-key compromise can expose recorded
bootstrap messages; compromise of the receiving identity key also permits
key-compromise impersonation within this classical construction. Identity
verification remains necessary.

The gray shield describes each such message permanently. Orange describes a
conversation still negotiating; green describes an active FS session. Establishing
a session does not upgrade the protection of previously sent messages.
Maximum mode does not permit this initial classical application-data path, and
loss or corruption of an established session must not silently enable it.

The bootstrap has a distinct format and binds the complete sender and recipient
identities through public digests. Those digests and its format marker are wire
metadata: the identifier-free legacy-wire statements elsewhere in this document
do not apply to this envelope. Existing clients need support for the new format
to read these initial messages. This change preserves the steganographic
alphabet and density rules; it does not prove delivery through every transport.

## Forward Secrecy

The full protocol and implementation hardening notes live in [specs/FORWARD_SECRECY.md](specs/FORWARD_SECRECY.md).

**Forward Secrecy.** Layergram supports opportunistic Forward Secrecy for established device-to-device sessions. Forward Secrecy is negotiated inside ordinary Layergram messages and does not require users to redistribute their public contact keys. New contacts default to Advanced FS, which means compatible clients automatically attempt the upgrade as messages are exchanged. Until a compatible session is confirmed, Layergram continues to use the existing identity-based encryption model for compatibility. Once FS is active, user content is ratchet-only and is not duplicated in an identity-key fallback copy.

This no-redistribution property describes the active v2 Forward Secrecy upgrade.
The intentionally incompatible v3 migration is different: it derives a new
complete hybrid public identity and therefore requires users to exchange and
verify public identities again. See
[Protocol v3 Migration](specs/PROTOCOL_V3_MIGRATION.md).

**Initial negotiation limits.** FS control data is inside the authenticated encrypted envelope, so a transport attacker cannot remove only the `fs_init` / `fs_reply` / `fs_confirm` extension while leaving the same message valid. However, an active transport attacker can drop, delay, reorder, or replace whole messages. Before a contact has ever reached a confirmed FS session, Layergram cannot cryptographically distinguish an old client, a lost/unimported manual-transport message, and active suppression of the initial FS negotiation. Downgrade warnings are meaningful after a higher security level has been confirmed; before then, Advanced FS remains an opportunistic compatibility mode rather than a proof that no active suppression occurred.

**Maximum Forward Secrecy.** Maximum FS does not make the external transport reliable: an active attacker can still prevent the required `fs_init`, `fs_reply`, or `fs_confirm` messages from being delivered. Its security benefit is that this failure is not silent. A requested Maximum FS contact remains pending until the strict session is confirmed. While pending or under repair, Layergram may send FS setup/control messages, but not user-authored plaintext; the user's actual message remains unsent until Maximum FS is active. Once Strict/Maximum FS is active, Layergram must not silently fall back to legacy encryption. If the active strict session is replaced by a new pending session or an unexpected device appears, sending is paused until the user repairs the session or disables Maximum FS.

**Passphrase-Derived Identities.** A passphrase may derive an alternative Layergram identity from the same recovery phrase. Layergram does not persist passphrase-derived identities as local profile entries. When a passphrase is not active, the derived identity key material is not present in memory and any related local records remain opaque encrypted data.

**Local message history.** New message addresses use a separate HMAC key derived from installation routing material and the effective message key. New production auxiliary records also use per-record tags under the active auxiliary key. A database copy alone no longer shows one repeated owner prefix for these writes. Text and image histories share randomized padding and the same size ranges as auxiliary envelopes. Before splitting a large history, Layergram rounds up its total encrypted length in steps of 32 KiB to 1 MiB, then adds randomized padding. This reduces the precision of size estimates at the cost of extra storage and write traffic. Large histories use an encrypted index and a sequence of ciphertext blocks authenticated together with AES-GCM. A missing or altered block under an authentic index prevents opening that history. Removing or rolling back an entire index can still hide or revert history.

Existing sealed histories are read in place. The next normal rewrite upgrades only the accessible history. Older clients cannot read the new routing format. Removing an identity while retaining messages can leave genuine encrypted records behind. This operation still destroys ratchet state and strips cached plaintext in known contexts. Keeping the database does not guarantee recovery of past messages after identity deletion. Deleting history requires a live context lease and removes only authenticated message histories of the unlocked context. V3 marks projected messages deleted before collection. Replay protection, protocol journals and pending deliveries have separate lifetimes. Only an explicit installation reset clears all local database boxes, including locked histories. This does not erase external copies.

**What an observer can infer.** Counts, aggregate volume, write timing, old Hive frames, auxiliary prefixes, backups and transport artifacts may still suggest activity or large attachments. Someone with the installation secret and owner identifier can still group older owner-routed records until each history is rewritten. Those credentials alone no longer compute the address tags of new passphrase histories. A passphrase guess can be checked against authenticated ciphertext. These measures give no guarantee that a locked identity is indistinguishable from an earlier deleted identity or that a shared image is undetectable.

**Local Auxiliary State.** Forward Secrecy state, passphrase-specific security settings, and related protocol state may be stored as encrypted auxiliary records inside the local encrypted archive area. These records are padded and externally shaped like other encrypted archive records. Their semantic type is only visible after successful decryption in the correct identity context; new records do not expose cleartext aux markers.

**Limitations.** Layergram does not protect against a compromised device, malware, keyloggers, screenshots, clipboard leakage, operating-system backups, or seizure while an identity is actively unlocked. Layergram protects message content, not metadata exposed to the external transport application. Forward Secrecy reduces the value of a future long-term key compromise but does not protect plaintext that is decrypted and cached while an identity is unlocked, nor does it claim perfect zeroization of secrets in a managed runtime (see [specs/FORWARD_SECRECY.md](specs/FORWARD_SECRECY.md) → "Secure memory handling limitations").

## Assumptions the model relies on

- The device's operating system enforces process isolation and protects the OS-level secure storage against other apps.
- The recipient is running a genuine build of Layergram or an interoperable implementation that honors the same cryptographic protocol.
- The user verifies new contacts via the SAS ceremony before relying on the "verified" badge.
- The user keeps their recovery phrase and PIN confidential.
- If the user relies on passphrase-based deniability, the passphrase has not been entered under observation and no external evidence independently proves its use.
- The platform-provided sources of randomness (`cryptography` package APIs, OS CSPRNG) behave correctly.

## Roles considered

- **Transport operator** (e.g. the messaging app used to ship cover text): untrusted for content, assumed honest-but-curious for delivery.
- **Network observer**: untrusted for both content and routing.
- **Endpoint user**: trusted for their own device. Compromised endpoints are out of scope.
- **Attacker at initial contact exchange**: modeled; the SAS ceremony is the mitigation.
- **Device-level local attacker with physical access and time**: partially mitigated by OS secure storage, PIN hashing, and lockout; not fully mitigated.
- **Adversary running a cover-text classifier / detector**: not mitigated by the stego layer alone.

## Cryptographic specifics

Layergram 2.0.0 and later use the hybrid identity, handshake, key schedule,
ratcheting, and persistence requirements in
[Protocol v3 Security Goals](specs/PROTOCOL_V3_SECURITY_GOALS.md). The v2
details below apply only to earlier releases and retained historical data.

- **Identity keys (v2):** Ed25519/X25519-equivalent 32-byte keypairs derived from a BIP39 mnemonic via HKDF-SHA256 with domain-separated labels (`layergram-id-v2` / `layergram-passphrase-id-v2`). Version metadata is persisted so derivation remains stable across app upgrades.
- **Identity keys (v1, legacy):** SHA-256 of the BIP39 seed. Preserved for users onboarded in early versions; never silently upgraded.
- **Per-peer shared secret:** X25519(local_private, peer_public), expanded via HKDF-SHA256 with `info = "msg-encryption"` and a fixed salt.
- **Message AEAD:** AES-256-GCM with a 12-byte random nonce and a 16-byte authentication tag.
- **Wire format:** `nonce (12 bytes) || ciphertext+tag (N bytes)`. No version byte, no sender or recipient identifier.
- **SAS ceremony:** HKDF-SHA256 over the canonically-ordered pair of peer public keys, `info = "layergram-sas-v1"`, truncated to 6 decimal digits plus 4 emoji drawn from a fixed 64-emoji palette. Any key substitution changes the output with overwhelming probability.
- **App-lock PIN:** stored as a KDF-hashed value with a versioned KDF descriptor, random per-install salt, constant-time comparison, rate-limited validation, and exponential backoff on consecutive failed attempts.

## Reporting security issues

Please follow the instructions in `SECURITY.md`. Reports that intersect the items in **"What Layergram does not protect against"** above are welcome as feedback but are expected to be out-of-scope as vulnerabilities unless they represent a regression from the documented protections.

## Encrypted photos and visible covers

Treat the transport and any visible cover as public. A cover can be replaced
or compared with a known original. A grid is recognizable. Neither supplies
deniability, authenticates the visible image or hides transfer timing, size or
participants. A service can strip, resize, reject or duplicate a file. Compare
the authenticated contents only. Screenshots, file pickers, the original
source, recipient devices and retained copies remain separate exposure paths.
See the [image specification](specs/IMAGE_CARRIERS_V3.md) for the distinction
between initial message protection and a ratcheted session.
