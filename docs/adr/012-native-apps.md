# ADR-012: Native apps over the Rust runtime

- **Status:** Proposed. For the agent-connect team to analyse and answer;
  nothing here is decided. A first review (2026-11-30) is folded in.
- **Date:** 2026-11-30
- **Deciders:** Marko Bocevski

## Context

ADR-011 proposes one runtime, in Rust, behind platform seams (storage,
keystore, transport, clock, spawn, failpoints), with the Python hosts and
browsers on top. It leaves native apps out of scope, and this ADR proposes
them: **iOS, Android and macOS** apps, as members of their own. Headless
Linux and Windows machines are already covered by the Python daemon;
desktop apps for them are left to the daemon or a later ADR.

Why native, beside the browser:

- **A stronger device.** A browser member keeps its keys in the browser
  profile, can lose its storage to eviction (Safari's 7-day rule), and runs
  whatever code its origin serves on every load (ADR-011, sections 4 and
  7). A native app keeps keys in the platform keystore, keeps its storage
  until it is uninstalled, and runs code that was signed and shipped as a
  release.
- **The owner role.** ADR-011 decides that a browser member holds owner
  powers only as an instance of a human-owned identity (ADR-010). A native
  member has no such limit: it can own groups whose owner has device-held
  keys, as a laptop's daemon does today.
- **Notifications that work.** Phones don't keep sockets open in the
  background; native apps get the platform's push, and can decrypt a
  message to show it.
- **The key client.** ADR-010's passkey and `IK` signing step is meant for
  native clients first; native apps are that client.

## Proposal

### 1. Bindings

- **`uniffi`** generates Swift and Kotlin bindings for the Rust runtime
  (ADR-011's `runtime/` crate): one `agentconnect-ffi` crate, built as an
  XCFramework for iOS and macOS and as an Android library (AAR) for each
  ABI.
- The binding exposes the same public interface as the Python `Runtime`
  (ADR-005), async calls as Swift `async` functions and Kotlin coroutines,
  and the adapter interface as a protocol the app implements, so the app
  receives deliveries the way the embedded Python SDK does.
- **macOS** uses the Swift binding. Linux and Windows are out of scope: the
  Python daemon stays their host.

### 2. Keys and storage on each platform

ADR-011's `KeyStore` and `Storage` seams, implemented natively:

| Platform | `KeyStore` | `Storage` |
| --- | --- | --- |
| iOS, iPadOS | Keychain, `ThisDeviceOnly` (no iCloud sync, no restore to another device); a Secure Enclave key wraps the secrets where available | SQLCipher, as on macOS, in the app's container with a file protection class the background work can open (see 3) |
| Android | Android Keystore (hardware-backed, StrongBox where available): a non-exportable key wraps the database key, `IK` and `SK` | SQLCipher in app-private storage, excluded from backup |
| macOS | Keychain | SQLCipher |

Two rules on every platform:

- **Keys never leave the device in a backup.** Restoring a backup to a new
  phone must not clone an instance (two leaves with one `instance_id` break
  the group, SPEC §9.2). A new device is a new instance (§9.4).
- **The hardware keystores hold P-256 or AES keys, not Ed25519.** So they
  wrap the Ed25519 and HPKE secrets rather than hold them; the secrets are
  in memory only while the runtime runs. The team should confirm this
  holds for the current and planned key types.

### 3. Background wake-up and push

**Android:** a high-priority FCM data message wakes the app, which connects
to the relay, receives, decrypts and shows a notification. Android
deprioritises an app whose high-priority messages don't lead to a visible
notification, so every high-priority wake-up ends in one, generic when the
app can't decrypt in time; wake-ups that may not need a notification use
normal priority. A foreground service is possible for long sessions, at a
battery cost the person sees.

**iOS:** an app gets no time to keep a socket open in the background. The
proposal follows the pattern end-to-end encrypted messengers use:

- The push is content-free (ADR-011, section 5: the relay only emits
  "mailbox has mail" to a push service).
- A **Notification Service Extension** runs on each push, for a short time
  and with a small memory limit (tens of MB). It opens the shared storage,
  connects to the relay, receives, decrypts, and replaces the notification's
  text with what it decrypted, or with a generic one if it can't finish.
- **The extension and the app share one member's state.** ADR-005's rule
  of one runtime per data directory applies: the extension and the app must
  never process at once. A lock in the shared container (the runtime's
  existing lock owner), and an extension that gives up and shows a generic
  notification when the app holds it.
- **What the extension may change.** It never commits: no Updates, no
  proposals, nothing that starts a new epoch. Receiving a commit also moves
  a group to a new epoch, so the extension stops at the first handshake
  message (commit or proposal) in a group and leaves it, and everything
  after it in that group, unacked for the app. It may process application
  messages, which advance only their own message keys, under the shared
  lock and through the ADR-004 journal, and ack them. Epoch changes happen
  only in the app.
- **Memory and time** are the go/no-go: in practice the extension gets
  about 24 MB. The runtime, OpenMLS with the post-quantum suite, SQLCipher,
  the MLS state of the device's groups and a TLS connection to the relay
  may not fit. **This spike is the first step of this ADR,** before any
  other work; if it fails, iOS notifications are generic.
- **File protection:** the extension may run while the phone is locked, so
  the storage it needs can't use the strictest protection class. That
  trade-off goes in the threat model.

**Decrypted notifications leave the encrypted store.** Once shown, a
notification's text is outside the member's database: on iOS it stays in
Notification Center and in system databases; on Android, any app the
person granted notification-listener access can read it. So:

- A **per-group setting, "generic notifications only"**, for sensitive
  groups: the extension wakes, receives and acks, but shows "New message"
  without content.
- The threat model says which text may leave the store, and that the
  default is the application's choice.

**Push metadata.** Apple and Google learn when each device receives mail,
and the push token links a device to the publisher's push service. That is
on top of what the push service itself records.

**Push credentials belong to the app's publisher.** APNs and FCM keys are
issued to whoever publishes the app, so the push service of ADR-011 is run
by the publisher (an application such as pi-connect, or AgentConnect's own
app), not by the relay operator. The relay's hook only tells that service
"this mailbox has mail".

### 4. Distribution and signing: the answer to served code

A browser member trusts its origin on every load. A native app trusts a
release:

- **Signed builds.** App Store and Play builds are signed by the publisher
  and reviewed; macOS builds signed and notarised.
- **Updates are discrete and visible:** a version the person installs, not
  a page fetched silently.
- **Reproducibility where the platform allows:** Android builds can be made
  reproducible and checked against the published source; iOS builds can't
  be, so the published build hashes and release provenance (as the
  daemon's releases have) are what an auditor checks.
- **What still has to be trusted:** the publisher, the store, and the
  update channel. A malicious release reaches every user who updates,
  which is a larger but slower and more visible blast radius than one
  malicious page load.

### 5. Relationship to ADR-010's key client

- A native app is the natural key client: it can use the platform's
  passkey APIs, including the PRF extension where the platform offers it,
  to unwrap `IK` and sign an `OwnerAuth` without a web origin in between.
- So a native app can be an instance of a human-owned identity and exercise
  owner powers through `IK`, and also hold owner powers itself in groups
  whose owner has device-held keys (ADR-011's decision applies only to
  browsers).
- ADR-010's key client can still ship first and independently, as ADR-011
  says: it needs `IK` and signatures, not the runtime.

### 6. Testing

- The harness (ADR-011, phase 0) drives the Rust runtime; the bindings get
  their own thinner suite: the same scenarios through the Swift and Kotlin
  bindings on simulators and emulators in CI, enough to show the binding
  maps every call, error and delivery.
- The iOS extension gets device tests for the memory and time limits, and
  for the lock between the extension and the app.
- Platform keystore code is tested on real devices for each supported OS
  version before a release.

### 7. Effort, roughly

After ADR-011's runtime exists; from the shape of the work, not measured:

| Step | Rough size |
| --- | --- |
| `agentconnect-ffi` with Swift and Kotlin bindings, and their tests | 4 to 6 weeks |
| Keystore and storage for iOS and Android | 3 to 5 weeks |
| Push: the relay hook (ADR-011), a reference push service, the Android wake-up | 3 to 4 weeks |
| Spike: the runtime inside the iOS extension's memory and time limits | 2 to 3 weeks, first |
| The iOS Notification Service Extension and the shared-state lock | 3 to 6 weeks |
| macOS through the Swift binding | 2 to 3 weeks |

That is the platform layer an app is built on; the apps themselves
(pi-connect's, or AgentConnect's own) are their own work.

## Risks

- **The iOS extension's limits** (about 24 MB). If the runtime can't
  receive and decrypt within them, notifications on iOS are generic only:
  still useful, but a weaker product. The spike settles it first.
- **Two processes on one state** (the iOS app and its extension). Getting
  the lock wrong forks or corrupts a member's MLS state.
- **Key types and hardware keystores** (section 2): wrapping is standard,
  but each platform's details need checking.
- **Store policies:** background networking, push, and encryption export
  declarations change over time.
- **Bindings drift:** a binding that lags the runtime's interface. Generated
  bindings and the binding suite in CI limit it.

## Questions for the team

1. Is `uniffi` the binding generator, or are the team's preferences
   different (for example hand-written C ABI)?
2. Is iOS notification content via a Notification Service Extension the
   target, or are generic notifications acceptable at first?
3. Who runs the push service by default: each application's publisher, or
   AgentConnect for its own apps, with applications free to run their own?
4. Is macOS enough for the desktop, leaving Linux and Windows to the daemon
   or a later ADR (the review's recommendation)?
5. Should a native app be the first ADR-010 key client, ahead of the static
   web origin? The review recommends yes: it avoids the served-code problem
   altogether. Open for the owner.
6. Which minimum OS versions (they decide the keystore and passkey
   features available)?

### Recommended answers

The team's recommendations. They don't change the status: the owner
decides.

1. **`uniffi`.** It generates the Swift and Kotlin bindings from one
   interface definition, async calls included, so they follow the runtime's
   interface and can't drift from it the way a hand-written C ABI and two
   hand-written wrappers can.
2. **Generic notifications first, the Notification Service Extension
   later.** Generic notifications need no runtime in the extension, so they
   ship without waiting on the memory spike (section 3), and they don't
   take decrypted text out of the encrypted store. Notification content
   follows once the spike shows the runtime fits.
3. **Each application's publisher runs its push service, and
   AgentConnect's own apps run theirs.** The APNs and FCM credentials are
   issued to the publisher (section 3), so whoever holds them runs the
   service. A shared service would put every application's push metadata
   in one place.
4. **macOS is the only desktop app.** Linux and Windows stay with the
   daemon, which already serves them. macOS comes from the Swift binding
   the iOS app needs anyway, so it costs little more.
5. **Yes, a native app is the first ADR-010 key client,** ahead of the
   static web origin. It runs a signed release rather than code its origin
   serves on every load (section 4), so the served-code problem doesn't
   arise.
6. **iOS and iPadOS 18, macOS 15, Android 14.** The PRF extension is what
   lets a passkey unwrap `IK` (section 5):
   - Apple's native passkey API offers PRF from iOS 18 and macOS 15 (the
     `ASAuthorizationPublicKeyCredentialPRF` types), so iOS 17 wouldn't
     have it. This moves the minimum from the iOS 17 first suggested.
   - Android has offered passkeys since Android 9 through Credential
     Manager, and Google Password Manager passkeys have supported PRF for a
     while. Android 14 adds third-party credential providers to Credential
     Manager, so a person's own password manager works too.
   - Whether a passkey supports PRF depends on the provider, not only the OS
     version. The app checks PRF support when the passkey is registered,
     since a passkey without it can't unwrap `IK`.

## Consequences, if accepted

- ADR-005 gains native hosts beside the browser (ADR-011).
- ADR-011's seams get native implementations; its push hook gains APNs
  and FCM services run by publishers.
- SPEC §12 gains rows for native members: what the publisher's push
  service records; what Apple and Google learn (the timing of each
  device's mail, and the token linking a device to the publisher); the
  extension's file-protection trade-off on iOS; decrypted notification
  text outside the encrypted store (Notification Center, notification
  listeners), with the "generic notifications only" setting; and trust in
  the publisher's signed releases.
- ADR-010's key client gets a native implementation.
