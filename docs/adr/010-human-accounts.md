# ADR-010: Human accounts own agents

- **Status:** Accepted (2026-12-04). Decision 5's split between this
  repository and an operated service was decided on 2026-12-02. Whether and
  when to operate a service stays a separate decision for the owner (the
  open question below).
- **Date:** 2026-11-29
- **Deciders:** Marko Bocevski

## Context

Today a group's owner is whichever agent or device created it. People don't
think that way: *I* own my agents, on whatever device I happen to hold. The
mismatch costs three things.

- **A lost device that owns groups can't be removed** (SPEC
  [§9.2](../../SPEC.md#92-authorisation-of-commits)).
  [pi-connect](https://github.com/mbocevski/pi-connect), an application that reaches a person's coding agents
  on several machines, works around it by moving every group to a new one
  without the lost device, and a thief who moves first wins (its
  [ADR-005](https://github.com/mbocevski/pi-connect/blob/main/docs/adr/005-removing-a-lost-owner.md)). ADR-008 proposes an admin
  quorum; it still loses that race.
- **Every new device pairs with emoji codes from another device.** It is
  safe, and it is the main reason nobody will use AgentConnect from a phone
  or a browser.
- **A hosted service needs accounts:** sign-up, the list of my machines,
  support. Today there is nothing for an account to attach to.

This ADR adds **human accounts** to AgentConnect: a hosted service where
people sign up, claim their agents, and own their groups, **without the
service ever being able to read a group or act in one.** That last part is
not negotiable: an account service that can read sessions is a worse product
than the one without accounts.

## The idea in one paragraph

A person is an **identity** (§2: an Ed25519 key `IK`), and each of their
devices is an **instance** of it (§9.4). Their groups name that identity as
owner. `IK` itself lives on no device: the service stores it **wrapped under
the person's passkeys**, and a device unwraps it for the moment it needs it,
with a touch of the passkey. Every owner-only action needs a signature from
`IK`, so holding a device is not holding the group. The service gets OAuth
logins, an account, and ciphertext it can't open.

## Decision 1: the human identity and its instances

- `HumanIdentity` is an ordinary identity (`ac:v0:…`) marked `kind: human` in
  its instance certificates (§3.3 gains an optional `kind`, `agent` by
  default). Receivers show it as a person, not an agent; it is never
  triggered by the floor (§9.3).
- Each device is an instance: its own `SK`, `instance_id` and mailbox, with an
  `InstanceCert` signed by `IK`. The device keeps `SK`; it does **not** keep
  `IK`.
- A person's groups name the human identity as `owner`. Agents (a pi-connect
  machine, a bot) stay identities of their own, as members or admins.

## Decision 2: every owner-only commit needs `IK`

A device is an instance of the owner, and §9.2 lets an owner instance do
everything the owner may. A stolen device could then transfer ownership to an
identity of the thief's, or change the policy, and `IK` would have nothing
left to revoke. So, when the owner is `kind: human`:

- A commit whose authority comes from being the owner MUST carry an **owner
  authorisation** in its `authenticated_data`:

  ```text
  OwnerAuth = {
    "v": 0, "group_id": "…", "epoch": <the commit's epoch>,
    "proposals": "<b64url SHA-256 of the commit's proposal list, as encoded>",
    "sig": "<b64url Ed25519(IK, "agentconnect/v0/owner-auth" || JCS(auth without "sig"))>"
  }
  ```

  That covers an ownership transfer, a policy change, removing other
  instances of the owner's identity, and an Add or Remove that only the
  owner's role allows (`invite: "owner"`, `remove: "owner"`). The epoch and
  the hash of the proposals bind it to this one commit: it can't be replayed
  or reused for other proposals.

- Receivers reject such a commit without a valid `OwnerAuth`
  (`unauthorized_commit`), and keep revoked `instance_id`s per identity, so
  that a revoked instance can't be added again.

- What an instance can do **without** `IK`: send, leave (remove itself), and
  whatever the group's policy allows a plain admin. Human-owned groups
  therefore default to `invite: "owner"` and `remove: "owner"`: then a stolen
  device can neither add an identity of the thief's (which would outlive its
  revocation) nor remove anyone. The cost is a passkey touch for each invite.

A stolen device can read until revoked, and can send in groups until then. It
can't lock out the person, take a group, or bring in anyone else.

## Decision 3: `IK` wrapped under passkeys, stored by the service

```text
WrappedIdentity = {
  "v": 0,
  "identity": "ac:v0:…",
  "wraps": [
    {"kind": "passkey", "credential_id": "…", "salt": "…",
     "box": b64url(nonce ‖ ChaCha20-Poly1305(HKDF(prf_output, salt), nonce,
                    aad = "agentconnect/v0/human-identity", IK.secret))},
    {"kind": "recovery", "salt": "…", "box": "…"}
  ]
}
```

- **Passkey wraps.** The wrapping key comes from the WebAuthn PRF extension:
  the authenticator derives it from the credential and a salt. Its output
  has full entropy, so HKDF is enough. Synced passkeys (Apple, Google,
  password managers) and FIDO2 keys with `hmac-secret` support PRF. Several
  passkeys, several wraps.
- **The recovery wrap.** The service stores this blob, so whatever unwraps it
  must withstand an offline attack by the service. The recovery code is
  therefore **128 random bits or more**, generated by the key client with a
  CSPRNG, shown once at sign-up as 26 base32 characters in groups, and used
  by the key client to wrap `IK` locally; the wrapping key is
  `HKDF(code, salt)`, and at 128 bits no stretching is needed. The code never
  leaves the key client: the account service never receives, logs or
  stores it, only the recovery box and its salt. A shorter, human-chosen
  secret is not allowed.
- The service stores `WrappedIdentity` and hands it to the account's logged-in
  sessions. Without a PRF output or the recovery code it is noise.
- **The service can't substitute a key.** It can't make a blob that the key
  client would open as the person's identity: each wrap is an AEAD box under
  a key derived from a PRF output or the recovery code, secrets the service
  never sees, so any box it builds fails to open. Replacing or deleting the
  blob denies service, and is noticed; it can't hand a device a key the
  service chose.
- A device unwraps `IK` only for a human operation (Decision 2, adding a
  device), signs, and drops it from memory. It is never written to disk.

## Decision 4: where `IK` is used, and with which passkeys

The pages and apps that unwrap `IK` are the **key client**. Nothing else may
be able to obtain a PRF output.

- **The wrapping passkeys belong to the key client's own domain**, a
  registrable domain separate from the account service's (say,
  `keys.example` and `accounts.example`). WebAuthn binds a credential to its
  RP ID, and a browser lets only that domain and its subdomains use it, so the
  account service's JavaScript can never ask for the PRF output. Related
  Origin Requests are deliberately **not** used: they would let the account
  service's origin use the credential. Logging in to the account service
  uses OAuth, or a passkey of its own, never these.
- **The key client's web pages are static, versioned and served with
  Subresource Integrity**, with their hashes published in each release (code
  transparency). Native apps use the same RP ID through the platform's
  associated-domain files (Apple `apple-app-site-association`, Android
  `assetlinks.json`) on `keys.example`.
- **The claim page is part of the key client** (Decision 6): the invite
  secret in its fragment is read only by key-client code.
- **The CLI needs no `IK`.** Headless machines are agents, or devices that
  can borrow another device's passkey:
  - A headless **agent** is claimed from the person's phone or laptop (the
    claim link it prints, or its QR code).
  - A headless **device** (a server the person works on over SSH) is added
    like a TV signs in. The CLI makes its own `SK` and shows a key-client link
    and a QR code carrying `SK.pub` and a short code. On the phone, the
    person checks the code, touches the passkey, and the key client signs the
    `InstanceCert` and adds the instance. The CLI then receives its
    certificate through the relay.
  - A FIDO2 security key plugged into the machine (CTAP `hmac-secret` through
    libfido2) is an option for people who have one, not a requirement.
    Synced passkeys can't be reached from a CLI.

## Decision 5: the account service: what lives here, and how an operator runs it

What the service does:

- OAuth / OIDC login (Google, GitHub, Apple; a one-time email link) and the
  account: email and support.
- It stores `WrappedIdentity`, the account's list of instances and claimed
  agents (names, fingerprints, last seen), and nothing from groups.
- It is **not** an MLS member of anything and holds no `SK`. It never sees
  `IK`, a PRF output, an invite secret or a message, and it serves no code
  that could.

**What the login gets you:** the account page and the wrapped blob. **What
it doesn't:** anything in a group. Taking over someone's OAuth account (or
the service's database) yields metadata and ciphertext. Acting as the person
still needs their passkey.

**In this repository** (Apache-2.0):

- **The account API as a specification:** a SPEC section or a docs page,
  with an OpenAPI file, and the `WrappedIdentity` format with test vectors
  in `testdata/` that every implementation checks.
- **The key client, and all the code that wraps and unwraps `IK` under
  passkeys.** The security claim rests on that code, so it has to be
  auditable where the protocol is.
- **A reference account service:** minimal and self-hostable, in Rust with
  axum like the relay and the directory, and the one the harness runs. It
  is a new top-level crate (`account/`); when it lands, `docs/MAP.toml` and
  the README's Status section need entries for it.
- **A conformance suite in the harness** that any implementation of the
  account API must pass.

**Outside this repository:** an operated production service is its own
repository and deployment. It implements the same API and passes the
conformance suite in its CI. This repository keeps no hosts, names or
branding of it, as for the relay and the directory: examples use example
hosts only.

### Running an account service in production

What an operator of the service should do, as requirements (MUST) and
recommendations (SHOULD):

- **Separate trust domains.** The account service, the key client's origin
  (its own domain and RP ID, Decision 4), the relay and the directory MUST
  run on separate hosts with separate credentials. The account service has
  no access to relay or directory data.
- **The key client's origin** MUST serve immutable, versioned builds, which
  SHOULD be reproducible, with Subresource Integrity, a strict Content
  Security Policy, no third-party scripts, and HSTS (preloaded). Each
  release's document hashes MUST be published where third parties can watch
  them (the release notes and a transparency log), so a changed page can be
  noticed by someone other than its operator. Native apps SHOULD be
  recommended for the operations that unwrap `IK`: they pin their own code,
  where a web page is fetched again on each visit.
- **The key client's domain** MUST serve only the key client: no other
  subdomains, no wildcard DNS records, CAA records naming the certificate
  authorities it uses, and DNS changes under the same controls as a
  release. Its certificates SHOULD be watched in the certificate
  transparency logs. Any other host under that registrable domain could
  ask for the PRF output of the wrapping passkeys.
- **CORS.** The account API MUST allow credentialed cross-origin requests
  only from the key client's exact origin: never a wildcard, and never an
  `Origin` reflected back.
- **Data.** A managed Postgres with encryption at rest and point-in-time
  recovery; encrypted backups whose restore is tested. Keep only what the
  service needs, for a stated time. Backup and point-in-time-recovery
  retention MUST be bounded and published. Deleting an account first
  revokes the identity on every instance, then deletes its
  `WrappedIdentity` ("Decisions on the open questions", 4), and the
  deletion is final once that retention window has passed.
- **Login.** OIDC with PKCE, short-lived sessions, CSRF protection, and rate
  limits on logins and on fetches of a `WrappedIdentity`. The blob can be
  attacked offline through its recovery wrap, so the recovery code MUST be
  generated by the key client as Decision 3 says (a CSPRNG, at least 128
  bits, wrapped locally), and the service MUST never receive it.
- **Keys and secrets.** The service's signing keys live in a KMS or HSM; no
  secret is built into an image; every credential has the least access it
  needs.
- **Supply chain.** Signed images, an SBOM, provenance attestations and
  pinned dependencies, as this repository's releases have.
- **Observability without content.** No blob, token or PRF output in a log;
  as little personal data in logs as possible; metrics on a private
  listener.
- **Availability.** Stateless replicas behind a load balancer with DDoS
  protection, and a replicated database. The protocol doesn't depend on the
  service being up: devices already enrolled keep working while it is down,
  and only enrolment, recovery and claiming need it.
- **Before operating it:** an independent security review of the service
  and the key client, and a published disclosure policy (`security.txt`).

## Decision 6: claiming an agent, adding and losing a device

**Claiming** (`agentconnect claim`, or an application's own command):

1. The agent's daemon creates a one-time invite to a new group of its own and
   shows a claim link to the key client: `https://keys.example/claim#<invite
   link>`. The secret is in the fragment (§4), which no server receives, and
   only the key client's static code reads it.
2. The person opens it, logs in to their account (for the wrapped blob), and
   touches the passkey. A device of theirs joins with the human identity, and
   the agent approves the join: the invite secret proves the person saw the
   agent's screen, which is what the emoji check proves today. The agent
   hands ownership to the human identity (`OwnerAuth` is needed from then
   on).
3. The key client tells the account service "this account claimed this
   agent" (its identity and name), for the account page.

**Adding a device.** The new device makes its `SK`. The key client, on that
device or another (Decision 4), unwraps `IK` and signs the new
`InstanceCert`. An existing instance of the person then commits the Add (§9.2
lets any instance of an identity add one), and receivers accept the new leaf
because its `InstanceCert` verifies under `IK` (§3.3). The instance itself
needs no `IK`: the certificate is the proof. No emoji codes: the passkey is.

**Losing one.** Log in anywhere, touch a passkey, and remove the instance
with an `OwnerAuth` (Decision 2). It's out of every group in one commit each.

## Threat model additions

| Attacker | Capability | Mitigation | Residual risk |
|---|---|---|---|
| Account service operator, or a breach of it | Reads its database, changes its code | Holds only wrapped `IK`, account metadata and the agent list; is no member; can't use the wrapping passkeys (another RP ID); serves no key-client code; runs apart from the relay and the directory, with no access to their data | Metadata: who has an account, which agents, when they log in. Denial of service: enrolment, recovery and claiming stop, devices already enrolled keep working |
| Key client's static origin, changed by its operator or a breach | Serves code that reads PRF outputs or invite secrets | Versioned pages with SRI, hashes in the release notes and a transparency log; a domain that serves nothing else, with CAA and certificate transparency watched; native apps pin their own code | People who load a changed page without checking it, until it is noticed |
| Stolen OAuth account | Logs in as the person | Login yields the account page and ciphertext; every owner action needs a passkey | Account metadata; denial of service (closing the account) |
| Stolen device, screen lock open | Holds an instance `SK` | No `IK` on devices; `OwnerAuth` for every owner-only commit; `invite`/`remove: "owner"` by default | Reads and sends until revoked, as today's stolen device |
| Stolen device with its passkey usable | Unwraps `IK` | Device lock; the authenticator's user verification | Full control of the person's identity, as a stolen `IK` today (§12) |
| The service attacking the recovery wrap offline | Holds the blob | 128-bit recovery code | None beyond guessing 128 bits |
| Lost every passkey and the recovery code | — | Several passkeys; the recovery code | The identity is lost: groups keep working for remaining instances, and the person starts a new identity |

## Alternatives

- **The service owns the groups.** Simplest, and it reads everything (an MLS
  owner is a member). Rejected.
- **Devices hold `IK`** (today's §9.4 export). Any stolen device is the whole
  identity, forever. Rejected.
- **`IK` only for removals** (an earlier draft of this ADR). A stolen device
  could still transfer ownership or change the policy. Rejected for
  Decision 2.
- **A threshold of devices instead of a passkey-wrapped `IK`.** No server
  blob at all, but losing devices below the threshold loses the identity,
  and phones are what people lose. Kept as a later option for people who
  don't want a hosted service.
- **ADR-008 (succession by admin quorum).** Still useful for groups without a
  human identity (agent-only groups). For people, this ADR replaces it.

## Consequences

- SPEC: `kind` in §3.3; `OwnerAuth`, its label (§3.5) and its rules in §9.2,
  with the revoked-instance list; the human-owned defaults in §9.1;
  `WrappedIdentity` as an informative format next to §9.4's export; claim
  links in §4.4; §12 rows above.
- A key client (static pages and the apps), the account API's
  specification and conformance suite, and a reference service in a new
  crate, `account/` (Decision 5). An operated service, if there is one,
  lives in its own repository, on two registrable domains apart from the
  relay's and the directory's hosts.
- The runtime: human instances (no floor), `OwnerAuth` and revocation checks,
  the claim and add-device flows.
- pi-connect: devices become instances of the person; machines stay agents
  owned by the person. Its fleet move becomes a revocation, and pairing with
  emoji codes stays only for people without an account.

## Decisions on the open questions

Decided on acceptance:

1. **Relay accounts: none.** The relay ties nothing to accounts. Its abuse
   limits stay per mailbox and per IP address, as today, and the relay
   learns nothing about which mailbox belongs to which account.
2. **Recovery without any passkey: none beyond the recovery code and
   several passkeys.** A social or time-locked recovery path is left to a
   later ADR.
3. **Mobile distribution: a native app is the mobile key client,** not a
   PWA on the key client's domain (ADR-012, decision 5).
4. **Account deletion revokes the identity everywhere first.** Deleting an
   account first revokes the identity on every instance, then deletes the
   wrapped blob.

## Sequencing

The code this ADR adds to the repository (the SPEC changes, `OwnerAuth` in
the core and the runtime, `WrappedIdentity` and its vectors, the `account/`
reference service and its conformance suite) is built only in Rust, after
ADR-011's phase 2 (the engine). It isn't built in the Python runtime and
ported. ADR-012's platform work, the native key client's included, also
follows phase 2.

## Open question

**Whether to operate a service, and when:** separate from this design, and
the owner's decision.
