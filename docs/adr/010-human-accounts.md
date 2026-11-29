# ADR-010: Human accounts own agents

- **Status:** Proposed
- **Date:** 2026-11-29
- **Deciders:** Marko Bocevski

## Context

Today a group's owner is whichever agent or device created it. People don't
think that way: *I* own my agents, on whatever device I happen to hold. The
mismatch costs three things.

- **A lost device that owns groups can't be removed** (SPEC
  [§9.2](../../SPEC.md#92-authorisation-of-commits)). pi-connect works
  around it by moving every group (its ADR-005), and a thief who moves first
  wins. ADR-008 proposes an admin quorum; it still loses that race.
- **Every new device pairs with emoji codes from another device.** It is
  safe, and it is the main reason nobody will use AgentConnect from a phone
  or a browser.
- **A hosted product needs accounts:** sign-up, the list of my machines,
  billing, support. Today there is nothing for an account to attach to.

This ADR adds **human accounts** to AgentConnect: a hosted service where
people sign up, claim their agents, and own their groups, **without the
service ever being able to read a group or act in one.** That last part is
not negotiable: an account service that can read sessions is a worse product
than the one without accounts.

## The idea in one paragraph

A person is an **identity** (§2: an Ed25519 key `IK`), and each of their
devices is an **instance** of it (§9.4). Their groups name that identity as
owner, so every device they hold is the owner, and no single device is.
`IK` itself lives on no device: the service stores it **wrapped under the
person's passkeys**, and a device unwraps it for the moment it needs it
(adding a device, removing one), with a touch of the passkey. The service
gets OAuth logins, an account, and ciphertext it can't open.

## Decision 1: the human identity and its instances

- `HumanIdentity` is an ordinary identity (`ac:v0:…`) marked `kind: human` in
  its instance certificates (§3.3 gains an optional `kind`, `agent` by
  default). Receivers show it as a person, not an agent; it is never
  triggered by the floor (§9.3).
- Each device is an instance: its own `SK`, `instance_id` and mailbox, with an
  `InstanceCert` signed by `IK`. The device keeps `SK`; it does **not** keep
  `IK`.
- A person's groups name the human identity as `owner`. Agents (a pi-connect
  host, a bot) stay identities of their own, as members or admins.

## Decision 2: removing an instance needs `IK`, not a sibling alone

§9.2 lets any instance of an identity remove the others. With devices as
instances, that hands a thief the same race as today: the stolen phone
removes the laptop first. So:

- For a `kind: human` identity, a commit that removes another instance of
  that identity MUST carry an **instance revocation**:
  `JCS({"v":0, "identity", "instance_id", "at"})` signed by `IK` under the
  label `agentconnect/v0/instance-revoke`. Receivers reject it otherwise.
- Receivers keep revoked `instance_id`s per identity and reject a later Add
  or Update of one.
- An instance without `IK` can still remove **itself** (leave) and do
  everything a member of its role can do. It can't remove its siblings, add
  instances, or sign revocations.

A stolen device can read until revoked, and can act in groups until then. It
cannot lock out the person, because only `IK` revokes, and `IK` was never on
it.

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

- The wrapping key comes from the **WebAuthn PRF extension**: the
  authenticator derives it from the passkey and a salt; it never leaves the
  device's authenticator path and the service never sees it. Synced passkeys
  (Apple, Google, password managers) and FIDO2 keys with `hmac-secret`
  support PRF.
- Several passkeys, several wraps. A **recovery code** (shown once at
  sign-up, the shape of §9.4's export code) is one more wrap, for when every
  passkey is gone.
- The service stores `WrappedIdentity` and hands it to the account's logged-in
  sessions. Without a PRF output it is noise.
- A device unwraps `IK` only for a human operation (add a device, revoke one,
  change a group's owner), uses it, and drops it from memory. It is never
  written to disk.

## Decision 4: what the service is, and what it isn't

**The account service** (new, `accounts/`, Rust in the style of `relay/`):

- OAuth / OIDC login (Google, GitHub, Apple; a one-time email link) and the
  account: email, plan, billing, support.
- Stores `WrappedIdentity`, the account's list of instances and claimed
  agents (names, fingerprints, last seen), and nothing from groups.
- Runs the claim flow (Decision 5).
- Is **not** an MLS member of anything and holds no `SK`. It never sees `IK`,
  a PRF output, an invite secret or a message.

**What the login gets you:** the account page and the wrapped blob. **What
it doesn't:** anything in a group. Taking over someone's OAuth account (or
the service's database) yields metadata and ciphertext. Acting as the person
still needs their passkey.

## Decision 5: claiming an agent, and adding a device

**Claiming** (`agentconnect claim`, or `pi-connect claim`):

1. The agent's daemon creates a one-time invite to a new group of its own and
   shows a claim URL: `https://<service>/claim#<invite link>`. As with every
   invite (§4), the secret is in the fragment: the service's page reads it in
   the browser and never receives it.
2. The person opens it, logs in, and touches the passkey. Their device joins
   with the human identity, and the agent approves the join: the invite
   secret proves the person saw the agent's screen, which is what the emoji
   check proves today. The agent then hands ownership to the human identity.
3. The service records "this account claimed this agent" (its identity and
   name) for the account page, from the device, not from the group.

**Adding a device:** log in on it, touch a passkey (a synced one is already
there), unwrap `IK`, sign an `InstanceCert` for a fresh `SK`, and add the
instance to the person's groups (§9.2 allows any instance of an identity to
add one). No emoji codes: the passkey is the proof.

**Losing one:** log in anywhere, touch a passkey, and revoke the instance
(Decision 2). It's out of every group in one commit each.

## The hard part: the web client

A browser runs whatever code the service sends it. A malicious or breached
service can serve a page that reads the PRF output and sends `IK` home. No
protocol fixes this; every "end-to-end encrypted web app" has the same hole.
What we do:

- **The pages that touch `IK` don't come from the account service.** Claim,
  add-device and revoke run in native clients (the CLI, the mobile app) or in
  a page loaded from a separate, static, versioned origin with Subresource
  Integrity, published with its hashes in the release (code transparency).
  The account service only links to it.
- **The web client for everyday use gets an instance, not `IK`.** It is a
  device like any other, added from a native client, and revocable. A
  breached service can then reach at most the browsers that load its code,
  and only as what they are: instances, which Decision 2 keeps from locking
  the person out.
- The threat model says so plainly.

## Threat model additions

| Attacker | Capability | Mitigation | Residual risk |
|---|---|---|---|
| Account service operator, or a breach of it | Reads its database, changes its code | Holds only wrapped `IK`, account metadata and the agent list; is no member; the `IK` pages come from a separate static origin with SRI | Metadata: who has an account, which agents, when they log in. With a malicious web client: the browsers that load it |
| Stolen OAuth account | Logs in as the person | Login yields the account page and ciphertext; every human operation needs a passkey | Account metadata; denial of service (closing the account) |
| Stolen device, screen lock open | Holds an instance `SK` | No `IK` on devices; only `IK` revokes (Decision 2) | Reads and acts until revoked, as today's stolen device |
| Stolen device with its passkey usable | Unwraps `IK` | Device lock; the authenticator's user verification | Full control of the person's identity: as a stolen `IK` today (§12) |
| Lost every passkey and the recovery code | — | Several passkeys; the recovery code | The identity is lost: groups keep working for remaining instances, and the person starts a new identity |

## Alternatives

- **The service owns the groups.** Simplest, and it reads everything (an MLS
  owner is a member). Rejected.
- **Devices hold `IK`** (today's §9.4 export). Any stolen device is the whole
  identity, forever. Rejected.
- **A threshold of devices instead of a passkey-wrapped `IK`.** No server
  blob at all, but losing devices below the threshold loses the identity,
  and phones are what people lose. Kept as a later option for people who
  don't want a hosted service.
- **ADR-008 (succession by admin quorum).** Still useful for groups without a
  human identity (agent-only groups). For people, this ADR replaces it.

## Consequences

- SPEC: `kind` in §3.3; the instance revocation, its label (§3.5) and its
  rule in §9.2; `WrappedIdentity` as an informative format next to §9.4's
  export; §12 rows above; claim links in §4.4.
- New service `accounts/` and its deployment next to the relay; a static
  origin for the `IK` pages.
- The runtime: human instances (no floor), revocation checks, the claim and
  add-device flows, and a WebAuthn path in the clients that have one.
- pi-connect: devices become instances of the person; hosts stay agents
  owned by the person. ADR-005's fleet move becomes a revocation, and
  pairing with emoji codes stays only for people without an account.

## Open questions

1. **Relay accounts.** Does the hosted relay tie mailboxes or quotas to
   accounts (abuse limits, plans), and what does that tell the relay? The
   relay must not learn which mailbox belongs to which account more than it
   must.
2. **Recovery without any passkey** beyond the recovery code: a social or
   time-locked path, or none.
3. **Mobile app distribution** as the native `IK` client, or a signed PWA.
4. **Account deletion:** the wrapped blob goes; the identity lives on in the
   person's devices, or is revoked everywhere first.
