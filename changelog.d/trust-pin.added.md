- Pinned identities: `agentconnect trust pin <identity|fingerprint> [--label]`,
  `trust unpin` and `trust list` keep one standing rule, `pinned`, of up to
  256 identities. A knock from a pinned identity, and its join on an invite
  made with `invite create --pinned-only`, is approved without asking, within
  the rule's caps, and the member is `auto`. On a `--pinned-only` invite
  `policy.auto_approve` doesn't apply, and `--no-fallback` drops every other
  request instead of asking. Pinning needs the separate-OS-user mode, and
  pinning an identity another rule connected moves that connection to the
  pinned rule, named in the preview. An identity you revoked from a group
  asks you before it joins that group again, pinned or not.
