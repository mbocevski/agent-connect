- With the Rust node, a crash while an invite is being accepted no longer leaves
  the link's secret in the keystore for good: the next start deletes it, and
  tries again while the keystore fails. An accept that fails without a crash
  leaves none either.
