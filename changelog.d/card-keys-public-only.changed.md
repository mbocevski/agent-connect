- The daemon refuses to start when `a2a.card_keys_file` holds a key with a
  private part (such as `d`, or the `k` of a symmetric key). It used to start,
  and a private Ed25519 or EC key even verified cards. Keep only public keys in
  that file.
