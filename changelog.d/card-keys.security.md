- The daemon refuses to start when `a2a.card_keys_file` is set but the file
  holds no key it can verify a signature with, and the error names the file and
  the reason. Before, it started and checked no Agent Card's signature. To pin
  no keys, remove the setting. An entry it can't use next to a usable key is
  logged (`card_key_not_used`), and a weak Ed25519 key never verifies a card.
