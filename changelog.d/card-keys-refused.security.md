- The core library's `Node` refuses to open when `a2a.card_keys_file` is set but
  the file holds no key it can verify with: not a JSON object, no `keys` list, or
  no usable key in it. It used to open without checking any Agent Card's
  signature. The error names the file and the reason. An entry it can't use next
  to a usable key is logged (`card_key_not_used`).
