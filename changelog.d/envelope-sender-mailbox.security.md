- A delivered envelope whose `sender` isn't a mailbox id (22 characters of
  the base64url alphabet, SPEC §2) is dropped as malformed, so a relay can't
  put control or format characters, or confusable letters, into a sender that
  would be stored and shown. The relay already refused such a sender.
