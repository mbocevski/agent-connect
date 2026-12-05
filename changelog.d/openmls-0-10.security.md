- The MLS library is OpenMLS 0.10.0-rc.1, with its fixes: a message that
  fails to decrypt or verify no longer uses up a generation of the sender's
  ratchet (GHSA-p276-g3f3-wwgh), deeply nested extensions can no longer
  abort the process (GHSA-gc79-23g3-8g52), a removed member's leaf can't
  come back through an external commit (GHSA-94v4-rg25-x625), and a commit
  can't take over another member's signature key. Groups keep working with
  members on the earlier release.
