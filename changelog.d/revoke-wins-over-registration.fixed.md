- Revoking an invite, or closing its group's invites, while the relay was
  still registering it no longer leaves the invite open. Creating it now fails
  with `409 invite_revoked` instead of returning a link, and the daemon revokes
  the invite at the relay.
