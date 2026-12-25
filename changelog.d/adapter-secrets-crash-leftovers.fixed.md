- If the daemon is killed while it writes `webhook-secret`,
  `restricted-webhook-secret` or `a2a-facade-token`, the next start removes the
  temporary file with the secret in it. A second daemon that is refused because
  the data directory is in use no longer writes the webhook secrets.
