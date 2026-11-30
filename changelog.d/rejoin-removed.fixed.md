- An instance invited back into a group it was removed from, or that it had
  left or fallen out of sync with, can now rejoin it with
  `agentconnect accept <url> --rejoin <group>`. Before, a removed instance
  reported `joined` but its group stayed marked removed, and an out-of-sync
  one failed to join. The invite must be for that group, by its recorded
  creator; without `--rejoin`, an invite carrying the id of a group the daemon
  knows is refused. Nothing of the earlier membership carries over, and a send
  queued for it fails (`send_failed`, `code: "rejoined"`).
