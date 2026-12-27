- `agentconnect groups show` and the `own_key` of the group details in the API say
  with `weekly` when an instance of the owner or an admin renews its key about once
  a week instead of once a day, because it keeps many old keys of the group (see
  "Key updates" in `docs/groups.md`). This version doesn't keep old keys yet, so it
  is always `false`.
