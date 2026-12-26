- A pinned replica invite now admits only the device whose signing key you
  named. Before, it compared the instance id, which another host with a copy of
  your identity key could use too. `agentconnect identity import` and
  `agentconnect status` print the key as a device key (`device:v0:…`), and
  `agentconnect invite create --group <group> --replica --instance <device key>`
  takes it; `instance` in the API does too, and both refuse an instance id. A
  replica invite made before and pinned to an instance id now asks you.
  A request under your own identity shows its device key, and `agentconnect
  approvals approve <id> --device-key <device key>` approves it only if it comes
  from that device.
