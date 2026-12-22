- Stopping the daemon could hang, and a cancelled HTTP request could go on without
  a limit. When the stop or a time limit came just as a connection opened, a bug
  in anyio before 4.16 lost the cancellation: a timer that was calling the relay
  went on, and the stop waited for it. A message to a local A2A agent, or an
  attached SDK's event stream over TCP, could go on too. The daemon and the SDK now
  require anyio 4.16.
