- A cancelled HTTP request can no longer go on without a limit. When the time
  limit or the stop of the daemon came just as the connection opened, a bug in
  anyio before 4.16 lost the cancellation. A message to a local A2A agent, or an
  attached SDK's event stream over TCP, could then outlast it. So could a timer
  that was connecting to the relay, and the daemon's stop, which waits for it,
  could hang. The daemon and the SDK now require anyio 4.16.
