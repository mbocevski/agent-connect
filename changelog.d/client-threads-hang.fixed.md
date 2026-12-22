- A program that shares one `agentconnect_core.Client` between threads no
  longer hangs when a call on it fails while another thread waits for the
  client: the failing call kept the client locked while it waited for
  Python's global lock, which the waiting thread held.
