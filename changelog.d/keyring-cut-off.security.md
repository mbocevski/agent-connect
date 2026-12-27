- On Linux, a program that can send messages on your D-Bus session bus could cut
  the daemon off from the system keyring with a single message, on a bus run by
  dbus-broker, for example. Every keyring call then failed until the daemon was
  restarted; no key was exposed (RUSTSEC-2026-0724, in the zbus library). The
  keyring is now reached with a fixed version. Existing entries stay as they are.
