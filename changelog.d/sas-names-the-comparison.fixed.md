- Comparing the short code (SAS): giving a comparison up while the other side
  is starting one no longer gives either of you a false security warning. Each
  daemon now says which of your comparisons it answers, and reveals its part
  of the code only after that. Both sides need this version; with 0.2.1 or
  older on one side, comparing works as before. One case is left: when the
  other side starts and gives up at the moment your daemon reveals its part,
  you get a warning. If the relay withholds the start of a comparison, neither
  side reveals anything any more: `agentconnect verify` says after 60 s that
  your daemons may not see the same group, and counts a warning only if you
  answer that the other side has started.
  **The upgrade is one-way:** it changes the daemon's database, and 0.2.1
  refuses to open it afterwards.
