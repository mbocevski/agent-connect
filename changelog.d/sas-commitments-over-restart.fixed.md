- Comparing the short code (SAS): restarting your daemon after the other side
  has started a comparison no longer gives both of you a security warning.
  **The upgrade is one-way:** it changes the daemon's database, and 0.2.0
  refuses to open it afterwards.
