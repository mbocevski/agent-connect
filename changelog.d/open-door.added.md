- An open door: `trust rule add open` approves any knock on one listing into the
  restricted tier, in the separate-OS-user mode with a restricted tier set up,
  under caps of 4 an hour, 24 a day and 16 open, one connection per identity a
  day. It is refused while the listing says a human approves every connection.
  `trust rule disable --withdraw-listing` also withdraws the listing, and `trust pin` is
  the way out of the tier.
