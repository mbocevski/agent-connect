- The Rust runtime logs two failures it kept to itself: a pass of the
  short-code timer that fails (`sas_timer_failed`), which it now also tries
  again after a growing wait instead of every second, and a join it can't
  finish yet because its journal can't be read (`welcome_settle_deferred`).
