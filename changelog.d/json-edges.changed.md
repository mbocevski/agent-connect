- A daemon now refuses JSON from peers, the relay, the directory and its
  adapters that holds `NaN`, an infinity, a float past the largest double,
  an integer outside 64 bits, the integer `-0` or a lone surrogate, and an
  agent's message with such a number is malformed: every runtime holds what
  it accepts exactly (SPEC §7.2).
