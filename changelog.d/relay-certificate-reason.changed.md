- A relay's certificate that is refused is now named as the cause, with the
  reason, in the log (`relay_certificate_refused`) and in the error of a command
  that needs the relay; before, both said only that the relay can't be reached.
  The check itself is stricter than in 0.1.0a7: a CA's certificate used as the
  relay's own, which is what `openssl req -x509` makes by default, is refused
  even when `SSL_CERT_FILE` names it. docs/relay-operations.md shows two setups
  that work.
