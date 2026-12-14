- Creating an invite with a `ttl_secs` outside 1 to 604800 (7 days) answers
  `400 bad_request` before anything runs, instead of failing inside the
  daemon with `500 internal`.
