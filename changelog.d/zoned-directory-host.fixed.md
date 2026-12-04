- A `[[directory]]` whose `url` names an IPv6 host with a zone, such as
  `https://[fe80::1%25eth0]`, is refused as a config error. It used to stop
  the config from loading with an internal error instead.
