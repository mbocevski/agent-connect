- A `%` in the host of a relay, directory or webhook URL is refused at the
  start, because a user name and password that are percent-encoded there would
  be taken for a part of the host name. Write no login in these URLs. An IPv6
  address with a zone (`fe80::1%eth0`) is refused as well, except in
  `webhook.callback_url`.
