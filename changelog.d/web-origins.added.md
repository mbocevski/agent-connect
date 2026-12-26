- The relay and the directory can answer CORS, so that a page in a browser
  can call them: list the web origins in `AC_RELAY_WEB_ORIGINS` and
  `AC_DIRECTORY_WEB_ORIGINS`, such as `https://app.example.org`. The relay
  covers its invite and door routes, the directory its reads. With neither
  set, nothing changes: both answer as before.
