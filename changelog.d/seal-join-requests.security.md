- A join request by link is sealed with a key from the link's secret, so it no
  longer shows the relay the joiner's name and identity. That holds when the
  link was made by this version and the joiner runs it too: a link from an older
  version still gets the readable request, and so does a new link that is given
  to an older joiner. Whoever has the link can still read a request that they
  recorded.
