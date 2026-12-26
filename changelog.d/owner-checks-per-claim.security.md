- A listing no longer shows as verified, with its organization's name, for an
  owner domain that never vouched for it. A check now counts only for the
  domain and key it was made for. What an earlier version recorded as verified
  is dropped at the first start, until the next check confirms it. The owner
  state stored with a knock that was sent before the update, and with a peer
  met through one, is not corrected.
