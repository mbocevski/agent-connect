- Groups: when your daemon has lost sync with a group but still sees its own
  change arrive, it no longer reports that change as failed. Before, you could
  be told that a member was removed and, right after it, that the outcome of
  the removal was unknown. A member you added this way now also gets in.
