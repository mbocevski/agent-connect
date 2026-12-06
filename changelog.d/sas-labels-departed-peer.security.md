- A short-code comparison whose labels differ is acted on even when the
  peer has left the group, or been removed, since its code was shown: the
  warning is counted and the group is left as for codes that differ.
  Before, the report failed with an internal error, and neither happened.
