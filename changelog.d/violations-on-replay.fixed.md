- A `repeated_violations` alert is no longer lost when the message that
  reached a group's violation threshold fails once and is processed again
  from the journal: a replayed drop now counts as a violation.
