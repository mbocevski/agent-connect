- A group you join no longer looks in sync when the relay had to drop one of its
  changes just before you got in. The daemon acknowledged the relay's notice of
  that too early. It now shows the group as out of sync, and a lost message as
  `application_gap`.
