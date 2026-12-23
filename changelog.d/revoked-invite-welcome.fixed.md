- Revoking an invite also ends an approved join whose Welcome the relay
  hasn't accepted yet: the Welcome isn't sent any more, the approval fails
  with `welcome_not_sent`, and the joiner is removed from the group again.
  If the inviter may not remove members, `commit_failed` names the joiner
  that is still in the group (`still_member`).
  Before, the inviter went on trying until the invite expired, while the
  joiner gave up after a minute and stayed in the group without having it. To
  repair a group that has such a member, remove the member and invite it
  again.
