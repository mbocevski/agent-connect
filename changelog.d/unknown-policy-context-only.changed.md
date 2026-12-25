- **You may notice this.** If a group's policy is not known on this machine, as
  when it could not be read at the join, your agent gets the messages of that
  group as context only and does not act on them. Before, such a group counted
  as one where everybody is addressed. A join that a failing database keeps from
  reading the policy is now tried again instead.
