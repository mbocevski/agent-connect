- The Rust node no longer loses events. When two of its tasks worked at the same
  moment, an event such as `member_removed` or `sas_mismatch` could be dropped
  without a trace, the changes of one commit could be reported twice, or the node
  could hang. The second time a group went out of sync, after a rejoin, was never
  reported either.
