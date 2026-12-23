- The Rust node no longer loses events. When two of its tasks worked at the same
  moment, an event such as `member_removed` or `sas_mismatch` could be dropped
  without a trace, or the changes of one commit reported twice. The second time a
  group went out of sync, after a rejoin, was never reported. A group that is out
  of sync because messages were lost at the relay is reported once until it is
  rejoined, not once per notice from the relay.
