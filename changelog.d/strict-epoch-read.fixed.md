- When reading a group's epoch from the core fails in a way that may pass
  (storage, keys, randomness, an internal failure, or a panic), a message
  judged by that epoch is now tried again instead of being compared with
  epoch 0. This covers a proposal, a `commit` envelope with other content,
  and a commit that failed or was refused. It used to be able to drop a
  valid proposal, or wrongly mark a group out of sync. The SAS mismatch's
  leave proposal is no longer sent at epoch 0 when that read fails. A
  refusal (a group the core doesn't hold) still reads as epoch 0.
