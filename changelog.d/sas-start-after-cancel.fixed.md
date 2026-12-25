- Comparing the short code (SAS): when the other side gives a comparison up
  and starts another one later, theirs now waits for you to start again.
  Before, it hung for up to 10 minutes, and starting again on your side
  showed them a security warning although nobody had attacked. The side whose
  comparison was cancelled needs this version. A comparison can still hang
  when the cancel comes just as your daemon answers, or when they start again
  at once while you are just starting.
