- A succession commit now carries only the votes for the new owner it was
  queued for, and each new owner's 30 to 120 second delay, the old owner's
  window to show presence, starts when that new owner reaches the quorum.
  Before, a vote for one candidate could make the daemon commit at once
  another candidate's quorum, and a candidate that reached the quorum late
  could inherit an earlier candidate's delay.
