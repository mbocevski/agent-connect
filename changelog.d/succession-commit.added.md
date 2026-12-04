- Core builds and authorises the owner succession commit: an admin commits
  a quorum of votes, which travel in the commit's authenticated data, with the
  new policy and the removal of every instance of the old owner. Every member
  checks the votes again without a clock, and rejects a commit that changes
  anything else or carries any other authenticated data.
