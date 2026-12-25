- A node could stop working until its next restart after you left a group.
  Rarely, erasing the group failed with "database disk image is malformed",
  and from then on the node lost the messages it received, in every group,
  could send none, and kept the keys of the group you had left. The file
  itself was not damaged. The cause is a bug in SQLCipher that can leave a
  wrongly decoded page in memory after a rolled-back transaction. The
  databases now drop their cached pages after a rollback, and a rollback
  that fails no longer leaves its transaction open.
