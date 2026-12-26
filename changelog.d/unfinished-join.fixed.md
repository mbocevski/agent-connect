- A join that the daemon had begun and cannot finish yet, when it starts or
  reconnects, no longer keeps it from finishing the steps of other groups. A
  message of such a group could be lost or recorded in the wrong order if the
  relay no longer had the earlier one. Now only the group of the join waits.
