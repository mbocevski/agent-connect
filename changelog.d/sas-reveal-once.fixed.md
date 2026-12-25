- Comparing the short code (SAS): if the database saves a step but reports an
  error, a comparison no longer reveals its secret random value a second time,
  which would have given a malicious member another try at the code. The
  comparison ends without a code, and you start again. We haven't seen a
  database do this in the released daemon.
