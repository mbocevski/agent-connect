- A group whose creation fails after its MLS state was made no longer
  stays in the MLS store, epoch secrets and all, where nothing could reach
  it: the daemon deletes it when recording the group fails.
