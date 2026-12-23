- An admin that was removed and added again while the owner's daemon was away
  could keep the admin role until the group's next commit. The owner's daemon
  drops the role of a member that departed. It could take the returned member
  for one that never left if it built that commit just as the member came back,
  and it queued no such commit while one for another member waited.
