- A change to a group (a removal, a policy change, a renewal of this instance's
  keys) is tried again when building it fails for a reason that may pass, such
  as a storage failure. Before, one such failure could drop it. If it keeps
  failing, it is given up after some tries, so it doesn't hold up the group's
  later changes. A change that isn't allowed still fails at once.
