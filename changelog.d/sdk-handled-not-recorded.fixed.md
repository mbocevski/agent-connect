- An embedded SDK agent no longer gets stuck on a message when its database
  fails just as your handler finishes. Before, every later delivery of that
  message was refused as still in progress, the group's later messages waited
  behind it, and your handler got the message again after a restart.
