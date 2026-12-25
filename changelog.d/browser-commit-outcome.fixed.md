- In the browser build, a step that was saved although its database reported
  an error is no longer taken for one that failed, so a message isn't queued
  twice when the caller repeats it. If the database can't say whether a step
  was saved, the call answers `interrupted` and the runtime takes nothing
  more until it is opened again.
