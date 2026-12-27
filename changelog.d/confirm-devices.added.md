- You can confirm a person's other devices, and your own. After "same code",
  `agentconnect verify` asks about each further device of the other person:
  their screen lists the same ones and says which of them their daemon added.
  Only what you answer yes to counts as verified. `agentconnect confirm-device`
  confirms another device of your own identity in a group, by its device key,
  since two devices of one identity can't compare codes. `agentconnect remove`
  lists what the removed device had let in.
