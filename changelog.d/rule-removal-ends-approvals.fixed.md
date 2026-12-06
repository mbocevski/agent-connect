- Removing a standing rule ends the approvals it decided that are not
  carried out yet, at once: a knock it approved fails (code `rule_removed`)
  and a join's approval expires, giving back the invite's use. Before, a
  rule made again under the same name with the same content let such an
  approval go through.
