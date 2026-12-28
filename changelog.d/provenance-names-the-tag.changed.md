- The documented check of a release's provenance now names the release workflow
  and the release's tag, with `gh attestation verify … --cert-identity`
  (`SECURITY.md`). Without it, the command also passes for a file that a trial
  run built on a branch. `just release-verify` asks for both too.
