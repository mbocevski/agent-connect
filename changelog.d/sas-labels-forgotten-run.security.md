- A labels report for a short-code comparison the daemon has forgotten (30
  minutes after it started) is acted on as codes that differ for 7 days after,
  with the member it was with. Before, such a report was refused. For a
  comparison it never knew, or no longer knows after a restart, `verify` offers
  the mismatch action and the API refusal names `sas/mismatch`: nothing is left
  without the human's answer.
