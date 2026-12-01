- The restricted tier's profile: in a tier group the safety limits are
  capped to the profile's table, its daily budgets live in the encrypted
  database and drop silently once used up (`tier_budget_exhausted` tells the
  human once per rule and day), and every delivery carries
  `tier: "restricted"` and the §10.1 notice. Nothing creates a tier group yet.
