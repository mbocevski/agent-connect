- Anchored freshness (SPEC §9.5): `agentconnect group policy <group>
  --freshness @<anchor>[:N]` makes a group whose members sleep as fresh as
  another group with always-on members, while every instance of it is in
  that group and its `K` is at least `N`.
