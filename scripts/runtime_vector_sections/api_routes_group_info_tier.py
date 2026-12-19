"""Vectors of the runtime-api-routes-group-info-tier.json file: what the
Python's local API answers ``GET /v0/groups/{gid}`` when the fixture's
group is a restricted tier's (ADR-007 Decision 6): the tier's agent sees it,
the main agent doesn't, and the human does. The setup is
``runtime-api-routes-group-info.json``'s, the fixture's group then marked
as the tier's, so the view the tier's agent gets reads a group the core
holds.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import _api_routes as routes
import api_routes_group_info as info

FILE = "runtime-api-routes-group-info-tier.json"


def vectors(gen: Any) -> dict[str, Any]:
    root = Path(gen.ROOT)
    group = json.loads((root / "testdata" / "data-dir.json").read_text())["group_id"]
    setup = info.setup(routes.START, group)
    setup.append(["UPDATE groups SET tier = 1 WHERE group_id = ?", [group]])
    c = routes.case
    target = f"/v0/groups/{group}"
    cases = [
        c("group_info/restricted", "GET", target, "restricted", socket="restricted"),
        c("group_info/agent", "GET", target, "agent"),
        c("group_info/human", "GET", target, "human"),
    ]
    return routes.record(
        root,
        (
            "The Python's local API answering a group's view on a copy of testdata/data-dir, "
            "its group a restricted tier's, for the tier's agent, the main agent and the human."
        ),
        setup,
        cases,
        info.ADAPTERS,
    )
