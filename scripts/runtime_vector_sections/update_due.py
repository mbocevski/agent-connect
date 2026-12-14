"""Vectors of the runtime-update-due.json file: when this instance renews its
leaf before its next send (SPEC 3.1), as the Python runtime decides it:
``update_threshold`` (``agentconnect.runtime.groups``), the number of messages
drawn per group, epoch and instance, and ``GroupService.update_due`` over a
group's last own commit and its messages since, for ``groups::update_threshold``
and ``groups::update_due`` (``runtime/tests/update_due_vectors.rs``).
"""

import random
from types import SimpleNamespace
from typing import Any, cast

from agentconnect.runtime import groups as groups_module

FILE = "runtime-update-due.json"


def vectors(gen: Any) -> dict[str, Any]:
    rng = random.Random(gen.SEED + 3100)  # noqa: S311 - test vectors, not secrets
    instances = ["0000000000000001", "00000000000000ff", "deadbeefcafef00d"]
    group_ids = ["g", gen.GROUP, "AAAAAAAAAAAAAAAAAAAAAA"]
    thresholds = [
        {
            "group_id": group_id,
            "epoch": epoch,
            "instance_id": instance,
            "threshold": groups_module.update_threshold(group_id, epoch, instance),
        }
        for group_id in group_ids
        for epoch in [0, 1, 7, rng.randrange(2**31)]
        for instance in instances
    ]
    now = gen.START
    due = []
    for _ in range(48):
        group_id = rng.choice(group_ids)
        epoch = rng.randrange(20)
        instance = rng.choice(instances)
        last_commit = now - rng.choice(
            [0, 1, groups_module.UPDATE_AFTER_SECS - 1, groups_module.UPDATE_AFTER_SECS]
        )
        threshold = groups_module.update_threshold(group_id, epoch, instance)
        messages = rng.choice([0, threshold - 1, threshold, threshold + 1])
        service = SimpleNamespace(
            _engine=SimpleNamespace(instance=SimpleNamespace(instance_id_hex=instance)),
            _now=lambda: now,
        )
        group = SimpleNamespace(
            group_id=group_id,
            epoch=epoch,
            last_own_commit_at=last_commit,
            msgs_since_commit=messages,
        )
        due.append(
            {
                "group_id": group_id,
                "epoch": epoch,
                "instance_id": instance,
                "now": now,
                "last_own_commit_at": last_commit,
                "msgs_since_commit": messages,
                "due": groups_module.GroupService.update_due(
                    cast("Any", service), cast("Any", group)
                ),
            }
        )
    return {
        "about": (
            "update_threshold(group_id, epoch, instance_id) and "
            "GroupService.update_due(group) as the Python runtime answers them"
        ),
        "thresholds": thresholds,
        "due": due,
    }
