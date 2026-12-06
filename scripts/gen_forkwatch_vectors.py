"""Write the fork-watch vectors: what the Python runtime's fork watch
(``agentconnect.runtime.forkwatch``, SPEC 8.3) keeps and reports, so the Rust
runtime (ADR-011) can be checked against it.

* ``testdata/runtime-forkwatch.json``: the real ``ForkWatch`` over a
  stand-in engine (the group's members, this instance's clock, mailbox and
  drain, and its ``kv`` rows), step by step: commits (own or not) and
  messages (sealed in an epoch, replayed or not), scripted stories for each
  rule and then seeded random runs. Each step has its answer, the
  ``relay_misbehaviour`` events raised, and the watch's ``kv`` row as stored
  (``runtime/tests/forkwatch_vectors.rs``).

``daemon/tests/test_forkwatch_vectors.py`` recomputes every answer, so the
file can't drift from the Python.

usage: gen_forkwatch_vectors.py [--check]
"""

# The probabilities and sizes below shape random test inputs; naming each
# one would say nothing more.
# ruff: noqa: PLR2004

from __future__ import annotations

import asyncio
import json
import random
import sys
import types
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

from agentconnect.runtime.forkwatch import GRACE_SECS, ForkWatch, key

if TYPE_CHECKING:
    from agentconnect.runtime.engine import Engine
    from agentconnect.store import GroupRow

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "testdata" / "runtime-forkwatch.json"
SEED = 2026_12_06
START = 1_735_689_600  # 2025-01-01T00:00:00Z, the fake clocks' start
GROUP = "gFORKAAAAAAAAAAAAAAAAA"
ME = "mb-me"
RANDOM_RUNS = 12


#: An instance stored without a mailbox id.
NO_MAILBOX = "<none>"


def _instance(mailbox: Any) -> dict[str, Any]:
    """An instance as the store keeps it; a mailbox id that isn't text is a
    row the Python reads with ``str()``."""
    if mailbox == NO_MAILBOX:
        return {"instance_id": "i-none"}
    return {"mailbox_id": mailbox, "instance_id": f"i-{mailbox}"}


class Scenario:
    """A stand-in engine and the real watch, recording each step."""

    def __init__(self) -> None:
        self.world: dict[str, Any] = {
            "now": START,
            "drained": True,
            # identity -> its instances' mailboxes
            "members": {"ac:v0:me": [ME], "ac:v0:alice": ["mb-a1"], "ac:v0:bob": ["mb-b1"]},
        }
        self.kv: dict[str, str] = {}
        self.events: list[list[Any]] = []
        world, kv, events = self.world, self.kv, self.events

        async def emit(group_id: str, kind: str, *, cause: str, **data: Any) -> None:
            events.append([group_id, kind, cause, json.dumps(data)])

        self.engine = types.SimpleNamespace(
            mailbox=ME,
            now=lambda: world["now"],
            drained=lambda: world["drained"],
            emit=emit,
            store=types.SimpleNamespace(
                kv_get=kv.get,
                kv_set=kv.__setitem__,
                kv_delete=lambda k: kv.pop(k, None),
                members=lambda _g: [
                    types.SimpleNamespace(
                        identity=identity,
                        instances=[_instance(m) for m in mailboxes],
                    )
                    for identity, mailboxes in world["members"].items()
                ],
            ),
        )
        self.watch = ForkWatch(cast("Engine", self.engine))
        self.group = cast("GroupRow", types.SimpleNamespace(group_id=GROUP))
        self.steps: list[dict[str, Any]] = []
        self.shown: Any = None

    def _record(self, op: str, args: dict[str, Any], world: Any, result: Any = None) -> None:
        step: dict[str, Any] = {"op": op, "args": args, "result": result, "events": self.events[:]}
        self.events.clear()
        if world != self.shown:
            step["world"] = self.shown = world
        step["kv"] = self.kv.get(key(GROUP))
        self.steps.append(step)

    def commit(self, epoch: int, *, own: bool, members: dict[str, list[Any]]) -> None:
        """A commit into ``epoch``: the members before it, then ``members``."""
        world = json.loads(json.dumps(self.world))
        before = self.watch.others(GROUP)
        self.world["members"] = members
        after = json.loads(json.dumps(self.world))
        self.watch.after_commit(GROUP, epoch, own, before)
        args = {"epoch": epoch, "own": own, "before": sorted(before), "members": members}
        self._record("commit", args, {"before": world, "after": after})

    def heard(self, mailbox: str, epoch: int, *, replayed: bool = False) -> None:
        world = json.loads(json.dumps(self.world))
        asyncio.run(self.watch.heard(self.group, mailbox, epoch, replayed=replayed))
        self._record("heard", {"mailbox": mailbox, "epoch": epoch, "replayed": replayed}, world)

    def others(self) -> None:
        world = json.loads(json.dumps(self.world))
        self._record("others", {}, world, sorted(self.watch.others(GROUP)))

    def at(self, secs: int) -> None:
        self.world["now"] = START + secs


THREE = {"ac:v0:me": [ME], "ac:v0:alice": ["mb-a1"], "ac:v0:bob": ["mb-b1"]}


def _story_report(s: Scenario) -> None:
    """Two late messages a survivor sealed in the old epoch: the second, a
    grace after the first, raises the report once, naming its member. A
    survivor that followed stops being watched."""
    s.others()
    s.commit(5, own=True, members=THREE)
    s.at(30)
    s.heard("mb-a1", 4)  # before the grace: not late
    s.at(60)
    s.heard("mb-a1", 4)  # the first late one
    s.heard("mb-b1", 5)  # bob followed
    s.at(119)
    s.heard("mb-a1", 4)  # a grace not yet passed
    s.at(120)
    s.heard("mb-a1", 4)  # the report
    s.at(500)
    s.heard("mb-a1", 4)  # once only
    s.heard("mb-a1", 5)  # then it follows: the watch ends


def _story_not_counted(s: Scenario) -> None:
    """Replayed messages, and any handled during a reconnect's drain, don't
    count; a mailbox the watch doesn't hold is ignored."""
    s.commit(3, own=True, members=THREE)
    s.at(100)
    s.heard("mb-a1", 2, replayed=True)
    s.world["drained"] = False
    s.heard("mb-a1", 2)
    s.world["drained"] = True
    s.heard("mb-zz", 2)
    s.heard(ME, 2)
    s.heard("mb-a1", 2)
    s.at(159)
    s.heard("mb-a1", 2, replayed=True)
    s.at(160)
    s.world["drained"] = False
    s.heard("mb-a1", 2)
    s.world["drained"] = True
    s.heard("mb-a1", 2)


def _story_survivors(s: Scenario) -> None:
    """Only instances that were members before the own commit and still are
    are watched: one it added, or removed, is none. A commit not this
    instance's ends the watch; so does every survivor following. With no
    survivor, no watch."""
    s.commit(2, own=True, members={"ac:v0:me": [ME], "ac:v0:alice": ["mb-a1", "mb-a2"]})
    s.commit(
        3, own=True, members={"ac:v0:me": [ME], "ac:v0:alice": ["mb-a1"], "ac:v0:carol": ["mb-c1"]}
    )
    s.at(100)
    s.heard("mb-c1", 2)
    s.heard("mb-a2", 2)
    s.commit(4, own=False, members={"ac:v0:me": [ME], "ac:v0:alice": ["mb-a1"]})
    s.heard("mb-a1", 3)
    s.commit(5, own=True, members={"ac:v0:me": [ME]})
    s.commit(6, own=True, members={"ac:v0:me": [ME, "mb-me2"], "ac:v0:dan": ["mb-d1"]})
    s.heard("mb-me2", 7)
    s.commit(7, own=True, members={"ac:v0:me": [ME, "mb-me2"], "ac:v0:dan": ["mb-d1"], "": [""]})


def _story_identity(s: Scenario) -> None:
    """The report names the member whose instance it is; a mailbox no member
    holds any more is reported with no name."""
    s.commit(9, own=True, members=THREE)
    s.at(60)
    s.heard("mb-b1", 8)
    s.world["members"] = {"ac:v0:me": [ME], "ac:v0:alice": ["mb-a1"]}
    s.at(130)
    s.heard("mb-b1", 1)


def _story_odd_instances(s: Scenario) -> None:
    """Instances stored without a mailbox id, or with one that isn't text
    (null, a bool, a number, a list, an object): never watched, since they
    can never be heard."""
    s.world["members"] = {
        "ac:v0:me": [ME],
        "ac:v0:alice": [NO_MAILBOX, None, True, 7, ["mb-a1"], {"a": 1}, "mb-a1"],
    }
    s.others()
    s.commit(2, own=True, members=s.world["members"])


STORIES = (
    _story_report,
    _story_not_counted,
    _story_survivors,
    _story_identity,
    _story_odd_instances,
)


def _random_run(rng: random.Random, s: Scenario) -> None:
    epoch, secs = rng.randint(1, 5), 0
    people = {"ac:v0:alice": ["mb-a1", "mb-a2"], "ac:v0:bob": ["mb-b1"], "ac:v0:carol": ["mb-c1"]}
    for _ in range(rng.randint(15, 40)):
        roll = rng.random()
        if roll < 0.15:
            members: dict[str, list[str]] = {"ac:v0:me": [ME]}
            for identity, mailboxes in people.items():
                if rng.random() < 0.7:
                    members[identity] = [m for m in mailboxes if rng.random() < 0.8] or mailboxes
            epoch += 1
            s.commit(epoch, own=rng.random() < 0.7, members=members)
        elif roll < 0.25:
            s.world["drained"] = rng.random() < 0.8
        elif roll < 0.3:
            s.others()
        else:
            secs += rng.choice([0, 1, 30, 59, 60, 61, 120])
            s.at(secs)
            mailbox = rng.choice(["mb-a1", "mb-a2", "mb-b1", "mb-c1", ME, "mb-zz"])
            sealed = epoch + rng.choice([-2, -1, -1, -1, 0, 1])
            s.heard(mailbox, max(sealed, 0), replayed=rng.random() < 0.1)


def vectors() -> dict[str, Any]:
    scenarios = []
    for story in STORIES:
        s = Scenario()
        story(s)
        scenarios.append({"name": story.__name__.removeprefix("_story_"), "steps": s.steps})
    rng = random.Random(SEED)  # noqa: S311 - test vectors, not secrets
    for n in range(RANDOM_RUNS):
        s = Scenario()
        _random_run(rng, s)
        scenarios.append({"name": f"random-{n}", "steps": s.steps})
    return {"grace_secs": [GRACE_SECS], "scenarios": scenarios}


def _compact(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def render(data: dict[str, Any]) -> str:
    """One case per line, compact within it."""
    lines = ["{"]
    items = list(data.items())
    for i, (k, value) in enumerate(items):
        comma = "," if i < len(items) - 1 else ""
        lines.append(f"{json.dumps(k)}: [")
        lines.extend(
            _compact(case) + ("," if j < len(value) - 1 else "") for j, case in enumerate(value)
        )
        lines.append("]" + comma)
    lines.append("}")
    return "\n".join(lines) + "\n"


def outputs() -> dict[Path, str]:
    """Each vector file and what it should hold."""
    return {OUT: render(vectors())}


def main(argv: list[str]) -> int:
    for path, text in outputs().items():
        if "--check" not in argv:
            path.write_text(text, encoding="utf-8")
        elif not path.exists() or path.read_text(encoding="utf-8") != text:
            print(
                f"{path.relative_to(ROOT)} is stale: run scripts/gen_forkwatch_vectors.py",
                file=sys.stderr,
            )
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
