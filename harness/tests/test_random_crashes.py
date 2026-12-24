"""Random runs in which members send, commit, join and leave while nodes crash
and restart, and what must hold once they are left alone.

Too long and too random for a pull request: ``just nightly-crashes`` runs them
in rounds until its time is up, each round with a seed of its own. A failure
names the seed; ``AC_RANDOM_CRASHES=1 AC_TEST_SEED=<seed> uv run pytest
harness/tests/test_random_crashes.py -k case<n>`` makes the same choices again.
The nodes run in real time beside them, so a rare fault may take several goes.
"""

from __future__ import annotations

import asyncio
import base64
import collections
import os
import random
import warnings
from collections.abc import Awaitable, Callable, Coroutine
from typing import Any

import pytest

import agentconnect_core as ac
from agentconnect_harness.cluster import WAIT, Cluster, Node, core_of, group_state, status
from agentconnect_harness.crash import arm, fired, members
from agentconnect_harness.rust_node import ApiCallError, RustNode
from agentconnect_harness.stored import dump

pytestmark = [
    pytest.mark.hosts("rust"),
    pytest.mark.timeout(200),
    pytest.mark.skipif("AC_RANDOM_CRASHES" not in os.environ, reason="the nightly's random runs"),
]

CASES = 16
STEPS = 30
CRASH_CHANCE = 0.35
POINTS = (
    *(
        f"{path}.{stage}"
        for path in ("receive", "confirm", "welcome")
        for stage in ("before_core", "after_core", "in_tx", "after_tx", "after_consume")
    ),
    "confirm.waiting",
    "event.after_record",
    "event.after_notify",
)
CORE_POINTS = (
    *(f"core.process.{p}" for p in ("before_mls", "after_mls", "after_merge", "before_commit")),
    *(f"core.confirm.{p}" for p in ("after_merge", "before_commit")),
)


class Run:
    """One random run: three members, and a fourth node that comes and goes."""

    def __init__(
        self,
        cluster: Cluster,
        advance: Callable[[float], Awaitable[None]],
        rng: random.Random,
    ) -> None:
        self.cluster = cluster
        self.advance = advance
        self.rng = rng
        self.log: list[str] = []
        self.crashes = 0
        self.sent: list[tuple[Node, str]] = []
        #: Whether d asked for an invite in one of the two ways whose Welcome
        #: its node may still refuse (:meth:`known_fault`).
        self.may_be_refused = False

    async def start(self) -> None:
        (self.a, self.b, self.c), self.gid = await members(self.cluster, 3)
        await self.a.set_role(self.gid, self.b.me, "admin")
        self.d = await self.cluster.node("d", python_adapter=True)
        self.core = [self.a, self.b, self.c]
        self.every = [*self.core, self.d]
        self.armed: dict[str, set[str]] = {n.name: set() for n in self.every}
        self.locks = {n.name: asyncio.Lock() for n in self.every}

    def dead(self, node: Node) -> bool:
        try:
            return any(fired(node, p) for p in self.armed[node.name])
        except ValueError:  # stopped
            return True

    async def revive(self, node: Node, *, forced: bool = False) -> None:
        async with self.locks[node.name]:
            if not forced and not self.dead(node):
                return
            self.crashes += 1
            await node.stop()
            await asyncio.wait_for(node.proxy.wait_no_sessions(), WAIT)
            self.armed[node.name].clear()
            await node.start()
            self.log.append(f"revive {node.name}")

    async def sweep(self) -> None:
        for node in self.every:
            await self.revive(node)

    def arm(self, node: Node, point: str, mode: str = "crash") -> None:
        if self.dead(node):
            return
        try:
            arm(node, point, mode)
        except ValueError:  # a failpoint armed earlier stopped it since the check
            return
        self.armed[node.name].add(point)
        self.log.append(f"arm {node.name} {point} {mode}")

    async def attempt(self, what: str, node: Node, call: Coroutine[Any, Any, Any]) -> Any:
        """``call``'s answer, or ``None`` if it was refused or cut off: in a run
        with crashes either may happen."""
        try:
            answer = await asyncio.wait_for(call, WAIT)
        except Exception as e:
            self.log.append(f"no {what}: {type(e).__name__} {str(e)[:90]}")
            await self.revive(node)
            return None
        self.log.append(f"ok {what}")
        return answer if answer is not None else True

    async def send(self, node: Node, label: str) -> None:
        text = f"t{label}-{node.name}"
        if await self.attempt(f"send {text}", node, node.send(self.gid, {"text": text})):
            self.sent.append((node, text))

    async def step(self, i: int) -> None:
        rng = self.rng
        await self.sweep()
        if rng.random() < CRASH_CHANCE:
            self.arm(rng.choice(self.every), rng.choice(POINTS))
        if rng.random() < 0.1:
            node, point = rng.choice(self.every), rng.choice(CORE_POINTS)
            self.arm(node, point, rng.choice(["raise", "crash"]))
        op = rng.random()
        if op < 0.5:
            senders = rng.sample(self.core, rng.randint(1, 3))
            await asyncio.gather(*(self.send(n, f"{i}{k}") for k, n in enumerate(senders)))
        elif op < 0.72:
            await self.commit(i)
        elif op < 0.88:
            await self.come_or_go(i)
        else:
            node = rng.choice(self.every)
            self.log.append(f"restart {node.name}")
            await self.revive(node, forced=True)
        if rng.random() < 0.5:
            await asyncio.sleep(rng.random() * 0.03)  # let the nodes get partway
        if rng.random() < 0.4:
            await self.advance(rng.choice([1, 5, 20]))

    async def commit(self, i: int) -> None:
        a, rng = self.a, self.rng
        turns = {"max_agent_turns": rng.randint(50, 90)}
        jobs = [self.attempt("policy a", a, a.change_policy(self.gid, turns))]
        if rng.random() < 0.5:
            role = rng.choice(["admin", "member"])
            jobs.append(self.attempt("role c", a, a.set_role(self.gid, self.c.me, role)))
        if rng.random() < 0.5:
            jobs.append(self.send(self.b, f"{i}p"))
        await asyncio.gather(*jobs)

    async def come_or_go(self, i: int) -> None:
        d, gid, rng = self.d, self.gid, self.rng
        try:
            state = status(d, gid)
        except ApiCallError:  # it crashed since the sweep
            return
        if state == "active":
            if rng.random() < 0.5:
                await self.attempt("d leaves", d, d.leave(gid))
                return
            who = rng.choice([self.a, self.b])
            await asyncio.gather(
                self.attempt(f"{who.name} removes d", who, who.remove_member(gid, d.me)),
                self.send(self.c, f"{i}r"),
            )
            return
        who = rng.choice([self.a, self.b])
        invite = await self.attempt("invite", who, who.create_invite(gid))
        if invite is None:
            return
        body = {"url": invite["url"]}
        if state is not None:
            body["rejoin"] = gid
        self.note_request(who, state, "rejoin" in body)
        call = d.api("POST", "/v0/invites/accept", body)
        await self.attempt(f"d accepts, was {state}", d, call)

    def note_request(self, who: Node, state: str | None, rejoin: bool) -> None:
        """A request made while ``who`` still lists d, and a plain accept of
        a group d left or was removed from: the Welcome either gets may be
        refused."""
        try:
            info = who.group_info(self.gid)
            listed = info is None or self.d.me in {m["identity"] for m in info["members"]}
            gone = any(t in ("left", "removed") for t, _ in self.joins_seen())
        except ApiCallError:  # a failpoint stopped one of the two: can\x27t tell
            listed, gone = True, True
        if listed or state == "leaving" or (gone and not rejoin):
            self.may_be_refused = True
            self.log.append(f"request listed={listed} rejoin={rejoin} was {state}")

    def _progress(self) -> tuple[bool, str]:
        core, gid = self.core, self.gid
        same = all(status(n, gid) == "active" and not n.outbox_queued for n in core)
        same = same and len({repr(group_state(n, gid)) for n in core}) == 1
        missing = {}
        for node in core:
            read = {str(x.body.get("text")) for x in node.adapter.deliveries}
            lost = [t for s, t in self.sent if s is not node and t not in read]
            if lost:
                missing[node.name] = lost
        state = (
            f"same={same} missing={missing} status={[status(n, gid) for n in self.every]} "
            f"epochs={[n.epoch(gid) for n in core]} queued={[n.outbox_queued for n in self.every]}"
        )
        return same and not missing, state

    async def settle(self) -> None:
        """Restart what is down and move the clock until the members agree
        and have every message that was taken."""
        state = ""

        async def until_settled() -> None:
            nonlocal state
            while True:
                await self.sweep()
                try:
                    done, state = self._progress()
                except ApiCallError as e:  # a failpoint fired since the sweep
                    done, state = False, str(e)
                if done:
                    return
                await self.advance(2)
                await asyncio.sleep(0.01)

        try:
            await asyncio.wait_for(until_settled(), 60)
        except TimeoutError:
            pytest.fail(f"not settled: {state}; queued: {await self.queued()}")
        for _ in range(60):
            await self.sweep()
            await self.advance(5)
            await asyncio.sleep(0.005)
        for node in self.every:
            await self.revive(node, forced=True)
        for _ in range(20):
            await self.advance(5)
            await asyncio.sleep(0.01)

    async def queued(self) -> dict[str, list[dict[str, Any]]]:
        """The rows each node has not sent, read with the node stopped."""
        rows = {}
        for node in self.every:
            await node.stop()
            left = dump(node.data_dir, ["outbox"])["outbox"]
            rows[node.name] = [r for r in left if r["state"] != "done"][:4]
        return rows

    def joins_seen(self) -> list[tuple[str, str | None]]:
        assert isinstance(self.d, RustNode)
        events = (self.d.api_now("GET", "/v0/events?after=0") or {})["events"]
        return [
            (e["type"], e["data"].get("reason") or e["data"].get("code"))
            for e in events
            if e["type"] in ("join_failed", "joined", "left", "removed", "group_rejoined")
        ]

    def known_fault(self, d_state: str | None, listed: bool) -> bool:
        """The one fault these runs tolerate: d refuses a Welcome and stays
        listed, as the inviter does not hear of the refusal. Only after a plain
        accept of a group it left, or a request made while it was a member and
        followed by a leave or a removal. Remove this with the fix for it."""
        if not (self.may_be_refused and listed and d_state in ("left", "removed")):
            return False
        refused = ("join_failed", "a Welcome for a group id already in use")
        return refused in self.joins_seen()

    def faults(self) -> list[str]:
        """What is wrong once the run has settled, the nodes still up."""
        bad = []
        d, gid = self.d, self.gid
        d_state = status(d, gid)
        if d_state == "leaving":
            bad.append("d is still leaving")
        info = self.a.group_info(gid)
        assert info is not None
        listed = d.me in {m["identity"] for m in info["members"]}
        if listed != (d_state in ("active", "leaving")):
            if self.known_fault(d_state, listed):
                warnings.warn(
                    "known fault: a refused Welcome left the instance listed", stacklevel=1
                )
            else:
                seen = self.joins_seen()
                bad.append(f"d is listed: {listed}, itself says {d_state}; it saw {seen}")
        for node in self.core:
            ids: dict[str, set[str]] = collections.defaultdict(set)
            for x in node.adapter.deliveries:
                if x.kind == "a2a.message":
                    ids[str(x.body.get("text"))].add(x.msg_id)
            doubled = {t: len(i) for t, i in ids.items() if len(i) > 1}
            if doubled:
                bad.append(f"{node.name} got texts again under new ids {doubled}")
        return bad

    async def leftovers(self) -> list[str]:
        """What the stopped nodes still hold and should not."""
        bad = []
        d_state = status(self.d, self.gid)
        for node in self.every:
            await node.stop()
            pending = core_of(node).journal_pending()
            if pending:
                bad.append(f"{node.name} left {len(pending)} in the core's journal")
            rows = dump(node.data_dir, ["inbox", "joins"])
            unread = [x for x in rows["inbox"] if x["state"] == "pending"]
            if unread:
                bad.append(f"{node.name} left {len(unread)} pending in its inbox")
            waiting = {x["invite_id"] for x in rows["joins"] if x["status"] == "pending"}
            kept = [
                f.name
                for f in (node.data_dir / "keys").iterdir()
                if f.name.startswith("join") and f.name.removeprefix("join__") not in waiting
            ]
            if kept:
                bad.append(f"{node.name} kept join secrets {kept}")
        if d_state not in ("active", "leaving", None):
            try:
                core_of(self.d).epoch(base64.urlsafe_b64decode(self.gid + "=="))
            except ac.AgentConnectError:
                pass
            else:
                bad.append(f"d kept the group's keys, its status {d_state}")
        return bad


@pytest.mark.parametrize("case", range(CASES), ids=lambda c: f"case{c}")
async def test_members_agree_after_crashes(
    cluster: Cluster,
    advance: Callable[[float], Awaitable[None]],
    test_seed: int,
    rng: random.Random,  # seeded from the run's seed and the case's name
    case: int,
) -> None:
    run = Run(cluster, advance, rng)
    await run.start()
    try:
        for i in range(STEPS):
            await run.step(i)
        await run.settle()
        bad = run.faults() or await run.leftovers()
        assert not bad, bad
    except BaseException:
        print(f"AC_TEST_SEED={test_seed} case{case}, {run.crashes} crashes:", " ; ".join(run.log))
        raise
