"""A member that reports differing codes leaves the member list, whatever
happens to its leave proposal on the way (SPEC 9.2, 11.5).

A proposal is void once another commit ends its epoch, and the relay refuses
one from an epoch that ended. Each scenario puts one such thing between the
report and the commit of the leave; an ordinary leave goes through the same."""

from __future__ import annotations

import json
from collections.abc import Awaitable, Callable
from typing import Any

import pytest

import agentconnect_core as ac
from agentconnect.relay import b64, unb64
from agentconnect.runtime.engine import UPDATE_AFTER_SECS, canonical, new_msg_id
from agentconnect_harness.cluster import Cluster, Node, advance_until, core_of, on_the_store

GroupFixture = Callable[..., Awaitable[tuple[list[Node], str]]]
pytestmark = pytest.mark.rust_wired


class Held:
    """Keeps back, in order, what the relay sends to one node."""

    def __init__(self, node: Node) -> None:
        self.node = node
        self.frames: list[dict[str, Any]] = []
        self._on = True
        node.proxy.server_filters.append(self._filter)

    def _filter(self, frame: dict[str, Any]) -> list[dict[str, Any]]:
        if self._on:
            self.frames.append(frame)
            return []
        return [frame]

    def has(self, kind: str) -> bool:
        """Whether an envelope of ``kind`` waits here."""
        return any((f.get("env") or {}).get("kind") == kind for f in self.frames)

    def answered(self, answer: str) -> bool:
        """Whether the relay's ``answer`` to the node waits here."""
        return any(f.get("t") == answer for f in self.frames)

    async def release(self) -> None:
        self._on = False
        for frame in self.frames:
            await self.node.proxy.inject(frame)


def _lists(node: Node, group_id: str, member: Node) -> bool:
    info = node.group_info(group_id)
    assert info is not None
    return member.me in {m["identity"] for m in info["members"]}


async def _leave(node: Node, group_id: str, how: str) -> None:
    if how == "mismatch":
        assert await node.sas_mismatch(group_id) == {"status": "left"}
    else:
        assert (await node.leave(group_id))["status"] == "leaving"


async def _gone(cluster: Cluster, a: Node, group_id: str, c: Node) -> None:
    """``c`` leaves ``a``'s member list. The clock moves past the leaver's
    waits between tries, and past the other members' turns to commit."""
    await advance_until(cluster.advance, 20, lambda: not _lists(a, group_id, c))


both = pytest.mark.parametrize("how", ["mismatch", "leave"])


@both
async def test_a_leave_with_nothing_in_the_way_is_committed(
    cluster: Cluster, group: GroupFixture, how: str
) -> None:
    (a, _b, c), gid = await group(3)
    await _leave(c, gid, how)
    await _gone(cluster, a, gid, c)


@both
async def test_a_leave_from_an_epoch_that_ended_is_proposed_again(
    cluster: Cluster, group: GroupFixture, how: str
) -> None:
    """The leaver hasn't merged a commit the relay already took, so the
    relay refuses its proposal."""
    (a, b, c), gid = await group(3)
    epoch = a.epoch(gid)
    held = Held(c)
    await a.remove_member(gid, b.me)
    await a.wait(lambda: a.epoch(gid) == epoch + 1)
    assert c.epoch(gid) == epoch
    await _leave(c, gid, how)
    # The leave waits behind its notice, whose answer is held.
    await a.wait(lambda: held.answered("accepted"))
    await held.release()
    await _gone(cluster, a, gid, c)


@both
async def test_a_leave_another_commit_overtook_is_proposed_again(
    cluster: Cluster, group: GroupFixture, how: str
) -> None:
    """The relay takes the proposal, then a commit without it lands first."""
    (a, b, c), gid = await group(3)
    epoch = a.epoch(gid)
    held = Held(a)
    await _leave(c, gid, how)
    await c.wait(lambda: held.has("proposal"))
    await a.remove_member(gid, b.me)
    await c.wait(lambda: held.answered("accepted"))
    await held.release()
    await a.wait(lambda: a.epoch(gid) == epoch + 1)
    await _gone(cluster, a, gid, c)


@both
async def test_a_leave_waits_for_the_members_own_commit(
    cluster: Cluster, group: GroupFixture, how: str
) -> None:
    """The leaver's own key update waits for its answer: nothing can be
    proposed until it is settled."""
    (a, _b, c), gid = await group(3)
    await cluster.advance(UPDATE_AFTER_SECS + 1)
    epoch = a.epoch(gid)
    held = Held(c)
    await c.send(gid, {"text": "renews the keys first"})
    await a.wait(lambda: a.epoch(gid) == epoch + 1)
    assert c.epoch(gid) == epoch
    await _leave(c, gid, how)
    await held.release()
    await _gone(cluster, a, gid, c)


@both
@pytest.mark.parametrize("moved", [False, True], ids=["quiet", "commit"])
async def test_a_leave_started_offline_is_sent_after_the_reconnect(
    cluster: Cluster, group: GroupFixture, how: str, moved: bool
) -> None:
    (a, b, c), gid = await group(3)
    epoch = a.epoch(gid)
    await c.proxy.cut()
    await c.proxy.wait_no_sessions()
    if moved:
        await a.remove_member(gid, b.me)
        await a.wait(lambda: a.epoch(gid) == epoch + 1)
    await _leave(c, gid, how)
    c.proxy.heal()
    await _gone(cluster, a, gid, c)


@both
async def test_a_leave_the_relay_failed_on_is_sent_again(
    cluster: Cluster, group: GroupFixture, how: str
) -> None:
    """``internal`` says nothing about the proposal: it is tried again
    without waiting for the group's next commit."""
    (a, _b, c), gid = await group(3)
    c.proxy.fail_next("send", "internal", "proposal")
    await _leave(c, gid, how)
    await _gone(cluster, a, gid, c)


# -- a commit of the member's own whose answer is unknown ------------------------


def _leave_state(node: Node, group_id: str) -> str | None:
    info = node.group_info(group_id)
    leave = None if info is None else info["mismatch_leave"]
    return None if leave is None else str(leave["state"])


def _told(node: Node, group_id: str) -> list[str]:
    return [str(e["outcome"]) for e in node.human_events(group_id, "mismatch_leave")]


async def _own_commit_unanswered(cluster: Cluster, a: Node, c: Node, gid: str) -> None:
    """``c`` sent a key update the relay took and ``a`` applied; its answer
    and its fan-out copy are held back."""
    await cluster.advance(UPDATE_AFTER_SECS + 1)
    epoch = a.epoch(gid)
    Held(c)
    await c.send(gid, {"text": "renews the keys first"})
    await a.wait(lambda: a.epoch(gid) == epoch + 1)
    assert c.epoch(gid) == epoch


@pytest.mark.parametrize("repeat", ["accepted", "epoch_conflict"])
async def test_a_taken_commit_whose_answer_was_lost_isnt_dropped(
    cluster: Cluster, group: GroupFixture, repeat: str
) -> None:
    """The node restarts before the answer came. The repeat is answered, or
    refused by a relay that forgot the commit: then its own copy, which
    comes after the refusal, says that it was taken."""
    (a, _b, c), gid = await group(3)
    await _own_commit_unanswered(cluster, a, c, gid)
    await _leave(c, gid, "mismatch")
    await c.stop()
    await c.proxy.wait_no_sessions()
    c.proxy.server_filters.clear()
    copies: list[dict[str, Any]] = []
    repeats: list[dict[str, Any]] = []

    def note_repeat(frame: dict[str, Any]) -> list[dict[str, Any]]:
        if (frame.get("env") or {}).get("kind") == "commit":
            repeats.append(frame)
        return [frame]

    refused = repeat == "epoch_conflict"
    if refused:
        c.proxy.client_filters.append(note_repeat)
        c.proxy.fail_next("send", "epoch_conflict", "commit")

        def hold_copy(frame: dict[str, Any]) -> list[dict[str, Any]]:
            env = frame.get("env") or {}
            if frame.get("t") == "deliver" and env.get("kind") == "commit":
                copies.append(frame)
                return []
            return [frame]

        c.proxy.server_filters.append(hold_copy)
    await c.start()
    if refused:
        await advance_until(
            cluster.advance,
            20,
            lambda: bool(repeats) and bool(copies),
        )
        await cluster.advance(600)  # past any wait between tries
        assert len(repeats) == 1, "a refused repeat isn't sent again"
        assert _leave_state(c, gid) == "pending", "the refusal decides nothing"
        c.proxy.server_filters.clear()
        await c.proxy.inject(copies[0])
    await _gone(cluster, a, gid, c)
    await c.wait(lambda: _told(c, gid) == ["through"])


async def test_a_commit_the_relay_never_got_is_sent_again(
    cluster: Cluster, group: GroupFixture
) -> None:
    (a, _b, c), gid = await group(3)
    await cluster.advance(UPDATE_AFTER_SECS + 1)
    epoch = a.epoch(gid)
    lost: list[dict[str, Any]] = []

    def swallow(frame: dict[str, Any]) -> list[dict[str, Any]]:
        if not lost and (frame.get("env") or {}).get("kind") == "commit":
            lost.append(frame)
            return []
        return [frame]

    c.proxy.client_filters.append(swallow)
    await c.send(gid, {"text": "renews the keys first"})
    await c.wait(lambda: bool(lost))
    await _leave(c, gid, "mismatch")
    await _gone(cluster, a, gid, c)
    assert a.epoch(gid) == epoch + 2, "the update, then the leave"


# -- the limit, restarts and what ends the leave ----------------------------------

DAY = 24 * 3600


async def test_the_limit_counts_from_the_report_through_a_restart(
    cluster: Cluster, group: GroupFixture
) -> None:
    """The relay can't be reached: 24 hours after the report, not after the
    restart, the leave ends and the human is told."""
    (a, _b, c), gid = await group(3)
    await c.proxy.cut()
    await c.proxy.wait_no_sessions()
    await _leave(c, gid, "mismatch")
    await cluster.advance(DAY // 2)
    await c.stop()
    await c.start(offline=True)
    assert _leave_state(c, gid) == "pending"
    await cluster.advance(DAY // 2 - 60)
    assert _told(c, gid) == []
    await cluster.advance(61, until=lambda: _told(c, gid) == ["timed_out"])
    assert _leave_state(c, gid) == "timed_out"
    c.proxy.heal()
    assert _lists(a, gid, c), "nothing was sent"


async def test_a_limit_that_passed_while_stopped_ends_the_leave_at_start(
    cluster: Cluster, group: GroupFixture
) -> None:
    (_a, _b, c), gid = await group(3)
    await c.proxy.cut()
    await c.proxy.wait_no_sessions()
    await _leave(c, gid, "mismatch")
    await c.stop()
    await cluster.advance(DAY + 1)
    await c.start(offline=True)
    assert _told(c, gid) == ["timed_out"]


async def test_an_old_commit_delivered_again_ends_nothing(
    cluster: Cluster, group: GroupFixture
) -> None:
    (a, b, c), gid = await group(3)
    epoch = a.epoch(gid)
    await a.remove_member(gid, b.me)
    await cluster.settle(gid, epoch + 1)
    old = c.proxy.last_delivered("commit")
    c.proxy.fail_next("send", "internal", "proposal")
    await _leave(c, gid, "mismatch")
    again = {**old, "env": {**old["env"], "msg_id": "again-0000000000000000"}}
    await c.proxy.inject(again)
    await _gone(cluster, a, gid, c)
    await c.wait(lambda: _told(c, gid) == ["through"])


async def test_a_commit_the_member_cant_follow_ends_the_leave(
    cluster: Cluster, group: GroupFixture
) -> None:
    """The relay withholds one commit; the next one is of an epoch the
    member never reached."""
    (a, b, c), gid = await group(3)
    epoch = a.epoch(gid)
    c.proxy.client_filters.append(
        lambda f: [] if (f.get("env") or {}).get("kind") == "proposal" else [f]
    )
    c.proxy.drop_deliveries(lambda env: env["kind"] == "commit" and env["epoch"] == epoch)
    await _leave(c, gid, "mismatch")
    await a.remove_member(gid, b.me)
    await a.wait(lambda: a.epoch(gid) == epoch + 1)
    d = await cluster.node()
    await d.accept_invite((await a.create_invite(gid))["url"])
    await c.wait(lambda: _told(c, gid) == ["cannot_follow"])


async def test_a_member_made_the_owner_while_it_leaves_hands_over_first(
    cluster: Cluster, group: GroupFixture
) -> None:
    (a, _b, c), gid = await group(3)
    epoch = a.epoch(gid)
    held = Held(c)
    await a.transfer_ownership(gid, c.me)
    await a.wait(lambda: a.epoch(gid) == epoch + 1)
    assert c.epoch(gid) == epoch, "the report comes before the news"
    await _leave(c, gid, "mismatch")
    await held.release()
    # The hand-over waits a bounded time on the test clock for the relay's
    # answer: the clock stands still until the leave follows it.
    await a.wait(lambda: bool(a.adapter.of_type("member_leaving")))
    await _gone(cluster, a, gid, c)
    await c.wait(lambda: _told(c, gid) == ["through"])


# -- what each side sees ------------------------------------------------------------


async def test_nothing_passes_while_the_leave_is_pending(
    cluster: Cluster, group: GroupFixture
) -> None:
    """Also after a restart: the agent hears nothing of the group, what it
    sends is refused, and the owner sees that the member asked to leave."""
    (a, b, c), gid = await group(3)
    held = Held(a)
    await _leave(c, gid, "mismatch")
    await c.wait(lambda: held.has("proposal"))
    assert held.has("application"), "control.leave came first"
    kinds = [(f.get("env") or {}).get("kind") for f in held.frames]
    assert kinds.index("application") < kinds.index("proposal")
    assert "commit" not in kinds, "no key update"
    await c.restart()
    before = len(c.adapter.deliveries)
    await b.send(gid, {"text": "still here"})
    with pytest.raises(Exception, match="no such active group"):
        await c.send(gid, {"text": "from the agent"})
    assert _leave_state(c, gid) == "pending"
    await held.release()
    await _gone(cluster, a, gid, c)
    await c.wait(lambda: _told(c, gid) == ["through"])
    assert len(c.adapter.deliveries) == before
    assert not c.adapter.of_type("mismatch_leave"), "the human's only"
    assert "member_leaving" in [e.type for e in a.adapter.events]


# -- commits followed while the leave is pending ------------------------------------


def _holds_state(node: Node, group_id: str) -> bool:
    """Whether the stopped ``node``'s core still holds the group."""
    try:
        core_of(node).epoch(unb64(group_id))
    except ac.AgentConnectError:
        return False
    return True


async def test_the_groups_state_is_erased_with_the_removal(
    cluster: Cluster, group: GroupFixture
) -> None:
    (a, _b, c), gid = await group(3)
    held = Held(a)
    await _leave(c, gid, "mismatch")
    await c.wait(lambda: held.has("proposal"))
    await c.stop()
    assert _holds_state(c, gid), "kept to propose again"
    await c.start()
    await held.release()
    await _gone(cluster, a, gid, c)
    await c.wait(lambda: _told(c, gid) == ["through"])
    await c.stop()
    assert not _holds_state(c, gid)


async def test_the_groups_state_is_erased_at_the_limit(
    cluster: Cluster, group: GroupFixture
) -> None:
    (_a, _b, c), gid = await group(3)
    await c.proxy.cut()
    await c.proxy.wait_no_sessions()
    await _leave(c, gid, "mismatch")
    await c.stop()
    assert _holds_state(c, gid)
    await cluster.advance(DAY + 1)
    await c.start(offline=True)
    await c.stop()
    assert not _holds_state(c, gid)


@pytest.mark.parametrize(
    "value",
    ["{", "[]", '{"state": "another", "until": 1}', '{"state": "pending", "until": 9999999999}'],
    ids=["cut-off", "no-object", "unknown-state", "half"],
)
async def test_a_record_that_makes_no_sense_ends_the_leave_and_says_so(
    cluster: Cluster, group: GroupFixture, value: str
) -> None:
    """The node starts, erases the group's state and tells the human."""
    (_a, _b, c), gid = await group(3)
    await c.proxy.cut()
    await c.proxy.wait_no_sessions()
    await _leave(c, gid, "mismatch")
    await c.stop()
    assert _holds_state(c, gid)
    on_the_store(c, "UPDATE kv SET value = ? WHERE key = ?", value, f"mismatch_leave/{gid}")
    await c.start(offline=True)
    assert _told(c, gid) == ["cannot_follow"]
    assert _leave_state(c, gid) == "cannot_follow"
    await c.stop()
    assert not _holds_state(c, gid)


async def test_a_store_that_cant_be_read_ends_no_leave(
    cluster: Cluster, group: GroupFixture
) -> None:
    """The start fails and deletes nothing; the leave goes on once the store
    reads again."""
    (a, _b, c), gid = await group(3)
    await c.proxy.cut()
    await c.proxy.wait_no_sessions()
    await _leave(c, gid, "mismatch")
    await c.stop()
    on_the_store(c, "ALTER TABLE kv RENAME COLUMN value TO away")
    with pytest.raises(Exception, match=r"value|database"):
        await c.start(offline=True)
    await c.stop()
    assert _holds_state(c, gid)
    on_the_store(c, "ALTER TABLE kv RENAME COLUMN away TO value")
    await c.start(offline=True)
    assert _leave_state(c, gid) == "pending"
    c.proxy.heal()
    await _gone(cluster, a, gid, c)


async def test_a_relabelled_commit_isnt_followed_and_the_real_one_is(
    cluster: Cluster, group: GroupFixture
) -> None:
    """SPEC 7.1 holds here too: the relay names another member as the sender."""
    (a, b, c), gid = await group(3)
    epoch = a.epoch(gid)
    c.proxy.fail_next("send", "internal", "proposal")

    def relabel(frame: dict[str, Any]) -> list[dict[str, Any]]:
        env = frame.get("env") or {}
        if frame.get("t") != "deliver" or env.get("kind") != "commit":
            return [frame]
        return [{**frame, "env": {**env, "sender": b.mailbox}}, frame]

    c.proxy.server_filters.append(relabel)
    await _leave(c, gid, "mismatch")
    await a.remove_member(gid, b.me)
    await a.wait(lambda: a.epoch(gid) >= epoch + 1)
    await _gone(cluster, a, gid, c)
    await c.wait(lambda: _told(c, gid) == ["through"])


def _sends_as(m: Node, group_id: str, kind: str, ct: bytes, epoch: int) -> str:
    """The member ``m`` sends ``ct`` to the group in an envelope of ``kind``;
    its message id."""
    msg_id = new_msg_id()
    env = {
        "v": 0,
        "kind": kind,
        "group_id": group_id,
        "epoch": epoch,
        "msg_id": msg_id,
        "sender": m.mailbox,
        "ct": b64(ct),
    }
    m.daemon._enqueue("frame", None, {"frame": {"t": "send", "env": env}, "msg_id": msg_id})
    return msg_id


async def _with_a_member_of_its_own_mind(cluster: Cluster) -> tuple[Node, Node, Node, str]:
    """The owner, a member whose core the test drives, the leaver, whose
    proposals are lost for now, and their group."""
    a = await cluster.node()
    gid = await a.create_group("Harness", "Exercise the daemon")
    await a.idle()
    m = await cluster.node(host=cluster.python_host)
    c = await cluster.node()
    await cluster.invite(a, m, gid)
    await cluster.invite(a, c, gid)
    await cluster.settle(gid, a.epoch(gid))
    c.proxy.client_filters.append(
        lambda f: [] if (f.get("env") or {}).get("kind") == "proposal" else [f]
    )
    await _leave(c, gid, "mismatch")
    return a, m, c, gid


@pytest.mark.parametrize("broken", [False, True], ids=["valid", "broken"])
async def test_a_commit_under_another_label_isnt_followed(cluster: Cluster, broken: bool) -> None:
    """SPEC 7.1: a member labels its commit an application message, so the
    relay passes it on outside its order and every member drops it. The
    leaver does too, and its leave goes through."""
    a, m, c, gid = await _with_a_member_of_its_own_mind(cluster)
    epoch = m.epoch(gid)
    out = m.daemon.client._commit_unchecked_for_testing(unb64(gid), [], [], None, None)
    ct = bytearray(out["commit"])
    if broken:
        ct[-1] ^= 1
    acks: list[str] = []

    def acked(frame: dict[str, Any]) -> list[dict[str, Any]]:
        if frame.get("t") == "ack":
            acks.append(json.dumps(frame))
        return [frame]

    c.proxy.client_filters.append(acked)
    msg_id = _sends_as(m, gid, "application", bytes(ct), epoch)
    await c.wait(lambda: any(msg_id in ack for ack in acks))
    assert _leave_state(c, gid) == "pending"
    c.proxy.client_filters.clear()
    await _gone(cluster, a, gid, c)
    await c.wait(lambda: _told(c, gid) == ["through"])


async def test_other_content_labelled_a_commit_ends_the_leave(cluster: Cluster) -> None:
    """The relay took it as the epoch's commit, and nobody can merge it: the
    leaver is told now, not after a day."""
    _a, m, c, gid = await _with_a_member_of_its_own_mind(cluster)
    epoch = m.epoch(gid)
    _sends_as(m, gid, "commit", m.daemon.client.propose_leave(unb64(gid)), epoch)
    await c.wait(lambda: _told(c, gid) == ["cannot_follow"])


@pytest.mark.parametrize("merged", [False, True], ids=["before", "right after the removal"])
async def test_a_core_that_cant_be_read_isnt_a_removal(cluster: Cluster, merged: bool) -> None:
    """A failure that may pass says nothing about the membership: the human
    isn't told the leave went through until it did."""
    a = await cluster.node()
    gid = await a.create_group("Harness", "Exercise the daemon")
    await a.idle()
    c = await cluster.node(host=cluster.python_host)
    await cluster.invite(a, c, gid)
    await c.proxy.cut()
    await c.proxy.wait_no_sessions()
    await _leave(c, gid, "mismatch")
    real = c.daemon.client

    class Failing:
        """The core, whose list of members can't be read once."""

        armed = not merged
        failed = False

        def __getattr__(self, name: str) -> Any:
            return getattr(real, name)

        def process(self, *args: Any, **kwargs: Any) -> Any:
            out = real.process(*args, **kwargs)
            self.armed = True
            return out

        def members(self, group_id: bytes) -> Any:
            if self.armed and not self.failed:
                self.failed = True
                error = ac.AgentConnectError("the store is locked")
                error.kind = "transient"
                raise error
            return real.members(group_id)

    failing = Failing()
    c.daemon.client = failing  # ty: ignore[invalid-assignment]
    c.proxy.heal()
    await advance_until(cluster.advance, 20, lambda: _told(c, gid) != [])
    assert failing.failed
    assert _told(c, gid) == ["through"]
    # The owner may merge its own commit a moment after the leaver; the
    # clock stands still, so nothing else removes the leaver meanwhile.
    await a.wait(lambda: not _lists(a, gid, c))


async def test_a_commit_the_policy_forbids_isnt_followed(cluster: Cluster) -> None:
    """The group policy is enforced on every commit (SPEC 9.2), also on one
    followed for the leave alone: a member that may not change the policy
    makes itself the owner. The commit isn't merged, and since the relay
    ordered it, the leaver can't follow the group past it: the leave ends
    and the human is told."""
    a = await cluster.node()
    gid = await a.create_group("Harness", "Exercise the daemon")
    await a.idle()
    m = await cluster.node(host=cluster.python_host)
    c = await cluster.node()
    await cluster.invite(a, m, gid)
    await cluster.invite(a, c, gid)
    c.proxy.client_filters.append(
        lambda f: [] if (f.get("env") or {}).get("kind") == "proposal" else [f]
    )
    await _leave(c, gid, "mismatch")
    client = m.daemon.client
    policy = {**json.loads(client.policy(unb64(gid))), "owner": m.me}
    m.unchecked_commit(gid, policy=canonical(policy), meta=client.meta(unb64(gid)))
    await c.wait(lambda: _told(c, gid) == ["cannot_follow"])
    assert not c.adapter.of_type("unauthorized_commit"), "nothing reaches the agent"
    await c.stop()
    assert not _holds_state(c, gid)


async def test_a_rejoin_ends_the_leave_and_isnt_left(cluster: Cluster, group: GroupFixture) -> None:
    (a, _b, c), gid = await group(3)
    held = Held(a)
    await _leave(c, gid, "mismatch")
    await c.wait(lambda: held.has("proposal"))
    # Removed by hand before the leave was committed, and invited again.
    await a.remove_member(gid, c.me)
    await held.release()
    await _gone(cluster, a, gid, c)
    url = (await a.create_invite(gid))["url"]
    await c.accept_invite(url, rejoin=gid)
    await c.wait(lambda: (c.group_info(gid) or {}).get("status") == "active")
    assert _leave_state(c, gid) is None
    await cluster.advance(DAY + 1)
    await c.idle()
    assert _lists(a, gid, c), "the new membership stays"
    await a.send(gid, {"text": "welcome back"}, to=[c.me])
    assert await c.wait_texts(gid, 1) == ["welcome back"]


async def test_the_owners_leave_after_its_hand_over_is_tried_again(
    cluster: Cluster, group: GroupFixture
) -> None:
    (a, b, c), gid = await group(3)
    a.proxy.fail_next("send", "internal", "proposal")
    await _leave(a, gid, "mismatch")
    await _gone(cluster, b, gid, a)
    await a.wait(lambda: _told(a, gid) == ["through"])
    await cluster.settle(gid, b.epoch(gid))
    (alert,) = a.human_events(gid, "sas_mismatch")
    assert alert["transfer"]["confirmed"] is True
    assert "at" not in alert
    assert _lists(c, gid, b)
