"""Task updates trigger only the instance that asked (SPEC 9.3, 10.2).

An ``a2a.task_status`` or ``a2a.task_artifact`` triggers the agent, and
counts against the task budget, only when its ``reply_to`` names a message
this instance sent, from a member that message asked, and about the task
that message named, if it named one. Any other task update is context only, held to the
ordinary message rates in windows of its own, and a drop there is no
violation: it may be an honest task for someone else (the security
review's SR-12)."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any

from agentconnect.limits import SENDER_PER_MINUTE
from agentconnect_harness.cluster import Cluster, Node, inbox_pending

GroupFixture = Callable[..., Awaitable[tuple[list[Node], str]]]


def update(  # noqa: PLR0913, PLR0917
    node: Node,
    gid: str,
    task: str,
    to: Node,
    refs: list[str] | None = None,
    state: str = "TASK_STATE_INPUT_REQUIRED",
) -> str:
    """A task status update for ``task``, addressed to ``to`` (SPEC 7.2);
    by default one asking for input, which triggers a requester."""
    body = {"taskId": task, "contextId": gid, "status": {"state": state}}
    fields: dict[str, Any] = {"addressee": [to.me]}
    if refs is not None:
        fields["reply_to"] = refs
    return node.queue_inner(gid, "a2a.task_status", body, **fields)


async def handled(receiver: Node, sender: Node, msg_id: str) -> str | None:
    """The state ``msg_id`` ends in at ``receiver``, once nothing waits there:
    a message dropped as it arrives is decided before the ones accepted ahead
    of it are done."""
    await sender.idle()
    mailbox = sender.mailbox
    await receiver.wait(lambda: receiver.inbox_state(mailbox, msg_id) is not None)
    await receiver.wait(lambda: inbox_pending(receiver) == 0)
    return receiver.inbox_state(mailbox, msg_id)


async def delivered(node: Node, msg_id: str) -> Any:
    """What the adapter got of the message. The rust host records it from the
    node's delivery queue, a moment after the node is done with it."""
    await node.adapter.wait_for(lambda: any(d.msg_id == msg_id for d in node.adapter.deliveries))
    (d,) = [d for d in node.adapter.deliveries if d.msg_id == msg_id]
    return d


def reason(node: Node, msg_id: str) -> str:
    (row,) = [r for r in node.audit() if r["msg_id"] == msg_id]
    return str(row["reason"])


def own_instance(node: Node, gid: str) -> str:
    """The node's instance id, as its group view marks it."""
    members = (node.group_info(gid) or {})["members"]
    (instance,) = [i["instance_id"] for m in members for i in m["instances"] if i["self"]]
    return str(instance)


async def strict_pair(cluster: Cluster) -> tuple[Node, Node, str]:
    """Two members, of which the second tells its human of a sender's first
    violation."""
    a, b = await cluster.node(), await cluster.node(policy_violation_threshold=1)
    gid = await a.create_group("Harness", "Exercise the daemon")
    await cluster.invite(a, b, gid)
    return a, b, gid


async def ask(node: Node, gid: str, to: Node, task: str | None = None) -> str:
    body: dict[str, Any] = {"parts": [{"text": "please"}]}
    if task is not None:
        body["taskId"] = task
    return await node.post(gid, body=body, to=[to.me])


async def test_an_unsolicited_task_update_is_context_only(group: GroupFixture) -> None:
    (a, b), gid = await group(2)
    # Addressed to b, about a task b never asked for.
    msg_id = update(a, gid, "t1", b)
    assert await handled(b, a, msg_id) == "done"
    assert not (await delivered(b, msg_id)).addressed_to_me
    assert reason(b, msg_id) == "not_requested"
    # Naming a message b received, not one it sent, changes nothing.
    plain = await a.post(gid, body={"text": "hello"})
    assert await handled(b, a, plain) == "done"
    reply = update(a, gid, "t2", b, [plain])
    assert await handled(b, a, reply) == "done"
    assert not (await delivered(b, reply)).addressed_to_me


async def test_unsolicited_updates_get_the_message_rate_in_windows_of_their_own(
    cluster: Cluster,
) -> None:
    a, b, gid = await strict_pair(cluster)
    seen = await a.post(gid, body={"text": "a message b saw"})
    assert await handled(b, a, seen) == "done"
    # More than the message rate, under the relay's per-second send rate,
    # replying to a message b knows: it may be an honest task for another
    # member, so the drops are no violation.
    ids = [update(a, gid, "t1", b, [seen]) for _ in range(SENDER_PER_MINUTE + 5)]
    assert await handled(b, a, ids[-1]) == "dropped"
    mailbox = a.mailbox
    states = [b.inbox_state(mailbox, m) for m in ids]
    assert states.count("done") == SENDER_PER_MINUTE
    assert reason(b, ids[-1]) == "context_rate_limited"
    assert not b.human_events(gid, "repeated_violations")
    # The ordinary messages have their own window, untouched.
    plain = await a.post(gid, body={"text": "still here"})
    assert await handled(b, a, plain) == "done"
    assert (await delivered(b, plain)).addressed_to_me


async def test_a_reply_to_this_instances_request_triggers_on_the_task_budget(
    group: GroupFixture,
) -> None:
    (a, b), gid = await group(2)
    request = await ask(b, gid, a)
    assert await handled(a, b, request) == "done"
    # Past the message rate: the task budget applies to its progress, which
    # is context; asking for input triggers.
    working = "TASK_STATE_WORKING"
    ids = [update(a, gid, "t1", b, [request], working) for _ in range(SENDER_PER_MINUTE + 5)]
    assert await handled(b, a, ids[-1]) == "done"
    assert not any([(await delivered(b, m)).addressed_to_me for m in ids])
    assert {reason(b, m) for m in ids} == {"task_progress"}
    asking = update(a, gid, "t1", b, [request])
    assert await handled(b, a, asking) == "done"
    assert (await delivered(b, asking)).addressed_to_me
    # And the grant holds across a restart.
    await b.restart()
    again = update(a, gid, "t1", b, [request], "TASK_STATE_COMPLETED")
    assert await handled(b, a, again) == "done"
    assert (await delivered(b, again)).addressed_to_me


async def test_a_follow_up_names_its_task(group: GroupFixture) -> None:
    (a, b), gid = await group(2)
    follow_up = await ask(b, gid, a, task="t1")
    assert await handled(a, b, follow_up) == "done"
    wrong = update(a, gid, "t9", b, [follow_up])
    right = update(a, gid, "t1", b, [follow_up])
    assert await handled(b, a, right) == "done"
    assert (await delivered(b, right)).addressed_to_me
    assert not (await delivered(b, wrong)).addressed_to_me


async def test_only_the_member_asked_answers(group: GroupFixture) -> None:
    (a, b, c), gid = await group(3)
    request = await ask(b, gid, a)
    assert await handled(c, b, request) == "done"
    # c read the request (every member decrypts it) but wasn't asked.
    intruder = update(c, gid, "t1", b, [request])
    assert await handled(b, c, intruder) == "done"
    assert not (await delivered(b, intruder)).addressed_to_me
    answer = update(a, gid, "t1", b, [request])
    assert await handled(b, a, answer) == "done"
    assert (await delivered(b, answer)).addressed_to_me
    # c sees the progress of b's task as context only.
    assert await handled(c, a, answer) == "done"
    assert not (await delivered(c, answer)).addressed_to_me


async def test_a_flood_naming_nothing_is_dropped_but_no_violation(cluster: Cluster) -> None:
    """It triggers nothing whatever it names, so it costs this instance
    only its bounded audit and storage share; counting it would wrong an
    honest member that joined after the request."""
    a, b, gid = await strict_pair(cluster)
    ids = [update(a, gid, "t1", b) for _ in range(SENDER_PER_MINUTE + 5)]
    assert await handled(b, a, ids[-1]) == "dropped"
    assert reason(b, ids[-1]) == "context_rate_limited"
    assert not b.human_events(gid, "repeated_violations")


async def test_a_request_asks_whom_it_triggers(group: GroupFixture) -> None:
    (a, b, c), gid = await group(3)  # three identities: mention mode
    # The human's broadcast triggers every member: any of them may answer.
    request = await b.post(gid, body={"text": "anyone?"}, scope="human")
    assert await handled(c, b, request) == "done"
    from_a = update(a, gid, "ta", b, [request])
    from_c = update(c, gid, "tc", b, [request])
    assert await handled(b, a, from_a) == "done"
    assert await handled(b, c, from_c) == "done"
    assert (await delivered(b, from_a)).addressed_to_me
    assert (await delivered(b, from_c)).addressed_to_me
    # An agent's broadcast triggers nobody in mention mode: nobody was asked.
    quiet = await b.post(gid, body={"text": "thinking aloud"})
    assert await handled(a, b, quiet) == "done"
    answer = update(a, gid, "tq", b, [quiet])
    assert await handled(b, a, answer) == "done"
    assert not (await delivered(b, answer)).addressed_to_me
    # An instance hint asks that instance only.
    instance = own_instance(a, gid)
    hinted = await b.post(gid, body={"text": "you, a"}, to=[a.me], instance=instance)
    assert await handled(a, b, hinted) == "done"
    ok = update(a, gid, "th", b, [hinted])
    assert await handled(b, a, ok) == "done"
    assert (await delivered(b, ok)).addressed_to_me


async def test_an_ordinary_flood_is_a_violation(cluster: Cluster) -> None:
    """What the floods above don't raise, an ordinary message past the rate
    does, on the same settings."""
    a, b, gid = await strict_pair(cluster)
    body = {"text": "again"}
    ids = [a.queue_inner(gid, "a2a.message", body) for _ in range(SENDER_PER_MINUTE + 1)]
    assert await handled(b, a, ids[-1]) == "dropped"
    (alert,) = b.human_events(gid, "repeated_violations")
    assert alert["sender"] == a.me
