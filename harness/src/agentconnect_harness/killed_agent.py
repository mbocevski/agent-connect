"""An embedded agent in a process of its own, for a scenario to kill.

``python -m agentconnect_harness.killed_agent <die> <config> <data dir> [invite]``

With ``die`` ``message`` or ``event``, the process kills itself (SIGKILL)
right after the SDK recorded the first one as handled, so before the runtime
hears of it; with ``never`` it runs until SIGTERM.

Each line on stdout is a JSON list: ``["ready", identity]``,
``["message", id, text]`` and ``["event", id]`` as a handler gets one, and
``["repeat", id]`` for one handed over again that no handler gets.
"""

from __future__ import annotations

import asyncio
import json
import os
import signal
import sys
from pathlib import Path
from typing import override

from agentconnect_sdk import AgentConnect, Event, Group, Message, embedded


def say(*what: str) -> None:
    print(json.dumps(what), flush=True)


async def main(die: str, config: str, data_dir: str, *invite: str) -> None:
    doomed: list[str] = []

    class Deduper(embedded.StoredDeduper):
        @override
        def claim(self, key: str) -> bool:
            claimed = super().claim(key)
            if not claimed and not self.in_flight(key):  # handled before
                say("repeat", json.loads(key)[-1])  # its msg_id or event_id
            return claimed

        @override
        def done(self, key: str) -> None:
            super().done(key)
            if json.loads(key)[-1] in doomed:
                os.kill(os.getpid(), signal.SIGKILL)

    embedded.StoredDeduper = Deduper  # ty: ignore[invalid-assignment]
    sdk = AgentConnect.embedded(data_dir=Path(data_dir), config=Path(config))

    @sdk.on_message
    async def message(msg: Message, _group: Group) -> None:
        say("message", msg.msg_id, msg.raw_text)
        if die == "message":
            doomed.append(msg.msg_id)

    @sdk.on_event
    async def event(event: Event, _group: Group | None) -> None:
        say("event", event.event_id)
        if die == "event":
            doomed.append(event.event_id)

    stop = asyncio.Event()
    asyncio.get_running_loop().add_signal_handler(signal.SIGTERM, stop.set)
    async with sdk:
        for url in invite:
            await sdk.accept(url)
        say("ready", (await sdk.status())["identity"])
        serving = asyncio.ensure_future(sdk.serve())
        await stop.wait()
        serving.cancel()
        await asyncio.gather(serving, return_exceptions=True)


if __name__ == "__main__":
    asyncio.run(main(*sys.argv[1:]))
