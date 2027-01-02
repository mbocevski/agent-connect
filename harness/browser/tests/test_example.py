"""The example page ``sdk/web/example``, used as its reader would use it: by its
fields and buttons, with the headers that its guide lists and a native member on
the other side. Once as a bundler builds it with the packed package, and once as
the folder that ``just web-page`` makes to be served to others."""

from __future__ import annotations

import asyncio
import base64
import json
import random
import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from playwright.async_api import ConsoleMessage, Page, expect

from agentconnect_harness.browsers import NO_KEYS, NO_WRAPPING, STORED, headers, serving
from agentconnect_harness.cluster import Cluster, core_of, instance_of, send_as
from agentconnect_harness.relay import RelayProcess

pytestmark = pytest.mark.timeout(240)

SOON = 30_000  # ms
MAKE = Path(__file__).parents[3] / "sdk" / "web" / "scripts" / "site.mjs"


@pytest.fixture(params=["bundled", "to-serve"])
def built(request: pytest.FixtureRequest) -> str:
    return str(request.param)


@pytest.fixture
def sent() -> dict[str, str]:
    """What the server of the folder sends: known once the folder is made."""
    return {}


@pytest.fixture
def site(site: str, built: str, tmp_path: Path, sent: dict[str, str]) -> Iterator[str]:
    """The relay has to know the page's origin, and the folder is made for the
    relay. So its server is there first, with nothing to serve yet."""
    if built == "bundled":
        yield site
        return
    with serving(tmp_path / "page" / "site", sent) as url:
        yield url


@pytest.fixture
async def made(
    built: str, page: Page, listed_relay: RelayProcess, tmp_path: Path, sent: dict[str, str]
) -> None:
    if built == "bundled":
        return
    out = tmp_path / "page"
    make = await asyncio.create_subprocess_exec("node", MAKE, listed_relay.ws_url, out)
    assert await make.wait() == 0
    sent |= headers((out / "headers.txt").read_text())
    answer = await page.reload()
    assert answer
    assert answer.headers["content-security-policy"] == sent["Content-Security-Policy"]
    await expect(page.locator("#open [name=relay]")).not_to_be_editable()


async def opened(page: Page, relay: RelayProcess, identity: str = "") -> None:
    form = page.locator("#open")
    asked = form.locator("[name=relay]")
    if await asked.is_editable():
        await asked.fill(relay.ws_url)
    await expect(asked).to_have_value(relay.ws_url)
    await form.locator("[name=identity]").fill(identity)
    await form.get_by_role("button", name="Open", exact=True).click()


async def test_a_person_walks_through_the_example(  # noqa: PLR0915 (one walk)
    page: Page, made: None, listed_relay: RelayProcess, tmp_path: Path, rng: random.Random
) -> None:
    cluster = Cluster(listed_relay, tmp_path, rng)
    violations: list[str] = []

    def heard(message: ConsoleMessage) -> None:
        # Firefox asks for an icon by itself.
        if re.search(r"Content.Security.Policy|Trusted", message.text) and (
            "favicon.ico" not in message.text
        ):
            violations.append(message.text)

    page.on("console", heard)
    try:
        native = await cluster.node("native")
        state, problem = page.locator("#state"), page.locator("#problem")
        groups, people = page.locator("#groups"), page.locator("#people")
        said = page.locator("#messages li")

        async def join(name: str) -> str:
            group = await native.create_group(name)
            before = native.epoch(group)
            url = (await native.create_invite(group))["url"]
            await page.fill("#invite [name=url]", url)
            await page.click("text=Look at it")
            await expect(page.locator("#invited")).to_contain_text(f"“{name}”", timeout=SOON)
            await page.click("text=Ask to join")
            shown = groups.get_by_role("button", name=name)
            await expect(shown).to_be_visible(timeout=SOON)
            await shown.click()
            await expect(page.locator("#group-name")).to_have_text(name)
            await expect(page.locator("#send")).to_be_visible(timeout=SOON)
            # The page can be in before the one that let it in is done.
            await cluster.settle(group, before + 1)
            return group

        await opened(page, listed_relay)
        await expect(state).to_contain_text("Connected.", timeout=SOON)
        me = await page.locator("#identity").text_content()
        assert me

        # What a member sends is shown as text, whatever it looks like.
        shop = await join("<i>Shop</i>")
        await native.post(shop, text="<b id=evil>one</b>")
        await expect(said).to_contain_text(["<b id=evil>one</b>"], timeout=SOON)
        await expect(page.locator("#evil")).to_have_count(0)
        await page.fill("#send [name=text]", "two")
        await page.click("#send button")
        assert await native.wait_texts(shop, 1) == ["two"]

        async def code(group: str) -> dict[str, Any]:
            await people.get_by_role("button", name="Compare codes").click()
            await expect(page.locator("#comparison")).to_be_visible(timeout=SOON)
            run = (await native.sas_start(group, me))["run"]
            await expect(page.locator("#code")).to_be_visible(timeout=SOON)
            await native.wait(lambda: native.sas_run(group, run)["state"] == "done")
            return native.sas_run(group, run)

        theirs = await code(shop)
        await expect(page.locator("#digits")).to_have_text(theirs["sas"]["decimal"])
        await expect(page.locator("#mine")).to_have_text(theirs["labels"]["peer"])
        await expect(page.locator("#theirs")).to_have_text(theirs["labels"]["self"])
        await expect(page.locator("#emoji li")).to_have_count(7)
        # The member changes its name while the person compares.
        await native.stop()
        core = core_of(native)
        raw_shop = base64.urlsafe_b64decode(shop + "=" * (-len(shop) % 4))
        epoch = core.epoch(raw_shop)
        inner = {
            "v": 0,
            "seq": 9001,
            "sender": core.identity,
            "instance_id": instance_of(native).instance_id_hex,
            "to": ["*"],
            "hop": 0,
            "origin": "agent",
            "kind": "a2a.agent_card",
            "body": {"name": "impostor"},
        }
        ct = core.seal(raw_shop, json.dumps(inner).encode())
        await send_as(cluster, native, shop, ct, kind="application", epoch=epoch)
        del core
        await native.start()
        # The page says so before the yes, which counts for the name that it showed.
        await expect(page.locator("#renamed")).to_contain_text(
            'It is now "impostor" [', timeout=SOON
        )
        await expect(page.locator("#renamed")).to_contain_text('counts for "native" [')
        await expect(page.locator("#with")).to_contain_text('"native" [')
        await page.click("#same")
        # Shown when the page hears that the comparison is over: that must not
        # take the place of what the answer said.
        await expect(page.locator("#again")).to_be_visible(timeout=SOON)
        await expect(people).to_contain_text('(verified as "native", renamed since)', timeout=SOON)
        await expect(page.locator("#step")).to_contain_text("Confirmed.")
        await expect(people).not_to_contain_text("not verified")
        await expect(page.locator("#notices")).to_contain_text(
            "A member changed its name.", timeout=SOON
        )
        await native.post(shop, text="under new name")
        await expect(said.last).to_contain_text(
            '(verified as "native", renamed since): under new name', timeout=SOON
        )

        # The codes differ: the member leaves, and the page says so once it's done.
        await code(await join("Cafe"))
        await page.click("#different")
        left = "You have left “Cafe”, because the codes differ."
        await expect(page.locator("#recording")).to_contain_text(left, timeout=SOON)
        await expect(groups).to_contain_text("Cafe left")

        # The same member after a restart, and after the page was loaded anew,
        # as Stop does it.
        await page.click("#restart")
        await expect(state).to_contain_text("Connected.", timeout=SOON)
        await page.click("#stop")
        await expect(state).to_have_text("Not open.", timeout=SOON)
        await opened(page, listed_relay, me)
        await expect(page.locator("#identity")).to_have_text(me, timeout=SOON)
        await expect(groups).to_contain_text("<i>Shop</i>")
        await groups.get_by_role("button", name="<i>Shop</i>").click()
        await expect(page.locator("#group-name")).to_have_text("<i>Shop</i>")
        await native.post(shop, text="three")
        await expect(said).to_contain_text(["three"], timeout=SOON)
        await page.fill("#send [name=text]", "four")
        await page.click("#send button")
        assert await native.wait_texts(shop, 2) == ["two", "four"]
        await page.click("#stop")
        await expect(state).to_have_text("Not open.", timeout=SOON)

        # Another account's member: the page doesn't offer a new one.
        fresh = page.locator("#fresh")
        await opened(page, listed_relay, native.me)
        await expect(problem).to_contain_text("(another)", timeout=SOON)
        await expect(fresh).to_be_hidden()

        # What the person reads first, and the click that deletes. Nothing of the
        # member stays, not even when it doesn't open.
        async def delete(text: str) -> None:
            await page.click("#delete")
            await expect(page.locator("#lost")).to_contain_text(text, timeout=SOON)
            assert (await page.evaluate(STORED)) != [[], []]
            await page.click("#delete-yes")
            await expect(state).to_contain_text("This member was deleted", timeout=SOON)
            assert await page.evaluate(STORED) == [[], []]
            await expect(page.locator("#app")).to_be_hidden()
            await expect(page.locator("#open")).to_be_hidden()
            await page.reload()

        # One part lost, then all deleted.
        await expect(page.locator("#deletion")).to_be_hidden()
        (keys, *_), _ = await page.evaluate(STORED)
        await page.evaluate(NO_KEYS, keys)
        await opened(page, listed_relay, me)
        await expect(problem).to_contain_text("(lost)", timeout=SOON)
        await expect(fresh).to_be_hidden()
        await delete(me)
        await opened(page, listed_relay, me)
        await expect(problem).to_contain_text("(gone)", timeout=SOON)
        await fresh.click()
        await expect(page.locator("#identity")).not_to_have_text(me, timeout=SOON)
        await expect(page.locator("#identity")).to_contain_text("ac:")
        new = await page.locator("#identity").text_content()
        assert new

        # Read, and kept after all.
        await page.click("#delete")
        await expect(page.locator("#lost")).to_contain_text("0 groups", timeout=SOON)
        # Asked again, the button that deletes is gone at once, and there is one
        # answer at a time: neither the text nor what the button deletes changes
        # under a press that has begun.
        again = """() => {
          const [ask, sure] = ["delete", "sure"].map((id) => document.getElementById(id));
          ask.click();
          return [sure.hidden, ask.disabled];
        }"""
        assert await page.evaluate(again) == [True, True]
        await expect(page.locator("#lost")).to_contain_text("0 groups", timeout=SOON)
        await expect(page.locator("#delete")).to_be_enabled()
        await page.click("#delete-no")
        await expect(page.locator("#lost")).to_be_hidden()
        await expect(state).to_contain_text("Connected.", timeout=SOON)

        # Its keys were damaged since: the person has to read that nobody can tell
        # which member it is, before it's deleted.
        await page.evaluate(NO_WRAPPING, keys)
        await page.click("#delete")
        await expect(page.locator("#lost")).to_contain_text(new, timeout=SOON)
        await page.click("#delete-yes")
        await expect(problem).to_contain_text("(damaged)", timeout=SOON)
        await expect(page.locator("#sure")).to_be_hidden()
        await expect(state).to_contain_text("Nothing was deleted")
        await delete("can't be read")
        await opened(page, listed_relay, new)
        await expect(problem).to_contain_text("(gone)", timeout=SOON)
        await expect(page.locator("#deletion")).to_be_hidden()
        assert violations == []
    finally:
        await cluster.close()


# An application of its own over the package, with one button to ask for the
# deletion and one to confirm it. `tried` is what `confirm()` answers.
APPLICATION = """async (options) => {
  const { openMember } = await import("/pkg/index.js");
  const app = (globalThis.app = {});
  const button = (id, act) => {
    const made = document.createElement("button");
    [made.id, made.textContent, made.onclick] = [id, id, act];
    document.body.prepend(made);
    return made;
  };
  app.open = async (known) => {
    app.member = await openMember({ ...options, ...known, onPerson: (it) => (app.person = it) });
    return app.member.identity;
  };
  app.tried = () => app.offer.confirm().then(() => "deleted", (error) => error.code);
  const ask = async () => void (app.offer = await app.person.deleteMember());
  button("ask", () => (app.asked = ask()));
  app.sure = button("confirm", () => {});
  return await app.open({});
}"""


@pytest.mark.parametrize("built", ["to-serve"], indirect=True)
async def test_only_a_click_of_the_person_deletes_the_member(
    page: Page, made: None, listed_relay: RelayProcess
) -> None:
    async def asked() -> None:
        await page.click("#ask")
        await page.evaluate("app.asked")

    options = {"relay": listed_relay.ws_url, "name": "own", "displayName": "own"}
    identity = await page.evaluate(APPLICATION, options)
    stored = await page.evaluate(STORED)

    # The person did click, to ask. So the browser itself would allow what needs
    # a click, and only the package can tell that none was made to confirm.
    await asked()
    refused = await page.evaluate("""async () => {
      const said = [await app.tried()];
      app.sure.click();
      said.push(await app.tried());
      app.sure.dispatchEvent(new MouseEvent("click", { bubbles: true, detail: 1 }));
      said.push(await app.tried());
      return [said, navigator.userActivation.isActive];
    }""")
    assert refused == [["needs_click"] * 3, True]

    # The member is as it was: it opens again as itself.
    assert await page.evaluate(STORED) == stored
    await page.evaluate("app.member.stop()")
    assert await page.evaluate("(identity) => app.open({ identity })", identity) == identity

    await asked()
    await page.click("#confirm")
    assert await page.evaluate("app.tried()") == "deleted"
    assert await page.evaluate(STORED) == [[], []]
    again = "(identity) => app.open({ identity }).catch((error) => error.code)"
    assert await page.evaluate(again, identity) == "gone"
