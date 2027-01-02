"""The example page ``sdk/web/example`` while it changes under the person's
hand: by mouse, finger and key. The package can tell of a change between the press
and the release. A stand-in for the package lets each test say when: no relay and
no member."""

from __future__ import annotations

import shutil
from collections.abc import Iterator
from pathlib import Path
from typing import Any, override

import pytest
from playwright.async_api import CDPSession, Locator, Page, expect

from agentconnect_harness.browsers import Browser, headers, serving

pytestmark = pytest.mark.timeout(120)

EXAMPLE = Path(__file__).parents[3] / "sdk" / "web" / "example"

# What the page uses of the package. `fake` is the test's hand on it.
PACKAGE = """
export class AgentConnectError extends Error {}
export const memberLabel = (name, id, state) => `"${name}" [${id}]` + (state ? ` (${state})` : "");
const group = (id, name) => ({
  id, status: "active", untrusted: { name }, closeRequested: false,
  people: ["ada", "bob", "eve"].map((who) => ({
    identity: who, shortId: who, fingerprint: who,
    role: "member", self: who === "ada", verified: false,
    untrusted: { name: who },
  })),
});
const fake = (globalThis.fake = { group, compared: [], did: [], notices: [], offers: [] });
fake.invites = {};
// Heard before the page can stop it.
fake.clicks = 0;
addEventListener("click", () => (fake.clicks += 1), true);
// The page's next question waits for `fake.answer()`.
fake.hold = () => {
  fake.held = new Promise((done) => {
    fake.answer = async () => {
      fake.held = undefined;
      done();
      await new Promise((shown) => setTimeout(shown));
    };
  });
};
const did = (what) => async (...about) => void fake.did.push([what, ...about]);
const code = (who) => ({
  otherLabels: async (theirs, mine, { sure }) => {
    await fake.held;
    fake.did.push(["labels", who, sure]);
    return { outcome: "check" };
  },
  otherStarted: did("started"),
  state: fake.over ? "over" : "waiting", offerDifferent: true, stoppedBy: [],
  code: { digits: who, emoji: [], mine: "1", theirs: "2" },
  renamed: fake.renamed !== undefined, untrusted: { name: who, renamedTo: fake.renamed ?? null },
  // The same comparison, once the member has the name that the test gives it.
  next: () => new Promise((done) => (fake.rename = (name) => {
    fake.renamed = name;
    done(code(who));
  })),
  same: async () => {
    fake.did.push(["same", who]);
    const { renamed, untrusted } = code(who);
    return { remaining: [], renamed, untrusted };
  },
  different: did("different"), cancel: did("cancel"),
});
fake.groups = [group("g1", "Shop"), group("g2", "Cafe")];
// Tells the page that a group changed, and returns once the page has shown it.
fake.changed = async () => {
  fake.options.onGroups();
  await new Promise((done) => setTimeout(done));
};
fake.message = (groupId, text) =>
  fake.options.onMessage({
    groupId, key: text, kind: "text", sender: { identity: "bob", shortId: "bob" },
    untrusted: { senderName: "bob", text },
  });
export async function openMember(options) {
  fake.options = options;
  options.onPerson({
    onNotices: (heard) => (fake.noticed = heard),
    notices: async (seen = 0) => {
      fake.did.push(["seen", seen]);
      return { notices: fake.notices.filter(({ id }) => id > seen), more: false };
    },
    compare: async (id, who) => {
      await fake.held;
      fake.compared.push([id, who]);
      const why = { code: "comparison_stopped" };
      if (fake.stops) throw Object.assign(new AgentConnectError("stopped"), why);
      return code(who);
    },
    leave: did("leave"), stay: did("stay"), different: did("differ"),
    // Answered by the next of `fake.offers`, with the text that the person reads.
    deleteMember: () => new Promise((done) => fake.offers.push((text) =>
      done({ text, confirm: async () => void fake.did.push(["deleted", text]) }))),
  });
  return {
    identity: "ada",
    persisted: Promise.resolve(true),
    groups: async () => structuredClone(fake.groups),
    groupInfo: async (id) => {
      await fake.held;
      return structuredClone(fake.groups.find((one) => one.id === id));
    },
    inspectInvite: (url) => new Promise((done) => (fake.invites[url] = () => done({
      members: 2, warning: null, untrusted: { inviterName: "bob", groupName: url, purpose: "" },
    }))),
    acceptInvite: did("join"),
    send: async (...what) => (fake.did.push(["send", ...what]), { state: "queued" }),
  };
}
"""


@pytest.fixture(scope="module")
def site(tmp_path_factory: pytest.TempPathFactory) -> Iterator[str]:
    root = tmp_path_factory.mktemp("page")
    for name in ("index.html", "style.css"):
        shutil.copy(EXAMPLE / name, root)
    script = (EXAMPLE / "main.js").read_text()
    assert script.count('"@agentconnect/web"') == 1
    (root / "main.js").write_text(script.replace('"@agentconnect/web"', '"./package.js"'))
    (root / "package.js").write_text(PACKAGE)
    with serving(root, headers((EXAMPLE / "headers.txt").read_text())) as url:
        yield url


@pytest.fixture
async def opened(page: Page) -> Page:
    await page.get_by_role("button", name="Open", exact=True).click()
    await expect(page.locator("#groups li")).to_have_count(2)
    return page


async def over(page: Page, button: Locator) -> None:
    await button.scroll_into_view_if_needed()
    box = await button.bounding_box()
    assert box
    await page.mouse.move(box["x"] + box["width"] / 2, box["y"] + box["height"] / 2)


class Mouse:
    def __init__(self, page: Page) -> None:
        self.page = page

    async def down(self, button: Locator) -> None:
        await over(self.page, button)
        await self.page.mouse.down()

    async def up(self, button: Locator | None = None) -> None:
        """On ``button``, if what came meanwhile can have moved it."""
        if button:
            await over(self.page, button)
        await self.page.mouse.up()


class Space(Mouse):
    @override
    async def down(self, button: Locator) -> None:
        await button.focus()
        await self.page.keyboard.down("Space")

    @override
    async def up(self, button: Locator | None = None) -> None:
        await self.page.keyboard.up("Space")


class Touch(Mouse):
    """A finger. Its click goes to what is there when it lifts, and comes later."""

    cdp: CDPSession | None = None

    async def _touch(self, kind: str, *points: dict[str, float]) -> None:
        # It ends with its session.
        self.cdp = self.cdp or await self.page.context.new_cdp_session(self.page)
        await self.cdp.send("Input.dispatchTouchEvent", {"type": kind, "touchPoints": [*points]})

    @override
    async def down(self, button: Locator) -> None:
        await button.scroll_into_view_if_needed()
        box = await button.bounding_box()
        assert box
        at = {"x": box["x"] + box["width"] / 2, "y": box["y"] + box["height"] / 2}
        await self._touch("touchStart", at)

    @override
    async def up(self, button: Locator | None = None) -> None:
        before = await self.page.evaluate("fake.clicks")
        await self._touch("touchEnd")
        await self.page.wait_for_function("(before) => fake.clicks > before", arg=before)


class TouchLike(Mouse):
    """The events of a finger, for the engines in which Playwright can't hold one
    down: made by a script, so they show what the page does and not the engine."""

    @override
    async def down(self, button: Locator) -> None:
        await button.scroll_into_view_if_needed()
        self.at = await button.evaluate(
            """(it) => {
              it.dispatchEvent(new PointerEvent("pointerdown", { bubbles: true, isPrimary: true }));
              const { x, y, width, height } = it.getBoundingClientRect();
              return [x + width / 2, y + height / 2];
            }"""
        )

    @override
    async def up(self, button: Locator | None = None) -> None:
        how = "new MouseEvent('click', { bubbles: true, cancelable: true, detail: 1 })"
        if button:
            await button.evaluate(f"(it) => it.dispatchEvent({how})")
        else:
            there = "document.elementFromPoint(...at)"
            await self.page.evaluate(f"(at) => {there}?.dispatchEvent({how})", self.at)


@pytest.fixture(params=["mouse", "touch", "space"])
def hand(request: pytest.FixtureRequest, page: Page, browser: Browser) -> Mouse:
    if request.param == "touch":
        return Touch(page) if browser.engine == "chromium" else TouchLike(page)
    return {"mouse": Mouse, "space": Space}[request.param](page)


async def change(page: Page, how: str = "") -> None:
    await page.evaluate(f"async () => {{ {how}; await fake.changed(); }}")


def group(page: Page, name: str) -> Locator:
    return page.locator("#groups").get_by_role("button", name=name)


@pytest.mark.parametrize(
    "how",
    [
        "",
        "fake.groups[0].status = 'left'",
        "fake.groups.push(fake.group('g3', 'Bank'))",
        "fake.groups.pop()",
    ],
    ids=["nothing-new", "another-status", "one-more", "one-less"],
)
async def test_a_click_counts_while_the_groups_change(opened: Page, hand: Mouse, how: str) -> None:
    await hand.down(group(opened, "Shop"))
    await change(opened, how)
    await hand.up(group(opened, "Shop"))
    await expect(opened.locator("#group-name")).to_have_text("Shop")


async def test_a_click_on_a_person_counts_while_the_group_changes(
    opened: Page, hand: Mouse
) -> None:
    await group(opened, "Shop").click()
    await expect(opened.locator("#group-name")).to_have_text("Shop")
    await hand.down(opened.locator("#people li", has_text="eve").get_by_role("button"))
    await change(opened, "fake.groups[0].people[1].verified = true")
    await hand.up(opened.locator("#people li", has_text="eve").get_by_role("button"))
    await expect(opened.locator("#comparison")).to_be_visible()
    assert await opened.evaluate("fake.compared") == [["g1", "eve"]]


async def test_the_keyboard_stays_where_it_is(opened: Page) -> None:
    await group(opened, "Cafe").focus()
    await change(opened, "fake.groups[0].status = 'left'")
    await expect(group(opened, "Cafe")).to_be_focused()


async def test_a_press_never_counts_for_another(opened: Page, hand: Mouse) -> None:
    """A button is for the group and the person that it was shown for."""
    await group(opened, "Shop").click()
    await expect(opened.locator("#group-name")).to_have_text("Shop")
    await opened.evaluate("fake.hold()")
    await group(opened, "Cafe").click()
    await hand.down(opened.locator("#people li", has_text="bob").get_by_role("button"))
    await opened.evaluate("fake.answer()")
    await expect(opened.locator("#group-name")).to_have_text("Cafe")
    await hand.up()
    await hand.down(group(opened, "Shop"))
    await change(opened, "fake.groups.shift()")
    await hand.up()
    await change(opened)
    await expect(opened.locator("#group-name")).to_have_text("Cafe")
    assert await opened.evaluate("fake.compared") == []


@pytest.mark.parametrize("button", ["#leave", "#stay", "#differ", "#send button"])
async def test_a_press_never_counts_for_the_group_shown_next(
    opened: Page, hand: Mouse, button: str
) -> None:
    await opened.evaluate("for (const one of fake.groups) one.closeRequested = true")
    await group(opened, "Shop").click()
    await expect(opened.locator("#group-name")).to_have_text("Shop")
    await opened.fill("#send [name=text]", "for the shop")
    await opened.evaluate("fake.hold()")
    await group(opened, "Cafe").click()
    await hand.down(opened.locator(button))
    await opened.evaluate("fake.answer()")
    await expect(opened.locator("#group-name")).to_have_text("Cafe")
    await hand.up(opened.locator(button))
    await change(opened)
    assert await opened.evaluate("fake.did") == []
    # The next press is for the group that is shown.
    await opened.locator(button).click()
    await change(opened)
    [[_, about, *_]] = await opened.evaluate("fake.did")
    assert about == "g2"


@pytest.mark.parametrize("button", ["#same", "#labels", "#different", "#started", "#cancel"])
async def test_a_press_never_counts_for_the_next_comparison(
    opened: Page, hand: Mouse, button: str
) -> None:
    await group(opened, "Shop").click()
    for who in ("bob", "eve"):
        if who == "eve":
            await opened.evaluate("fake.hold()")
        row = opened.locator("#people li", has_text=who)
        await row.get_by_role("button").click()
        if who == "bob":
            await expect(opened.locator("#digits")).to_have_text("bob")
    await hand.down(opened.locator(button))
    await opened.evaluate("fake.answer()")
    await expect(opened.locator("#digits")).to_have_text("eve")
    await hand.up(opened.locator(button))
    await change(opened)
    assert await opened.evaluate("fake.did") == []
    await expect(opened.locator("#read")).to_be_hidden()


async def test_a_press_from_before_a_new_name_is_no_yes_to_it(opened: Page, hand: Mouse) -> None:
    await group(opened, "Shop").click()
    await opened.locator("#people li", has_text="bob").get_by_role("button").click()
    same, told = opened.locator("#same"), opened.locator("#renamed")
    await expect(opened.locator("#digits")).to_have_text("bob")
    await expect(told).to_be_empty()
    await hand.down(same)
    await opened.evaluate("fake.rename('mallory')")
    await expect(told).to_contain_text('It is now "mallory" [bob].')
    await expect(told).to_contain_text('What you confirm counts for "bob" [bob].')
    await hand.up(same)
    await change(opened)
    assert await opened.evaluate("fake.did") == []
    await same.click()
    await change(opened)
    assert await opened.evaluate("fake.did") == [["same", "bob"]]


async def test_a_press_never_compares_again_with_the_next_one(opened: Page, hand: Mouse) -> None:
    await opened.evaluate("fake.over = true")
    await group(opened, "Shop").click()
    again, whom = opened.locator("#again"), opened.locator("#with")
    await opened.locator("#people li", has_text="bob").get_by_role("button").click()
    await expect(whom).to_contain_text("bob")
    await opened.evaluate("fake.hold()")
    await opened.locator("#people li", has_text="eve").get_by_role("button").click()
    await hand.down(again)
    await opened.evaluate("fake.answer()")
    await expect(whom).to_contain_text("eve")
    await hand.up(again)
    await change(opened)
    assert await opened.evaluate("fake.compared") == [["g1", "bob"], ["g1", "eve"]]


async def test_a_press_never_counts_for_a_notice_that_came_since(opened: Page, hand: Mouse) -> None:
    notice = "async (id) => { fake.notices.push({ id, at: new Date(), text: `n${id}` });"
    notice += " fake.noticed(); await fake.changed(); }"
    await opened.evaluate(notice, 1)
    await hand.down(opened.locator("#read-notices"))
    await opened.evaluate(notice, 2)
    await expect(opened.locator("#notices li")).to_have_count(2)
    await hand.up(opened.locator("#read-notices"))
    await change(opened)
    await expect(opened.locator("#notices li")).to_have_count(2)
    await opened.click("#read-notices")
    await expect(opened.locator("#notices li")).to_have_count(0)


async def test_a_press_deletes_only_what_the_person_has_read(opened: Page, hand: Mouse) -> None:
    sure, lost = opened.locator("#delete-yes"), opened.locator("#lost")
    # Two quick clicks: the second answer, if there is one, comes during the press.
    await opened.evaluate("for (let i = 0; i < 2; i++) document.getElementById('delete').click()")
    await opened.evaluate("fake.offers.shift()('one')")
    await expect(lost).to_have_text("one")
    await hand.down(sure)
    await opened.evaluate("fake.offers.shift()?.('two')")
    await change(opened)
    await hand.up(sure)
    await change(opened)
    assert await opened.evaluate("fake.did") == [["deleted", "one"]]


async def test_a_press_deletes_nothing_that_was_asked_for_since(opened: Page, hand: Mouse) -> None:
    ask, sure, lost = (opened.locator(f"#{one}") for one in ("delete", "delete-yes", "lost"))
    await ask.click()
    await opened.evaluate("fake.offers.shift()('one')")
    await expect(lost).to_have_text("one")
    # By the keyboard, while the mouse is down.
    await hand.down(sure)
    await ask.focus()
    await opened.keyboard.press("Enter")
    await opened.evaluate("fake.offers.shift()('two')")
    await expect(lost).to_have_text("two")
    await hand.up(sure)
    await change(opened)
    assert await opened.evaluate("fake.did") == []
    await sure.click()
    await change(opened)
    assert await opened.evaluate("fake.did") == [["deleted", "two"]]


async def test_a_press_joins_no_group_that_was_looked_at_since(opened: Page, hand: Mouse) -> None:
    for url in ("one", "two"):
        await opened.fill("#invite [name=url]", url)
        await opened.click("text=Look at it")
    await opened.evaluate("fake.invites.one()")
    await expect(opened.locator("#invited")).to_contain_text("“one”")
    await hand.down(opened.locator("#join"))
    await opened.evaluate("fake.invites.two()")
    await expect(opened.locator("#invited")).to_contain_text("“two”")
    await hand.up(opened.locator("#join"))
    await change(opened)
    assert await opened.evaluate("fake.did") == []
    await opened.click("#join")
    await change(opened)
    assert await opened.evaluate("fake.did") == [["join", "two"]]


async def test_a_press_before_the_warning_is_no_answer_to_it(opened: Page, hand: Mouse) -> None:
    """The next click after a warning goes on in spite of it."""
    await group(opened, "Shop").click()
    bob = opened.locator("#people li", has_text="bob").get_by_role("button")
    await bob.click()
    await expect(opened.locator("#digits")).to_have_text("bob")
    await opened.click("#labels")
    labels = opened.locator("#read-send")
    await opened.evaluate("fake.hold()")
    await labels.click()
    await hand.down(labels)
    await opened.evaluate("fake.answer()")
    await expect(opened.locator("#step")).to_contain_text("Read them again")
    await hand.up(labels)
    await change(opened)
    assert await opened.evaluate("fake.did") == [["labels", "bob", False]]

    await opened.evaluate("fake.stops = true; fake.compared = []; fake.hold()")
    await bob.click()
    await hand.down(bob)
    await opened.evaluate("fake.answer()")
    await expect(opened.locator("#problem")).to_contain_text("comparison_stopped")
    await hand.up(bob)
    await change(opened)
    assert await opened.evaluate("fake.compared") == [["g1", "bob"]]


async def test_a_press_on_one_button_never_counts_for_another(opened: Page) -> None:
    """Where the engine gives the click to the button that is there by then."""
    await group(opened, "Shop").click()
    touch = TouchLike(opened)
    await touch.down(opened.locator("#send [name=text]"))
    await touch.up(opened.locator("#leave"))
    await touch.down(opened.locator("#differ"))
    await touch.up(opened.locator("#leave"))
    await change(opened)
    assert await opened.evaluate("fake.did") == []


async def test_a_key_counts_once(opened: Page) -> None:
    await group(opened, "Shop").click()
    text = opened.locator("#send [name=text]")
    await text.fill("by Enter")
    await text.press("Enter")
    await expect(opened.locator("#sent")).to_have_text("On its way.")
    assert await opened.evaluate("fake.did") == [["send", "g1", "by Enter"]]
    await opened.locator("#leave").focus()
    for _ in range(3):  # Held: from the second time on the browser repeats it.
        await opened.keyboard.down("Enter")
    await opened.keyboard.up("Enter")
    await change(opened)
    assert await opened.evaluate("fake.did.length") == 2


async def test_a_click_without_a_press_counts(opened: Page) -> None:
    """As a screen reader can make it: nothing can change during it."""
    await opened.evaluate("document.querySelector('#groups button').click()")
    await expect(opened.locator("#group-name")).to_have_text("Shop")
    await opened.evaluate("document.getElementById('leave').click()")
    await change(opened)
    assert await opened.evaluate("fake.did") == [["leave", "g1"]]


async def test_a_message_waits_for_its_group_to_be_shown(opened: Page) -> None:
    await opened.evaluate("fake.message('g1', 'three')")
    await change(opened)
    await expect(opened.locator("#messages li")).to_have_count(0)
    await group(opened, "Shop").click()
    await expect(opened.locator("#messages li")).to_contain_text(["three"])


async def test_what_is_listed_follows_the_groups(opened: Page) -> None:
    listed = opened.locator("#groups li")
    await change(
        opened,
        "fake.groups = [fake.group('g3', 'Bank'), ...fake.groups.reverse()];"
        "fake.groups[1].status = 'left'; fake.groups[2].untrusted.name = ''",
    )
    await expect(listed).to_have_text(["Bank", "Cafe left", "(no name)"])
    await change(opened, "fake.groups.splice(1, 1)")
    await expect(listed).to_have_text(["Bank", "(no name)"])


async def test_who_is_listed_follows_the_group(opened: Page) -> None:
    await group(opened, "Shop").click()
    people: Any = opened.locator("#people li")
    await expect(people).to_have_text(
        [
            '"ada" [ada] (you) · member',
            '"bob" [bob] (not verified) · member Compare codes',
            '"eve" [eve] (not verified) · member Compare codes',
        ]
    )
    await change(opened, "fake.groups[0].people[1].verified = true")
    await expect(people.nth(1)).to_have_text('"bob" [bob] (verified) · member Compare codes')
    await change(opened, "fake.groups[0].status = 'left'")
    await expect(people.get_by_role("button")).to_have_count(0)
