"""The example page ``sdk/web/example`` while its lists change under the person's
hand. A click is a press and a release on the same button, and the package can
tell of a change between the two. A stand-in for the package lets each test say
when: no relay, no member and no waiting."""

from __future__ import annotations

import shutil
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from playwright.async_api import Locator, Page, expect

from agentconnect_harness.browsers import headers, serving

pytestmark = pytest.mark.timeout(120)

EXAMPLE = Path(__file__).parents[3] / "sdk" / "web" / "example"

# What the page uses of the package. `fake` is the test's hand on it.
PACKAGE = """
export class AgentConnectError extends Error {}
const group = (id, name) => ({
  id, status: "active", untrusted: { name }, closeRequested: false,
  people: ["ada", "bob", "eve"].map((who) => ({
    identity: who, fingerprint: who, role: "member", self: who === "ada", verified: false,
    untrusted: { name: who },
  })),
});
const fake = (globalThis.fake = { group, compared: [], did: [], notices: [], offers: [] });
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
  state: "compare", stoppedBy: [], code: { digits: who, emoji: [], mine: "1", theirs: "2" },
  next: () => new Promise(() => {}),
  same: async () => (fake.did.push(["same", who]), { remaining: [] }),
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
    groupId, key: text, kind: "text", sender: { identity: "bob" },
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


async def press(page: Page, button: Locator) -> None:
    await over(page, button)
    await page.mouse.down()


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
async def test_a_click_counts_while_the_groups_change(opened: Page, how: str) -> None:
    await press(opened, group(opened, "Shop"))
    await change(opened, how)
    await opened.mouse.up()
    await expect(opened.locator("#group-name")).to_have_text("Shop")


async def test_a_click_on_a_person_counts_while_the_group_changes(opened: Page) -> None:
    await group(opened, "Shop").click()
    await expect(opened.locator("#group-name")).to_have_text("Shop")
    await press(opened, opened.locator("#people li", has_text="eve").get_by_role("button"))
    await change(opened, "fake.groups[0].people[1].verified = true")
    await opened.mouse.up()
    await expect(opened.locator("#comparison")).to_be_visible()
    assert await opened.evaluate("fake.compared") == [["g1", "eve"]]


async def test_the_keyboard_stays_where_it_is(opened: Page) -> None:
    await group(opened, "Cafe").focus()
    await change(opened, "fake.groups[0].status = 'left'")
    await expect(group(opened, "Cafe")).to_be_focused()


async def test_a_press_never_counts_for_another(opened: Page) -> None:
    """A button is for the group and the person that it was shown for."""
    await group(opened, "Shop").click()
    await expect(opened.locator("#group-name")).to_have_text("Shop")
    await press(opened, opened.locator("#people li", has_text="bob").get_by_role("button"))
    await opened.evaluate("document.querySelectorAll('#groups button')[1].click()")
    await expect(opened.locator("#group-name")).to_have_text("Cafe")
    await opened.mouse.up()
    await press(opened, group(opened, "Shop"))
    await change(opened, "fake.groups.shift()")
    await opened.mouse.up()
    await change(opened)
    await expect(opened.locator("#group-name")).to_have_text("Cafe")
    assert await opened.evaluate("fake.compared") == []


@pytest.mark.parametrize("button", ["#leave", "#stay", "#differ", "#send button"])
async def test_a_press_never_counts_for_the_group_shown_next(opened: Page, button: str) -> None:
    await opened.evaluate("for (const one of fake.groups) one.closeRequested = true")
    await group(opened, "Shop").click()
    await expect(opened.locator("#group-name")).to_have_text("Shop")
    await opened.fill("#send [name=text]", "for the shop")
    await opened.evaluate("fake.hold()")
    await group(opened, "Cafe").click()
    await press(opened, opened.locator(button))
    await opened.evaluate("fake.answer()")
    await expect(opened.locator("#group-name")).to_have_text("Cafe")
    await opened.mouse.up()
    await change(opened)
    assert await opened.evaluate("fake.did") == []
    # The next press is for the group that is shown.
    await opened.locator(button).click()
    await change(opened)
    [[_, about, *_]] = await opened.evaluate("fake.did")
    assert about == "g2"


@pytest.mark.parametrize("button", ["#same", "#different", "#cancel"])
async def test_a_press_never_counts_for_the_next_comparison(opened: Page, button: str) -> None:
    await group(opened, "Shop").click()
    for who in ("bob", "eve"):
        if who == "eve":
            await opened.evaluate("fake.hold()")
        row = opened.locator("#people li", has_text=who)
        await row.get_by_role("button").click()
        if who == "bob":
            await expect(opened.locator("#digits")).to_have_text("bob")
    await press(opened, opened.locator(button))
    await opened.evaluate("fake.answer()")
    await expect(opened.locator("#digits")).to_have_text("eve")
    await opened.mouse.up()
    await change(opened)
    assert await opened.evaluate("fake.did") == []


async def test_a_press_never_counts_for_a_notice_that_came_since(opened: Page) -> None:
    notice = "async (id) => { fake.notices.push({ id, at: new Date(), text: `n${id}` });"
    notice += " fake.noticed(); await fake.changed(); }"
    await opened.evaluate(notice, 1)
    await press(opened, opened.locator("#read-notices"))
    await opened.evaluate(notice, 2)
    await expect(opened.locator("#notices li")).to_have_count(2)
    # The new line can have moved it away.
    await over(opened, opened.locator("#read-notices"))
    await opened.mouse.up()
    await change(opened)
    await expect(opened.locator("#notices li")).to_have_count(2)
    await opened.click("#read-notices")
    await expect(opened.locator("#notices li")).to_have_count(0)


async def test_a_press_deletes_only_what_the_person_has_read(opened: Page) -> None:
    sure, lost = opened.locator("#delete-yes"), opened.locator("#lost")
    # Two quick clicks: the second answer, if there is one, comes during the press.
    await opened.evaluate("for (let i = 0; i < 2; i++) document.getElementById('delete').click()")
    await opened.evaluate("fake.offers.shift()('one')")
    await expect(lost).to_have_text("one")
    await press(opened, sure)
    await opened.evaluate("fake.offers.shift()?.('two')")
    await change(opened)
    await opened.mouse.up()
    await change(opened)
    assert await opened.evaluate("fake.did") == [["deleted", "one"]]


async def test_a_press_deletes_nothing_that_was_asked_for_since(opened: Page) -> None:
    ask, sure, lost = (opened.locator(f"#{one}") for one in ("delete", "delete-yes", "lost"))
    await ask.click()
    await opened.evaluate("fake.offers.shift()('one')")
    await expect(lost).to_have_text("one")
    # By the keyboard, while the mouse is down.
    await press(opened, sure)
    await ask.focus()
    await opened.keyboard.press("Enter")
    await opened.evaluate("fake.offers.shift()('two')")
    await expect(lost).to_have_text("two")
    await over(opened, sure)
    await opened.mouse.up()
    await change(opened)
    assert await opened.evaluate("fake.did") == []
    await sure.click()
    await change(opened)
    assert await opened.evaluate("fake.did") == [["deleted", "two"]]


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
            "ada, ada · member · you",
            "bob, bob · member · nobody has compared codes Compare codes",
            "eve, eve · member · nobody has compared codes Compare codes",
        ]
    )
    await change(opened, "fake.groups[0].people[1].verified = true")
    await expect(people.nth(1)).to_have_text("bob, bob · member · compared Compare codes")
    await change(opened, "fake.groups[0].status = 'left'")
    await expect(people.get_by_role("button")).to_have_count(0)
