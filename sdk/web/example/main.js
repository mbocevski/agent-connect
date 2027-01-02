// A page that runs an AgentConnect member with the public package alone. All that
// comes from other people is under `untrusted`, and gets into the page as text.
import { AgentConnectError, memberLabel, openMember } from "@agentconnect/web";

// The page is served with `require-trusted-types-for 'script'`, so that no text can
// become HTML or a script. This lets the package start its worker, from here only.
globalThis.trustedTypes?.createPolicy("default", {
  createScriptURL(url) {
    // The protocol too: a `blob:` address has the origin of the page that made it.
    const { protocol, origin } = new URL(url, location.href);
    if (protocol !== location.protocol || origin !== location.origin) throw new TypeError("another origin");
    return url;
  },
});

const $ = (id) => document.getElementById(id);
const show = (id, on = true) => ($(id).hidden = !on);
const say = (id, text = "") => ($(id).textContent = text);
const items = (id, rows) =>
  $(id).replaceChildren(
    ...rows.map((parts) => {
      const row = document.createElement("li");
      row.append(...parts);
      return row;
    }),
  );
// -- presses ---------------------------------------------------------------------

// What a button acts on can change between the press and the release, such as when
// another group is shown meanwhile. The person meant what was there when the press
// began, so a click counts only if that is the same. On a touchscreen the click even
// goes to whatever button is there by then. One rule for all buttons: each says what
// it acts on, and one that says nothing acts on what its handler was made for.
const abouts = new WeakMap();
const target = (it) => [it, ...(abouts.get(it)?.() ?? [it.onclick])];
const presses = {}; // The last one that has had no click yet, of a pointer and of a key.
const buttonAt = ({ target: at }) => (at instanceof Element ? at.closest("button") : null);
const early = (type, does) => addEventListener(type, does, true);
early("pointerdown", (event) => {
  const it = buttonAt(event);
  presses.pointer = it ? target(it) : [];
});
early("keydown", (event) => {
  if (!["Enter", " "].includes(event.key)) return;
  // A key that is held would click again and again.
  if (event.repeat) return event.key === "Enter" && event.preventDefault();
  // Enter in a field clicks the button of its form.
  const it = buttonAt(event) ?? (event.key === "Enter" ? event.target.form?.querySelector("button") : null);
  presses.key = it ? target(it) : undefined;
});
early("click", (event) => {
  const how = event.detail ? "pointer" : "key";
  const began = presses[how];
  presses[how] = undefined;
  const it = buttonAt(event);
  // Without any press it is a screen reader's: press and release in one.
  if (!it || !began) return;
  const now = target(it);
  if (now.length === began.length && now.every((part, i) => part === began[i])) return;
  event.preventDefault();
  event.stopImmediatePropagation();
});

// Rows with a button. A click is a press and a release on the same button, and a list
// can change between the two. So a row stays in its place as long as its key is
// there: the key names whom the button is for, and `about` what else it depends on.
const choices = (id, rows) => {
  const list = $(id);
  const old = new Map([...list.children].map((row) => [row.dataset.key, row]));
  const now = rows.map(({ key, about = () => [], before = "", label, after = "", does }) => {
    let row = old.get(key);
    if (!row) {
      row = document.createElement("li");
      row.dataset.key = key;
      const it = document.createElement("button");
      it.type = "button";
      row.append(document.createTextNode(""), it, document.createTextNode(""));
    }
    const [first, it, last] = row.childNodes;
    first.data = before;
    const text = does ? label : "";
    if (it.textContent !== text) it.textContent = text;
    it.hidden = !does;
    it.onclick = does && (() => act(does));
    abouts.set(it, () => [key, ...about()]);
    last.data = after;
    return row;
  });
  for (const row of old.values()) if (!now.includes(row)) row.remove();
  now.forEach((row, i) => {
    if (list.children[i] !== row) list.insertBefore(row, list.children[i] ?? null);
  });
};

let member; // The agent's side: groups and messages.
let person; // The person's: no agent in a page may get this.
let shown; // The group on the page, as it was read. Every button there acts on this one.
let wanted; // The id of the group chosen last: shown once its answer is there.
let comparison;
let compared; // Whom it is with: { group, one, device to compare with next }.
let answer; // What the person's answer that ended it came to.
const messages = new Map(); // By group. This page keeps them only while it is open.

// Runs what a button does. An error has a code from a fixed list and a text for the
// person, which holds nothing that somebody else wrote.
async function act(does) {
  say("problem");
  try {
    await does();
  } catch (e) {
    if (!(e instanceof AgentConnectError)) throw e;
    say("problem", `${e.message} (${e.code})`);
  }
}
const onClick = (id, does, about) => {
  $(id).onclick = () => act(does);
  if (about) abouts.set($(id), about);
};
const onSubmit = (id, does, about) => {
  $(id).onsubmit = (event) => {
    event.preventDefault();
    act(() => does(Object.fromEntries(new FormData(event.target)), event.target));
  };
  if (about) abouts.set($(id).querySelector("button"), about);
};

// -- opening ---------------------------------------------------------------------

function onState(state) {
  const { state: now, help, reason } = state;
  const running = state.connected ? "Connected." : "Running, without its relay.";
  say("state", [now === "running" ? running : `${now}${reason ? `: ${reason}` : ""}.`, help].filter(Boolean).join(" "));
}

async function open(options) {
  const { relay, account, displayName, identity } = options;
  show("open", false);
  show("fresh", false);
  show("sure", false);
  try {
    member = await openMember({
      relay,
      // Each account of a site has a member of its own.
      name: account,
      displayName,
      // An application keeps the identity with the account on its server, not in
      // the browser, which can delete all that a site has stored.
      ...(identity && { identity }),
      onState,
      onMessage,
      onGroups: () => act(showGroups),
      onPerson: (it) => {
        person = it;
        person.onNotices(() => act(showNotices));
        // Now, and not once it is open: it may never open.
        show("deletion");
      },
    });
  } catch (e) {
    // The person deleted it before it was open, and has read what came of that.
    if (deleting) return;
    show("open");
    // There is nothing here that the person could delete, or it isn't theirs.
    if (["gone", "another"].includes(e.code)) show("deletion", false);
    // Nothing is stored here any more. Only the person can say that they want a new
    // member, for this very account, whatever the form says by then. After
    // `another`, the same step would open somebody else's.
    show("fresh", e.code === "gone");
    say("fresh", `Open a new member for “${account}” instead`);
    $("fresh").onclick = () => act(() => open({ ...options, identity: "" }));
    throw e;
  }
  show("app");
  say("identity", member.identity);
  member.persisted.then((kept) => {
    say("kept", kept ? "" : "The browser may delete this member when it runs short of room.");
  });
  await showGroups();
}
onSubmit("open", open);
onClick("restart", () => member.restart());
onClick("stop", async () => {
  await member.stop();
  // The next account must find nothing of this one: no message, no group, and not
  // which notices were read.
  location.reload();
});

// -- groups and messages ---------------------------------------------------------

onSubmit("invite", async ({ url }) => {
  show("join", false);
  const { untrusted, members, warning } = await member.inspectInvite(url);
  const group = `${untrusted.inviterName} invites you to “${untrusted.groupName}”: ${untrusted.purpose}`;
  say("invited", [group, members && `${members} members.`, "Nobody has confirmed these names.", warning].filter(Boolean).join(" "));
  show("join", warning === null);
  $("join").onclick = () =>
    act(async () => {
      await member.acceptInvite(url);
      show("join", false);
      say("invited", "Asked. The group shows up once somebody there has let you in.");
    });
});

async function showGroups() {
  if (!member) return;
  const groups = await member.groups();
  choices(
    "groups",
    groups.map(({ id, status, untrusted }) => ({
      key: id,
      label: untrusted.name || "(no name)",
      after: status === "active" ? "" : ` ${status}`,
      does: () => showGroup(id),
    })),
  );
  if (wanted) await showGroup(wanted);
}

const nameOf = ({ untrusted, shortId, verifiedNameRecorded, devices }, state) =>
  memberLabel(untrusted.name, shortId, state, {
    nameWhenVerified: untrusted.nameWhenVerified,
    verifiedNameRecorded,
    devices: state === "you" ? undefined : devices,
  });

let turn = 0;
async function showGroup(id) {
  const mine = ++turn;
  wanted = id;
  let group;
  try {
    group = await member.groupInfo(id);
  } catch (e) {
    if (mine === turn) wanted = shown?.id;
    throw e;
  }
  // Another one was chosen meanwhile.
  if (mine !== turn) return;
  if (shown?.id !== id) say("sent");
  // From here on all is about this group, the buttons too.
  shown = group;
  const active = group.status === "active";
  show("group");
  say("group-name", group.untrusted.name);
  say(
    "group-help",
    !active
      ? "You aren't in this group any more."
      : group.closeRequested
        ? "Everyone was asked to leave. Only you can answer that: leave or stay."
        : group.needsComparison
          ? "Messages wait here until you have compared codes with every device."
          : group.outOfSync || group.stale
            ? "This group is catching up."
            : "",
  );
  show("send", active);
  show("leave", active);
  show("differ", active);
  show("stay", active && group.closeRequested);
  choices(
    "people",
    group.people.map((one) => ({
      key: `${id} ${one.identity}`,
      about: () => [warned.has(`${id} ${one.identity}`)],
      before: `${nameOf(one, one.self ? "you" : one.verified ? "verified" : "not verified")} · ${one.role} `,
      label: "Compare codes",
      does: one.self || !active ? null : () => compare({ group, one }),
    })),
  );
  showMessages();
}

// Done once it returns: until then the next one of this group waits. The same one
// can come again, with the same key.
function onMessage(message) {
  const known = messages.get(message.groupId) ?? new Map();
  messages.set(message.groupId, known);
  known.set(message.key, message);
  if (message.groupId === shown?.id) showMessages();
}

// Two members can use the same name. So each message says whose it is by what
// nobody can choose, and whether the person has compared codes with that device.
function showMessages() {
  const row = ({ sender, untrusted: { senderName, senderNameWhenVerified, text }, kind, otherParts }) => {
    const known = sender.verified ? "verified" : sender.newSinceVerified ? "new device, not verified" : "not verified";
    const from = memberLabel(senderName, sender.shortId, known, {
      nameWhenVerified: senderNameWhenVerified,
      verifiedNameRecorded: sender.verifiedNameRecorded,
    });
    const more = kind === "text" && !otherParts ? "" : " [Something came that this page can't show.]";
    return [`${from}: ${text ?? ""}${more}`];
  };
  items("messages", [...(messages.get(shown.id)?.values() ?? [])].map(row));
}

const ofGroup = () => [shown?.id];
onSubmit("send", async ({ text }, form) => {
  const { state } = await member.send(shown.id, text);
  form.reset();
  const told = {
    queued: "On its way.",
    waiting: "It waits until the group has caught up.",
    held: "It waits until a person approves it.",
  };
  say("sent", told[state]);
}, ofGroup);

// -- the person: each of these needs a click of its own --------------------------

onClick("leave", async () => {
  await person.leave(shown.id);
  await showGroups();
}, ofGroup);
onClick("stay", async () => {
  await person.stay(shown.id);
  await showGroups();
}, ofGroup);

// Not done before it is recorded: a page that is closed until then forgets it.
let recording = 0;
addEventListener("beforeunload", (event) => {
  if (recording) event.preventDefault();
});
async function record(call, what = "This is being recorded.") {
  const tell = () => {
    say("recording", recording ? `${what} Don't close this page yet.` : "");
    show("stop", !recording);
  };
  recording += 1;
  tell();
  try {
    return await call();
  } finally {
    recording -= 1;
    tell();
  }
}
async function hasLeft(group) {
  if (!recording) say("recording", `You have left “${group.untrusted.name}”, because the codes differ.`);
  if (compared?.group.id === group.id) show("comparison", false);
  await showGroups();
}
// Also without a comparison that is open here, such as after a reload.
onClick("differ", async () => {
  const group = shown;
  await record(() => person.different(group.id));
  await hasLeft(group);
}, ofGroup);

// After two comparisons that ended with a warning the person is told what that
// can mean. Only the click after that goes on.
const warned = new Set();
async function compare({ group, one, device }) {
  const whom = `${group.id} ${one.identity}`;
  let first;
  try {
    first = await person.compare(group.id, one.identity, { again: warned.has(whom), ...(device && { device }) });
  } catch (e) {
    if (e.code === "comparison_stopped") warned.add(whom);
    throw e;
  }
  warned.delete(whom);
  // "Yes" counts for the name that the comparison has: this one is shown.
  one = { ...one, untrusted: { ...one.untrusted, name: first.untrusted.name } };
  compared = { group, one, device };
  answer = undefined;
  say("with", `${nameOf(one)}, in “${group.untrusted.name}”. Nobody has confirmed the name.`);
  // The code of the comparison before must not stand under this name.
  for (const id of ["code", "different", "started", "again"]) show(id, false);
  say("step");
  say("others");
  show("comparison");
  await follow(first);
}

// Each state of the comparison, until it is over or another one is shown.
async function follow(next) {
  comparison = next;
  await showComparison(next);
  while (next.state !== "over") {
    const last = next;
    next = await last.next();
    if (comparison !== last) return;
    comparison = next;
    await showComparison(next);
  }
}

// "Yes" counts for the name that the person was shown, so a later one is told.
function newName({ renamed, untrusted: { name, renamedTo } }) {
  if (!renamed) return "";
  const [was, now] = [name, renamedTo].map((one) => memberLabel(one, compared.one.shortId));
  return `This member changed its name since you started to compare. It is now ${now}. What you confirm counts for ${was}.`;
}

async function showComparison(now) {
  const { state, code, help, warning, endedBy, stoppedBy, offerDifferent } = now;
  say("renamed", newName(now));
  const blamed = [...new Set([...(endedBy ? [endedBy] : []), ...stoppedBy])];
  const known = blamed.length ? (await member.groupInfo(compared.group.id).catch(() => compared.group)).people : [];
  // Another state came meanwhile, or another comparison.
  if (now !== comparison) return;
  const names = blamed.map((id) => {
    const one = known.find(({ identity }) => identity === id);
    return one ? nameOf(one) : id;
  });
  say("others", names.length ? `Changes to the group by these members ended a comparison: ${names.join("; ")}.` : "");
  // The comparison's own end can be told after the answer, and says less.
  say("step", answer ?? help ?? (state === "over" ? "Done." : ""));
  show("code", code !== null);
  show("read", false);
  if (code) {
    say("digits", code.digits);
    items("emoji", code.emoji.map(({ picture, name }) => [`${picture} ${name}`]));
    say("mine", code.mine);
    say("theirs", code.theirs);
  }
  show("different", code !== null || offerDifferent);
  show("started", state === "waiting" && offerDifferent);
  show("cancel", state !== "over");
  show("again", state === "over");
  $("comparison").dataset.warning = warning;
}

const ofComparison = () => [compared];
// A press from before a new name was shown is no "yes" to it.
const ofCode = () => [compared, comparison?.code?.digits, comparison && newName(comparison)];
onClick("same", async () => {
  const whom = compared;
  const said = await comparison.same();
  const { remaining } = said;
  if (whom !== compared) return showGroups();
  // It may have changed just before the click.
  say("renamed", newName(said));
  // Each device has a comparison of its own.
  compared.device = remaining?.[0];
  answer =
    remaining === null
      ? "Confirmed. Their other devices couldn't be read."
      : remaining.length
        ? `Confirmed, for this one device. They have ${remaining.length} more: compare again for the next.`
        : "Confirmed.";
  say("step", answer);
  show("code", false);
  show("different", false);
  await showGroups();
}, ofCode);
onClick("different", async () => {
  const { group } = compared;
  await record(() => comparison.different());
  await hasLeft(group);
}, ofComparison);
onClick("cancel", () => comparison.cancel(), ofComparison);
onClick("started", () => comparison.otherStarted(), ofComparison);
onClick("again", () => compare(compared), () => [
  compared,
  compared?.device,
  warned.has(`${compared?.group.id} ${compared?.one.identity}`),
]);

let checked; // The labels that nobody knew, as they were sent.
onClick("labels", () => {
  checked = undefined;
  show("read");
}, ofCode);
onClick("read-send", async () => {
  const whom = compared;
  const [theirs, mine] = [$("read-theirs").value, $("read-mine").value];
  // Sent as they are only if the person was told, and has changed nothing since.
  const sure = checked === `${theirs} ${mine}`;
  checked = undefined;
  // It can end like "The codes differ", so it isn't done before it is recorded.
  const said = await record(() => comparison.otherLabels(theirs, mine, { sure }));
  if (said.outcome === "left") return hasLeft(whom.group);
  if (whom !== compared) return;
  if (said.outcome === "check") checked = `${theirs} ${mine}`;
  const told = {
    mirrored: "These are the same two labels. Ask them again whether all is the same.",
    check: "Nobody here has such a label. Read them again. If they are right, send them once more: you then leave the group.",
    compare_with: "You were paired with another of their devices. Compare once more.",
    unclear: "Nobody knows whether that was recorded. Compare again, or say that the codes differ.",
  };
  say("step", told[said.outcome]);
  // After the first two the comparison goes on, and has an end of its own.
  if (!["mirrored", "check"].includes(said.outcome)) answer = told[said.outcome];
  if (said.outcome === "compare_with") {
    compared.device = said.device;
    show("again");
  }
}, () => [...ofCode(), checked]);

// -- deleting --------------------------------------------------------------------

// The member is over from the click on, whatever comes of it. So the page has to be
// loaded anew, and the next account finds nothing of this one.
let deleting = false;
onClick("delete", async () => {
  // One at a time, and the button that deletes is away until the next text is there:
  // what the person read must not change under a press that has begun.
  show("sure", false);
  $("delete").disabled = true;
  const asked = person;
  try {
    const deletion = await asked.deleteMember();
    // Another member was opened meanwhile.
    if (asked !== person) return;
    say("lost", deletion.text);
    $("delete-yes").onclick = () => act(() => remove(deletion));
    show("sure");
  } finally {
    $("delete").disabled = false;
  }
});
onClick("delete-no", () => show("sure", false));
async function remove(deletion) {
  deleting = true;
  let end = "This member was deleted from this browser. Forget its identity too.";
  let unread = false;
  try {
    await record(() => deletion.confirm(), "This member is being deleted.");
  } catch (e) {
    // Nothing has begun: the text stays, for the next click.
    if (e.code === "needs_click") deleting = false;
    else end = "This member was stopped.";
    // Nobody can tell which member is stored. The next text says so, and only this
    // `person` has it: the button stays.
    unread = e.code === "damaged";
    if (unread) end += " Nothing was deleted: ask for it again, and read what it says then.";
    throw e;
  } finally {
    if (deleting) {
      for (const id of ["app", "open", "sure"]) show(id, false);
      show("deletion", unread);
      say("state", `${end} Reload the page to go on.`);
    }
  }
}

// -- notices ---------------------------------------------------------------------

// An application remembers the last one that was read, like the identity.
let seen;
let last; // The last one on the page: "I have read these" goes up to it.
abouts.set($("read-notices"), () => [last]);
async function showNotices() {
  const { notices, more } = await person.notices(seen);
  last = notices.at(-1)?.id;
  items("notices", notices.map(({ at, text }) => [`${at.toLocaleString()}: ${text}`]));
  show("read-notices", notices.length > 0);
  say("read-notices", more ? "I have read these, show more" : "I have read these");
  $("read-notices").onclick = () =>
    act(async () => {
      seen = notices.at(-1).id;
      await showNotices();
    });
  // The answer to a request to leave is among the group's buttons.
  await showGroups();
}
