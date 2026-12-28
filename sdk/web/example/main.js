// A page that runs an AgentConnect member with the public package alone. All that
// comes from other people is under `untrusted`, and gets into the page as text.
import { AgentConnectError, openMember } from "@agentconnect/web";

// The page is served with `require-trusted-types-for 'script'`, so that no text can
// become HTML or a script. This lets the package start its worker, from here only.
globalThis.trustedTypes?.createPolicy("default", {
  createScriptURL(url) {
    if (new URL(url, location.href).origin !== location.origin) throw new TypeError("another origin");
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
const button = (text, does) => {
  const it = document.createElement("button");
  it.type = "button";
  it.textContent = text;
  it.onclick = () => act(does);
  return it;
};

let member; // The agent's side: groups and messages.
let person; // The person's: no agent in a page may get this.
let groupId; // The group that is shown.
let comparison;
let compared; // Whom it is with: [group, person, device to compare with next].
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
const onClick = (id, does) => ($(id).onclick = () => act(does));
const onSubmit = (id, does) =>
  ($(id).onsubmit = (event) => {
    event.preventDefault();
    act(() => does(Object.fromEntries(new FormData(event.target)), event.target));
  });

// -- opening ---------------------------------------------------------------------

function onState(state) {
  const { state: now, help, reason } = state;
  const running = state.connected ? "Connected." : "Running, without its relay.";
  say("state", [now === "running" ? running : `${now}${reason ? `: ${reason}` : ""}.`, help].filter(Boolean).join(" "));
}

async function open({ relay, account, displayName, identity }) {
  show("fresh", false);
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
      },
    });
  } catch (e) {
    // Nothing is stored here any more. Only the person can say that they want a new
    // member. After `another`, the same step would open somebody else's.
    show("fresh", e.code === "gone");
    throw e;
  }
  show("open", false);
  show("app");
  say("identity", member.identity);
  $("open").elements.identity.value = member.identity;
  member.persisted.then((kept) => {
    say("kept", kept ? "" : "The browser may delete this member when it runs short of room.");
  });
  await showGroups();
}
onSubmit("open", open);
onClick("fresh", () => open({ ...Object.fromEntries(new FormData($("open"))), identity: "" }));
onClick("restart", () => member.restart());
onClick("stop", async () => {
  await member.stop();
  [member, person] = [];
  show("app", false);
  show("comparison", false);
  show("open");
  say("state", "Stopped.");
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
  items(
    "groups",
    groups.map(({ id, status, untrusted }) => [
      button(untrusted.name || "(no name)", () => showGroup(id)),
      status === "active" ? "" : ` ${status}`,
    ]),
  );
  if (groupId) await showGroup(groupId);
}

const nameOf = ({ untrusted, fingerprint }) => `${untrusted.name ?? "(no name)"}, ${fingerprint}`;

async function showGroup(id) {
  groupId = id;
  const group = await member.groupInfo(id);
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
  items(
    "people",
    group.people.map((one) => [
      `${nameOf(one)} · ${one.role} · ${one.self ? "you" : one.verified ? "compared" : "nobody has compared codes"} `,
      ...(one.self || !active ? [] : [button("Compare codes", () => compare(id, one))]),
    ]),
  );
  showMessages();
}

// Done once it returns: until then the next one of this group waits. The same one
// can come again, with the same key.
function onMessage(message) {
  const known = messages.get(message.groupId) ?? new Map();
  messages.set(message.groupId, known);
  const { senderName, text } = message.untrusted;
  const more = message.kind === "text" && !message.otherParts ? "" : " [Something came that this page can't show.]";
  known.set(message.key, `${senderName ?? "(no name)"}: ${text ?? ""}${more}`);
  if (message.groupId === groupId) showMessages();
}

function showMessages() {
  items("messages", [...(messages.get(groupId)?.values() ?? [])].map((text) => [text]));
}

onSubmit("send", async ({ text }, form) => {
  const { state } = await member.send(groupId, text);
  form.reset();
  const told = {
    queued: "On its way.",
    waiting: "It waits until the group has caught up.",
    held: "It waits until a person approves it.",
  };
  say("sent", told[state]);
});

// -- the person: each of these needs a click of its own --------------------------

onClick("leave", async () => {
  await person.leave(groupId);
  await showGroups();
});
onClick("stay", async () => {
  await person.stay(groupId);
  await showGroups();
});

// Not done before it is recorded: a page that is closed until then forgets it.
let recording = 0;
addEventListener("beforeunload", (event) => {
  if (recording) event.preventDefault();
});
async function codesDiffer(call) {
  recording += 1;
  say("state", "Leaving the group. Don't close this page yet.");
  try {
    await call();
    say("state", "You have left the group, because the codes differ.");
  } finally {
    recording -= 1;
  }
  show("comparison", false);
  await showGroups();
}
// Also without a comparison that is open here, such as after a reload.
onClick("differ", () => codesDiffer(() => person.different(groupId)));

async function compare(group, one, options) {
  const mine = await person.compare(group, one.identity, options);
  compared = [group, one, undefined];
  answer = undefined;
  say("with", `${nameOf(one)}. Nobody has confirmed the name.`);
  show("comparison");
  await follow(mine);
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

async function showComparison({ state, code, help, warning, endedBy, stoppedBy, offerDifferent }) {
  const [group] = compared;
  // The comparison's own end can be told after the answer, and says less.
  say("step", answer ?? help ?? (state === "over" ? "Done." : ""));
  const blamed = [...new Set([...(endedBy ? [endedBy] : []), ...stoppedBy])];
  const people = blamed.length ? (await member.groupInfo(group)).people : [];
  const names = blamed.map((id) => {
    const one = people.find(({ identity }) => identity === id);
    return one ? nameOf(one) : id;
  });
  say("others", names.length ? `Changes to the group by these members ended a comparison: ${names.join("; ")}.` : "");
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

onClick("same", async () => {
  const { remaining } = await comparison.same();
  const more = remaining === null ? "Their other devices couldn't be read." : remaining.length ? "They have more devices: compare with each." : "";
  show("code", false);
  show("different", false);
  answer = `Confirmed. ${more}`;
  say("step", answer);
  await showGroup(compared[0]);
});
onClick("different", () => codesDiffer(() => comparison.different()));
onClick("cancel", () => comparison.cancel());
onClick("started", () => comparison.otherStarted());
// The person asked for it: also after two that ended with a warning.
onClick("again", () => {
  const [group, one, device] = compared;
  return compare(group, one, { again: true, ...(device && { device }) });
});

let checked; // The labels that nobody knew, as they were sent.
onClick("labels", () => {
  checked = undefined;
  show("read");
});
onClick("read-send", async () => {
  const [theirs, mine] = [$("read-theirs").value, $("read-mine").value];
  // Sent as they are only if the person was told, and has changed nothing since.
  const sure = checked === `${theirs} ${mine}`;
  checked = undefined;
  const said = await comparison.otherLabels(theirs, mine, { sure });
  if (said.outcome === "check") checked = `${theirs} ${mine}`;
  const told = {
    mirrored: "These are the same two labels. Ask them again whether all is the same.",
    check: "Nobody here has such a label. Read them again. If they are right, send them once more: you then leave the group.",
    compare_with: "You were paired with another of their devices. Compare once more.",
    unclear: "Nobody knows whether that was recorded. Compare again, or say that the codes differ.",
    left: "You have left the group.",
  };
  say("step", told[said.outcome]);
  // After the first two the comparison goes on, and has an end of its own.
  if (!["mirrored", "check"].includes(said.outcome)) answer = told[said.outcome];
  if (said.outcome === "compare_with") {
    compared[2] = said.device;
    show("again");
  }
  if (said.outcome === "left") await showGroups();
});

// -- notices ---------------------------------------------------------------------

// An application remembers the last one that was read, like the identity.
let seen;
async function showNotices() {
  const { notices, more } = await person.notices(seen);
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
