// What the person reads about comparisons and in their notices. The runtime's
// own texts hold names that others chose, so none of them comes here.

/** While a comparison goes on, and about a code. */
export const HELP = {
  waiting: "Waiting for the other person. They have to start the comparison on their side too.",
  unpaired:
    "The other side hasn't answered for a minute. Ask the other person, on a call or in person, whether they have started it. If they have, somebody may be in the middle: treat that as different codes.",
  told: "The other person has started it too, but the two sides don't find each other. If that stays so, treat it as different codes.",
  exchanging: "Both have started. The code comes in a moment.",
  code: "Ask the other person two things, on a call or in person: do they see the same code, and do they see the same two labels the other way round?",
  late: "The time to answer for this code is over. That is no sign of an attack: compare again.",
  gone: "This comparison is gone, since the member started anew. That is no sign of an attack: compare again.",
  warning:
    "This comparison ended in the way it ends when somebody in the middle can't win. A lost message or an ordinary change to the group can cause it too. Ask the other person: if they saw a code, treat it as different codes. Otherwise compare again.",
  never:
    "The two sides never found each other. If the other person had started it too, somebody may be in the middle: treat that as different codes. Otherwise compare again.",
} as const;

const ENDED: Readonly<Record<string, string>> = {
  cancelled: "You gave this comparison up. Nobody is confirmed.",
  mismatch: "You said that the codes differ.",
  group_gone: "This member isn't in the group any more.",
  peer_cancelled: "The other person gave the comparison up. Nobody is confirmed: compare again.",
  peer_restarted: "The other side started anew. Nobody is confirmed: compare again.",
  epoch_changed: "The group changed meanwhile. Nobody is confirmed: compare again.",
};

/** Why a comparison ended without a warning. */
export const ended = (reason: string | null): string =>
  (reason !== null && Object.hasOwn(ENDED, reason) && ENDED[reason]) || "This comparison came to no end. Nobody is confirmed: compare again.";

const KINDS: Readonly<Record<string, string>> = {
  adapter_available: "The app takes this group's messages again.",
  adapter_unavailable: "Nothing takes this group's messages now. They wait here. Reload the page.",
  beacon_clock_ahead: "A member's clock is ahead, so what they say about how new the group is doesn't count. They should set their clock.",
  change_waiting: "A change to the group has waited for more than ten minutes, and messages may wait behind it. Check the connection. It goes on by itself.",
  changes_unseen:
    "The others haven't been seen to follow many of this member's changes to the group. Most of these are key updates that it makes by itself. The others may be offline or quiet, or the relay may hold the changes back. If somebody has left or was removed, they may still read what the others send. Send a message here and ask the others, on a call or in person, whether it has come. If it has, have one or two of them who were here before those changes send something in this group. If they are online and it hasn't come, also not as one that waits for approval, the group has to be made anew, through another relay.",
  clock_differs: "This device's clock and the relay's differ by more than five minutes. Set this device's clock, or messages may be refused.",
  close_requested: "The group's owner asks everyone to leave. Decide whether you leave or stay.",
  delivery_resumed: "The messages that waited in this group are through.",
  delivery_stalled: "Too many messages of this group wait for the app. Newer ones wait at the relay until it has handled some.",
  devices_unverified: "Somebody was removed from the group, so devices that they let in don't count as confirmed any more. Compare codes with them again.",
  group_rejoined: "This member joined the group anew. Nobody in it is confirmed any more: compare codes again.",
  group_resynced:
    "This device lost track of the group and is back in it. What was sent there meanwhile can't be read here, and nobody in the group is confirmed any more: compare codes again.",
  group_unconfirmed:
    "This device lost track of the group and came back to it. Nobody has confirmed yet that it is the real group, so what is sent from here waits. The other members' devices may still confirm it. If they don't, leave the group and ask a member you trust, on a call or in person, for a new invite.",
  held_dropped: "Messages that waited for approval were dropped: there were too many, or their sender's device is gone from the group.",
  held_expired: "A message waited for approval for too long and was dropped.",
  held_set_aside: "A message that waited for approval can't be read any more. It is never delivered.",
  member_renamed: "A member changed its name. Check who it is in the group's list.",
  member_silent: "A device that was let into the group has sent nothing for a day. Ask its person whether it works.",
  message_failed: "A message couldn't be handled and is lost. Ask its sender to send it again.",
  message_held: "A message is held back until a person approves it. This app can't do that.",
  messages_waiting:
    "What is sent from here to the group waits. Either nobody has confirmed yet that it is the real group, or somebody is being removed from it first. It goes out by itself after that.",
  mismatch_leave: "Leaving the group after different codes has ended.",
  owner_succeeded: "The group's admins chose a new owner.",
  queue_unserved: "Messages wait, and nothing has taken them for a while. Reload the page.",
  removal_failed: "Somebody was to be removed from the group, and that didn't work. They may still read what is sent.",
  repeated_violations: "A member broke the group's rules again and again. What they sent was dropped. Tell the group's owner.",
  resync_requested:
    "This device lost track of the group and asked the members for a way back. What you send there waits until one of them lets it in again.",
  resync_unanswered:
    "Nobody has let this device back into the group yet, or nobody can. If that stays so, ask a member you trust, on a call or in person, to remove this device and to send you a new invite.",
  sas_aborted: "A comparison of codes ended without a result. Nobody is confirmed.",
  sas_code: "The code of a comparison is there.",
  sas_paired: "Both sides of a comparison have started.",
  sas_requested: "A member wants to compare codes with you. Talk to them on a call or in person, then start it here too.",
  sas_stopped: "Comparisons with a member ended twice without a code. If they saw a code, or no comparison comes to an end, treat it as different codes and leave the group. Otherwise you can compare again.",
  sas_unpaired: "A comparison has waited for a minute. Ask the other person whether they have started it. If they have, treat it as different codes.",
  succession_vote: "An admin voted for a new owner of the group.",
  succession_vote_void: "A vote for a new owner doesn't count any more, since the owner is active again.",
  verifications_reset: "Nobody counts as confirmed any more, since codes are compared in another way now. Compare again.",
};

const LEFT: Readonly<Record<string, string>> = {
  through: "The group has removed this member, as you asked when the codes differed.",
  timed_out: "The codes differed, and nobody in the group completed your leaving within a day. Others may still list you: tell the owner, on a call or in person.",
  cannot_follow: "The codes differed, and this member can't follow the group any more to leave it. Others may still list you: tell the owner, on a call or in person.",
  no_owner: "The codes differed, and the group has no owner any more. Its members have to make it anew.",
};

const UNSEEN_AT_LIMIT = " If this member loses track of the group now, it may need a new invite.";
const RENAMED_VERIFIED =
  "A member that you confirmed changed its name. Check the group's list, and compare codes again if you want the new name confirmed.";

/** The kinds that have a text of their own. */
export const NOTICES: readonly string[] = Object.keys(KINDS);

export function notice(kind: string, data: Readonly<Record<string, unknown>>): string {
  const outcome = data["outcome"];
  if (kind === "mismatch_leave" && typeof outcome === "string" && Object.hasOwn(LEFT, outcome)) return LEFT[outcome] as string;
  if (kind === "changes_unseen" && data["at_limit"] === true) return `${KINDS[kind]}${UNSEEN_AT_LIMIT}`;
  if (kind === "member_renamed" && data["verified"] === true) return RENAMED_VERIFIED;
  if (Object.hasOwn(KINDS, kind)) return KINDS[kind] as string;
  return "Something happened that this version of the app has no text for.";
}

const MAX_NAME_CHARS = 80;
const SHORT_ID_HEX_DIGITS = 16;
const FINGERPRINT_HEX_DIGITS = 32;
const IDENTITY_BODY_CHARS = 43;
const BECOMES_SPACE = /[\p{Cc}\p{Cf}\p{Z}]/u;
const LETTER_OR_NUMBER = /[\p{L}\p{N}]/u;
const COMBINING_MARK = /\p{M}/u;
const EMOJI = /\p{Emoji}/u;
const BAD_TEXT_CHAR = /[\p{Default_Ignorable_Code_Point}\u2800\p{C}\p{Zl}\p{Zp}]/u;
const SPACE_SEPARATOR = /\p{Zs}/u;
// The typographic ones too: a person could take one inside quoted text for its end.
const DOUBLE_QUOTES = /["\u201C-\u201F\u2033\uFF02\u00AB\u00BB]/g;
const B64URL_CHAR = /^[A-Za-z0-9_-]$/;

/** First 16 hex digits of a fingerprint (or short id), `cd59-3c15-df4c-cccc`, or `""`. */
export function shortIdFromFingerprint(fingerprint: string): string {
  const flat = fingerprint.replace(/[\s-]/g, "").toLowerCase();
  if ((flat.length !== SHORT_ID_HEX_DIGITS && flat.length !== FINGERPRINT_HEX_DIGITS) || !/^[0-9a-f]+$/.test(flat)) {
    return "";
  }
  return `${flat.slice(0, 4)}-${flat.slice(4, 8)}-${flat.slice(8, 12)}-${flat.slice(12, 16)}`;
}

/** Whether `raw` has the form of an identity, fingerprint or short id. */
export function looksLikeId(raw: string): boolean {
  const nfkc = raw.normalize("NFKC");
  const lower = nfkc.toLowerCase();
  if (lower.includes("ac:v0:")) return true;
  const alnum = [...lower].filter((c) => LETTER_OR_NUMBER.test(c)).join("");
  if (alnum.startsWith("acv0")) return true;
  if ((alnum.length === SHORT_ID_HEX_DIGITS || alnum.length === FINGERPRINT_HEX_DIGITS) && /^[0-9a-f]+$/.test(alnum)) {
    return true;
  }
  const chars = [...nfkc];
  let [start, end] = [0, chars.length];
  while (start < end && !B64URL_CHAR.test(chars[start] ?? "")) start++;
  while (end > start && !B64URL_CHAR.test(chars[end - 1] ?? "")) end--;
  const bare = chars.slice(start, end);
  return bare.length === IDENTITY_BODY_CHARS && bare.every((c) => B64URL_CHAR.test(c));
}

function isOneLineText(text: string): boolean {
  if (!text || text.normalize("NFC") !== text) return false;
  const chars = [...text];
  if (chars.length > MAX_NAME_CHARS) return false;
  let [run, first, prev] = [0, true, ""];
  for (const c of chars) {
    const selector = (c === "\uFE0E" || c === "\uFE0F") && prev !== "" && EMOJI.test(prev);
    if (!selector && (BAD_TEXT_CHAR.test(c) || (SPACE_SEPARATOR.test(c) && c !== " "))) return false;
    prev = c;
    if (COMBINING_MARK.test(c)) {
      run += 1;
      if (first || run > 4) return false;
    } else {
      run = 0;
      first = false;
    }
  }
  return true;
}

/** Clean `raw` into a single-line member name (SPEC 10.5), or `null`. */
export function cleanName(raw: string | null | undefined): string | null {
  if (typeof raw !== "string") return null;
  let [spaced, prevSpace] = ["", true];
  for (const c of raw) {
    if (BECOMES_SPACE.test(c)) {
      if (!prevSpace) {
        spaced += " ";
        prevSpace = true;
      }
    } else {
      spaced += c;
      prevSpace = false;
    }
  }
  // No two spaces are side by side by now, so one at the end is all there is.
  const trimmed = spaced.replace(/ $/, "");
  const cut = [...trimmed.normalize("NFC")].slice(0, MAX_NAME_CHARS).join("").replace(/ $/, "");
  if (!isOneLineText(cut) || looksLikeId(cut)) return null;
  return cut;
}

/** What became of the name under which the codes were compared. */
export interface MemberLabelOptions {
  readonly nameWhenVerified?: string | null | undefined;
  readonly verifiedNameRecorded?: boolean | undefined;
  /** For a member, not for a sender: with these, one that isn't verified because
   * some of its devices aren't is shown with what holds for the others. */
  readonly devices?: { readonly verified: number; readonly all: number } | undefined;
}

// The same words as the daemon's and the runtime's (`testdata/runtime-member-labels.json`).
function stateText(state: string, now: string | null, { nameWhenVerified, verifiedNameRecorded, devices }: MemberLabelOptions): string {
  const was = cleanName(nameWhenVerified)?.replace(DOUBLE_QUOTES, "'") ?? null;
  let verified = "verified";
  if (was !== null && now !== was) verified = `verified as "${was}", renamed since`;
  else if (verifiedNameRecorded === false && now !== null) verified = "verified; its name then isn't known";
  if (state === "verified") return verified;
  return devices && devices.verified > 0 ? `${state}; ${devices.verified} of ${devices.all} devices ${verified}` : state;
}

/** How to show a member: `"name" [shortId] (state)`, or `[shortId] (no name; state)`.
 * The name is the one the member chose, cleaned, and can't end its quotes. */
export function memberLabel(
  displayName: string | null | undefined,
  shortId: string,
  state?: string | null,
  options?: MemberLabelOptions,
): string {
  const id = shortId || "?";
  const cleaned = cleanName(displayName);
  const shown = cleaned === null ? null : cleaned.replace(DOUBLE_QUOTES, "'");
  const effective = state && options ? stateText(state, shown, options) : state;
  if (shown !== null) {
    return effective ? `"${shown}" [${id}] (${effective})` : `"${shown}" [${id}]`;
  }
  return effective ? `[${id}] (no name; ${effective})` : `[${id}] (no name)`;
}
