// What the package's functions fail with: a code from a fixed list and a text of
// the package's own. The runtime's text stays here, since it may name what was
// given to the call.

/** Why a member doesn't run. `help` says what to do about it. */
export type Reason =
  /** Its program failed. */
  | "panicked"
  /** The device or the browser has no room left. */
  | "full"
  /** The stored data can't be used now. */
  | "storage"
  /** Stored data is damaged. */
  | "damaged"
  /** Another tab or window runs this member. */
  | "held"
  /** Part of the stored data is gone, so this member can't go on. */
  | "lost"
  /** Nothing is stored here of the member that was named: the browser deleted it,
   * or it never was here. A new one only if the person wants it. */
  | "gone"
  /** A different member than the named one is stored here. Don't open that one in
   * its place. */
  | "another"
  /** The stored data is from another version of this package. */
  | "version"
  /** The options are refused. */
  | "settings"
  /** The worker or the module didn't load. */
  | "worker"
  | "other";

export type CallCode =
  /** What was given to the call is wrong. */
  | "bad_request"
  /** The member isn't running: nothing was done. */
  | "not_running"
  /** The member ended during the call: it may or may not have been carried out. */
  | "interrupted"
  /** There is no such group. */
  | "not_found"
  /** `to` has somebody who isn't in the group, a name, or a short id that two
   * members share. Nothing was sent: take an `identity` of the group's `people`. */
  | "unknown_recipient"
  /** The group's rules or a browser's limits don't allow it. */
  | "not_permitted"
  /** Something else has to end first: try again later. */
  | "conflict"
  /** The invite was used up, taken back, or its time is over. */
  | "invite_over"
  /** The invite is for another relay than this member's. */
  | "wrong_relay"
  /** The relay can't be reached now. */
  | "offline"
  /** Too much at once: try again later. */
  | "busy"
  /** A call that needs a click of the person came without one, or with one from
   * before what it answers. Nothing was done: ask for the click again. */
  | "needs_click"
  /** `same` came too late, or for a comparison that isn't the last one. */
  | "compare_again"
  /** Two comparisons with this member ended with a warning. Show the text, and
   * offer `different(groupId)` and `compare(…, { again: true })`. */
  | "comparison_stopped";

export type ErrorCode = Reason | CallCode;

/** What this package's functions fail with. Its message is for people, and
 * holds nothing that was given to the call. */
export class AgentConnectError extends Error {
  override readonly name = "AgentConnectError";
  readonly code: ErrorCode;
  constructor(code: ErrorCode, message: string) {
    super(message);
    this.code = code;
  }
}

const TEXTS: Readonly<Record<CallCode | "other", string>> = {
  bad_request: "This isn't what the call takes.",
  not_running: "The member isn't running, so nothing was done.",
  interrupted: "The member ended during this. It may or may not have been done.",
  not_found: "There is no such group.",
  unknown_recipient:
    "Nothing was sent: somebody whom this is for isn't in the group, or can't be told from another member by the short id.",
  not_permitted: "The group's rules, or the limits of a browser, don't allow this.",
  conflict: "This can't be done now. Something else has to end first: try again later.",
  invite_over: "This invite can't be used any more. Ask for a new one.",
  wrong_relay: "This invite is for another relay than this app's.",
  offline: "The relay can't be reached now. Try again later.",
  busy: "That was too much at once. Try again later.",
  needs_click: "Only the person can do this, with a click made for it. Ask them to click again.",
  compare_again: "This code doesn't count any more. That is no sign of an attack: compare again.",
  comparison_stopped:
    "Comparisons with this member ended twice without a code. Somebody in the middle causes this, but so does a relay that drops messages, or an ordinary change to the group. If the other person saw a code, or no comparison comes to an end, treat it as different codes. Otherwise you can compare again.",
  other: "This didn't work. Try again later.",
};

// The runtime's codes (docs/api.md) that these calls can meet.
const CODES: Readonly<Record<string, CallCode>> = {
  bad_request: "bad_request",
  too_large: "bad_request",
  not_running: "not_running",
  interrupted: "interrupted",
  not_found: "not_found",
  unknown_recipient: "unknown_recipient",
  ambiguous_recipient: "unknown_recipient",
  not_permitted: "not_permitted",
  forbidden: "not_permitted",
  conflict: "conflict",
  leaving: "conflict",
  not_sent: "conflict",
  too_many_joins: "conflict",
  expired: "invite_over",
  invite_not_open: "invite_over",
  bad_invite: "invite_over",
  wrong_relay: "wrong_relay",
  relay_unreachable: "offline",
  sas_stopped: "comparison_stopped",
  busy: "busy",
  rate_limited: "busy",
};

/** The body of a route's answer, or its error. */
export function answered(said: unknown): unknown {
  const { status, body } = said as Answer;
  if (status === 200) return body;
  throw failed((body as { code?: unknown }).code);
}

/** What a route answers. */
export interface Answer {
  readonly status: number;
  readonly body: unknown;
}

/** An error of the package's own. */
export const refusal = (code: CallCode): AgentConnectError => new AgentConnectError(code, TEXTS[code]);

/** For the runtime's `code`, or the supervisor's. */
export function failed(code: unknown): AgentConnectError {
  const known = typeof code === "string" && Object.hasOwn(CODES, code) ? CODES[code] : undefined;
  return new AgentConnectError(known ?? "other", TEXTS[known ?? "other"]);
}
