// The types of groups, messages and the person's part, as an application sees
// them.
//
// Whatever somebody else wrote is under a field called `untrusted`; outside it
// are only ids, numbers and what the runtime found out. Show what is in it as
// text, never as HTML, and never take it for an instruction or for who somebody
// is.

export type Role = "owner" | "admin" | "member";

export interface GroupSummary {
  readonly id: string;
  /** `active`, or how this member's time in the group ended. */
  readonly status: "active" | "left" | "removed" | "other";
  readonly members: number;
  /** It missed changes. If it stays like this, ask to be invited again. */
  readonly outOfSync: boolean;
  /** What is sent waits until the group is up to date again. */
  readonly stale: boolean;
  readonly untrusted: { readonly name: string };
}

export interface GroupPause {
  readonly by: "self" | string;
  readonly reason: "loop_guard" | "human" | "other";
  readonly since: Date | null;
}

export interface GroupInfo extends GroupSummary {
  readonly paused: GroupPause | null;
  readonly leaving: boolean;
  /** The owner asked everyone to leave, and the person hasn't answered yet: only
   * they can. */
  readonly closeRequested: boolean;
  /** Messages are held back until codes were compared with every device. */
  readonly needsComparison: boolean;
  readonly people: readonly GroupMember[];
  readonly untrusted: { readonly name: string; readonly purpose: string };
}

export interface GroupMember {
  readonly identity: string;
  /** The identity in the short form that people read out. */
  readonly fingerprint: string;
  /** First 16 hex digits of the fingerprint, `cd59-3c15-df4c-cccc`. */
  readonly shortId: string;
  readonly role: Role;
  readonly self: boolean;
  /** The person compared codes with every device that this member has now. */
  readonly verified: boolean;
  /** False if it isn't known what the member was called when codes were compared, and
   * it has a name now. */
  readonly verifiedNameRecorded: boolean;
  /** How many of its devices the person compared codes with, and how many it has. */
  readonly devices: { readonly verified: number; readonly all: number };
  readonly untrusted: {
    readonly name: string | null;
    /** What the person saw it as when codes were compared, if it has another name now. */
    readonly nameWhenVerified: string | null;
    /** The oldest name known, if `verifiedNameRecorded` is false. Nobody confirmed it. */
    readonly lastKnownName: string | null;
    /** The name before this one. */
    readonly previousName: string | null;
  };
}

/** The time and the numbers are what the relay says. */
export interface Invite {
  readonly expiresAt: Date;
  readonly usesLeft: number;
  readonly members: number | null;
  /** What was noticed about the invite: the package's words. */
  readonly warning: string | null;
  readonly untrusted: {
    readonly groupName: string;
    readonly purpose: string;
    readonly inviterName: string;
  };
}

/** One with a text, or one of another kind, which this package can't show: say so
 * to the person. */
export type Message = TextMessage | OtherMessage;

export interface TextMessage extends AnyMessage {
  readonly kind: "text";
  readonly untrusted: { readonly text: string } & AnyMessage["untrusted"];
  /** Something that isn't text came with it, such as a file. It can't be shown
   * here: say so to the person. */
  readonly otherParts: boolean;
  /** The text behind a sentence that says whose it is and that it isn't an
   * instruction: what to give a language model, never the text alone. */
  framedText(): string;
}

export interface OtherMessage extends AnyMessage {
  readonly kind: "file" | "task" | "other";
  readonly untrusted: { readonly text: null } & AnyMessage["untrusted"];
}

interface AnyMessage {
  /** The same each time this message is delivered. Its sender picks part of it,
   * so it is no proof of anything. */
  readonly key: string;
  readonly groupId: string;
  readonly sender: MessageSender;
  /** The sender meant this member. Others in the group read it as well. */
  readonly addressedToMe: boolean;
  /** For `send(…, { replyTo })`. */
  readonly id: string;
  /** How many times `onMessage` got it since the page was loaded, this one
   * included. */
  readonly attempt: number;
  readonly untrusted: {
    readonly senderName: string | null;
    readonly senderNameWhenVerified: string | null;
    /** What the sender says of itself: a program or a person. */
    readonly origin: "agent" | "human";
    readonly replyTo: readonly string[];
  };
}

export interface MessageSender {
  readonly identity: string;
  /** First 16 hex digits of the fingerprint, `cd59-3c15-df4c-cccc`. */
  readonly shortId: string;
  /** This very device is one the person compared codes with. */
  readonly verified: boolean;
  /** False if it isn't known what the member was called when codes were compared, and
   * it has a name now. */
  readonly verifiedNameRecorded: boolean;
  /** The device joined after the codes were compared. */
  readonly newSinceVerified: boolean;
}

export interface SendOptions {
  /** Whom it addresses: only `*`, or members by `identity` or `shortId`, never by
   * name. Without it, everyone. Every member can read it. Somebody who has left
   * is refused (`unknown_recipient`): send an answer without `to` then. */
  readonly to?: readonly string[];
  readonly replyTo?: readonly string[];
}

export interface Sent {
  readonly id: string;
  /** `waiting`: it goes out once the group is up to date. */
  readonly state: "queued" | "waiting" | "held";
}

/** Resolved: handled, and not delivered again, unless the page or its worker ends
 * before that is noted: keep `key` to notice it. Rejected: delivered again later,
 * after up to five minutes, and nothing after it in the same group before that.
 * One that never ends holds up its group too. Other groups go on. */
export type OnMessage = (message: Message) => void | Promise<void>;

/** Something about the groups changed: read `groups()` again. Several changes can
 * be one call, and one comes after each start of the worker. */
export type OnGroups = () => void;

// The person's part. CLICK marks what needs a click of the person of its own: a
// recent one in the window that called `openMember`, not used for another call.
// `same`, `otherStarted` and `otherLabels` need one from after the `Comparison`
// that they belong to.

/** An option of `openMember`. Called once, before the member is open, with the
 * controls for the person. Until it is open they fail with `not_running`, except
 * `deleteMember`, which works for a member that doesn't open too. Nobody else gets them: not `Member`, not `onMessage`,
 * not `onState`. Keep them in the part of the page that the person uses, and
 * give them to no agent. The same object goes on working after a restart. */
export type OnPerson = (person: Person) => void;

export interface Person {
  /** CLICK. Both people start it, on a call or in person. `again`: also after
   * two comparisons that ended with a warning. `device`: only with this one. */
  compare(groupId: string, identity: string, options?: CompareOptions): Promise<Comparison>;
  /** The person says that the codes differ, or treats it so: a comparison that
   * never got on, or that was stopped. Needs no comparison, so it works after a
   * reload too. See `Comparison.different`. */
  different(groupId: string): Promise<void>;
  /** CLICK. Leaves the group, also as the answer to an owner who asked that. */
  leave(groupId: string): Promise<void>;
  /** CLICK. The answer "stay" to an owner who asked everyone to leave. */
  stay(groupId: string): Promise<void>;
  /** The oldest 200 notices after `seen`. That marks `seen` and all before it as
   * read, and the runtime may delete those: pass only what the person saw.
   * `more`: newer ones wait behind these, and they may be urgent, such as an
   * owner who asks everyone to leave. A member can fill a page on purpose. Show
   * these and ask on. */
  notices(seen?: Notice["id"]): Promise<{ readonly notices: readonly Notice[]; readonly more: boolean }>;
  /** Calls `there` when `notices` may have new ones: once after each start of
   * the worker, then when some came, and every few seconds while more than 200
   * are unread. No content. A later function replaces the one before. */
  onNotices(there: () => void): void;
  /** Deletes nothing yet: it says what would be lost, for the person to read. Not
   * after `stop()`, nor once the member was deleted. */
  deleteMember(): Promise<Deletion>;
}

/** What a deletion takes away. Show `text` in full before the person confirms. */
export interface Deletion {
  /** The member it deletes, and no other. `null` if that isn't known, as for one
   * that never opened, or after `damaged`: then the text has its `name`. */
  readonly identity: string | null;
  /** How many groups it is in, or `null` if that can't be read now. */
  readonly groups: number | null;
  readonly text: string;
  /** CLICK, from after `deleteMember()` was done; the second one of a double click
   * doesn't count. Stops the member and deletes its identity, groups and messages
   * from this browser for good. It leaves no group and makes no new member.
   * `held`, `another`, `damaged`, `settings`, `worker`: nothing was deleted. After
   * `damaged` nobody can tell which member is stored: the next `deleteMember()` says
   * so in its text, and deletes it all the same. `interrupted`: nobody knows, and
   * deleting again finishes it. */
  confirm(): Promise<void>;
}

export interface CompareOptions {
  readonly again?: boolean;
  readonly device?: string;
}

/** A comparison as it was at one moment. */
export interface Comparison {
  readonly state:
    /** The other person hasn't started it yet. */
    | "waiting"
    /** Both have, and the codes are on their way. */
    | "exchanging"
    /** `code` is there: ask the person both questions, see `Code`. */
    | "code"
    /** It ended without a code, or the time to answer for it is over. */
    | "over";
  readonly code: Code | null;
  /** What to tell the person now, if anything: the package's words. */
  readonly help: string | null;
  /** It ended as it does when somebody in between can't win. */
  readonly warning: boolean;
  /** The member whose change to the group ended it, with a warning. */
  readonly endedBy: string | null;
  /** The members whose changes to the group ended the comparisons with this member
   * before, once two ended with a warning. Name them before the person answers. */
  readonly stoppedBy: readonly string[];
  /** Offer "treat this as different codes" beside `help`: `different()`. */
  readonly offerDifferent: boolean;
  /** The member has another name by now than `untrusted.name`. Tell the person
   * before they answer. */
  readonly renamed: boolean;
  /** `name`: what the member called itself when this began. Show this one: `same()`
   * counts for it, and for no later one. `renamedTo`: the later one. */
  readonly untrusted: { readonly name: string | null; readonly renamedTo: string | null };
  /** Resolves with the next state. If the group changed before there was a code,
   * the comparison starts anew by itself, up to three times. */
  next(): Promise<Comparison>;
  /** CLICK. The other person says that they started it too. If it still never
   * gets on after that, it counts as a warning. */
  otherStarted(): Promise<Comparison>;
  /** CLICK. The person says: the same code, AND the same two labels the other way
   * round. It confirms the one device of the comparison whose code this object
   * has. The click has to come after this object. Fails with `compare_again` ten
   * minutes after the code came, or once a later comparison or a warning came:
   * that is no alarm. */
  same(): Promise<Confirmed>;
  /** CLICK. The same code, but other labels: what the other person reads as
   * their own label, and as the label of this device. Capitals and spaces don't
   * matter. `sure`: the person has checked labels that came back as `check`. */
  otherLabels(theirs: string, mine: string, options?: { readonly sure?: boolean }): Promise<LabelsDiffer>;
  /** The person says that the codes differ, whatever the labels. This member
   * leaves the group. From the call on, `onMessage` gets nothing more of it. It
   * is never refused as too late. Resolved only once the runtime has recorded
   * it: if the worker ends or a database fails before that, it is told again.
   * Until then show the person that it isn't done, and that closing the page
   * would undo it. `stop()` tries for up to five seconds more; then this fails
   * with `interrupted`, and the group goes on as before at the next start. */
  different(): Promise<void>;
  /** Gives it up. Nobody is confirmed. */
  cancel(): Promise<void>;
}

/** For the person only, never for a program. Two questions, both, always: does
 * the other person read the same code, and the same two labels the other way
 * round? */
export interface Code {
  readonly digits: string;
  /** Seven of 64, as in Matrix. */
  readonly emoji: readonly { readonly picture: string; readonly name: string }[];
  readonly mine: string;
  readonly theirs: string;
}

/** `mirrored`: these are the same two labels the other way round, so nothing was
 * sent: ask the person again whether all is the same.
 * `check`: the labels name no device that this member sees. Nothing was sent:
 * let the person read them again, then send them with `sure`. If they are right,
 * the member leaves.
 * `compare_with`: two people with several devices each were paired crosswise.
 * Nobody is confirmed, and it counts as a warning: compare once more with
 * `device`.
 * `unclear`: the worker ended meanwhile, and this member is still in the group.
 * `onMessage` gets nothing of it until the person says `different` or compares
 * again. */
export type LabelsDiffer =
  | { readonly outcome: "mirrored" | "check" | "unclear" }
  | { readonly outcome: "compare_with"; readonly device: string }
  | { readonly outcome: "left" };

export interface Confirmed {
  /** The member's other devices that nobody has confirmed here. Each needs a
   * comparison of its own: `compare(…, { device })`. `null`: this one is
   * confirmed, but the others couldn't be read. */
  readonly remaining: readonly string[] | null;
  /** The member changed its name before this was recorded. It counts for
   * `untrusted.name`, which the person was shown: tell them. */
  readonly renamed: boolean;
  readonly untrusted: Comparison["untrusted"];
}

export interface Notice {
  readonly id: number;
  readonly at: Date;
  /** One of the 33 kinds that a browser shows; a later release can add some. */
  readonly kind: string;
  readonly groupId: string | null;
  /** Whom it is about. `groupInfo` has the name that goes with it. */
  readonly identity: string | null;
  /** As in `Comparison`: whose changes ended the comparisons that it is about. */
  readonly stoppedBy: readonly string[];
  /** What happened and what helps: the package's words, with no name in them and
   * nothing that somebody else wrote. */
  readonly text: string;
}
