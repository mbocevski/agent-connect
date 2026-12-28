// The types of groups and messages, as an application sees them.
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

export interface GroupInfo extends GroupSummary {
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
  readonly role: Role;
  readonly self: boolean;
  /** The person compared codes with every device that this member has now. */
  readonly verified: boolean;
  readonly untrusted: { readonly name: string | null };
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
    /** What the sender says of itself: a program or a person. */
    readonly origin: "agent" | "human";
    readonly replyTo: readonly string[];
  };
}

export interface MessageSender {
  readonly identity: string;
  /** This very device is one the person compared codes with. */
  readonly verified: boolean;
  /** The device joined after the codes were compared. */
  readonly newSinceVerified: boolean;
}

export interface SendOptions {
  /** Whom it addresses; without it, everyone. Every member can read it. */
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
