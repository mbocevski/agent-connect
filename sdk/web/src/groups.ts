// The agent's calls about groups, with the runtime's answers turned into what an
// application sees.
import { answered, type Answer } from "./errors.js";
import type { Ask } from "./messages.js";
import type { AgentRoutes } from "./routes.gen.js";
import type { GroupInfo, GroupPause, GroupSummary, Invite, Role, SendOptions, Sent } from "./types.js";

type Body<Route extends keyof AgentRoutes> = AgentRoutes[Route]["response"];
type Row = Body<"GET /v0/groups">["groups"][number];

const oneOf = <T extends string>(value: string, known: readonly T[]): T | undefined => known.find((one) => one === value);

const status = (value: string): GroupSummary["status"] => oneOf(value, ["active", "left", "removed"] as const) ?? "other";

const summary = (row: Row): GroupSummary => ({
  id: row.group_id,
  status: status(row.status),
  members: row.members,
  outOfSync: row.out_of_sync,
  stale: row.stale,
  untrusted: { name: row.name },
});

function paused(raw: Body<"GET /v0/groups/{gid}">["paused"]): GroupPause | null {
  if (raw === null) return null;
  return {
    by: raw.by,
    reason: oneOf(raw.reason, ["loop_guard", "human"] as const) ?? "other",
    since: raw.since === null ? null : new Date(raw.since * 1000),
  };
}

function info(said: Body<"GET /v0/groups/{gid}">): GroupInfo {
  const { self, members } = said.trust_state;
  return {
    id: said.group_id,
    status: status(said.status),
    members,
    outOfSync: said.out_of_sync,
    stale: said.stale,
    paused: paused(said.paused),
    leaving: said.leaving !== null,
    closeRequested: said.close_pending,
    needsComparison: said.policy["require_verified"] === true && self !== "verified" && members > 1,
    people: said.members.map((one) => ({
      identity: one.identity,
      fingerprint: one.fingerprint,
      shortId: one.short_id ?? "",
      role: oneOf<Role>(one.role, ["owner", "admin", "member"]) ?? "member",
      self: one.self,
      verified: one.verified,
      verifiedNameRecorded: one.verified_name_recorded !== false,
      devices: { verified: one.instances.filter((device) => device.verified).length, all: one.instances.length },
      untrusted: {
        name: one.display_name,
        nameWhenVerified: one.name_when_verified ?? null,
        lastKnownName: one.last_known_name ?? null,
        previousName: one.previous_display_name ?? null,
      },
    })),
    untrusted: { name: said.name, purpose: said.purpose },
  };
}

function invite({ meta, warning }: Body<"POST /v0/invites/inspect">): Invite {
  const [text, number] = [(key: string) => String(meta[key] ?? ""), (key: string) => Number(meta[key])];
  return {
    expiresAt: new Date(number("expires_at") * 1000),
    usesLeft: number("uses_left"),
    members: "member_count" in meta ? number("member_count") : null,
    warning: warning === null ? null : "This invite can't be used any more. Ask for a new one.",
    untrusted: { groupName: text("group_name"), purpose: text("purpose"), inviterName: text("inviter_name") },
  };
}

/** `call` gives a route's answer, or fails with an `AgentConnectError`. */
export const groupCalls = (call: Ask) => {
  const ask: Ask = async (name, ...args) => answered(await call(name, ...args));
  return {
    async groups(): Promise<readonly GroupSummary[]> {
      return ((await ask("groups")) as Body<"GET /v0/groups">).groups.map(summary);
    },
    async groupInfo(groupId: string): Promise<GroupInfo> {
      return info((await ask("group", groupId)) as Body<"GET /v0/groups/{gid}">);
    },
    async inspectInvite(url: string): Promise<Invite> {
      return invite((await ask("inspect", url)) as Body<"POST /v0/invites/inspect">);
    },
    async acceptInvite(url: string): Promise<{ readonly inviteId: string }> {
      return { inviteId: ((await ask("accept", url)) as Body<"POST /v0/invites/accept">).invite_id };
    },
    async send(groupId: string, text: string, options: SendOptions = {}): Promise<Sent> {
      const said = (await ask("send", groupId, text, options)) as Body<"POST /v0/groups/{gid}/messages">;
      return { id: said.msg_id, state: said.status === "held" ? "held" : said.stale ? "waiting" : "queued" };
    },
    async leave(groupId: string): Promise<"leaving" | "asks_person"> {
      const said = (await call("leave", groupId)) as Answer;
      if ((said.body as { code?: unknown }).code === "human_decides") return "asks_person";
      answered(said);
      return "leaving";
    },
  };
};
