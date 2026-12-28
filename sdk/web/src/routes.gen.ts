// Written by scripts/routes.mjs from the runtime's table of routes. Don't edit:
// `npm run routes` writes it anew.

/** The agent's routes. */
export interface AgentRoutes {
  "GET /v0/status": {
    request: null;
    response: {
      identity: string;
      fingerprint: string;
      instance_id: string;
      device_key: string;
      mailbox_id: string;
      relay: {
        url: string;
        connected: boolean;
      };
      keystore: string;
      groups: number;
      out_of_sync: Array<string>;
      outbox_queued: number;
      inbox_pending: number;
      pending_approvals: number;
      held_messages: number;
      offline: {
        last_online_at: number | null;
        warning: string | null;
      };
      mcp_queue_unread?: number;
      databases_unusable?: Array<{
        database: string;
        problem: string;
        help: string;
      }>;
      clock_warning?: string;
    };
  };
  "GET /v0/groups": {
    request: null;
    response: {
      groups: Array<{
        group_id: string;
        name: string;
        status: string;
        epoch: number;
        members: number;
        out_of_sync: boolean;
        stale: boolean;
      }>;
    };
  };
  "GET /v0/groups/{gid}": {
    request: null;
    response: {
      group_id: string;
      name: string;
      purpose: string;
      status: string;
      epoch: number;
      policy: Record<string, unknown>;
      out_of_sync: boolean;
      out_of_sync_reason: string | null;
      stale: boolean;
      adapters: Array<string> | null;
      delivers_to: Array<string>;
      delivery_held: boolean;
      trust_state: {
        self: string;
        verified_members: number;
        auto_members: number;
        members: number;
      };
      leaving: {
        since: number;
        blocked: boolean;
        seconds_left: number | null;
      } | null;
      mismatch_leave: {
        state: string;
        until: number;
      } | null;
      own_key: {
        renewed_at: number | null;
        overdue: boolean;
        weekly: boolean;
        paused: string | null;
      } | null;
      changes_unseen: {
        changes: number;
        since: number;
      } | null;
      policy_summary: {
        invite: string | null;
        remove: string | null;
        max_members: number | null;
        max_agent_turns: number | null;
        freshness: Record<string, unknown> | null;
      };
      floor: {
        mode: string | null;
        pinned: boolean;
        moderator: string | null;
        effective_moderator: string | null;
        holder: string | null;
      };
      pending_leaves: Array<{
        identity: string;
        instance_id: string;
      }>;
      members: Array<{
        identity: string;
        fingerprint: string;
        display_name: string | null;
        display_name_verified: boolean;
        role: string;
        verified: boolean;
        trust: string;
        anchor: string | null;
        instances: Array<{
          instance_id: string;
          mailbox_id: string;
          leaf_index: number;
          joined_epoch: number;
          self: boolean;
          verified: boolean;
          added_by: {
            identity: string;
            instance_id: string;
          } | null;
        }>;
        instances_since_verified: Array<string> | null;
        self: boolean;
        listed_as?: {
          directory: string;
          name: string;
          owner_domain: string | null;
          owner_state: string;
        };
      }>;
      agent_cards: Record<string, unknown>;
      origin?: {
        kind: string;
        directory: string;
        name: string;
      };
    };
  };
  "POST /v0/groups/{gid}/messages": {
    request: {
      text?: string;
      body?: Record<string, unknown>;
      to?: Array<string>;
      kind?: string;
      reply_to?: Array<string>;
      addressee?: Array<string>;
      instance?: string;
    };
    response: {
      msg_id: string;
      status: string;
      stale?: boolean;
    };
  };
  "POST /v0/groups/{gid}/leave": {
    request: null;
    response: {
      status: string;
      waiting?: boolean;
    };
  };
  "POST /v0/invites/inspect": {
    request: {
      url: string;
    };
    response: {
      meta: Record<string, unknown>;
      warning: string | null;
      untrusted: boolean;
    };
  };
  "POST /v0/invites/accept": {
    request: {
      url: string;
      display_name?: string | null;
      rejoin?: string | null;
    };
    response: {
      invite_id: string;
      status: string;
      meta: Record<string, unknown>;
    };
  };
  "GET /v0/events": {
    request: null;
    response: {
      events: Array<{
        seq: number;
        group_id: string | null;
        type: string;
        data: Record<string, unknown>;
        at: number;
        event_id: string;
      }>;
      gap: boolean;
      oldest_available: number;
    };
  };
  "GET /v0/deliveries": {
    request: null;
    response: {
      deliveries: Array<{
        delivery_id: string;
        message: Record<string, unknown>;
      }>;
      lease: string;
      more: boolean;
      untrusted: boolean;
    };
  };
  "POST /v0/deliveries/ack": {
    request: {
      lease: string;
      ids: Array<string>;
    };
    response: {
      acked: number;
      refused: Array<string>;
    };
  };
  "POST /v0/deliveries/release": {
    request: {
      lease: string;
      ids: Array<string>;
    };
    response: {
      released: boolean;
    };
  };
}

/** The routes that only the person's handle opens. */
export interface PersonRoutes {
  "POST /v0/groups/{gid}/members/{identity}/sas": {
    request: {
      instance?: string;
      acknowledge?: boolean;
    };
    response: {
      run: string;
      group_id: string;
      peer: string;
      peer_name: string | null;
      epoch: number | null;
      state: string;
      unpaired: boolean;
      peer_started: boolean;
      reason: string | null;
      warning: boolean;
      committer: string | null;
      next: string | null;
      warnings: number;
      stopped: boolean;
      answerable: boolean;
      expires_at: number;
      peer_instance?: string;
      sas?: {
        decimal: string;
        emoji_indices: Array<number>;
      };
      labels?: {
        self: string;
        peer: string;
      };
      stop_text?: string;
      unpaired_text?: string;
      warning_text?: string;
    };
  };
  "GET /v0/groups/{gid}/sas/runs/{run}": {
    request: null;
    response: {
      run: string;
      group_id: string;
      peer: string;
      peer_name: string | null;
      epoch: number | null;
      state: string;
      unpaired: boolean;
      peer_started: boolean;
      reason: string | null;
      warning: boolean;
      committer: string | null;
      next: string | null;
      warnings: number;
      stopped: boolean;
      answerable: boolean;
      expires_at: number;
      peer_instance?: string;
      sas?: {
        decimal: string;
        emoji_indices: Array<number>;
      };
      labels?: {
        self: string;
        peer: string;
      };
      stop_text?: string;
      unpaired_text?: string;
      warning_text?: string;
    };
  };
  "POST /v0/groups/{gid}/sas/runs/{run}/peer-started": {
    request: null;
    response: {
      run: string;
      group_id: string;
      peer: string;
      peer_name: string | null;
      epoch: number | null;
      state: string;
      unpaired: boolean;
      peer_started: boolean;
      reason: string | null;
      warning: boolean;
      committer: string | null;
      next: string | null;
      warnings: number;
      stopped: boolean;
      answerable: boolean;
      expires_at: number;
      peer_instance?: string;
      sas?: {
        decimal: string;
        emoji_indices: Array<number>;
      };
      labels?: {
        self: string;
        peer: string;
      };
      stop_text?: string;
      unpaired_text?: string;
      warning_text?: string;
    };
  };
  "POST /v0/groups/{gid}/sas/runs/{run}/cancel": {
    request: null;
    response: {
      run: string;
      group_id: string;
      peer: string;
      peer_name: string | null;
      epoch: number | null;
      state: string;
      unpaired: boolean;
      peer_started: boolean;
      reason: string | null;
      warning: boolean;
      committer: string | null;
      next: string | null;
      warnings: number;
      stopped: boolean;
      answerable: boolean;
      expires_at: number;
      peer_instance?: string;
      sas?: {
        decimal: string;
        emoji_indices: Array<number>;
      };
      labels?: {
        self: string;
        peer: string;
      };
      stop_text?: string;
      unpaired_text?: string;
      warning_text?: string;
    };
  };
  "POST /v0/groups/{gid}/sas/runs/{run}/labels": {
    request: {
      self: string;
      peer: string;
    };
    response: {
      outcome: string;
      instance?: string;
      text?: string;
      status?: string;
    };
  };
  "POST /v0/groups/{gid}/sas/mismatch": {
    request: {
      run?: string | null;
    };
    response: {
      status: string;
    };
  };
  "POST /v0/groups/{gid}/members/{identity}/verify": {
    request: {
      verified?: boolean;
      run?: string;
      instance?: string;
    };
    response: {
      verified: boolean;
    };
  };
  "POST /v0/groups/{gid}/leave": {
    request: null;
    response: {
      status: string;
      waiting?: boolean;
    };
  };
  "POST /v0/groups/{gid}/stay": {
    request: null;
    response: {
      status: string;
    };
  };
  "GET /v0/events": {
    request: null;
    response: {
      events: Array<{
        seq: number;
        group_id: string | null;
        type: string;
        data: Record<string, unknown>;
        at: number;
        event_id: string;
      }>;
      gap: boolean;
      oldest_available: number;
    };
  };
}
