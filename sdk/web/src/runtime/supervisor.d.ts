// runtime-wasm/js/supervisor.js, which the build copies to dist/runtime/.

/** Why a member doesn't run, or runs with a limit: a word of `HELP`. */
export type Why =
  | "panicked"
  | "full"
  | "storage"
  | "damaged"
  | "held"
  | "lost"
  | "gone"
  | "another"
  | "version"
  | "settings"
  | "worker"
  | "slow"
  | "other";

export type State =
  | { state: "running" }
  | { state: "running"; why: "no_codes"; help: string }
  | { state: "starting" }
  | { state: "starting"; why: "slow"; help: string }
  | { state: "restarting"; why: Exclude<Why, "slow">; inMs: number }
  | { state: "gave_up"; why: Exclude<Why, "slow">; help: string };

export type Call = (name: string, ...args: unknown[]) => Promise<unknown>;

/** The person's handle, for as long as its worker runs. */
export interface PersonHandle {
  readonly call: Call;
  readonly close: () => void;
}

export const DELAYS_MS: readonly number[];
export const SOUND_MS: number;
export const SLOW_MS: number;
export const END_MS: number;
export const HELP: Readonly<Record<Why, string>>;

export function noCodes(group?: unknown): string;

export class CallError extends Error {
  constructor(code: "interrupted" | "not_running");
  readonly code: "interrupted" | "not_running";
}

export class Supervisor {
  constructor(options: {
    start: () => Worker;
    open: (call: Call) => Promise<unknown>;
    tell: (state: State) => void;
    human?: ((person: PersonHandle) => void) | null;
    page?: EventTarget;
    time?: {
      now?: () => number;
      after?: (ms: number, f: () => void) => unknown;
      cancel?: (timer: unknown) => void;
    };
  });
  call(name: string, ...args: unknown[]): Promise<unknown>;
  restart(): void;
  stop(): Promise<void>;
}
