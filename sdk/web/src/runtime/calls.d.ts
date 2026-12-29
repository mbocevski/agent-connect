// runtime-wasm/js/calls.js, which the build copies to dist/runtime/.

type Request = (...args: never[]) => [method: string, path: string, body?: object];

export const AGENT: Readonly<Record<string, Request>>;
export const PERSON: Readonly<Record<string, Request>>;

export function run(
  module: {
    openMember: (...args: never[]) => unknown;
    deleteMember: (...args: never[]) => unknown;
    onEnd: (tell: never) => void;
  },
  scope?: unknown,
): void;
