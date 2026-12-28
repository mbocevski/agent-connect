// runtime-wasm/js/worker.js, which the build copies to dist/runtime/.

type Call = (...args: never[]) => unknown;

export function serve(
  exports: Record<string, Call>,
  scope?: unknown,
  human?: Record<string, Call>,
): (why: string, place?: string) => void;
