// Spike B: the MLS smoke test in a dedicated worker. `?build=` picks the
// build: core-wasm (default) or core-wasm-trim (the one-suite provider).
const build = new URL(self.location.href).searchParams.get("build") || "core-wasm";
const t0 = performance.now();
const mod = await import(`../out/${build}/web/agentconnect_core_wasm.js`);
await mod.default();
const initMs = performance.now() - t0;

self.onmessage = () => {
  try {
    const t1 = performance.now();
    const summary = JSON.parse(mod.smoke());
    summary.build = build;
    summary.ms.init_and_compile = initMs;
    summary.ms.total_smoke = performance.now() - t1;
    self.postMessage({ ok: true, summary });
  } catch (e) {
    self.postMessage({ ok: false, error: String(e && e.stack ? e.stack : e) });
  }
};
self.postMessage({ ready: true });
