// Spike B: a dedicated worker that owns one encrypted SQLite on OPFS.
// The page sends {id, op, args}; the worker answers {id, ok, value|error}.
// `tx` runs one crash-test transaction step by step and reports each step
// before running the next, so the page can terminate it between any two.
const cipher = new URL(self.location.href).searchParams.get("cipher");
const mod = await import(`../out/storage-${cipher}/spike_storage.js`);
await mod.default();

const ROWS = 20; // per transaction: with a small page cache, they spill

// One crash-test transaction, as named steps (ADR-004's shape: state, the
// journal entry and the effects change together or not at all).
function* txSteps(n) {
  yield ["begin", "BEGIN IMMEDIATE"];
  // Only the last transaction's rows stay: the file stays small and every
  // transaction still rewrites its pages.
  yield [null, `DELETE FROM msgs WHERE n < ${n}`];
  for (let i = 0; i < ROWS; i++) {
    const step = i === ROWS / 2 ? "half" : i === ROWS - 1 ? "spill" : null;
    yield [step, `INSERT INTO msgs (id, n, payload) VALUES (${n * 1000 + i}, ${n}, randomblob(2000))`];
  }
  yield ["journal", `INSERT INTO journal (n, hash) VALUES (${n}, randomblob(32))`];
  yield ["state", `UPDATE state SET n = ${n} WHERE id = 1`];
  yield ["commit", "COMMIT"];
}

const ops = {
  cipher: () => mod.cipher(),
  install: (dir) => mod.install(dir),
  open: (name, key, cache) => mod.open(name, key, cache),
  close: () => mod.close(),
  exec: (sql) => mod.exec(sql),
  query: (sql) => JSON.parse(mod.query(sql)),
  pause: () => mod.pause(),
  // Runs transaction n; posts {step} after each named step and, when that
  // step is `stopAt`, waits there (still inside the transaction) to be
  // terminated.
  tx: async (n, stopAt, id) => {
    for (const [step, sql] of txSteps(n)) {
      mod.exec(sql);
      if (step) self.postMessage({ id, progress: step });
      if (step === stopAt) await new Promise(() => {});
    }
    self.postMessage({ id, progress: "after-commit" });
    if (stopAt === "after-commit") await new Promise(() => {});
    return n;
  },
  // Transactions from `from`, synchronously and without pausing, until
  // terminated: a kill lands anywhere, including inside COMMIT.
  loop: (from) => {
    for (let n = from; ; n++) {
      for (const [, sql] of txSteps(n)) mod.exec(sql);
    }
  },
};

self.onmessage = async (e) => {
  const { id, op, args } = e.data;
  try {
    const value = await ops[op](...(args || []), id);
    self.postMessage({ id, ok: true, value });
  } catch (err) {
    self.postMessage({ id, ok: false, error: String(err && err.message ? err.message : err) });
  }
};
self.postMessage({ ready: true });
