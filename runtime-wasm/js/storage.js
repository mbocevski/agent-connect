// The browser storage's owner (ADR-011 phase 4a). OPFS's SAH pool holds its
// files' handles alone, so one worker or tab owns a member's databases at a
// time, and a Web Lock says which: taken before the pool is installed, held
// until release() is called or the worker ends.

// The lock `name`, waiting up to `waitMs` for it: a function that lets it
// go, or null if someone else still holds it then. A worker the page ended
// while it was busy can keep its locks a moment longer (Chromium), so a new
// owner waits briefly rather than taking a live owner for one.
export async function storageLock(name, waitMs) {
  let release;
  const held = new Promise((resolve) => {
    release = resolve;
  });
  try {
    await new Promise((resolve, reject) => {
      navigator.locks
        .request(name, { signal: AbortSignal.timeout(waitMs) }, () => {
          resolve();
          // Held while this promise is pending.
          return held;
        })
        .catch(reject);
    });
  } catch (e) {
    if (e?.name === "TimeoutError" || e?.name === "AbortError") return null;
    throw e;
  }
  return release;
}

// Whether the origin's storage is persistent (not evicted under pressure).
// Only a page can request it (navigator.storage.persist() is offered to a
// window only); a worker can ask.
export async function storagePersisted() {
  return (await globalThis.navigator?.storage?.persisted?.()) ?? false;
}
