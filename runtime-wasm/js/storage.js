// The browser storage's owner (ADR-011 phase 4a). OPFS's SAH pool holds its
// files' handles alone, so one worker or tab owns a member's databases at a
// time, and a Web Lock says which: taken before the pool is installed, held
// until release() is called or the worker ends.

// The lock `name`, waiting up to `waitMs` for it: a function that lets it
// go, or null if someone else still holds it then. A worker the page ended
// while it was busy can keep its locks a moment longer (Chromium), so a new
// owner waits briefly rather than taking a live owner for one. The wait ends
// here even if the browser never answers the request.
export async function storageLock(name, waitMs) {
  let release;
  const held = new Promise((resolve) => {
    release = resolve;
  });
  const tooLate = new AbortController();
  let timer;
  try {
    return await new Promise((resolve, reject) => {
      timer = setTimeout(() => {
        // One that is granted all the same is let go at once.
        release();
        resolve(null);
        tooLate.abort();
      }, waitMs);
      navigator.locks
        .request(name, { signal: tooLate.signal }, () => {
          resolve(release);
          // Held while this promise is pending.
          return held;
        })
        .catch(reject);
    });
  } finally {
    clearTimeout(timer);
  }
}

// Whether the origin has the directory `name` at its top. None is made.
export async function storageHas(name) {
  const root = await navigator.storage.getDirectory();
  try {
    await root.getDirectoryHandle(name);
    return true;
  } catch (e) {
    if (e?.name === "NotFoundError") return false;
    throw e;
  }
}

// Removes the directory `name` with all that is in it: done when it isn't there. A
// worker that is going away can hold a file a moment longer, so this tries again
// for `waitMs`.
export async function storageRemove(name, waitMs) {
  const root = await navigator.storage.getDirectory();
  for (const until = performance.now() + waitMs; ; ) {
    try {
      await root.removeEntry(name, { recursive: true });
    } catch (e) {
      if (e?.name !== "NotFoundError" && performance.now() >= until) throw e;
    }
    if (!(await storageHas(name))) return;
    if (performance.now() >= until) throw new Error("the directory is still there");
    await new Promise((again) => setTimeout(again, 50));
  }
}

// Whether the origin's storage is persistent (not evicted under pressure).
// Only a page can request it (navigator.storage.persist() is offered to a
// window only); a worker can ask.
export async function storagePersisted() {
  return (await globalThis.navigator?.storage?.persisted?.()) ?? false;
}
