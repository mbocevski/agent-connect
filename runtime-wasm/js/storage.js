// The browser storage's owner (ADR-011 phase 4a). OPFS's SAH pool holds its
// files' handles alone, so one worker or tab owns a member's databases at a
// time, and a Web Lock says which: taken before the pool is installed, held
// until release() is called or the worker ends.

// The lock `name`, if no one holds it: a function that lets it go, or null.
export async function storageLock(name) {
  let release;
  const held = new Promise((resolve) => {
    release = resolve;
  });
  const got = await new Promise((resolve, reject) => {
    navigator.locks
      .request(name, { ifAvailable: true }, (lock) => {
        resolve(lock !== null);
        // Held while this promise is pending.
        return lock === null ? undefined : held;
      })
      .catch(reject);
  });
  return got ? release : null;
}
