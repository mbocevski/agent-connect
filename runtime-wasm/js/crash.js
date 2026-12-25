// Stops a worker at a chosen point, for the crash test of the browser's
// storage (src/testing/crash.rs; the `testing` feature only). A stopped
// worker says so and never goes on, inside whatever it was doing, until the
// page ends it: its files are then as a killed worker leaves them.

let calls = 0, nth = 0, torn = false, wrapped = false;

// Says where the worker stopped, and stays there.
export function stopHere(where) {
  console.log(`crash: stopped at ${where}`);
  while (Date.now() >= 0);
}

// Counts the calls from here on that change an OPFS file, and stops before
// the `at`th of them (0: at none). With `half`, a write there has put the
// first half of its bytes in the file.
export function watchFiles(at, half) {
  [calls, nth, torn] = [0, at, half];
  if (wrapped) return;
  wrapped = true;
  const handle = FileSystemSyncAccessHandle.prototype;
  for (const name of ["write", "truncate", "flush"]) {
    const real = handle[name];
    handle[name] = function (...args) {
      if (++calls === nth) {
        if (torn && name === "write") {
          const [bytes, options] = args;
          const half = new Uint8Array(bytes.buffer ?? bytes, bytes.byteOffset ?? 0, bytes.byteLength >> 1);
          real.call(this, half, options);
        }
        stopHere(`file call ${nth}`);
      }
      return real.apply(this, args);
    };
  }
}

// How many calls there were since `watchFiles`.
export function fileCalls() {
  return calls;
}
