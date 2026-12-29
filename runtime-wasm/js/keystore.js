// The browser keystore's IndexedDB and WebCrypto side (ADR-011 phase 4b).
// The wasm module keeps the secrets; this file only wraps, unwraps and
// stores. A plaintext passed in or out is overwritten here once it has been
// used or copied.
//
// One IndexedDB database per name: the `wrapping` store holds the
// non-extractable AES-GCM key (as a CryptoKey: IndexedDB keeps it
// non-extractable), the `secrets` store each wrapped secret as {iv, ct},
// with the secret's name as the AES-GCM additional data. A deletion that is under
// way leaves a mark in `wrapping` in place of all that: nothing opens then, and no
// key is made.

const WRAPPING = "wrapping";
const SECRETS = "secrets";
const DELETING = "deleting";

function done(request) {
  return new Promise((resolve, reject) => {
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}

function committed(tx) {
  return new Promise((resolve, reject) => {
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
    tx.onabort = () => reject(tx.error ?? new Error("transaction aborted"));
  });
}

// `found`: what is under `DELETING`.
function refuseMarked(found) {
  if (found !== undefined) throw new Error("lost state: a deletion of this member didn't finish");
}

class IdbRecords {
  constructor(db) {
    this.db = db;
  }

  close() {
    this.db.close();
  }

  async marked() {
    const tx = this.db.transaction(WRAPPING, "readonly");
    return (await done(tx.objectStore(WRAPPING).get(DELETING))) !== undefined;
  }

  // One transaction, on the disk when this returns: the keys are gone and the mark
  // is there, or nothing has changed.
  async mark() {
    const tx = this.db.transaction([WRAPPING, SECRETS], "readwrite", { durability: "strict" });
    tx.objectStore(SECRETS).clear();
    tx.objectStore(WRAPPING).clear();
    tx.objectStore(WRAPPING).put(true, DELETING);
    await committed(tx);
  }

  async load() {
    const tx = this.db.transaction([WRAPPING, SECRETS], "readonly");
    refuseMarked(await done(tx.objectStore(WRAPPING).get(DELETING)));
    const key = (await done(tx.objectStore(WRAPPING).get("key"))) ?? null;
    const names = await done(tx.objectStore(SECRETS).getAllKeys());
    const values = await done(tx.objectStore(SECRETS).getAll());
    return { key, records: names.map((n, i) => [n, values[i].iv, values[i].ct]) };
  }

  // One transaction, and IndexedDB runs a site's read-write transactions on
  // a store one at a time, across tabs too: a key another tab stored first
  // is kept and returned, and `key` is added only when there is none, never
  // over wrapped secrets. Returns the key that is stored.
  async saveKey(key) {
    const tx = this.db.transaction([WRAPPING, SECRETS], "readwrite");
    refuseMarked(await done(tx.objectStore(WRAPPING).get(DELETING)));
    const stored = await done(tx.objectStore(WRAPPING).get("key"));
    if (stored !== undefined) {
      await committed(tx);
      return stored;
    }
    if ((await done(tx.objectStore(SECRETS).count())) > 0) {
      tx.abort();
      throw new Error("wrapped secrets exist: the wrapping key is not made again");
    }
    tx.objectStore(WRAPPING).add(key, "key");
    await committed(tx);
    return key;
  }

  // One transaction: the earlier blob under `name` is replaced, never
  // deleted first.
  async putRecord(name, iv, ct) {
    const tx = this.db.transaction(SECRETS, "readwrite");
    tx.objectStore(SECRETS).put({ iv, ct }, name);
    await committed(tx);
  }

  async deleteRecord(name) {
    const tx = this.db.transaction(SECRETS, "readwrite");
    tx.objectStore(SECRETS).delete(name);
    await committed(tx);
  }

  async forgetKeyForTesting() {
    const tx = this.db.transaction(WRAPPING, "readwrite");
    tx.objectStore(WRAPPING).delete("key");
    await committed(tx);
  }

  async replaceKeyForTesting(kind) {
    const key = await wrongKey(kind);
    const tx = this.db.transaction(WRAPPING, "readwrite");
    tx.objectStore(WRAPPING).put(key, "key");
    await committed(tx);
  }

  async swapForTesting(a, b) {
    const tx = this.db.transaction(SECRETS, "readwrite");
    const s = tx.objectStore(SECRETS);
    const [ra, rb] = [await done(s.get(a)), await done(s.get(b))];
    s.put(rb, a);
    s.put(ra, b);
    await committed(tx);
  }
}

// A key this keystore never makes, for the tests: extractable, of another
// algorithm, or with more usages than wrapping needs.
async function wrongKey(kind) {
  const usages = ["encrypt", "decrypt"];
  switch (kind) {
    case "extractable_key":
      return crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, usages);
    case "wrong_algorithm":
      return crypto.subtle.generateKey({ name: "AES-CBC", length: 256 }, false, usages);
    case "wrong_usages":
      return crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, [...usages, "wrapKey"]);
    default:
      throw new Error(`no such damage: ${kind}`);
  }
}

// For the fast tier in Node, which has WebCrypto but no IndexedDB: the same
// operations on a map that lives as long as the page. Never chosen by
// default.
const memory = new Map();

class MemoryRecords {
  constructor(name) {
    if (!memory.has(name)) memory.set(name, { key: null, secrets: new Map() });
    this.state = memory.get(name);
  }

  close() {}

  async load() {
    const records = [...this.state.secrets].map(([n, r]) => [n, r.iv, r.ct]);
    return { key: this.state.key, records };
  }

  async saveKey(key) {
    if (this.state.key !== null) return this.state.key;
    if (this.state.secrets.size > 0) {
      throw new Error("wrapped secrets exist: the wrapping key is not made again");
    }
    this.state.key = key;
    return key;
  }

  async putRecord(name, iv, ct) {
    this.state.secrets.set(name, { iv, ct });
  }

  async deleteRecord(name) {
    this.state.secrets.delete(name);
  }

  async forgetKeyForTesting() {
    this.state.key = null;
  }

  async replaceKeyForTesting(kind) {
    this.state.key = await wrongKey(kind);
  }

  async swapForTesting(a, b) {
    const s = this.state.secrets;
    const [ra, rb] = [s.get(a), s.get(b)];
    s.set(a, rb);
    s.set(b, ra);
  }
}

// With `make` false, null if there is none, and none is made then.
export async function ksOpen(name, inMemory, make) {
  if (inMemory) return make || memory.has(name) ? new MemoryRecords(name) : null;
  const request = globalThis.indexedDB.open(name, 1);
  let none = false;
  request.onupgradeneeded = () => {
    if (!make) {
      // The browser deletes again what it was about to make.
      none = true;
      return request.transaction.abort();
    }
    request.result.createObjectStore(WRAPPING);
    request.result.createObjectStore(SECRETS);
  };
  try {
    return new IdbRecords(await done(request));
  } catch (e) {
    if (none) return null;
    throw e;
  }
}

// Whether a deletion of the keystore `name` began and didn't finish. None is made.
export async function ksMarked(name) {
  const records = await ksOpen(name, false, false);
  try {
    return (await records?.marked()) ?? false;
  } finally {
    records?.close();
  }
}

// Deletes all in the keystore `name` and leaves the mark. If there is none, one
// is made for the mark with `make`, and else nothing.
export async function ksMark(name, make) {
  const records = await ksOpen(name, false, make);
  try {
    await records?.mark();
  } finally {
    records?.close();
  }
}

// Done when the keystore `name` is gone. The browser waits until nobody has it
// open: a worker that ended can still have it for a moment.
export async function ksDelete(name) {
  await done(globalThis.indexedDB.deleteDatabase(name));
}

export async function ksNewKey() {
  return crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, [
    "encrypt",
    "decrypt",
  ]);
}

// Whether `key` is one ksNewKey makes: an AES-GCM-256 secret key that is
// not extractable and only encrypts and decrypts.
export function ksKeyIsSound(key) {
  return (
    key instanceof CryptoKey &&
    key.type === "secret" &&
    key.extractable === false &&
    key.algorithm?.name === "AES-GCM" &&
    key.algorithm?.length === 256 &&
    key.usages.length === 2 &&
    key.usages.includes("encrypt") &&
    key.usages.includes("decrypt")
  );
}

const encoder = new TextEncoder();

// Wraps `plain` (a copy the caller made) under `key`, bound to `name`, and
// overwrites the copy.
export async function ksWrap(key, name, plain) {
  try {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = new Uint8Array(
      await crypto.subtle.encrypt(
        { name: "AES-GCM", iv, additionalData: encoder.encode(name) },
        key,
        plain,
      ),
    );
    return [iv, ct];
  } finally {
    plain.fill(0);
  }
}

// The plaintext, which the caller copies and then overwrites.
export async function ksUnwrap(key, name, iv, ct) {
  return new Uint8Array(
    await crypto.subtle.decrypt({ name: "AES-GCM", iv, additionalData: encoder.encode(name) }, key, ct),
  );
}

// Whether `key` gives up its bytes: it must not.
export async function ksExportable(key) {
  try {
    await crypto.subtle.exportKey("raw", key);
    return true;
  } catch {
    return false;
  }
}
