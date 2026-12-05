// The browser keystore's IndexedDB and WebCrypto side (ADR-011 phase 4b).
// The wasm module keeps the secrets; this file only wraps, unwraps and
// stores. A plaintext passed in or out is overwritten here once it has been
// used or copied.
//
// One IndexedDB database per name: the `wrapping` store holds the
// non-extractable AES-GCM key (as a CryptoKey: IndexedDB keeps it
// non-extractable), the `secrets` store each wrapped secret as {iv, ct},
// with the secret's name as the AES-GCM additional data.

const WRAPPING = "wrapping";
const SECRETS = "secrets";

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

class IdbRecords {
  constructor(db) {
    this.db = db;
  }

  async load() {
    const tx = this.db.transaction([WRAPPING, SECRETS], "readonly");
    const key = (await done(tx.objectStore(WRAPPING).get("key"))) ?? null;
    const names = await done(tx.objectStore(SECRETS).getAllKeys());
    const values = await done(tx.objectStore(SECRETS).getAll());
    return { key, records: names.map((n, i) => [n, values[i].iv, values[i].ct]) };
  }

  async saveKey(key) {
    const tx = this.db.transaction([WRAPPING, SECRETS], "readwrite");
    if ((await done(tx.objectStore(SECRETS).count())) > 0) {
      tx.abort();
      throw new Error("wrapped secrets exist: the wrapping key is not made again");
    }
    tx.objectStore(WRAPPING).put(key, "key");
    await committed(tx);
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

  async swapForTesting(a, b) {
    const tx = this.db.transaction(SECRETS, "readwrite");
    const s = tx.objectStore(SECRETS);
    const [ra, rb] = [await done(s.get(a)), await done(s.get(b))];
    s.put(rb, a);
    s.put(ra, b);
    await committed(tx);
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

  async load() {
    const records = [...this.state.secrets].map(([n, r]) => [n, r.iv, r.ct]);
    return { key: this.state.key, records };
  }

  async saveKey(key) {
    if (this.state.secrets.size > 0) {
      throw new Error("wrapped secrets exist: the wrapping key is not made again");
    }
    this.state.key = key;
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

  async swapForTesting(a, b) {
    const s = this.state.secrets;
    const [ra, rb] = [s.get(a), s.get(b)];
    s.set(a, rb);
    s.set(b, ra);
  }
}

export async function ksOpen(name, inMemory) {
  if (inMemory) return new MemoryRecords(name);
  const request = globalThis.indexedDB.open(name, 1);
  request.onupgradeneeded = () => {
    request.result.createObjectStore(WRAPPING);
    request.result.createObjectStore(SECRETS);
  };
  return new IdbRecords(await done(request));
}

export async function ksNewKey() {
  return crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, [
    "encrypt",
    "decrypt",
  ]);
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
