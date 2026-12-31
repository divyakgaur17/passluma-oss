// Call from a trusted extension context with the validated issuer and subject.
type Owner = { issuer: string; subject: string };

// PERF-13: Reuse a single pooled IndexedDB connection across DPoP signing calls
// instead of opening and closing the database on every request.
let cachedKeysDbPromise: Promise<IDBDatabase> | null = null;

async function openKeys(): Promise<IDBDatabase> {
  if (cachedKeysDbPromise) return cachedKeysDbPromise;
  const promise = new Promise<IDBDatabase>((resolve, reject) => {
    const request = indexedDB.open("passluma-device-keys", 1);
    request.onupgradeneeded = () => request.result.createObjectStore("keys");
    request.onerror = () => {
      if (cachedKeysDbPromise === promise) cachedKeysDbPromise = null;
      reject(request.error);
    };
    request.onsuccess = () => {
      const db = request.result;
      db.onversionchange = () => {
        if (cachedKeysDbPromise === promise) cachedKeysDbPromise = null;
        db.close();
      };
      db.onclose = () => {
        if (cachedKeysDbPromise === promise) cachedKeysDbPromise = null;
      };
      resolve(db);
    };
  });
  cachedKeysDbPromise = promise;
  return promise;
}

async function read(
  db: IDBDatabase,
  owner: Owner,
): Promise<CryptoKeyPair | undefined> {
  return new Promise((resolve, reject) => {
    const request = db
      .transaction("keys")
      .objectStore("keys")
      .get([owner.issuer, owner.subject]);
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}

export async function findDeviceKey(owner: Owner) {
  const db = await openKeys();
  return read(db, owner);
}

export type BrowserAccount = { owner: Owner; email: string };

const accountsListKey = (issuer: string) => `accounts:${issuer}`;

function isValidBrowserAccount(value: unknown, issuer: string): value is BrowserAccount {
  if (!value || typeof value !== "object") return false;
  const candidate = value as { owner?: { issuer?: unknown; subject?: unknown }; email?: unknown };
  return (
    typeof candidate.email === "string" &&
    candidate.email.trim().length > 0 &&
    candidate.owner?.issuer === issuer &&
    typeof candidate.owner?.subject === "string" &&
    candidate.owner.subject.length > 0
  );
}

export async function listBrowserAccounts(
  issuer: string,
): Promise<BrowserAccount[]> {
  const db = await openKeys();
  const [listRaw, legacyRaw] = await new Promise<[unknown, unknown]>(
    (resolve, reject) => {
      const tx = db.transaction("keys", "readonly");
      const store = tx.objectStore("keys");
      const listReq = store.get(accountsListKey(issuer));
      const legacyReq = store.get(issuer);
      tx.oncomplete = () => resolve([listReq.result, legacyReq.result]);
      tx.onabort = () => reject(tx.error);
      tx.onerror = () => reject(tx.error);
    },
  );
  const candidates: BrowserAccount[] = [];
  if (Array.isArray(listRaw)) {
    for (const entry of listRaw) {
      if (isValidBrowserAccount(entry, issuer)) candidates.push(entry);
    }
  }
  if (isValidBrowserAccount(legacyRaw, issuer)) {
    candidates.push(legacyRaw);
  }
  const seen = new Set<string>();
  const verified: BrowserAccount[] = [];
  for (const entry of candidates) {
    const normalizedEmail = entry.email.trim().toLowerCase();
    if (seen.has(normalizedEmail)) continue;
    if (await read(db, entry.owner)) {
      seen.add(normalizedEmail);
      verified.push(entry);
    }
  }
  return verified;
}

export async function findBrowserAccountByEmail(
  issuer: string,
  email: string,
): Promise<BrowserAccount | undefined> {
  const target = email.trim().toLowerCase();
  if (!target) return undefined;
  const accounts = await listBrowserAccounts(issuer);
  return accounts.find((entry) => entry.email.trim().toLowerCase() === target);
}

export async function readBrowserAccount(
  issuer: string,
): Promise<BrowserAccount | undefined> {
  const accounts = await listBrowserAccounts(issuer);
  return accounts[0];
}

export async function rememberBrowserAccount(owner: Owner, email: string) {
  const trimmedEmail = email.trim();
  if (!trimmedEmail) return;
  const db = await openKeys();
  await new Promise<void>((resolve, reject) => {
    const tx = db.transaction("keys", "readwrite", { durability: "relaxed" });
    const store = tx.objectStore("keys");
    const keyReq = store.get([owner.issuer, owner.subject]);
    const listReq = store.get(accountsListKey(owner.issuer));
    const legacyReq = store.get(owner.issuer);
    let pending = 3;
    const done = () => {
      pending--;
      if (pending > 0) return;
      if (!keyReq.result) return;
      const existing: BrowserAccount[] = [];
      if (Array.isArray(listReq.result)) {
        for (const item of listReq.result) {
          if (isValidBrowserAccount(item, owner.issuer)) existing.push(item);
        }
      }
      if (isValidBrowserAccount(legacyReq.result, owner.issuer)) {
        existing.push(legacyReq.result);
      }
      const lower = trimmedEmail.toLowerCase();
      const filtered = existing.filter(
        (item) =>
          item.owner.subject !== owner.subject &&
          item.email.trim().toLowerCase() !== lower,
      );
      const next: BrowserAccount = { owner, email: trimmedEmail };
      store.put([next, ...filtered], accountsListKey(owner.issuer));
      store.put(next, owner.issuer);
    };
    keyReq.onsuccess = done;
    listReq.onsuccess = done;
    legacyReq.onsuccess = done;
    tx.oncomplete = () => resolve();
    tx.onabort = () => reject(tx.error);
  });
}

export async function deleteDeviceKey(owner: Owner) {
  const db = await openKeys();
  await new Promise<void>((resolve, reject) => {
    const tx = db.transaction("keys", "readwrite", {
      durability: "strict",
    });
    const store = tx.objectStore("keys");
    store.delete([owner.issuer, owner.subject]);
    const listReq = store.get(accountsListKey(owner.issuer));
    const legacyReq = store.get(owner.issuer);
    let pending = 2;
    const done = () => {
      pending--;
      if (pending > 0) return;
      const remaining: BrowserAccount[] = [];
      if (Array.isArray(listReq.result)) {
        for (const item of listReq.result) {
          if (
            isValidBrowserAccount(item, owner.issuer) &&
            item.owner.subject !== owner.subject
          ) {
            remaining.push(item);
          }
        }
      }
      if (remaining.length > 0) {
        store.put(remaining, accountsListKey(owner.issuer));
        store.put(remaining[0], owner.issuer);
      } else {
        store.delete(accountsListKey(owner.issuer));
        if (
          isValidBrowserAccount(legacyReq.result, owner.issuer) &&
          legacyReq.result.owner.subject === owner.subject
        ) {
          store.delete(owner.issuer);
        }
      }
    };
    listReq.onsuccess = done;
    legacyReq.onsuccess = done;
    tx.oncomplete = () => resolve();
    tx.onabort = () =>
      reject(tx.error ?? new Error("Device key delete aborted"));
  });
}

// Only enrollment may create a candidate. A missing enrolled key requires recovery.
export async function prepareCandidateKey(owner: Owner) {
  if (!owner.issuer || !owner.subject)
    throw new Error("Missing device key owner");
  const id = [owner.issuer, owner.subject];
  return navigator.locks.request(
    "passluma-device-key:" + JSON.stringify(id),
    async () => {
      const db = await openKeys();
      const existing = await read(db, owner);
      if (existing) return existing;
      const pair = await crypto.subtle.generateKey(
        { name: "ECDSA", namedCurve: "P-256" },
        false,
        ["sign", "verify"],
      );
      await new Promise<void>((resolve, reject) => {
        const tx = db.transaction("keys", "readwrite", {
          durability: "strict",
        });
        tx.oncomplete = () => resolve();
        tx.onabort = () =>
          reject(tx.error ?? new Error("Device key write aborted"));
        tx.objectStore("keys").add(pair, id);
      });
      return pair;
    },
  );
}
