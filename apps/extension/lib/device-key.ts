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

type BrowserAccount = { owner: Owner; email: string };

export async function readBrowserAccount(
  issuer: string,
): Promise<BrowserAccount | undefined> {
  const db = await openKeys();
  const hint = await new Promise<BrowserAccount | undefined>(
    (resolve, reject) => {
      const request = db.transaction("keys").objectStore("keys").get(issuer);
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error);
    },
  );
  return hint?.owner.issuer === issuer && (await read(db, hint.owner))
    ? hint
    : undefined;
}

export async function rememberBrowserAccount(owner: Owner, email: string) {
  const db = await openKeys();
  await new Promise<void>((resolve, reject) => {
    const tx = db.transaction("keys", "readwrite", { durability: "relaxed" });
    const store = tx.objectStore("keys");
    const key = store.get([owner.issuer, owner.subject]);
    key.onsuccess = () => {
      if (key.result)
        store.put({ owner, email } satisfies BrowserAccount, owner.issuer);
    };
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
    const hint = store.get(owner.issuer);
    hint.onsuccess = () => {
      if (hint.result?.owner.subject === owner.subject)
        store.delete(owner.issuer);
    };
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
