import { fromBase64Url, toBase64Url, utf8Bytes } from "@passluma/crypto";
import { browser } from "wxt/browser";
import { z } from "zod";

const historySchema = z.array(z.string().min(1).max(4096)).max(20);

const ownerPrefix = (owner: string) =>
  `passluma.password-history.v1:${encodeURIComponent(owner)}:`;
const historyKey = (
  owner: string,
  vaultId: string,
  keyVersion: number,
  itemId?: string,
) => ownerPrefix(owner) + JSON.stringify([vaultId, keyVersion, itemId ?? null]);

export async function deletePasswordHistory(
  owner: string,
  item?: { vaultId: string; keyVersion: number; itemId: string },
) {
  if (item) {
    await browser.storage.local.remove(
      historyKey(owner, item.vaultId, item.keyVersion, item.itemId),
    );
    return;
  }
  const prefix = ownerPrefix(owner);
  await Promise.all(
    [browser.storage.local, browser.storage.session].map(async (storage) => {
      const keys = Object.keys(await storage.get(null)).filter((key) =>
        key.startsWith(prefix),
      );
      if (keys.length) await storage.remove(keys);
    }),
  );
}

export type StoredPasswordHistoryRow = {
  itemId: string | null;
  passwords: string[];
};

export function mergePasswordHistory(
  primary: readonly string[] | undefined,
  secondary: readonly string[] | undefined,
  limit: number,
): string[] {
  const out: string[] = [];
  const seen = new Set<string>();
  for (const list of [primary, secondary]) {
    if (!list) continue;
    for (const pw of list) {
      if (!pw || seen.has(pw)) continue;
      seen.add(pw);
      out.push(pw);
      if (out.length >= limit) return out;
    }
  }
  return out;
}

export async function listAllPasswordHistory(
  key: CryptoKey,
  owner: string,
  vaultId: string,
  keyVersion: number,
): Promise<StoredPasswordHistoryRow[]> {
  const prefix = ownerPrefix(owner);
  const rows: StoredPasswordHistoryRow[] = [];
  const decryptBucket = async (storage: typeof browser.storage.local) => {
    const all = (await storage.get(null)) as Record<
      string,
      { nonce?: unknown; ciphertext?: unknown } | undefined
    >;
    for (const [storageKey, stored] of Object.entries(all)) {
      if (!storageKey.startsWith(prefix) || !stored) continue;
      if (
        typeof stored.nonce !== "string" ||
        typeof stored.ciphertext !== "string"
      ) {
        continue;
      }
      let meta: unknown;
      try {
        meta = JSON.parse(storageKey.slice(prefix.length));
      } catch {
        continue;
      }
      if (
        !Array.isArray(meta) ||
        meta.length !== 3 ||
        meta[0] !== vaultId ||
        meta[1] !== keyVersion ||
        (meta[2] !== null && typeof meta[2] !== "string")
      ) {
        continue;
      }
      try {
        const clear = new Uint8Array(
          await crypto.subtle.decrypt(
            {
              name: "AES-GCM",
              iv: fromBase64Url(stored.nonce),
              additionalData: utf8Bytes(storageKey),
            },
            key,
            fromBase64Url(stored.ciphertext),
          ),
        );
        try {
          const passwords = historySchema.parse(
            JSON.parse(new TextDecoder().decode(clear)),
          );
          if (passwords.length > 0) {
            rows.push({ itemId: meta[2], passwords });
          }
        } finally {
          clear.fill(0);
        }
      } catch {
        // Ignore undecryptable or stale entries.
      }
    }
  };
  await Promise.all([
    decryptBucket(browser.storage.local),
    decryptBucket(browser.storage.session),
  ]);
  return rows;
}

export async function passwordHistory(
  key: CryptoKey,
  owner: string,
  vaultId: string,
  keyVersion: number,
  itemId?: string,
  addition?: string,
): Promise<string[]> {
  const storage = itemId ? browser.storage.local : browser.storage.session;
  const storageKey = historyKey(owner, vaultId, keyVersion, itemId);
  const additionalData = utf8Bytes(storageKey);
  const stored = (await storage.get(storageKey))[storageKey] as
    { nonce: string; ciphertext: string } | undefined;
  let history: string[] = [];
  if (stored) {
    const clear = new Uint8Array(
      await crypto.subtle.decrypt(
        {
          name: "AES-GCM",
          iv: fromBase64Url(stored.nonce),
          additionalData,
        },
        key,
        fromBase64Url(stored.ciphertext),
      ),
    );
    try {
      history = historySchema.parse(
        JSON.parse(new TextDecoder().decode(clear)),
      );
    } finally {
      clear.fill(0);
    }
  }
  if (!addition || history[0] === addition) return history;
  history = [addition, ...history.filter((value) => value !== addition)].slice(
    0,
    itemId ? 5 : 20,
  );
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const clear = utf8Bytes(JSON.stringify(history));
  try {
    const ciphertext = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv: nonce, additionalData },
      key,
      clear,
    );
    await storage.set({
      [storageKey]: {
        nonce: toBase64Url(nonce),
        ciphertext: toBase64Url(new Uint8Array(ciphertext)),
      },
    });
  } finally {
    clear.fill(0);
  }
  return history;
}
