import { expect, test, vi } from "vitest";
import {
  deletePasswordHistory,
  mergePasswordHistory,
  passwordHistory,
} from "./password-history";

const stores = vi.hoisted(() => {
  function storageArea() {
    const data: Record<string, unknown> = {};
    return {
      data,
      async get(key: string | null) {
        return key === null ? { ...data } : { [key]: data[key] };
      },
      async set(values: Record<string, unknown>) {
        Object.assign(data, values);
      },
      async remove(keys: string | string[]) {
        for (const key of [keys].flat()) delete data[key];
      },
    };
  }
  return { local: storageArea(), session: storageArea() };
});
vi.mock("wxt/browser", () => ({ browser: { storage: stores } }));

test("encrypts histories, caps generator history, and removes only the selected owner's data", async () => {
  const key = await crypto.subtle.generateKey(
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
  const first = [key, "owner-first", "vault", 1] as const;
  const second = [key, "owner-second", "vault", 1] as const;
  for (let n = 0; n < 22; n++) {
    await passwordHistory(...first, undefined, `synthetic-generated-${n}`);
  }
  await passwordHistory(...first, "item", "synthetic-previous");
  await passwordHistory(...second, "item", "synthetic-other");
  expect(JSON.stringify(stores)).not.toContain("synthetic-");
  const generated = await passwordHistory(...first);
  expect(generated).toHaveLength(20);
  expect(generated[0]).toBe("synthetic-generated-21");
  expect(await passwordHistory(...first, "item")).toEqual([
    "synthetic-previous",
  ]);
  expect(await passwordHistory(key, "owner-first", "vault", 2, "item")).toEqual(
    [],
  );

  await deletePasswordHistory("owner-first", {
    itemId: "item",
    vaultId: "vault",
    keyVersion: 1,
  });
  expect(await passwordHistory(...first, "item")).toEqual([]);
  expect(await passwordHistory(...first)).toHaveLength(20);
  await deletePasswordHistory("owner-first");
  expect(await passwordHistory(...first)).toEqual([]);
  expect(await passwordHistory(...second, "item")).toEqual(["synthetic-other"]);
});

test("mergePasswordHistory deduplicates in priority order and respects limit", () => {
  expect(
    mergePasswordHistory(["pw-new", "pw-2"], ["pw-2", "pw-3", "pw-4"], 3),
  ).toEqual(["pw-new", "pw-2", "pw-3"]);
  expect(mergePasswordHistory(undefined, ["", "pw-1"], 5)).toEqual(["pw-1"]);
});
