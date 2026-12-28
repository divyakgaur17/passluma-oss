import assert from "node:assert/strict";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { stripTypeScriptTypes } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { chromium } from "playwright";

test("cloud record changes and their sync queue survive restart and purge together", async (t) => {
  const dir = await mkdtemp(join(tmpdir(), "passluma-sync-queue-"));
  let context;
  t.after(async () => {
    await context?.close();
    await rm(dir, { recursive: true, force: true });
  });
  const extension = await mkdtemp(join(dir, "extension-"));
  const { key } = JSON.parse(
    await readFile(
      new URL("../../apps/extension/dev-public-key.json", import.meta.url),
      "utf8",
    ),
  );
  const source = await readFile(
    new URL("../../apps/extension/lib/vault-store.ts", import.meta.url),
    "utf8",
  );
  await writeFile(join(extension, "store.js"), stripTypeScriptTypes(source));
  await writeFile(
    join(extension, "test.html"),
    "<title>Sync queue test</title>",
  );
  await writeFile(
    join(extension, "manifest.json"),
    JSON.stringify({
      manifest_version: 3,
      name: "PassLuma sync queue test",
      version: "1.0",
      key,
    }),
  );

  async function open() {
    context = await chromium.launchPersistentContext(join(dir, "profile"), {
      channel: "chromium",
      args: [
        "--disable-extensions-except=" + extension,
        "--load-extension=" + extension,
      ],
    });
    const page = await context.newPage();
    await page.goto(
      "chrome-extension://mobncpghklgglbgpeomlakfingibaoaj/test.html",
    );
    return page;
  }

  const owner = { issuer: "test-pool", subject: "owner-a" };
  const ownerKey = `${owner.issuer}\n${owner.subject}`;
  const vault = { owner, vaultId: "vault-a", keyVersion: 1 };
  const record = {
    ownerKey,
    itemId: "\ufffflegacy",
    revision: 1,
    keyVersion: 1,
    updatedAt: "2026-11-26T00:00:00.000Z",
    ciphertextBytes: 16,
    envelope: {
      version: 1,
      nonce: "synthetic-nonce",
      ciphertext: "synthetic-ciphertext",
    },
  };

  let page = await open();
  await page.evaluate(
    ({ owner, vault, record }) =>
      new Promise((resolve, reject) => {
        const request = globalThis.indexedDB.open("passluma-vault", 2);
        request.onupgradeneeded = () => {
          const db = request.result;
          db.createObjectStore("envelopes").put(
            {
              ...owner,
              version: 2,
              vaultId: vault.vaultId,
              keyVersion: 1,
              recordEncryptionCount: 1,
            },
            "local",
          );
          const records = db.createObjectStore("records", {
            keyPath: ["ownerKey", "itemId"],
          });
          records.add(record);
          records.add({ ...record, ownerKey: `${owner.issuer}\nowner-b` });
        };
        request.onsuccess = () => {
          request.result.close();
          resolve();
        };
        request.onerror = () => reject(request.error);
      }),
    { owner, vault, record },
  );

  function snapshot() {
    return page.evaluate(async (owner) => {
      const store = await import("/store.js");
      const records = await store.listEncryptedRecords(owner);
      const envelope = await store.readVault();
      const queue = await new Promise((resolve, reject) => {
        const open = globalThis.indexedDB.open("passluma-vault");
        open.onerror = () => reject(open.error);
        open.onsuccess = () => {
          const db = open.result;
          const tx = db.transaction("syncQueue");
          const req = tx.objectStore("syncQueue").getAll();
          tx.oncomplete = () => {
            db.close();
            resolve(req.result);
          };
          tx.onabort = () => {
            db.close();
            reject(tx.error);
          };
        };
      });
      return { records, envelope, queue };
    }, owner);
  }

  async function commit(mutation, target = vault) {
    await page.evaluate(
      async ({ target, mutation }) => {
        const { commitRecordMutation } = await import("/store.js");
        await commitRecordMutation(target, mutation);
      },
      { target, mutation },
    );
  }

  const migrated = await snapshot();
  assert.deepEqual(migrated.records, [record]);
  assert.deepEqual(migrated.queue, []);
  await page.evaluate(async (vault) => {
    const { initializeSync } = await import("/store.js");
    await initializeSync(vault);
  }, vault);
  const bootstrapped = await snapshot();
  assert.equal(bootstrapped.queue.length, 1);
  assert.equal(bootstrapped.queue[0].itemId, record.itemId);
  assert.equal(bootstrapped.queue[0].expectedRevision, 0);

  const upsert = { kind: "upsert", records: [{ ...record, revision: 2 }] };
  await assert.rejects(
    commit(upsert, { ...vault, keyVersion: 2 }),
    /local vault changed/,
  );
  assert.deepEqual(await snapshot(), bootstrapped);

  await commit(upsert);
  const first = await snapshot();
  assert.deepEqual(first.records, upsert.records);
  assert.equal(first.envelope.recordEncryptionCount, 2);
  assert.deepEqual(first.queue, [
    {
      ownerKey,
      vaultId: vault.vaultId,
      itemId: record.itemId,
      kind: "upsert",
      expectedRevision: 0,
      mutationId: first.queue[0]?.mutationId,
    },
  ]);
  assert.match(first.queue[0].mutationId, /^[\da-f-]{36}$/);

  const failedWrite = await page.evaluate(
    async ({ vault, record }) => {
      const { commitRecordMutation } = await import("/store.js");
      const prototype = globalThis.IDBObjectStore.prototype;
      const originalPut = prototype.put;
      prototype.put = function (...args) {
        return this.name === "syncQueue"
          ? this.add(...args)
          : originalPut.apply(this, args);
      };
      try {
        await commitRecordMutation(vault, {
          kind: "upsert",
          records: [{ ...record, revision: 3 }],
        });
      } catch (error) {
        return error.name;
      } finally {
        prototype.put = originalPut;
      }
    },
    { vault, record },
  );
  assert.equal(failedWrite, "ConstraintError");
  assert.deepEqual(await snapshot(), first);

  await commit({ kind: "upsert", records: [{ ...record, revision: 3 }] });
  const edited = await snapshot();
  assert.equal(edited.records[0].revision, 3);
  assert.equal(edited.queue.length, 1);
  assert.notEqual(edited.queue[0].mutationId, first.queue[0].mutationId);

  const frozen = await page.evaluate(
    async ({ vault, itemId }) => {
      const { initializeSync, freezeSyncMutation } = await import("/store.js");
      await initializeSync(vault);
      return freezeSyncMutation(vault, itemId);
    },
    { vault, itemId: record.itemId },
  );
  await commit({ kind: "upsert", records: [{ ...record, revision: 4 }] });
  const editedWhileSending = await snapshot();
  assert.deepEqual(editedWhileSending.queue[0].flight, frozen);
  assert.notEqual(editedWhileSending.queue[0].mutationId, frozen.mutationId);
  await context.close();
  page = await open();
  await context.setOffline(true);
  assert.deepEqual(await snapshot(), editedWhileSending);
  await page.evaluate(
    async ({ vault, frozen, record }) => {
      const { completeSyncMutation } = await import("/store.js");
      await completeSyncMutation(vault, frozen, {
        ack: { itemId: record.itemId, revision: 1, sequence: 1 },
        record: { ...record, revision: 3 },
      });
    },
    { vault, frozen, record },
  );
  const acknowledged = await snapshot();
  assert.equal(acknowledged.records[0].revision, 4);
  assert.equal(
    acknowledged.queue[0].mutationId,
    editedWhileSending.queue[0].mutationId,
  );
  assert.equal(acknowledged.queue[0].expectedRevision, 1);
  assert.equal(acknowledged.queue[0].flight, undefined);
  await assert.rejects(
    page.evaluate(async (vault) => {
      const { applySyncChanges } = await import("/store.js");
      await applySyncChanges(
        vault,
        [
          {
            change: {
              kind: "delete",
              itemId: "different-item",
              sequence: 1,
              revision: 1,
              deletedAt: 1,
            },
          },
        ],
        {
          cursor: "forked-cursor",
          knownHead: 1,
          appliedSequence: 1,
          snapshot: false,
          complete: true,
        },
      );
    }, vault),
    /sync_rollback/,
  );
  assert.deepEqual(await snapshot(), acknowledged);
  await page.evaluate(
    async ({ vault, itemId }) => {
      const { applySyncChanges } = await import("/store.js");
      await applySyncChanges(
        vault,
        [{ change: { kind: "fence", itemId, sequence: 2, revision: 2 } }],
        {
          cursor: "snapshot-cursor",
          knownHead: 2,
          appliedSequence: 2,
          snapshot: true,
          complete: true,
        },
      );
    },
    { vault, itemId: record.itemId },
  );
  assert.deepEqual(await snapshot(), acknowledged);
  const deletion = { kind: "delete", itemId: record.itemId };
  await commit(deletion);
  const deleted = await snapshot();
  assert.deepEqual(deleted.records, []);
  assert.equal(deleted.envelope.recordEncryptionCount, 4);
  assert.equal(deleted.queue.length, 1);
  assert.equal(deleted.queue[0].kind, "delete");
  await commit(deletion);
  assert.deepEqual(await snapshot(), deleted);

  const batch = ["second-item", "third-item"].map((itemId) => ({
    ...record,
    itemId,
  }));
  await commit({ kind: "upsert", records: batch });
  const imported = await snapshot();
  assert.deepEqual(imported.records, batch);
  assert.equal(imported.queue.length, 3);
  assert.equal(imported.envelope.recordEncryptionCount, 6);
  const purge = await page.evaluate(async (owner) => {
    const { listEncryptedRecords, purgeVaultForOwner } =
      await import("/store.js");
    const purged = await purgeVaultForOwner(owner);
    const other = await listEncryptedRecords({ ...owner, subject: "owner-b" });
    return { purged, other };
  }, owner);
  assert.equal(purge.purged, true);
  assert.deepEqual(purge.other, [
    { ...record, ownerKey: `${owner.issuer}\nowner-b` },
  ]);
  await assert.rejects(commit(upsert), /local vault changed/);
  assert.deepEqual(await snapshot(), {
    records: [],
    envelope: undefined,
    queue: [],
  });
});
