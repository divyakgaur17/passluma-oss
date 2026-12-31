import { createSharingIdentity, sealSharingKeyring } from "@passluma/crypto";
import { saveAccess, readSharedItem } from "./sharing";
import { DesktopApiClient, type DesktopShareRecord } from "./api-client";
import { vi } from "vitest";
import {
  fromBase64Url,
  toBase64Url,
  unwrapVaultKeyWithPin,
  wrapVaultKeyWithPin,
} from "@passluma/crypto";
import { describe, expect, it } from "vitest";
import { LOCAL_VAULT_OWNER } from "./desktop-config";
import { createInMemoryNativeAdapter } from "./native-bridge";
import {
  buildDesktopAutofillCatalogJson,
  createLocalEncryptedVault,
  deleteEncryptedVaultItem,
  loadDecryptedVaultData,
  ownerStorageKey,
  saveEncryptedVaultItem,
  unlockVaultWithBiometrics,
  unlockVaultWithMasterPassword,
} from "./vault-service";
import { isQrPairingExpired, parseQrPairingUri } from "./qr-pairing";

describe("desktop zero-knowledge vault service", () => {
  it("creates, encrypts, unlocks with Argon2id & Touch ID, and leaves zero plaintext on disk", async () => {
    const native = createInMemoryNativeAdapter();
    const masterPassword = "Correct-Horse-Battery-Staple-99!";

    const unlocked = await createLocalEncryptedVault({
      native,
      owner: LOCAL_VAULT_OWNER,
      masterPassword,
    });

    const now = new Date().toISOString();
    const saved = await saveEncryptedVaultItem({
      native,
      vault: unlocked,
      plaintext: {
        schema: 1,
        title: "GitHub",
        url: "https://github.com",
        username: "octocat",
        email: "octocat@example.com",
        password: "Super-Secret-GitHub-Password-42!",
        notes: "Private dev account",
        favorite: true,
        custom: [],
        createdAt: now,
        updatedAt: now,
      },
      queueCloudMutation: true,
    });

    // Verify stored SQLite envelope contains ZERO plaintext secrets
    const rawRows = await native.dbListVaultItems(unlocked.vaultId);
    expect(rawRows).toHaveLength(1);
    expect(rawRows[0]!.envelopeJson).not.toContain(
      "Super-Secret-GitHub-Password-42!",
    );
    expect(rawRows[0]!.envelopeJson).not.toContain("octocat@example.com");

    // Verify pending mutation was queued with Unix seconds timestamp
    const pending = await native.dbListPendingMutations(unlocked.vaultId);
    expect(pending).toHaveLength(1);
    expect(pending[0]!.itemId).toBe(saved.itemId);
    expect(pending[0]!.submittedAt).toBeLessThan(1e11);
    const queuedPayload = JSON.parse(pending[0]!.payloadJson) as {
      submittedAt: number;
      requiredReaderVersion?: number;
    };
    expect(queuedPayload.submittedAt).toBeLessThan(1e11);
    expect(queuedPayload.requiredReaderVersion).toBe(1);

    // Wrong master password must fail
    await expect(
      unlockVaultWithMasterPassword({
        native,
        owner: LOCAL_VAULT_OWNER,
        masterPassword: "Wrong-Password-12345!",
        mode: "local",
      }),
    ).rejects.toThrow();

    // Correct master password unlocks offline from SQLite metadata
    const reopened = await unlockVaultWithMasterPassword({
      native,
      owner: LOCAL_VAULT_OWNER,
      masterPassword,
      mode: "local",
    });
    const decrypted = await loadDecryptedVaultData(native, reopened);
    expect(decrypted.entries).toHaveLength(1);
    expect(decrypted.entries[0]!.item.title).toBe("GitHub");
    expect(
      decrypted.entries[0]!.item.schema === 1 &&
        decrypted.entries[0]!.item.password,
    ).toBe("Super-Secret-GitHub-Password-42!");

    // PIN unlock uses the same encrypted database without falling back to Touch ID.
    const blob = await wrapVaultKeyWithPin(
      fromBase64Url(reopened.rawKeyBase64Url),
      "517923",
    );
    const tryPin = (pin: string) =>
      unlockVaultWithBiometrics({
        native,
        owner: LOCAL_VAULT_OWNER,
        mode: "local",
        loadKey: async () =>
          toBase64Url(await unwrapVaultKeyWithPin(blob, pin)),
      });
    await expect(tryPin("517924")).rejects.toThrow();
    const viaPin = await tryPin("517923");
    expect((await loadDecryptedVaultData(native, viaPin!)).entries[0]?.id).toBe(
      saved.itemId,
    );

    // Biometric Touch ID unlock restores vault key and decrypts identical items
    await native.biometricsStoreVaultKey(
      ownerStorageKey(LOCAL_VAULT_OWNER),
      reopened.rawKeyBase64Url,
    );
    const bioUnlocked = await unlockVaultWithBiometrics({
      native,
      owner: LOCAL_VAULT_OWNER,
      mode: "local",
    });
    expect(bioUnlocked).not.toBeNull();
    const bioData = await loadDecryptedVaultData(native, bioUnlocked!);
    expect(bioData.entries).toHaveLength(1);

    // Delete marks item deleted and queues delete mutation
    await deleteEncryptedVaultItem({
      native,
      vault: bioUnlocked!,
      itemId: saved.itemId,
      expectedRevision: saved.revision,
      queueCloudMutation: true,
    });
    const afterDelete = await loadDecryptedVaultData(native, bioUnlocked!);
    expect(afterDelete.entries).toHaveLength(0);
    const pendingAfterDelete = await native.dbListPendingMutations(
      unlocked.vaultId,
    );
    expect(pendingAfterDelete).toHaveLength(2);
    expect(pendingAfterDelete[1]!.kind).toBe("delete");
  });
});

it("sharing sends a sealed login for the selected item and checks recipient identity", async () => {
  const native = createInMemoryNativeAdapter();
  const client = new DesktopApiClient(
    "https://example.invalid",
    async () => "test",
    async () => {
      throw new Error("No network in test");
    },
  );
  const vault = await createLocalEncryptedVault({
    native,
    owner: LOCAL_VAULT_OWNER,
    masterPassword: "Six-Trains-Sample-Only!583",
  });
  const recipient = {
    ...vault,
    owner: { ...vault.owner, subject: "recipient-sample" },
  };
  const bundles = [];
  for (const account of [vault, recipient]) {
    const { keyring, publicBundle } = await createSharingIdentity({
      owner: account.owner,
    });
    const encryptedKeyring = await sealSharingKeyring({
      owner: account.owner,
      vaultId: vault.vaultId,
      vaultKey: vault.vaultKey,
      vaultKeyVersion: vault.keyVersion,
      keyring,
    });
    bundles.push({ publicBundle, encryptedKeyring });
  }
  const [owner, viewer] = bundles;
  vi.spyOn(client, "getSharingIdentity")
    .mockResolvedValueOnce(owner!)
    .mockResolvedValueOnce(viewer!);
  vi.spyOn(client, "lookupRecipient").mockResolvedValue(viewer!.publicBundle);
  const write = vi.spyOn(client, "saveShare").mockResolvedValue({});
  const now = new Date().toISOString();
  const item = {
    schema: 1 as const,
    title: "Sample",
    url: "https://example.org",
    username: "tester",
    password: "fixture-only-private-value",
    notes: "",
    custom: [],
    favorite: false,
    createdAt: now,
    updatedAt: now,
  };
  const entry = {
    item,
    id: "item_TESTVAULT098765432112",
    createdAt: 0,
    updatedAt: 0,
    revision: 1,
    clientRevision: 1,
  };
  await saveAccess(client, vault, entry, "demo@example.org", "read");
  const [body, update] = write.mock.calls[0]!;
  expect(update).toBe(false);
  expect(body.sourceItemId).toBe(entry.id);
  expect(JSON.stringify(body)).not.toContain(item.password);
  const accepted = {
    ...body,
    ownerSubject: vault.owner.subject,
    authorSubject: vault.owner.subject,
    status: "accepted",
    expired: false,
    createdAt: now,
    updatedAt: now,
    ownerEmail: "owner@example.org",
  } as unknown as DesktopShareRecord;
  await expect(readSharedItem(client, vault, accepted)).rejects.toThrow();
  await expect(
    readSharedItem(client, recipient, accepted),
  ).resolves.toMatchObject({ title: item.title, password: item.password });
});

it("builds macOS AutoFill catalog JSON and parses passluma://pair deep links", () => {
  const now = new Date().toISOString();
  const catalogJson = buildDesktopAutofillCatalogJson([
    {
      id: "item_1",
      revision: 1,
      clientRevision: 1,
      createdAt: 1,
      updatedAt: 2,
      item: {
        schema: 1,
        title: "GitHub",
        url: "https://github.com/login",
        additionalUrls: ["https://gist.github.com"],
        username: "octocat",
        email: "octocat@example.com",
        password: "secret",
        notes: "",
        favorite: false,
        custom: [],
        createdAt: now,
        updatedAt: now,
      },
    },
  ]);
  const parsed = JSON.parse(catalogJson) as {
    logins: Array<{ itemId: string; domains: string[]; username: string }>;
  };
  expect(parsed.logins).toHaveLength(1);
  expect(parsed.logins[0]!.itemId).toBe("item_1");
  expect(parsed.logins[0]!.domains).toEqual(["github.com", "gist.github.com"]);

  const nonce = "A".repeat(22);
  const thumb = "B".repeat(43);
  const pair = parseQrPairingUri(
    `passluma://pair?c=${nonce}&n=${nonce}&k=${thumb}&l=MacBook+Pro&e=${Math.floor(Date.now() / 1000) + 120}`,
  );
  expect(pair).not.toBeNull();
  expect(pair!.deviceLabel).toBe("MacBook Pro");
  expect(isQrPairingExpired(pair!)).toBe(false);
  expect(parseQrPairingUri("passluma://pair?c=bad&n=bad&k=bad")).toBeNull();
});
