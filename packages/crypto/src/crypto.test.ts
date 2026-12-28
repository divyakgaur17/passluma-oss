import { describe, expect, it } from "vitest";
import {
  assertNonceBudget,
  createLocalVault,
  decryptRecord,
  encryptRecord,
  exportEncryptedBackup,
  formatRecoveryKey,
  fromBase32,
  fromBase64Url,
  generateRecoverySecret,
  importEncryptedBackup,
  initializeCloudVaultKeyMaterial,
  initializeCloudVaultMaterial,
  isVaultItemRecord,
  isVaultSettingsRecord,
  MAX_BACKUP_BYTES,
  MAX_RECORD_ENCRYPTIONS_PER_KEY_VERSION,
  recordRequiresReaderVersion,
  sanitizeRecordForSharing,
  UnsupportedVaultRecordError,
  VAULT_SETTINGS_ITEM_ID,
  type SecureNoteRecordPlaintext,
  validateVaultRecordPlaintext,
  parseRecoveryKey,
  recoveryProofMessage,
  rewrapCloudVaultPassword,
  rewrapLocalVaultPassword,
  rotateCloudRecoveryMaterial,
  rotateCloudVaultKeyMaterial,
  sha256Base64Url,
  signRecoveryProof,
  toBase32,
  toBase64Url,
  unlockCloudVaultWithPassword,
  unlockCloudVaultWithRecoveryKey,
  unlockLocalVault,
  utf8Bytes,
  validateKdfParams,
  validateKeyEnvelopeV1,
  validMasterPassword,
  validNewMasterPassword,
} from "./index.js";

const OWNER = {
  issuer: "https://cognito-idp.ap-south-1.amazonaws.com/ap-south-1_TESTPOOL",
  subject: "11111111-2222-4333-8444-555555555555",
};

const FAST_TEST_KDF = {
  kdf: "argon2id" as const,
  kdfVersion: 19 as const,
  m: 16384,
  t: 1,
  p: 1,
};

describe("@passluma/crypto", () => {
  it("validates master password length, UTF-8 byte ceiling, and surrogate safety", () => {
    expect(validNewMasterPassword("123456789")).toBe(false);
    expect(validNewMasterPassword("1234567890")).toBe(true);
    // Count Unicode code points for the minimum, independently of UTF-8 bytes.
    expect(validNewMasterPassword("🔑".repeat(10))).toBe(true);
    // >1024 UTF-8 bytes rejected even if <1024 code points
    expect(validNewMasterPassword("😀".repeat(257))).toBe(false);
    // Lone UTF-16 surrogate rejected
    expect(validMasterPassword("valid-prefix-\uD800-suffix")).toBe(false);
  });

  it("enforces KDF safety ceilings before key derivation", () => {
    expect(validateKdfParams(FAST_TEST_KDF)).toEqual(FAST_TEST_KDF);
    expect(() => validateKdfParams({ ...FAST_TEST_KDF, m: 8192 })).toThrow();
    expect(() => validateKdfParams({ ...FAST_TEST_KDF, m: 262144 })).toThrow();
    expect(() => validateKdfParams({ ...FAST_TEST_KDF, t: 0 })).toThrow();
    expect(() => validateKdfParams({ ...FAST_TEST_KDF, t: 7 })).toThrow();
    expect(() => validateKdfParams({ ...FAST_TEST_KDF, p: 3 })).toThrow();
    expect(() =>
      validateKdfParams({ ...FAST_TEST_KDF, kdf: "pbkdf2" }),
    ).toThrow();
  });

  it("round-trips Base32 recovery keys cleanly and rejects non-canonical strings", () => {
    const secret = generateRecoverySecret();
    const formatted = formatRecoveryKey(secret);
    expect(formatted.replace(/-/g, "")).toMatch(/^[A-Z2-7]{52}$/);
    const parsed = parseRecoveryKey(formatted.toLowerCase());
    expect(toBase64Url(parsed)).toBe(toBase64Url(secret));
    expect(() => parseRecoveryKey("AAAA")).toThrow();
    expect(() => fromBase32("A".repeat(51) + "B", 32)).toThrow();
    expect(toBase32(fromBase64Url(toBase64Url(secret)))).toBe(
      formatted.replace(/-/g, ""),
    );
  });

  it("initializes cloud vault, rewraps password, rotates recovery key, and unlocks records identically", async () => {
    const initialized = await initializeCloudVaultMaterial({
      owner: OWNER,
      vaultId: "vault_alpha_1",
      password: "initial-master-password-2026",
      passwordEntropy: { kdfParams: FAST_TEST_KDF },
    });

    const recordPlaintext = {
      schema: 1 as const,
      title: "Example Login",
      url: "https://example.com/signin",
      username: "alice@example.com",
      password: "S3cr3t!Record#Password",
      notes: "Primary team login",
      favorite: true,
      custom: [{ label: "PIN", value: "9081", hidden: true }],
      updatedAt: "2026-11-25T12:00:00.000Z",
      email: "alice@example.test",
      alternateUsername: "alternate",
      additionalUrls: ["http://192.0.2.10:8080/login"],
      collections: ["Business"],
      totp: "otpauth://totp/Example?secret=JBSWY3DPEHPK3PXP",
    };

    const recordEnvelope = await encryptRecord({
      vaultKey: initialized.vaultKey,
      owner: OWNER,
      vaultId: initialized.vaultId,
      itemId: "item_login_01",
      keyVersion: initialized.keyVersion,
      clientRevision: 1,
      plaintext: recordPlaintext,
      encryptionCount: 0,
    });

    // Tampered record AAD (wrong itemId/revision) fails authentication
    await expect(
      decryptRecord({
        vaultKey: initialized.vaultKey,
        owner: OWNER,
        vaultId: initialized.vaultId,
        itemId: "item_login_02",
        keyVersion: initialized.keyVersion,
        clientRevision: 1,
        envelope: recordEnvelope,
      }),
    ).rejects.toThrow();

    // Password change preserves the underlying vaultKey while invalidating old keyEnvelope password
    const newKeyEnvelope = await rewrapCloudVaultPassword({
      owner: OWNER,
      vaultId: initialized.vaultId,
      keyVersion: initialized.keyVersion,
      currentEnvelope: initialized.keyEnvelope,
      currentPassword: "initial-master-password-2026",
      newPassword: "G7r9vK!2#pQz",
      entropy: { kdfParams: FAST_TEST_KDF },
    });
    expect(validateKeyEnvelopeV1(newKeyEnvelope).m).toBe(FAST_TEST_KDF.m);

    await expect(
      unlockCloudVaultWithPassword({
        owner: OWNER,
        vaultId: initialized.vaultId,
        keyVersion: initialized.keyVersion,
        keyEnvelope: newKeyEnvelope,
        password: "initial-master-password-2026",
      }),
    ).rejects.toThrow();

    let wrappingKey: CryptoKey | undefined;
    await unlockCloudVaultWithPassword({
      owner: OWNER,
      vaultId: initialized.vaultId,
      keyVersion: initialized.keyVersion,
      keyEnvelope: newKeyEnvelope,
      password: "G7r9vK!2#pQz",
      rememberWrappingKey: (key) => {
        wrappingKey = key;
      },
    });
    expect(wrappingKey?.extractable).toBe(false);
    if (!wrappingKey) throw new Error("Missing wrapping key");
    const unlockedAfterPasswordChange = await unlockCloudVaultWithPassword({
      owner: OWNER,
      vaultId: initialized.vaultId,
      keyVersion: initialized.keyVersion,
      keyEnvelope: newKeyEnvelope,
      password: structuredClone(wrappingKey),
    });

    expect(
      await decryptRecord({
        vaultKey: unlockedAfterPasswordChange,
        owner: OWNER,
        vaultId: initialized.vaultId,
        itemId: "item_login_01",
        keyVersion: initialized.keyVersion,
        clientRevision: 1,
        envelope: recordEnvelope,
      }),
    ).toEqual(recordPlaintext);

    // Recovery key unlock & rotation
    const rotated = await rotateCloudRecoveryMaterial({
      owner: OWNER,
      vaultId: initialized.vaultId,
      keyVersion: initialized.keyVersion,
      currentEnvelope: newKeyEnvelope,
      password: "G7r9vK!2#pQz",
    });
    expect(rotated.recoveryPublicKey).not.toBe(initialized.recoveryPublicKey);

    // Old recovery key cannot unwrap new recoveryEnvelope
    await expect(
      unlockCloudVaultWithRecoveryKey({
        owner: OWNER,
        vaultId: initialized.vaultId,
        keyVersion: initialized.keyVersion,
        recoveryEnvelope: rotated.recoveryEnvelope,
        recoveryKeyInput: initialized.recoveryKeyFormatted,
      }),
    ).rejects.toThrow();

    const unlockedByNewRecovery = await unlockCloudVaultWithRecoveryKey({
      owner: OWNER,
      vaultId: initialized.vaultId,
      keyVersion: initialized.keyVersion,
      recoveryEnvelope: rotated.recoveryEnvelope,
      recoveryKeyInput: rotated.recoveryKeyFormatted,
    });

    expect(
      await decryptRecord({
        vaultKey: unlockedByNewRecovery,
        owner: OWNER,
        vaultId: initialized.vaultId,
        itemId: "item_login_01",
        keyVersion: initialized.keyVersion,
        clientRevision: 1,
        envelope: recordEnvelope,
      }),
    ).toEqual(recordPlaintext);
  });

  it("produces Ed25519 recovery proof signatures verifiable via Web Crypto", async () => {
    const secret = generateRecoverySecret();
    const challenge = toBase64Url(new Uint8Array(32).fill(7));
    const candidateDeviceId = "candidateDevice_123456789012345678901234567890";
    const proof = await signRecoveryProof(
      secret,
      OWNER,
      challenge,
      candidateDeviceId,
    );
    const publicKey = await crypto.subtle.importKey(
      "jwk",
      { kty: "OKP", crv: "Ed25519", x: proof.publicKey },
      "Ed25519",
      false,
      ["verify"],
    );
    const verified = await crypto.subtle.verify(
      "Ed25519",
      publicKey,
      fromBase64Url(proof.signature, 64),
      utf8Bytes(recoveryProofMessage(challenge, candidateDeviceId)),
    );
    expect(verified).toBe(true);

    const wrongDeviceVerified = await crypto.subtle.verify(
      "Ed25519",
      publicKey,
      fromBase64Url(proof.signature, 64),
      utf8Bytes(recoveryProofMessage(challenge, "other_device_id")),
    );
    expect(wrongDeviceVerified).toBe(false);
  });

  it("maintains local v1 envelope compatibility and enforces nonce budget ceiling", async () => {
    const { envelope } = await createLocalVault(
      OWNER,
      "local-v1-password-15plus",
    );
    const key = await unlockLocalVault(envelope, "local-v1-password-15plus");
    expect(key.type).toBe("secret");
    await expect(
      unlockLocalVault(envelope, "wrong-local-password-15"),
    ).rejects.toThrow();

    expect(() =>
      assertNonceBudget(MAX_RECORD_ENCRYPTIONS_PER_KEY_VERSION - 1),
    ).not.toThrow();
    expect(() =>
      assertNonceBudget(MAX_RECORD_ENCRYPTIONS_PER_KEY_VERSION),
    ).toThrow();
  });

  it("exports and verifies authenticated encrypted backups without accepting manifest tampering", async () => {
    const items = [
      {
        itemId: "item_backup_01",
        revision: 2,
        plaintext: {
          schema: 1 as const,
          title: "Bank",
          url: "https://bank.example",
          username: "user1",
          password: "bank-password-123",
          notes: "Savings",
          favorite: false,
          custom: [],
          updatedAt: "2026-11-25T12:10:00.000Z",
          email: "user@example.test",
          alternateUsername: "backup-account",
          additionalUrls: ["https://login.bank.example"],
          collections: ["Finance"],
          totp: "JBSWY3DPEHPK3PXP",
        },
      },
    ];

    await expect(
      exportEncryptedBackup({
        owner: OWNER,
        vaultId: "vault_backup_1",
        keyVersion: 1,
        backupPassword: "123456789",
        items,
        entropy: { kdfParams: FAST_TEST_KDF },
      }),
    ).rejects.toThrow("at least 10 characters");

    const serialized = await exportEncryptedBackup({
      owner: OWNER,
      vaultId: "vault_backup_1",
      keyVersion: 1,
      backupPassword: "Backup10!!",
      items,
      exportedAt: "2026-11-25T12:10:00.000Z",
      entropy: {
        kdfParams: FAST_TEST_KDF,
        salt: new Uint8Array(16).fill(1),
        nonce: new Uint8Array(12).fill(2),
      },
    });
    // Frozen from the login-only exporter before typed backups were introduced.
    expect(await sha256Base64Url(serialized)).toBe(
      "baUylDYNVRlpw_Co5SGF898AQ2uZzTE3i01AA1dLG3c",
    );

    const imported = await importEncryptedBackup({
      owner: OWNER,
      backupPassword: "Backup10!!",
      serializedBackup: serialized,
    });
    expect(imported.manifest.version).toBe(1);
    expect(imported.items).toEqual(items);

    // Wrong password fails
    await expect(
      importEncryptedBackup({
        owner: OWNER,
        backupPassword: "wrong-backup-password-2026",
        serializedBackup: serialized,
      }),
    ).rejects.toThrow();

    // Manifest tampering fails authentication
    const tampered = JSON.parse(serialized) as {
      manifest: { itemCount: number };
    };
    tampered.manifest.itemCount = 2;
    await expect(
      importEncryptedBackup({
        owner: OWNER,
        backupPassword: "Backup10!!",
        serializedBackup: JSON.stringify(tampered),
      }),
    ).rejects.toThrow();

    // Oversized backup rejected prior to parsing
    await expect(
      importEncryptedBackup({
        owner: OWNER,
        backupPassword: "Backup10!!",
        serializedBackup: "a".repeat(MAX_BACKUP_BYTES + 1),
      }),
    ).rejects.toThrow();
  });

  it("initializes cloud vault key material without recovery key, then generates recovery key on demand", async () => {
    const initialized = await initializeCloudVaultKeyMaterial({
      owner: OWNER,
      vaultId: "vault_key_only_1",
      password: "key-only-master-password-2026",
      passwordEntropy: { kdfParams: FAST_TEST_KDF },
    });

    const recordPlaintext = {
      schema: 1 as const,
      title: "Deferred Recovery Entry",
      url: "https://deferred.example",
      username: "user@deferred.example",
      password: "Deferred#Record!Password",
      notes: "",
      favorite: false,
      custom: [],
      updatedAt: "2026-11-26T12:00:00.000Z",
    };
    const recordEnvelope = await encryptRecord({
      vaultKey: initialized.vaultKey,
      owner: OWNER,
      vaultId: initialized.vaultId,
      itemId: "item_deferred_01",
      keyVersion: initialized.keyVersion,
      clientRevision: 1,
      plaintext: recordPlaintext,
      encryptionCount: 0,
    });

    const generated = await rotateCloudRecoveryMaterial({
      owner: OWNER,
      vaultId: initialized.vaultId,
      keyVersion: initialized.keyVersion,
      currentEnvelope: initialized.keyEnvelope,
      password: "key-only-master-password-2026",
    });

    const unlockedByRecovery = await unlockCloudVaultWithRecoveryKey({
      owner: OWNER,
      vaultId: initialized.vaultId,
      keyVersion: initialized.keyVersion,
      recoveryEnvelope: generated.recoveryEnvelope,
      recoveryKeyInput: generated.recoveryKeyFormatted,
    });

    expect(
      await decryptRecord({
        vaultKey: unlockedByRecovery,
        owner: OWNER,
        vaultId: initialized.vaultId,
        itemId: "item_deferred_01",
        keyVersion: initialized.keyVersion,
        clientRevision: 1,
        envelope: recordEnvelope,
      }),
    ).toEqual(recordPlaintext);
  });

  it("rewraps local v1 vault passwords and rotates cloud keyVersion with full item re-encryption", async () => {
    const { envelope, key } = await createLocalVault(
      OWNER,
      "initial-local-pass-2026",
    );
    const localRec = await encryptRecord({
      vaultKey: key,
      owner: OWNER,
      vaultId: "local_v1_vault",
      itemId: "item_local_01",
      keyVersion: 1,
      clientRevision: 1,
      plaintext: {
        schema: 1,
        title: "Local",
        url: "https://local.example",
        username: "alice",
        password: "secret-value",
        notes: "",
        favorite: false,
        custom: [],
        updatedAt: "2026-11-28T00:00:00.000Z",
      },
    });
    const rewrapped = await rewrapLocalVaultPassword({
      envelope,
      currentPassword: "initial-local-pass-2026",
      newPassword: "rotated-local-pass-2026",
    });
    await expect(
      unlockLocalVault(rewrapped, "initial-local-pass-2026"),
    ).rejects.toThrow();
    const reopenedLocalKey = await unlockLocalVault(
      rewrapped,
      "rotated-local-pass-2026",
    );
    await expect(
      decryptRecord({
        vaultKey: reopenedLocalKey,
        owner: OWNER,
        vaultId: "local_v1_vault",
        itemId: "item_local_01",
        keyVersion: 1,
        clientRevision: 1,
        envelope: localRec,
      }),
    ).resolves.toMatchObject({ schema: 1, password: "secret-value" });

    const init = await initializeCloudVaultMaterial({
      owner: OWNER,
      vaultId: "vault_rotate_01",
      password: "first-cloud-pass-2026",
      passwordEntropy: { kdfParams: FAST_TEST_KDF },
    });
    const item = {
      itemId: "item_rot_01",
      revision: 3,
      plaintext: {
        schema: 1 as const,
        title: "Bank",
        url: "https://bank.example",
        username: "bob",
        password: "bank-secret-password",
        notes: "",
        favorite: true,
        custom: [],
        updatedAt: "2026-11-28T00:00:00.000Z",
      },
    };
    const note = {
      itemId: "item_note_01",
      revision: 2,
      plaintext: {
        schema: 2,
        type: "SECURE_NOTE",
        title: "Private note",
        notes: "First line\nSecond line",
        favorite: false,
        custom: [{ label: "Private field", value: "example", hidden: true }],
        createdAt: item.plaintext.updatedAt,
        updatedAt: item.plaintext.updatedAt,
      } satisfies SecureNoteRecordPlaintext,
    };
    const mixedItems = [item, note];
    const backup = await exportEncryptedBackup({
      owner: OWNER,
      vaultId: init.vaultId,
      keyVersion: 1,
      backupPassword: "fixture-backup-2026",
      items: mixedItems,
      entropy: { kdfParams: FAST_TEST_KDF },
    });
    expect(backup).not.toContain(note.plaintext.title);
    await expect(
      importEncryptedBackup({
        owner: OWNER,
        backupPassword: "fixture-backup-2026",
        serializedBackup: backup,
      }),
    ).resolves.toMatchObject({
      manifest: { version: 2 },
      items: mixedItems,
    });
    expect(() =>
      validateVaultRecordPlaintext({ ...note.plaintext, type: "FUTURE_ITEM" }),
    ).toThrow(UnsupportedVaultRecordError);
    expect(() =>
      validateVaultRecordPlaintext({
        ...note.plaintext,
        notes: "🙂".repeat(4097),
      }),
    ).toThrow(/notes/);
    const oldEnvelope = await encryptRecord({
      vaultKey: init.vaultKey,
      owner: OWNER,
      vaultId: init.vaultId,
      itemId: item.itemId,
      keyVersion: 1,
      clientRevision: item.revision,
      plaintext: item.plaintext,
    });
    let sealedBlob:
      | { iv: Uint8Array<ArrayBuffer>; ciphertext: Uint8Array<ArrayBuffer> }
      | undefined;
    const sealKey = await crypto.subtle.generateKey(
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"],
    );
    const aad = utf8Bytes("session-aad");
    const rotated = await rotateCloudVaultKeyMaterial({
      owner: OWNER,
      vaultId: init.vaultId,
      currentKeyVersion: 1,
      nextKeyVersion: 2,
      currentEnvelope: init.keyEnvelope,
      currentPassword: "first-cloud-pass-2026",
      newPassword: "second-cloud-pass-2026",
      generateRecovery: true,
      items: mixedItems,
      entropy: { kdfParams: FAST_TEST_KDF },
      rememberSessionKey: async (seal) => {
        sealedBlob = await seal(sealKey, aad);
      },
    });
    expect(rotated.keyVersion).toBe(2);
    expect(rotated.recoveryKeyFormatted).toBeTruthy();
    expect(sealedBlob).toBeTruthy();
    // Old vault key cannot decrypt rotated item or old keyVersion AAD.
    await expect(
      decryptRecord({
        vaultKey: init.vaultKey,
        owner: OWNER,
        vaultId: init.vaultId,
        itemId: item.itemId,
        keyVersion: 2,
        clientRevision: item.revision,
        envelope: rotated.encryptedItems[0]!.envelope,
      }),
    ).rejects.toThrow();
    // New vault key cannot decrypt old keyVersion record.
    await expect(
      decryptRecord({
        vaultKey: rotated.vaultKey,
        owner: OWNER,
        vaultId: init.vaultId,
        itemId: item.itemId,
        keyVersion: 1,
        clientRevision: item.revision,
        envelope: oldEnvelope,
      }),
    ).rejects.toThrow();
    expect(
      await decryptRecord({
        vaultKey: rotated.vaultKey,
        owner: OWNER,
        vaultId: init.vaultId,
        itemId: item.itemId,
        keyVersion: 2,
        clientRevision: item.revision,
        envelope: rotated.encryptedItems[0]!.envelope,
      }),
    ).toEqual(item.plaintext);
    const rotatedNote = rotated.encryptedItems[1]!;
    expect(rotatedNote.itemId).toBe(note.itemId);
    await expect(
      decryptRecord({
        vaultKey: rotated.vaultKey,
        owner: OWNER,
        vaultId: init.vaultId,
        itemId: rotatedNote.itemId,
        keyVersion: 2,
        clientRevision: rotatedNote.clientRevision,
        envelope: rotatedNote.envelope,
      }),
    ).resolves.toEqual(note.plaintext);
  });

  it("encrypts, decrypts, backs up, and rotates all Phase 1 universal vault record types while rejecting CVV/PIN fields", async () => {
    const init = await initializeCloudVaultMaterial({
      owner: OWNER,
      vaultId: "vault_universal_01",
      password: "universal-master-password-2026",
      passwordEntropy: { kdfParams: FAST_TEST_KDF },
    });
    const now = "2026-11-30T02:00:00.000Z";
    const collectionId = "item_col_finance_01";
    const allRecords = [
      {
        itemId: collectionId,
        revision: 1,
        plaintext: {
          schema: 2 as const,
          type: "COLLECTION" as const,
          title: "Finance & Travel",
          description: "Encrypted collection metadata",
          createdAt: now,
          updatedAt: now,
        },
      },
      {
        itemId: "item_login_v2_01",
        revision: 1,
        plaintext: {
          schema: 1 as const,
          title: "Portal",
          url: "https://portal.example",
          username: "dev",
          password: "Portal!Password#2026",
          notes: "",
          favorite: true,
          custom: [],
          collectionIds: [collectionId],
          createdAt: now,
          updatedAt: now,
        },
      },
      {
        itemId: "item_note_tpl_01",
        revision: 1,
        plaintext: {
          schema: 2 as const,
          type: "SECURE_NOTE" as const,
          template: "recovery_codes" as const,
          title: "Cloud Recovery Codes",
          notes: "Keep offline",
          favorite: true,
          custom: [{ label: "Code 1", value: "ABCD-1234", hidden: true }],
          collectionIds: [collectionId],
          createdAt: now,
          updatedAt: now,
        },
      },
      {
        itemId: "item_wifi_01",
        revision: 1,
        plaintext: {
          schema: 2 as const,
          type: "WIFI_CREDENTIAL" as const,
          title: "Home Fiber",
          ssid: "PassLuma-5G",
          password: "wifi-secret-password",
          securityType: "WPA3" as const,
          hiddenNetwork: false,
          routerUrl: "http://192.168.1.1",
          routerUsername: "admin",
          routerPassword: "router-secret-password",
          notes: "Living room router",
          favorite: false,
          custom: [],
          collectionIds: [collectionId],
          createdAt: now,
          updatedAt: now,
        },
      },
      {
        itemId: "item_ssh_01",
        revision: 1,
        plaintext: {
          schema: 2 as const,
          type: "SSH_KEY" as const,
          title: "Prod Bastion Key",
          publicKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey user@host",
          privateKey: "-----BEGIN OPENSSH PRIVATE KEY-----\ntest\n-----END OPENSSH PRIVATE KEY-----",
          passphrase: "ssh-passphrase-secret",
          fingerprint: "SHA256:syntheticFingerprint",
          keyType: "ed25519",
          host: "bastion.example.test",
          username: "deploy",
          notes: "",
          favorite: true,
          custom: [],
          createdAt: now,
          updatedAt: now,
        },
      },
      {
        itemId: "item_apikey_01",
        revision: 1,
        plaintext: {
          schema: 2 as const,
          type: "API_KEY" as const,
          title: "CI Deploy Token",
          service: "BuildService",
          apiKey: "pk_test_1234567890",
          apiSecret: "sk_test_secret_value",
          endpoint: "https://api.build.example",
          environment: "staging",
          expiresAt: "2027-06-30",
          notes: "",
          favorite: false,
          custom: [],
          createdAt: now,
          updatedAt: now,
        },
      },
      {
        itemId: "item_license_01",
        revision: 1,
        plaintext: {
          schema: 2 as const,
          type: "SOFTWARE_LICENSE" as const,
          title: "Design Studio Pro",
          productName: "Design Studio",
          licenseKey: "DSPRO-1111-2222-3333",
          version: "4.2",
          licensedTo: "Alice Example",
          registeredEmail: "alice@example.test",
          purchaseDate: "2026-01-15",
          expiresAt: "2027-01-15",
          website: "https://studio.example",
          notes: "",
          favorite: false,
          custom: [],
          createdAt: now,
          updatedAt: now,
        },
      },
      {
        itemId: "item_custom_01",
        revision: 1,
        plaintext: {
          schema: 2 as const,
          type: "CUSTOM_ITEM" as const,
          title: "Office Safe",
          category: "Physical",
          notes: "Floor 3",
          favorite: false,
          custom: [{ label: "Combination", value: "12-34-56", hidden: true }],
          createdAt: now,
          updatedAt: now,
        },
      },
      {
        itemId: "item_card_01",
        revision: 1,
        plaintext: {
          schema: 2 as const,
          type: "PAYMENT_CARD" as const,
          title: "Travel Visa",
          cardholderName: "Alice Example",
          cardNumber: "4111111111111111",
          expirationMonth: 12,
          expirationYear: 2029,
          cardType: "credit" as const,
          cardBrand: "Visa",
          billingAddress: "123 Example St, Bengaluru",
          notes: "Zero forex",
          favorite: true,
          custom: [],
          collectionIds: [collectionId],
          createdAt: now,
          updatedAt: now,
        },
      },
      {
        itemId: "item_bank_01",
        revision: 1,
        plaintext: {
          schema: 2 as const,
          type: "BANK_ACCOUNT" as const,
          title: "Primary Savings",
          accountHolderName: "Alice Example",
          bankName: "Example Bank",
          accountNumber: "001234567890",
          accountType: "savings" as const,
          ifsc: "EXMP0001234",
          swiftBic: "EXMPINBB",
          iban: "DE89370400440532013000",
          branchDetails: "Indiranagar Branch",
          notes: "",
          favorite: false,
          custom: [],
          createdAt: now,
          updatedAt: now,
        },
      },
      {
        itemId: "item_upi_01",
        revision: 1,
        plaintext: {
          schema: 2 as const,
          type: "UPI_ACCOUNT" as const,
          title: "Personal UPI",
          accountName: "Alice Example",
          upiId: "alice@examplebank",
          bankName: "Example Bank",
          notes: "",
          favorite: true,
          custom: [],
          createdAt: now,
          updatedAt: now,
        },
      },
      {
        itemId: "item_identity_01",
        revision: 1,
        plaintext: {
          schema: 2 as const,
          type: "PERSONAL_IDENTITY" as const,
          title: "Work Profile",
          profileType: "business" as const,
          firstName: "Alice",
          middleName: "M",
          lastName: "Example",
          displayName: "Alice Example",
          dateOfBirth: "1994-05-12",
          emails: ["alice@work.example"],
          phones: ["+91-9876543210"],
          company: "PassLuma Labs",
          jobTitle: "Staff Engineer",
          website: "https://work.example",
          residentialAddress: "12 Park View",
          officeAddress: "88 Tech Park",
          city: "Bengaluru",
          state: "Karnataka",
          postalCode: "560001",
          country: "India",
          notes: "",
          favorite: true,
          custom: [],
          createdAt: now,
          updatedAt: now,
        },
      },
      {
        itemId: "item_address_01",
        revision: 1,
        plaintext: {
          schema: 2 as const,
          type: "ADDRESS" as const,
          title: "Home Shipping",
          addressType: "shipping" as const,
          recipientName: "Alice Example",
          streetLine1: "12 Park View",
          streetLine2: "Apt 4B",
          city: "Bengaluru",
          state: "Karnataka",
          postalCode: "560001",
          country: "India",
          phone: "+91-9876543210",
          notes: "",
          favorite: false,
          custom: [],
          createdAt: now,
          updatedAt: now,
        },
      },
      {
        itemId: "item_govid_01",
        revision: 1,
        plaintext: {
          schema: 2 as const,
          type: "GOVERNMENT_ID" as const,
          title: "Indian Passport",
          documentType: "passport" as const,
          documentNumber: "Z1234567",
          holderName: "Alice Example",
          issuingAuthority: "Ministry of External Affairs",
          country: "India",
          issueDate: "2022-03-01",
          expirationDate: "2032-02-28",
          additionalInfo: "Place of issue: Bengaluru",
          notes: "",
          favorite: true,
          custom: [],
          collectionIds: [collectionId],
          createdAt: now,
          updatedAt: now,
        },
      },
    ];

    // Payment card strictly rejects CVV and PIN properties at the schema boundary.
    expect(() =>
      validateVaultRecordPlaintext({
        ...allRecords[8]!.plaintext,
        cvv: "123",
      }),
    ).toThrow(/Unexpected property cvv/);
    expect(() =>
      validateVaultRecordPlaintext({
        ...allRecords[8]!.plaintext,
        atmPin: "1234",
      }),
    ).toThrow(/Unexpected property atmPin/);
    expect(() =>
      validateVaultRecordPlaintext({
        ...allRecords[9]!.plaintext,
        pin: "1234",
      }),
    ).toThrow(/Unexpected property pin/);
    expect(() =>
      validateVaultRecordPlaintext({
        ...allRecords[10]!.plaintext,
        upiPin: "123456",
      }),
    ).toThrow(/Unexpected property upiPin/);

    // Encrypt & decrypt every record type with AAD authentication
    for (let i = 0; i < allRecords.length; i++) {
      const rec = allRecords[i]!;
      const envelope = await encryptRecord({
        vaultKey: init.vaultKey,
        owner: OWNER,
        vaultId: init.vaultId,
        itemId: rec.itemId,
        keyVersion: 1,
        clientRevision: rec.revision,
        plaintext: rec.plaintext,
        encryptionCount: i,
      });
      expect(envelope.ciphertext).not.toContain(rec.plaintext.title);
      const decrypted = await decryptRecord({
        vaultKey: init.vaultKey,
        owner: OWNER,
        vaultId: init.vaultId,
        itemId: rec.itemId,
        keyVersion: 1,
        clientRevision: rec.revision,
        envelope,
      });
      expect(decrypted).toEqual(rec.plaintext);
    }

    // Encrypted backup round-trip for all 14 record types
    const serialized = await exportEncryptedBackup({
      owner: OWNER,
      vaultId: init.vaultId,
      keyVersion: 1,
      backupPassword: "universal-backup-password-2026",
      items: allRecords,
      entropy: { kdfParams: FAST_TEST_KDF },
    });
    expect(serialized).not.toContain("4111111111111111");
    expect(serialized).not.toContain("Finance & Travel");
    expect(serialized).not.toContain("Z1234567");
    const restored = await importEncryptedBackup({
      owner: OWNER,
      backupPassword: "universal-backup-password-2026",
      serializedBackup: serialized,
    });
    expect(restored.manifest.version).toBe(2);
    expect(restored.items).toEqual(allRecords);

    // Key rotation preserves all 14 record types cleanly
    const rotated = await rotateCloudVaultKeyMaterial({
      owner: OWNER,
      vaultId: init.vaultId,
      currentKeyVersion: 1,
      nextKeyVersion: 2,
      currentEnvelope: init.keyEnvelope,
      currentPassword: "universal-master-password-2026",
      items: allRecords,
      entropy: { kdfParams: FAST_TEST_KDF },
    });
    expect(rotated.encryptedItems).toHaveLength(allRecords.length);
    for (let i = 0; i < allRecords.length; i++) {
      const rec = allRecords[i]!;
      const decrypted = await decryptRecord({
        vaultKey: rotated.vaultKey,
        owner: OWNER,
        vaultId: init.vaultId,
        itemId: rec.itemId,
        keyVersion: 2,
        clientRevision: rec.revision,
        envelope: rotated.encryptedItems[i]!.envelope,
      });
      expect(decrypted).toEqual(rec.plaintext);
    }
    // Validate SECURE_NOTE color and requireMasterPassword options
    const protectedNote = validateVaultRecordPlaintext({
      schema: 2,
      type: "SECURE_NOTE",
      title: "Protected Note",
      notes: "Sensitive recovery text",
      favorite: false,
      custom: [],
      color: "green",
      requireMasterPassword: true,
      createdAt: "2026-11-30T00:00:00.000Z",
      updatedAt: "2026-11-30T00:00:00.000Z",
    });
    expect(protectedNote).toMatchObject({
      type: "SECURE_NOTE",
      color: "green",
      requireMasterPassword: true,
    });
    expect(() =>
      validateVaultRecordPlaintext({
        schema: 2,
        type: "SECURE_NOTE",
        title: "Bad Color Note",
        notes: "",
        favorite: false,
        custom: [],
        color: "neon",
        createdAt: "2026-11-30T00:00:00.000Z",
        updatedAt: "2026-11-30T00:00:00.000Z",
      }),
    ).toThrow();
  });

  it("validates synced passwordHistory, strips it on share, and round-trips VAULT_SETTINGS records", async () => {
    const now = "2026-12-16T10:00:00.000Z";
    const login = validateVaultRecordPlaintext({
      schema: 1,
      title: "Cloud Login",
      url: "https://example.com",
      username: "user@example.com",
      password: "NewPassword#2026",
      passwordHistory: ["OldPassword#2025", "OlderPassword#2024"],
      notes: "",
      favorite: false,
      custom: [],
      updatedAt: now,
    });
    expect(login.schema).toBe(1);
    expect(recordRequiresReaderVersion(login)).toBe(2);
    if (login.schema === 1) {
      const shared = sanitizeRecordForSharing(login);
      expect(shared.schema === 1 && shared.passwordHistory).toBeUndefined();
    }

    const init = await initializeCloudVaultMaterial({
      owner: OWNER,
      vaultId: "vault_settings_01",
      password: "settings-master-password-2026",
      passwordEntropy: { kdfParams: FAST_TEST_KDF },
    });
    const settings = validateVaultRecordPlaintext({
      schema: 2,
      type: "VAULT_SETTINGS",
      preferences: {
        theme: "dark",
        autoLockMinutes: 15,
        clipboardClearSeconds: 30,
        historyRetentionLimit: 20,
        passwordMaxAgeDays: 90,
        passkeysEnabled: true,
      },
      generatedPasswords: ["GenPass#1", "GenPass#2"],
      createdAt: now,
      updatedAt: now,
    });
    expect(isVaultSettingsRecord(settings)).toBe(true);
    expect(isVaultItemRecord(settings)).toBe(false);
    const envelope = await encryptRecord({
      vaultKey: init.vaultKey,
      owner: OWNER,
      vaultId: init.vaultId,
      itemId: VAULT_SETTINGS_ITEM_ID,
      keyVersion: 1,
      clientRevision: 1,
      plaintext: settings,
      encryptionCount: 0,
    });
    await expect(
      decryptRecord({
        vaultKey: init.vaultKey,
        owner: OWNER,
        vaultId: init.vaultId,
        itemId: VAULT_SETTINGS_ITEM_ID,
        keyVersion: 1,
        clientRevision: 1,
        envelope,
      }),
    ).resolves.toEqual(settings);
  });
});
