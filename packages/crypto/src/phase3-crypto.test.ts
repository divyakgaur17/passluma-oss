import { describe, expect, it, vi } from "vitest";
import {
  createEncryptedSharePackage,
  createSharingIdentity,
  computeSharingSafetyFingerprint,
  decryptAttachmentBlob,
  decryptSharedItemPackage,
  encryptAttachmentBlob,
  importAesGcmKey,
  isSafeRasterPreviewImage,
  openSharingKeyring,
  p256PublicKeyThumbprint,
  randomBytes,
  recordRequiresReaderVersion,
  rotateSharePackageKey,
  rotateSharingIdentity,
  sanitizeAttachmentFileName,
  sealSharingKeyring,
  updateSharedItemPackage,
  utf8Bytes,
  utf8String,
  validateVaultRecordPlaintext,
  verifySharingPublicKeyBundle,
} from "./index.js";

const aliceOwner = {
  issuer: "https://cognito-idp.ap-south-1.amazonaws.com/ap-south-1_Pool",
  subject: "11111111-1111-4111-8111-111111111111",
};
const bobOwner = {
  issuer: "https://cognito-idp.ap-south-1.amazonaws.com/ap-south-1_Pool",
  subject: "22222222-2222-4222-8222-222222222222",
};

describe("Phase 3 encrypted file attachments crypto", () => {
  it("encrypts and decrypts attachment blobs with authenticated AAD and SHA-256 verification", async () => {
    const pdfBytes = utf8Bytes("%PDF-1.7\nPassport scan synthetic payload\n%%EOF");
    const { ref, encryptedBytes } = await encryptAttachmentBlob({
      plaintextBytes: pdfBytes,
      fileName: "../ scans / passport\u202Egpj.pdf ",
      mimeType: "Application/PDF; charset=binary",
    });

    expect(ref.fileName).toBe("_ scans _ passportgpj.pdf");
    expect(ref.mimeType).toBe("application/pdf");
    expect(ref.sizeBytes).toBe(pdfBytes.byteLength);
    expect(ref.ciphertextBytes).toBe(pdfBytes.byteLength + 34);
    expect(utf8String(encryptedBytes.subarray(0, 6))).toBe("PLATT1");

    const decrypted = await decryptAttachmentBlob({ encryptedBytes, ref });
    expect(utf8String(decrypted)).toBe(
      "%PDF-1.7\nPassport scan synthetic payload\n%%EOF",
    );

    // Tampering with ciphertext bytes fails integrity check before decryption.
    const tampered = new Uint8Array(encryptedBytes);
    tampered[tampered.length - 1]! ^= 0xff;
    await expect(
      decryptAttachmentBlob({ encryptedBytes: tampered, ref }),
    ).rejects.toThrow(/integrity/i);

    // Tampering with attachmentId in ref fails AAD authentication.
    const otherEnc = await encryptAttachmentBlob({
      plaintextBytes: pdfBytes,
      fileName: "other.pdf",
    });
    await expect(
      decryptAttachmentBlob({
        encryptedBytes,
        ref: { ...ref, attachmentId: otherEnc.ref.attachmentId },
      }),
    ).rejects.toThrow();
  });

  it("sanitizes dangerous filenames and enforces raster-only preview checks", () => {
    expect(sanitizeAttachmentFileName("..\\..\\Windows\\System32\\cmd.exe")).toBe(
      "_.._Windows_System32_cmd.exe",
    );
    expect(sanitizeAttachmentFileName("CON.txt")).toBe("file_CON.txt");
    expect(sanitizeAttachmentFileName("...")).toBe("attachment.bin");
    for (const tricky of [
      " ..env",
      " .CON.txt",
      "CON .txt",
      "CON" + " ".repeat(250) + ".txt",
      "invoice\u061C.pdf",
    ]) {
      const sanitized = sanitizeAttachmentFileName(tricky);
      expect(sanitizeAttachmentFileName(sanitized)).toBe(sanitized);
      expect(sanitized.startsWith(".")).toBe(false);
      expect(sanitized).not.toMatch(/^CON(?:\s*(?:\..*)?)?$/i);
    }

    // Valid PNG magic header passes; SVG/HTML/PDF fail even if mislabeled as image/png.
    const validPng = Uint8Array.from([
      0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d,
    ]);
    const svgSpoof = utf8Bytes("<svg onload='alert(1)'></svg>");
    expect(isSafeRasterPreviewImage("image/png", validPng)).toBe(true);
    expect(isSafeRasterPreviewImage("image/svg+xml", validPng)).toBe(false);
    expect(isSafeRasterPreviewImage("image/png", svgSpoof)).toBe(false);
    expect(isSafeRasterPreviewImage("application/pdf", validPng)).toBe(false);
  });

  it("validates attachments on schema 1 and schema 2 records and gates reader version", async () => {
    const { ref } = await encryptAttachmentBlob({
      plaintextBytes: utf8Bytes("ssh-cert-data"),
      fileName: "prod-ca.pem",
      mimeType: "application/x-pem-file",
    });

    const plainLogin = validateVaultRecordPlaintext({
      schema: 1,
      title: "Portal",
      url: "https://portal.example.com",
      username: "alice",
      password: "secret",
      notes: "",
      favorite: false,
      custom: [],
      updatedAt: "2026-11-30T10:00:00.000Z",
    });
    expect(recordRequiresReaderVersion(plainLogin)).toBe(1);

    const loginWithAtt = validateVaultRecordPlaintext({
      ...plainLogin,
      attachments: [ref],
    });
    expect(recordRequiresReaderVersion(loginWithAtt)).toBe(2);

    const idWithAtt = validateVaultRecordPlaintext({
      schema: 2,
      type: "GOVERNMENT_ID",
      title: "Indian Passport",
      notes: "",
      favorite: true,
      custom: [],
      createdAt: "2026-11-30T10:00:00.000Z",
      updatedAt: "2026-11-30T10:00:00.000Z",
      documentType: "passport",
      documentNumber: "Z1234567",
      holderName: "Alice Rao",
      attachments: [ref],
    });
    expect(
      idWithAtt.schema === 2 &&
        idWithAtt.type === "GOVERNMENT_ID" &&
        idWithAtt.attachments?.[0]?.fileName,
    ).toBe("prod-ca.pem");
  });
});

describe("Phase 3 E2EE Sharing Center crypto", () => {
  it("supports verified keypairs, keyring sealing, read/edit sharing, tamper detection, expiry, and key rotation", async () => {
    const [alice, bob] = await Promise.all([
      createSharingIdentity({ owner: aliceOwner }),
      createSharingIdentity({ owner: bobOwner }),
    ]);

    await verifySharingPublicKeyBundle(alice.publicBundle);
    await verifySharingPublicKeyBundle(bob.publicBundle);

    const bobFp1 = await computeSharingSafetyFingerprint({
      subject: bob.publicBundle.subject,
      email: "Bob@Example.com",
      keyVersion: bob.publicBundle.keyVersion,
      encryptionPublicKey: bob.publicBundle.encryptionPublicKey,
      signingPublicKey: bob.publicBundle.signingPublicKey,
    });
    const bobFp2 = await computeSharingSafetyFingerprint({
      subject: bob.publicBundle.subject,
      email: "bob@example.com ",
      keyVersion: bob.publicBundle.keyVersion,
      encryptionPublicKey: bob.publicBundle.encryptionPublicKey,
      signingPublicKey: bob.publicBundle.signingPublicKey,
    });
    expect(bobFp1.safetyCode).toBe(bobFp2.safetyCode);
    expect(bobFp1.safetyCode.split(" ")).toHaveLength(12);

    // Seal and reopen Alice's private keyring under her vaultKey.
    const vaultKey = await importAesGcmKey(randomBytes(32), false);
    const sealed = await sealSharingKeyring({
      keyring: alice.keyring,
      vaultKey,
      owner: aliceOwner,
      vaultId: "vault_alice_01",
      vaultKeyVersion: 1,
    });
    const reopened = await openSharingKeyring({
      envelope: sealed,
      vaultKey,
      owner: aliceOwner,
      vaultId: "vault_alice_01",
      vaultKeyVersion: 1,
    });
    expect(reopened.activeKeyVersion).toBe(1);
    await expect(
      openSharingKeyring({
        envelope: sealed,
        vaultKey,
        owner: aliceOwner,
        vaultId: "vault_alice_01",
        vaultKeyVersion: 2,
      }),
    ).rejects.toThrow();

    // Create a read-only share from Alice to Bob with an expiration timestamp.
    const nowSec = Math.floor(Date.now() / 1000);
    const expiresAt = nowSec + 3600;
    const sharedNote = validateVaultRecordPlaintext({
      schema: 2,
      type: "SECURE_NOTE",
      title: "Production DB Runbook",
      notes: "Primary failover host: db-replica-02.internal",
      favorite: false,
      custom: [{ label: "PIN", value: "994211", hidden: true }],
      collectionIds: ["item_private_alice_collection"],
      createdAt: "2026-11-30T10:00:00.000Z",
      updatedAt: "2026-11-30T10:00:00.000Z",
    });
    if (sharedNote.schema !== 2 || sharedNote.type !== "SECURE_NOTE") {
      throw new Error("Unexpected test record");
    }

    const pkg = await createEncryptedSharePackage({
      ownerSubject: aliceOwner.subject,
      ownerKeyring: alice.keyring,
      recipientBundle: bob.publicBundle,
      itemPlaintext: sharedNote,
      permission: "read",
      expiresAt,
    });

    // Bob decrypts and verifies Alice's signature; Alice's private collectionIds were stripped.
    const bobDecrypted = await decryptSharedItemPackage({
      share: pkg,
      viewerSubject: bobOwner.subject,
      viewerKeyring: bob.keyring,
      nowSec,
    });
    expect(bobDecrypted.title).toBe("Production DB Runbook");
    expect(bobDecrypted.collectionIds).toBeUndefined();

    // Server tampering with permission ("read" -> "edit") or stripping expiresAt is rejected!
    await expect(
      decryptSharedItemPackage({
        share: { ...pkg, permission: "edit" },
        viewerSubject: bobOwner.subject,
        viewerKeyring: bob.keyring,
        nowSec,
      }),
    ).rejects.toThrow(/signature/i);
    const { expiresAt: _dropped, ...noExpiry } = pkg;
    void _dropped;
    await expect(
      decryptSharedItemPackage({
        share: noExpiry,
        viewerSubject: bobOwner.subject,
        viewerKeyring: bob.keyring,
        nowSec,
      }),
    ).rejects.toThrow(/signature/i);

    // Expired share is rejected.
    await expect(
      decryptSharedItemPackage({
        share: pkg,
        viewerSubject: bobOwner.subject,
        viewerKeyring: bob.keyring,
        nowSec: expiresAt + 1,
      }),
    ).rejects.toThrow(/expired/i);

    // Read-only recipient cannot author an update.
    await expect(
      updateSharedItemPackage({
        share: { ...pkg, status: "accepted" },
        editorSubject: bobOwner.subject,
        editorKeyring: bob.keyring,
        nextPlaintext: { ...bobDecrypted, title: "Tampered" },
        nowSec,
      }),
    ).rejects.toThrow(/read-only/i);

    // Rotate Bob's sharing identity to v2; Bob can still decrypt v1 share, and Alice can rotate shareKeyVersion to v2!
    const bobRotated = await rotateSharingIdentity({
      owner: bobOwner,
      currentKeyring: bob.keyring,
    });
    expect(bobRotated.publicBundle.keyVersion).toBe(2);
    const stillReadable = await decryptSharedItemPackage({
      share: pkg,
      viewerSubject: bobOwner.subject,
      viewerKeyring: bobRotated.keyring,
      nowSec,
    });
    expect(stillReadable.title).toBe("Production DB Runbook");

    // Alice upgrades permission to "edit" and rotates shareKeyVersion -> 2 for Bob's v2 key.
    const rotatedPkg = await rotateSharePackageKey({
      share: { ...pkg, status: "accepted" },
      ownerKeyring: alice.keyring,
      recipientBundle: bobRotated.publicBundle,
      nextPermission: "edit",
      nextExpiresAt: null,
    });
    expect(rotatedPkg.shareKeyVersion).toBe(2);
    expect(rotatedPkg.permission).toBe("edit");
    expect(rotatedPkg.expiresAt).toBeUndefined();

    // Now Bob (with "edit" permission) updates the shared item, and Alice verifies Bob's signature and decrypts!
    const bobEdit = await updateSharedItemPackage({
      share: {
        ...rotatedPkg,
        recipientSigningPublicKey: bobRotated.publicBundle.signingPublicKey,
      },
      editorSubject: bobOwner.subject,
      editorKeyring: bobRotated.keyring,
      nextPlaintext: { ...stillReadable, title: "Updated DB Runbook v2" },
      nowSec,
    });
    const updatedShare = {
      ...rotatedPkg,
      itemRevision: bobEdit.itemRevision,
      encryptedItem: bobEdit.encryptedItem,
      authorSubject: bobEdit.authorSubject,
      signature: bobEdit.signature,
      recipientSigningPublicKey: bobEdit.signingPublicKey,
    };
    const aliceDecrypted = await decryptSharedItemPackage({
      share: updatedShare,
      viewerSubject: aliceOwner.subject,
      viewerKeyring: alice.keyring,
      nowSec,
    });
    expect(aliceDecrypted.title).toBe("Updated DB Runbook v2");
  });

  it("enforces pinned signer keys/thumbprints, self-author keyring membership, and rejects expiresAt=0 forgery", async () => {
    const [alice, bob, mallory] = await Promise.all([
      createSharingIdentity({ owner: aliceOwner }),
      createSharingIdentity({ owner: bobOwner }),
      createSharingIdentity({ owner: aliceOwner }),
    ]);
    const note = validateVaultRecordPlaintext({
      schema: 2,
      type: "SECURE_NOTE",
      title: "Pinned Secret",
      notes: "Do not forge",
      favorite: false,
      custom: [],
      createdAt: "2026-11-30T10:00:00.000Z",
      updatedAt: "2026-11-30T10:00:00.000Z",
    });
    if (note.schema !== 2 || note.type !== "SECURE_NOTE") throw new Error("Unexpected");

    // Non-expiring share must reject injected expiresAt: 0 (no undefined vs 0 AAD/manifest collision).
    const noExpPkg = await createEncryptedSharePackage({
      ownerSubject: aliceOwner.subject,
      ownerKeyring: alice.keyring,
      recipientBundle: bob.publicBundle,
      itemPlaintext: note,
      permission: "read",
    });
    await expect(
      decryptSharedItemPackage({
        share: { ...noExpPkg, expiresAt: 0 },
        viewerSubject: bobOwner.subject,
        viewerKeyring: bob.keyring,
      }),
    ).rejects.toThrow();

    // Forged package signed by Mallory claiming to be Alice is rejected when Alice's thumbprint is pinned.
    const aliceThumbprint = await p256PublicKeyThumbprint(
      alice.publicBundle.signingPublicKey,
    );
    const forgedPkg = await createEncryptedSharePackage({
      ownerSubject: aliceOwner.subject,
      ownerKeyring: mallory.keyring,
      recipientBundle: bob.publicBundle,
      itemPlaintext: note,
      permission: "read",
    });
    await expect(
      decryptSharedItemPackage({
        share: forgedPkg,
        viewerSubject: bobOwner.subject,
        viewerKeyring: bob.keyring,
        expectedOwnerSigningThumbprint: aliceThumbprint,
      }),
    ).rejects.toThrow(/untrusted owner signing public key/i);

    // Self-authored share must match a signing key actually in viewerKeyring.
    await expect(
      decryptSharedItemPackage({
        share: forgedPkg,
        viewerSubject: aliceOwner.subject,
        viewerKeyring: alice.keyring,
      }),
    ).rejects.toThrow(/keyring/i);

    // Owner can extend an expired share and rotate keys after recipient edited with an older key.
    const baseNowSec = Math.floor(Date.now() / 1000);
    const expiresAt = baseNowSec + 120;
    const expiredShare = await createEncryptedSharePackage({
      ownerSubject: aliceOwner.subject,
      ownerKeyring: alice.keyring,
      recipientBundle: bob.publicBundle,
      itemPlaintext: note,
      permission: "edit",
      expiresAt,
    });
    const bobEdited = await updateSharedItemPackage({
      share: { ...expiredShare, status: "accepted" },
      editorSubject: bobOwner.subject,
      editorKeyring: bob.keyring,
      nextPlaintext: { ...note, title: "Bob Edited Before Key Rotation" },
      nowSec: baseNowSec,
    });
    const bobRotatedV2 = await rotateSharingIdentity({
      owner: bobOwner,
      currentKeyring: bob.keyring,
    });
    const nowSpy = vi
      .spyOn(Date, "now")
      .mockReturnValue((expiresAt + 60) * 1000);
    try {
      const extended = await rotateSharePackageKey({
        share: {
          ...expiredShare,
          status: "accepted",
          itemRevision: bobEdited.itemRevision,
          encryptedItem: bobEdited.encryptedItem,
          authorSubject: bobEdited.authorSubject,
          signature: bobEdited.signature,
          recipientSigningPublicKey: bobEdited.signingPublicKey,
        },
        ownerKeyring: alice.keyring,
        recipientBundle: bobRotatedV2.publicBundle,
        expectedPreviousRecipientSigningPublicKey:
          bob.publicBundle.signingPublicKey,
        nextExpiresAt: expiresAt + 3600,
      });
      expect(extended.shareKeyVersion).toBe(2);
      const decryptedExtended = await decryptSharedItemPackage({
        share: extended,
        viewerSubject: bobOwner.subject,
        viewerKeyring: bobRotatedV2.keyring,
        nowSec: expiresAt + 60,
      });
      expect(decryptedExtended.title).toBe("Bob Edited Before Key Rotation");
    } finally {
      nowSpy.mockRestore();
    }

    // Server substituting wrapped share key before an edit must be rejected.
    const editShare = await createEncryptedSharePackage({
      ownerSubject: aliceOwner.subject,
      ownerKeyring: alice.keyring,
      recipientBundle: bob.publicBundle,
      itemPlaintext: note,
      permission: "edit",
    });
    const decoyShare = await createEncryptedSharePackage({
      shareId: editShare.shareId,
      ownerSubject: aliceOwner.subject,
      ownerKeyring: alice.keyring,
      recipientBundle: bob.publicBundle,
      itemPlaintext: note,
      permission: "edit",
    });
    await expect(
      updateSharedItemPackage({
        share: {
          ...editShare,
          status: "accepted",
          recipientWrappedKey: decoyShare.recipientWrappedKey!,
        },
        editorSubject: bobOwner.subject,
        editorKeyring: bob.keyring,
        nextPlaintext: { ...note, title: "Should Not Encrypt Under Decoy Key" },
      }),
    ).rejects.toThrow(/does not match/i);
    await expect(
      updateSharedItemPackage({
        share: {
          ...editShare,
          status: "accepted",
          ownerWrappedKey: decoyShare.ownerWrappedKey!,
        },
        editorSubject: aliceOwner.subject,
        editorKeyring: alice.keyring,
        nextPlaintext: { ...note, title: "Should Not Encrypt Under Decoy Key" },
      }),
    ).rejects.toThrow(/does not match/i);
  });
});
