import { describe, expect, it } from "vitest";
import {
  claimPendingEmailInviteShare,
  createEncryptedSharePackage,
  createKeylessPendingEmailInvitePackage,
  createPendingEmailInvitePackage,
  createSharingIdentity,
  decryptSharedItemPackage,
  normalizeP256PublicKeyJwk,
  pendingEmailRecipientSubject,
  rotateKeylessPendingEmailInvitePackage,
  rotatePendingEmailInvitePackage,
  rotateSharePackageKey,
  verifySharePackageSignature,
  type VaultItemPlaintext,
} from "./index.js";

const ISSUER = "https://cognito-idp.ap-south-1.amazonaws.com/ap-south-1_test";
const OWNER_SUB = "11111111-1111-4111-8111-111111111111";
const RECIP_SUB = "22222222-2222-4222-8222-222222222222";
const RECIP_EMAIL = "new.user@example.com";

const SAMPLE_LOGIN: VaultItemPlaintext = {
  schema: 1,
  title: "practicetestautomation.com",
  url: "https://practicetestautomation.com/practice-test-login/",
  username: "student",
  password: "Password123!",
  notes: "Demo shared login",
  favorite: false,
  custom: [],
  createdAt: "2026-12-23T00:00:00.000Z",
  updatedAt: "2026-12-23T00:00:00.000Z",
};

describe("zero-knowledge pending email invite sharing", () => {
  it("creates, verifies, claims, and decrypts a pending email invite end-to-end", async () => {
    const owner = await createSharingIdentity({
      owner: { issuer: ISSUER, subject: OWNER_SUB },
    });
    const recipient = await createSharingIdentity({
      owner: { issuer: ISSUER, subject: RECIP_SUB },
    });

    const { share, inviteWrappedKey, inviteClaimSecret } =
      await createPendingEmailInvitePackage({
        ownerSubject: OWNER_SUB,
        ownerKeyring: owner.keyring,
        recipientEmail: RECIP_EMAIL,
        itemPlaintext: SAMPLE_LOGIN,
        permission: "read",
      });

    expect(share.recipientSubject).toBe(
      await pendingEmailRecipientSubject(RECIP_EMAIL),
    );
    expect(share.ownerWrappedKey).toBeDefined();
    expect(share.recipientWrappedKey).toBeUndefined();
    await expect(verifySharePackageSignature(share)).resolves.toBeUndefined();

    // Owner can decrypt their own pending email invite immediately
    const ownerDecrypted = await decryptSharedItemPackage({
      share,
      viewerSubject: OWNER_SUB,
      viewerKeyring: owner.keyring,
    });
    expect(ownerDecrypted.schema === 1 && ownerDecrypted.password).toBe(
      "Password123!",
    );

    // Recipient claims using the #claim secret from their PassLuma email
    const claimed = await claimPendingEmailInviteShare({
      share,
      inviteWrappedKey,
      inviteClaimSecret,
      recipientEmail: RECIP_EMAIL,
      recipientSubject: RECIP_SUB,
      recipientKeyring: recipient.keyring,
    });
    expect(claimed.plaintext.schema === 1 && claimed.plaintext.username).toBe(
      "student",
    );
    expect(claimed.plaintext.schema === 1 && claimed.plaintext.password).toBe(
      "Password123!",
    );

    // After server transitions share to recipientSubject = RECIP_SUB and removes inviteWrappedKey,
    // both owner and recipient can decrypt and verify Alice's original ECDSA signature.
    const { inviteWrappedKey: _removedInviteKey, ...shareWithoutInviteKey } =
      share;
    void _removedInviteKey;
    const acceptedShare = {
      ...shareWithoutInviteKey,
      status: "accepted" as const,
      recipientSubject: RECIP_SUB,
      recipientWrappedKey: claimed.recipientWrappedKey,
      recipientKeyVersion: claimed.recipientKeyVersion,
      recipientEncryptionThumbprint: claimed.recipientEncryptionThumbprint,
      recipientSigningPublicKey: recipient.publicBundle.signingPublicKey,
    };

    const recipientDecrypted = await decryptSharedItemPackage({
      share: acceptedShare,
      viewerSubject: RECIP_SUB,
      viewerKeyring: recipient.keyring,
    });
    expect(recipientDecrypted.schema === 1 && recipientDecrypted.password).toBe(
      "Password123!",
    );
  });

  it("rejects claiming with a wrong claim secret or mismatched email", async () => {
    const owner = await createSharingIdentity({
      owner: { issuer: ISSUER, subject: OWNER_SUB },
    });
    const recipient = await createSharingIdentity({
      owner: { issuer: ISSUER, subject: RECIP_SUB },
    });

    const { share, inviteWrappedKey, inviteClaimSecret } =
      await createPendingEmailInvitePackage({
        ownerSubject: OWNER_SUB,
        ownerKeyring: owner.keyring,
        recipientEmail: RECIP_EMAIL,
        itemPlaintext: SAMPLE_LOGIN,
        permission: "read",
      });

    await expect(
      claimPendingEmailInviteShare({
        share,
        inviteWrappedKey,
        inviteClaimSecret: "A".repeat(43),
        recipientEmail: RECIP_EMAIL,
        recipientSubject: RECIP_SUB,
        recipientKeyring: recipient.keyring,
      }),
    ).rejects.toThrow();

    await expect(
      claimPendingEmailInviteShare({
        share,
        inviteWrappedKey,
        inviteClaimSecret,
        recipientEmail: "attacker@example.com",
        recipientSubject: RECIP_SUB,
        recipientKeyring: recipient.keyring,
      }),
    ).rejects.toThrow(/Invite email does not match/);
  });

  it("allows owner to upgrade a pending email invite once recipient registers", async () => {
    const owner = await createSharingIdentity({
      owner: { issuer: ISSUER, subject: OWNER_SUB },
    });
    const recipient = await createSharingIdentity({
      owner: { issuer: ISSUER, subject: RECIP_SUB },
    });

    const { share } = await createPendingEmailInvitePackage({
      ownerSubject: OWNER_SUB,
      ownerKeyring: owner.keyring,
      recipientEmail: RECIP_EMAIL,
      itemPlaintext: SAMPLE_LOGIN,
      permission: "read",
    });

    const upgraded = await rotateSharePackageKey({
      share,
      ownerKeyring: owner.keyring,
      recipientBundle: recipient.publicBundle,
      nextPermission: "edit",
    });

    expect(upgraded.recipientSubject).toBe(RECIP_SUB);
    expect(upgraded.shareKeyVersion).toBe(2);
    expect(upgraded.itemRevision).toBe(2);
    expect(upgraded.permission).toBe("edit");
    expect(upgraded.inviteWrappedKey).toBeUndefined();

    const decrypted = await decryptSharedItemPackage({
      share: upgraded,
      viewerSubject: RECIP_SUB,
      viewerKeyring: recipient.keyring,
    });
    expect(decrypted.schema === 1 && decrypted.password).toBe("Password123!");
  });

  it("rotates a pending email invite to update permission or resend with a fresh claim secret", async () => {
    const owner = await createSharingIdentity({
      owner: { issuer: ISSUER, subject: OWNER_SUB },
    });
    const recipient = await createSharingIdentity({
      owner: { issuer: ISSUER, subject: RECIP_SUB },
    });

    const initial = await createPendingEmailInvitePackage({
      ownerSubject: OWNER_SUB,
      ownerKeyring: owner.keyring,
      recipientEmail: RECIP_EMAIL,
      itemPlaintext: SAMPLE_LOGIN,
      permission: "read",
    });

    const rotated = await rotatePendingEmailInvitePackage({
      share: initial.share,
      ownerKeyring: owner.keyring,
      recipientEmail: RECIP_EMAIL,
      nextPermission: "edit",
    });

    expect(rotated.share.permission).toBe("edit");
    expect(rotated.share.shareKeyVersion).toBe(2);
    expect(rotated.share.itemRevision).toBe(2);
    expect(rotated.inviteClaimSecret).not.toBe(initial.inviteClaimSecret);

    // Old claim secret cannot decrypt the rotated invite
    await expect(
      claimPendingEmailInviteShare({
        share: rotated.share,
        inviteWrappedKey: rotated.inviteWrappedKey,
        inviteClaimSecret: initial.inviteClaimSecret,
        recipientEmail: RECIP_EMAIL,
        recipientSubject: RECIP_SUB,
        recipientKeyring: recipient.keyring,
      }),
    ).rejects.toThrow();

    // New claim secret decrypts cleanly
    const claimed = await claimPendingEmailInviteShare({
      share: rotated.share,
      inviteWrappedKey: rotated.inviteWrappedKey,
      inviteClaimSecret: rotated.inviteClaimSecret,
      recipientEmail: RECIP_EMAIL,
      recipientSubject: RECIP_SUB,
      recipientKeyring: recipient.keyring,
    });
    expect(claimed.plaintext.schema === 1 && claimed.plaintext.password).toBe(
      "Password123!",
    );
  });

  it("normalizes P-256 public JWKs with RFC 7517 metadata and undefined native JSI fields while rejecting private 'd'", async () => {
    const identity = await createSharingIdentity({
      owner: { issuer: ISSUER, subject: OWNER_SUB },
    });
    const rawWithMetadata = {
      ...identity.publicBundle.encryptionPublicKey,
      use: "enc",
      alg: "ES256",
      kid: "key-1",
      x5t: "thumb",
      "x5t#S256": "thumb256",
      ext: true,
      key_ops: [],
    };
    const normalized = normalizeP256PublicKeyJwk(rawWithMetadata);
    expect(normalized).toEqual(identity.publicBundle.encryptionPublicKey);
    expect("use" in normalized).toBe(false);
    expect("kid" in normalized).toBe(false);

    // Simulates react-native-quick-crypto Nitro JSIConverter<JWK>::toJSI which
    // populates all 24 optional struct properties (including `d: undefined`).
    const rawNitroShape = {
      kty: identity.publicBundle.encryptionPublicKey.kty,
      use: undefined,
      key_ops: [],
      alg: undefined,
      crv: identity.publicBundle.encryptionPublicKey.crv,
      kid: undefined,
      x5u: undefined,
      x5c: undefined,
      x5t: undefined,
      "x5t#256": undefined,
      n: undefined,
      e: undefined,
      d: undefined,
      p: undefined,
      q: undefined,
      x: identity.publicBundle.encryptionPublicKey.x,
      y: identity.publicBundle.encryptionPublicKey.y,
      k: undefined,
      dp: undefined,
      dq: undefined,
      qi: undefined,
      pub: undefined,
      priv: undefined,
      ext: true,
    };
    expect(normalizeP256PublicKeyJwk(rawNitroShape)).toEqual(
      identity.publicBundle.encryptionPublicKey,
    );

    expect(() =>
      normalizeP256PublicKeyJwk({
        ...rawWithMetadata,
        d: identity.publicBundle.encryptionPublicKey.x,
      }),
    ).toThrow(/Unexpected JWK property "d"/);
    expect(() =>
      normalizeP256PublicKeyJwk({
        ...rawWithMetadata,
        customEvilField: "nope",
      }),
    ).toThrow(/Unexpected JWK property "customEvilField"/);
  });

  it("creates, rotates, and upgrades keyless zero-knowledge pending email invites without any claim secret (SEC-1)", async () => {
    const owner = await createSharingIdentity({
      owner: { issuer: ISSUER, subject: OWNER_SUB },
    });
    const recipient = await createSharingIdentity({
      owner: { issuer: ISSUER, subject: RECIP_SUB },
    });

    const keyless = await createKeylessPendingEmailInvitePackage({
      ownerSubject: OWNER_SUB,
      ownerKeyring: owner.keyring,
      recipientEmail: RECIP_EMAIL,
      itemPlaintext: SAMPLE_LOGIN,
      permission: "read",
    });

    expect(keyless.inviteWrappedKey).toBeUndefined();
    expect(keyless.recipientWrappedKey).toBeUndefined();
    expect(keyless.recipientSubject).toBe(
      await pendingEmailRecipientSubject(RECIP_EMAIL),
    );
    await expect(
      verifySharePackageSignature(keyless, {
        expectedRecipientEmail: RECIP_EMAIL,
      }),
    ).resolves.toBeUndefined();

    const rotated = await rotateKeylessPendingEmailInvitePackage({
      share: keyless,
      ownerKeyring: owner.keyring,
      recipientEmail: RECIP_EMAIL,
      nextPermission: "edit",
    });
    expect(rotated.shareKeyVersion).toBe(2);
    expect(rotated.itemRevision).toBe(2);
    expect(rotated.permission).toBe("edit");
    expect(rotated.inviteWrappedKey).toBeUndefined();

    const upgraded = await rotateSharePackageKey({
      share: rotated,
      ownerKeyring: owner.keyring,
      recipientBundle: recipient.publicBundle,
      expectedRecipientEmail: RECIP_EMAIL,
    });
    expect(upgraded.recipientSubject).toBe(RECIP_SUB);
    expect(upgraded.recipientWrappedKey).toBeDefined();
    const decrypted = await decryptSharedItemPackage({
      share: upgraded,
      viewerSubject: RECIP_SUB,
      viewerKeyring: recipient.keyring,
    });
    expect(decrypted.schema === 1 && decrypted.password).toBe("Password123!");
  });

  it("blocks outgoing share hijack via manifestRecipientSubject override (SEC-3)", async () => {
    const owner = await createSharingIdentity({
      owner: { issuer: ISSUER, subject: OWNER_SUB },
    });
    const bob = await createSharingIdentity({
      owner: { issuer: ISSUER, subject: RECIP_SUB },
    });
    const mallory = await createSharingIdentity({
      owner: {
        issuer: ISSUER,
        subject: "33333333-3333-4333-8333-333333333333",
      },
    });

    const bobShare = await createEncryptedSharePackage({
      ownerSubject: OWNER_SUB,
      ownerKeyring: owner.keyring,
      recipientBundle: bob.publicBundle,
      itemPlaintext: SAMPLE_LOGIN,
      permission: "read",
    });

    // Compromised server rewrites recipientSubject to Mallory while keeping
    // Bob in manifestRecipientSubject so Alice's original signature still matches.
    const { recipientWrappedKey: _strippedKey, ...bobShareWithoutRecipKey } =
      bobShare;
    void _strippedKey;
    const hijackedShare = {
      ...bobShareWithoutRecipKey,
      recipientSubject: mallory.publicBundle.subject,
      manifestRecipientSubject: bob.publicBundle.subject,
      manifestRecipientEncryptionThumbprint:
        bobShare.recipientEncryptionThumbprint,
    };

    await expect(verifySharePackageSignature(hijackedShare)).rejects.toThrow(
      /Invalid manifestRecipientSubject override/,
    );
    await expect(
      rotateSharePackageKey({
        share: hijackedShare,
        ownerKeyring: owner.keyring,
        recipientBundle: mallory.publicBundle,
      }),
    ).rejects.toThrow(/Invalid manifestRecipientSubject override/);

    // Also block server rewriting recipientEmail on a legitimate pending invite
    const pendingBob = await createKeylessPendingEmailInvitePackage({
      ownerSubject: OWNER_SUB,
      ownerKeyring: owner.keyring,
      recipientEmail: "bob@example.com",
      itemPlaintext: SAMPLE_LOGIN,
      permission: "read",
    });
    await expect(
      rotateSharePackageKey({
        share: pendingBob,
        ownerKeyring: owner.keyring,
        recipientBundle: mallory.publicBundle,
        expectedRecipientEmail: "mallory@example.com",
      }),
    ).rejects.toThrow(/Pending invite recipient email mismatch/);
  });

  it("rejects revoked, expired, or thumbprint-mismatched invites in claimPendingEmailInviteShare", async () => {
    const owner = await createSharingIdentity({
      owner: { issuer: ISSUER, subject: OWNER_SUB },
    });
    const recipient = await createSharingIdentity({
      owner: { issuer: ISSUER, subject: RECIP_SUB },
    });
    const { share, inviteWrappedKey, inviteClaimSecret } =
      await createPendingEmailInvitePackage({
        ownerSubject: OWNER_SUB,
        ownerKeyring: owner.keyring,
        recipientEmail: RECIP_EMAIL,
        itemPlaintext: SAMPLE_LOGIN,
        permission: "read",
      });

    await expect(
      claimPendingEmailInviteShare({
        share: { ...share, status: "revoked" },
        inviteWrappedKey,
        inviteClaimSecret,
        recipientEmail: RECIP_EMAIL,
        recipientSubject: RECIP_SUB,
        recipientKeyring: recipient.keyring,
      }),
    ).rejects.toThrow(/no longer active/);

    await expect(
      claimPendingEmailInviteShare({
        share: { ...share, expiresAt: 1000 },
        inviteWrappedKey,
        inviteClaimSecret,
        recipientEmail: RECIP_EMAIL,
        recipientSubject: RECIP_SUB,
        recipientKeyring: recipient.keyring,
        nowSec: 2000,
      }),
    ).rejects.toThrow(/expired/);

    // SEC-13: Reject swapped inviteWrappedKey that doesn't match the signed manifest thumbprint
    const otherInvite = await createPendingEmailInvitePackage({
      ownerSubject: OWNER_SUB,
      ownerKeyring: owner.keyring,
      recipientEmail: RECIP_EMAIL,
      itemPlaintext: SAMPLE_LOGIN,
      permission: "read",
    });
    await expect(
      claimPendingEmailInviteShare({
        share,
        inviteWrappedKey: otherInvite.inviteWrappedKey,
        inviteClaimSecret: otherInvite.inviteClaimSecret,
        recipientEmail: RECIP_EMAIL,
        recipientSubject: RECIP_SUB,
        recipientKeyring: recipient.keyring,
      }),
    ).rejects.toThrow(/Invite wrapped key does not match signed share manifest/);

    // SEC-13: Reject owner signing-key mismatch when caller pins expectedOwnerSigningPublicKey
    const imposter = await createSharingIdentity({
      owner: { issuer: ISSUER, subject: OWNER_SUB },
    });
    await expect(
      claimPendingEmailInviteShare({
        share,
        inviteWrappedKey,
        inviteClaimSecret,
        recipientEmail: RECIP_EMAIL,
        recipientSubject: RECIP_SUB,
        recipientKeyring: recipient.keyring,
        expectedOwnerSigningPublicKey: imposter.publicBundle.signingPublicKey,
      }),
    ).rejects.toThrow(/Untrusted owner signing public key/);
  });
});
