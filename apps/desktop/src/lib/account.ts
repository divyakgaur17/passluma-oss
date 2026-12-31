import {
  browserEnrollmentMaterial,
  passwordChangeMessage,
  recoveryEnvelopeChangeMessage,
  rewrapCloudVaultPassword,
  rotateCloudRecoveryMaterial,
  toBase64Url,
  validateKeyEnvelopeV1,
} from "@passluma/crypto";
import { validateMasterPasswordStrength } from "@passluma/vault-core";
import type { DesktopApiClient } from "./api-client";
import type { UnlockedDesktopVault } from "./vault-service";
import { saveCloudVaultMetadata } from "./vault-service";
import type { DesktopNativeAdapter } from "./native-bridge";

export async function updateAccountKey(
  client: DesktopApiClient,
  vault: UnlockedDesktopVault,
  native: DesktopNativeAdapter,
  currentPassword: string,
  newPassword?: string,
) {
  const remote = await client.getVaultMetadata();
  const { owner } = vault;
  const { keyVersion, vaultId, revision } = remote;
  if (vaultId !== vault.vaultId || keyVersion !== vault.keyVersion)
    throw new Error("Unlock again to refresh your vault.");
  const currentEnvelope = validateKeyEnvelopeV1(remote.keyEnvelope);
  const context = { owner, vaultId, keyVersion, currentEnvelope };
  let payload: Record<string, unknown> = { expectedRevision: revision };
  let message: Uint8Array | undefined;
  let key = "";
  if (newPassword !== undefined) {
    const strength = validateMasterPasswordStrength(newPassword);
    if (!strength.ok) throw new Error(strength.message);
    const keyEnvelope = await rewrapCloudVaultPassword({
      ...context,
      currentPassword,
      newPassword,
    });
    payload = { ...payload, keyVersion, keyEnvelope };
    if (remote.passwordChangeProofSupported) {
      const { publicKey } = await browserEnrollmentMaterial(
        owner,
        vaultId,
        keyEnvelope,
        newPassword,
      );
      payload.browserPublicKey = publicKey;
      message = passwordChangeMessage(
        owner,
        vaultId,
        revision,
        keyVersion,
        keyEnvelope,
        publicKey,
      );
    }
  } else {
    const { recoveryKeyFormatted, ...material } =
      await rotateCloudRecoveryMaterial({
        ...context,
        password: currentPassword,
      });
    key = recoveryKeyFormatted;
    payload = { ...payload, ...material };
    if (remote.passwordChangeProofSupported)
      message = recoveryEnvelopeChangeMessage(
        owner,
        vaultId,
        revision,
        material,
      );
  }
  if (message) {
    const { signingKey } = await browserEnrollmentMaterial(
      owner,
      vaultId,
      currentEnvelope,
      currentPassword,
    );
    payload.passwordProof = toBase64Url(
      new Uint8Array(
        await crypto.subtle.sign(
          "Ed25519",
          signingKey,
          new Uint8Array(message),
        ),
      ),
    );
  }
  const updated = await client.updateEnvelope(
    payload,
    newPassword === undefined,
  );
  await saveCloudVaultMetadata(native, owner, updated);
  return key;
}
