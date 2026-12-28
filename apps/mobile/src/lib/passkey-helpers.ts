import type { PasskeyRecordPlaintext } from "@passluma/crypto";
import { isSafeRegistrableDomain } from "@passluma/vault-core";
import type { MobileVaultEntry } from "./vault-helpers";

/**
 * Non-secret passkey summary safe for native iOS/Android Credential Manager listing.
 * Never exposes `privateKeyJwk` or raw credential signing material.
 */
export type MobilePasskeySummary = {
  itemId: string;
  title: string;
  rpId: string;
  rpName: string;
  userName: string;
  userDisplayName: string;
  credentialId: string;
};

export function isPasskeyEntry(
  entry: MobileVaultEntry,
): entry is MobileVaultEntry & { item: PasskeyRecordPlaintext } {
  return entry.item.schema === 2 && entry.item.type === "PASSKEY";
}

export function listPasskeySummaries(
  entries: readonly MobileVaultEntry[],
): MobilePasskeySummary[] {
  const summaries: MobilePasskeySummary[] = [];
  for (const entry of entries) {
    if (entry.item.trashedAt || !isPasskeyEntry(entry)) continue;
    const pk = entry.item;
    summaries.push({
      itemId: entry.id,
      title: pk.title.trim() || pk.rpName || pk.rpId,
      rpId: pk.rpId.toLowerCase(),
      rpName: pk.rpName || pk.rpId,
      userName: pk.userName,
      userDisplayName: pk.userDisplayName || pk.userName,
      credentialId: pk.credentialId,
    });
  }
  return summaries.sort((a, b) => a.rpId.localeCompare(b.rpId));
}

/**
 * Matches passkeys strictly by normalized RP ID (exact or valid registrable suffix)
 * and rejects empty or malformed values.
 */
export function matchPasskeysForRpId(
  summaries: readonly MobilePasskeySummary[],
  rpId: string,
): MobilePasskeySummary[] {
  const normalized = rpId.trim().toLowerCase();
  if (
    !normalized ||
    normalized.includes("://") ||
    normalized.includes("/") ||
    normalized.includes(":") ||
    /\s/.test(normalized) ||
    !isSafeRegistrableDomain(normalized)
  ) {
    return [];
  }
  return summaries.filter(
    (pk) =>
      pk.rpId === normalized ||
      (isSafeRegistrableDomain(pk.rpId) && normalized.endsWith(`.${pk.rpId}`)),
  );
}
