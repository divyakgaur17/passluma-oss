import { findCompatibleSiteForLogin } from "@passluma/vault-core";
export {
  findCompatibleSiteForLogin,
  COMPATIBLE_2FA_SITES,
  type Compatible2faSite,
} from "@passluma/vault-core";
import { isValidTotpSetup, parseUrlInfo } from "@passluma/vault-core";
import { isLoginItem, type MobileVaultEntry } from "./vault-helpers";

export type OtpauthMeta = {
  raw: string;
  valid: boolean;
  issuer: string;
  account: string;
};

export function parseOtpauthMeta(rawInput: string): OtpauthMeta {
  const raw = rawInput.trim();
  const valid = isValidTotpSetup(raw);
  if (!/^otpauth:/i.test(raw)) {
    return { raw, valid, issuer: "", account: "" };
  }
  try {
    const uri = new URL(raw);
    const rawLabel = decodeURIComponent(uri.pathname.replace(/^\/+/, ""));
    const colonIdx = rawLabel.indexOf(":");
    const labelIssuer = colonIdx >= 0 ? rawLabel.slice(0, colonIdx).trim() : "";
    const account =
      colonIdx >= 0 ? rawLabel.slice(colonIdx + 1).trim() : rawLabel.trim();
    const paramIssuer = (uri.searchParams.get("issuer") ?? "").trim();
    return {
      raw,
      valid,
      issuer: paramIssuer || labelIssuer,
      account,
    };
  } catch {
    return { raw, valid, issuer: "", account: "" };
  }
}

export function findCompatible2faLogins(
  entries: readonly MobileVaultEntry[],
): Array<{ entry: MobileVaultEntry; setupUrl: string }> {
  const out: Array<{ entry: MobileVaultEntry; setupUrl: string }> = [];
  for (const entry of entries) {
    const site = findCompatibleSiteForLogin(entry);
    if (site) {
      out.push({ entry, setupUrl: site.setupUrl });
    }
  }
  return out.sort((a, b) =>
    a.entry.item.title.localeCompare(b.entry.item.title, undefined, {
      sensitivity: "base",
    }),
  );
}

export function findBestMatchingLogin(
  entries: readonly MobileVaultEntry[],
  meta: OtpauthMeta,
): MobileVaultEntry | null {
  const issuer = meta.issuer.toLowerCase();
  const account = meta.account.toLowerCase();
  if (!issuer && !account) return null;

  let best: MobileVaultEntry | null = null;
  let bestScore = 0;

  for (const entry of entries) {
    if (entry.item.trashedAt || !isLoginItem(entry.item)) continue;
    let score = 0;
    const title = entry.item.title.toLowerCase();
    const host = parseUrlInfo(entry.item.url).hostname.toLowerCase();
    const email = (entry.item.email ?? "").toLowerCase();
    const username = entry.item.username.toLowerCase();

    if (issuer && (host.includes(issuer) || title.includes(issuer))) {
      score += 4;
    }
    if (account && (email === account || username === account)) {
      score += 5;
    } else if (
      account &&
      (email.includes(account) || username.includes(account))
    ) {
      score += 2;
    }
    if (score > 0 && !entry.item.totp) {
      score += 1;
    }
    if (score > bestScore) {
      bestScore = score;
      best = entry;
    }
  }
  return best;
}
