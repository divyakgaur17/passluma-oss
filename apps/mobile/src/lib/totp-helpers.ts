import { isValidTotpSetup, parseUrlInfo } from "@passluma/vault-core";
import { isLoginItem, type MobileVaultEntry } from "./vault-helpers";

export type OtpauthMeta = {
  raw: string;
  valid: boolean;
  issuer: string;
  account: string;
};

export type Compatible2faSite = {
  domains: readonly string[];
  setupUrl: string;
};

/**
 * Offline directory of popular TOTP-compatible services and their official 2FA
 * settings pages. Strictly local — no vault domains ever leave the device.
 */
export const COMPATIBLE_2FA_SITES: readonly Compatible2faSite[] = [
  { domains: ["google.com", "gmail.com", "youtube.com"], setupUrl: "https://myaccount.google.com/signinoptions/twosv" },
  { domains: ["github.com"], setupUrl: "https://github.com/settings/security" },
  { domains: ["amazon.com", "amazon.in", "amazon.co.uk"], setupUrl: "https://www.amazon.com/a/settings/approval" },
  { domains: ["apple.com", "icloud.com"], setupUrl: "https://account.apple.com/account/manage" },
  { domains: ["microsoft.com", "live.com", "outlook.com", "office.com"], setupUrl: "https://account.microsoft.com/security" },
  { domains: ["discord.com"], setupUrl: "https://discord.com/app" },
  { domains: ["x.com", "twitter.com"], setupUrl: "https://x.com/settings/account/login_verification" },
  { domains: ["instagram.com"], setupUrl: "https://accountscenter.instagram.com/password_and_security" },
  { domains: ["facebook.com", "meta.com"], setupUrl: "https://accountscenter.facebook.com/password_and_security" },
  { domains: ["reddit.com"], setupUrl: "https://www.reddit.com/settings/privacy" },
  { domains: ["linkedin.com"], setupUrl: "https://www.linkedin.com/mypreferences/d/two-step-verification" },
  { domains: ["slack.com"], setupUrl: "https://my.slack.com/account/settings" },
  { domains: ["notion.so", "notion.com"], setupUrl: "https://www.notion.so" },
  { domains: ["dropbox.com"], setupUrl: "https://www.dropbox.com/account/security" },
  { domains: ["cloudflare.com"], setupUrl: "https://dash.cloudflare.com/profile/authentication" },
  { domains: ["aws.amazon.com"], setupUrl: "https://console.aws.amazon.com/iam/home#/security_credentials" },
  { domains: ["stripe.com"], setupUrl: "https://dashboard.stripe.com/settings/user" },
  { domains: ["paypal.com"], setupUrl: "https://www.paypal.com/myaccount/security" },
  { domains: ["shopify.com"], setupUrl: "https://accounts.shopify.com/security" },
  { domains: ["coinbase.com"], setupUrl: "https://www.coinbase.com/settings/security_settings" },
  { domains: ["binance.com"], setupUrl: "https://www.binance.com/en/my/security" },
  { domains: ["steampowered.com", "store.steampowered.com"], setupUrl: "https://store.steampowered.com/twofactor/manage" },
  { domains: ["epicgames.com"], setupUrl: "https://www.epicgames.com/account/password" },
  { domains: ["playstation.com", "sony.com"], setupUrl: "https://id.sonyentertainmentnetwork.com/id/management_ca" },
  { domains: ["nintendo.com"], setupUrl: "https://accounts.nintendo.com/security" },
  { domains: ["twitch.tv"], setupUrl: "https://www.twitch.tv/settings/security" },
  { domains: ["gitlab.com"], setupUrl: "https://gitlab.com/-/profile/two_factor_auth" },
  { domains: ["bitbucket.org", "atlassian.com"], setupUrl: "https://id.atlassian.com/manage-profile/security/two-step-verification" },
  { domains: ["figma.com"], setupUrl: "https://www.figma.com/settings" },
  { domains: ["vercel.com"], setupUrl: "https://vercel.com/account/authentication" },
  { domains: ["netlify.com"], setupUrl: "https://app.netlify.com/user/settings" },
  { domains: ["digitalocean.com"], setupUrl: "https://cloud.digitalocean.com/account/security" },
  { domains: ["namecheap.com"], setupUrl: "https://ap.www.namecheap.com/Profile/Security" },
  { domains: ["godaddy.com"], setupUrl: "https://account.godaddy.com/security" },
  { domains: ["proton.me", "protonmail.com"], setupUrl: "https://account.proton.me/u/0/mail/account-password" },
  { domains: ["zoom.us"], setupUrl: "https://zoom.us/profile/setting" },
  { domains: ["adobe.com"], setupUrl: "https://account.adobe.com/security" },
  { domains: ["npmjs.com"], setupUrl: "https://www.npmjs.com/settings/~/tfa" },
  { domains: ["docker.com"], setupUrl: "https://app.docker.com/settings/security" },
  { domains: ["zoho.com", "zoho.in"], setupUrl: "https://accounts.zoho.com/home#multiTFA/modes" },
  { domains: ["zerodha.com", "kite.zerodha.com"], setupUrl: "https://kite.zerodha.com/my-profile/account-security" },
];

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

function hostMatchesDomain(hostname: string, domain: string): boolean {
  const h = hostname.toLowerCase();
  const d = domain.toLowerCase();
  return h === d || h.endsWith(`.${d}`);
}

export function findCompatibleSiteForLogin(
  entry: MobileVaultEntry,
): Compatible2faSite | null {
  if (entry.item.trashedAt || !isLoginItem(entry.item) || entry.item.totp) {
    return null;
  }
  const hosts = [
    parseUrlInfo(entry.item.url).hostname,
    ...(entry.item.additionalUrls ?? []).map((u) => parseUrlInfo(u).hostname),
    parseUrlInfo(entry.item.title).hostname,
  ].filter(Boolean);

  for (const site of COMPATIBLE_2FA_SITES) {
    for (const host of hosts) {
      if (site.domains.some((d) => hostMatchesDomain(host, d))) {
        return site;
      }
    }
  }
  return null;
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
