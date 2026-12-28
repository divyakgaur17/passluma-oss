import { parse as parseDomain } from "tldts";
import { parseUrlInfo } from "./origin-match.js";

export type SiteVisualTone = 0 | 1 | 2 | 3 | 4 | 5;

export type SiteVisual = {
  initials: string;
  tone: SiteVisualTone;
};

function fnv1a(input: string): number {
  let hash = 0x811c9dc5;
  for (let i = 0; i < input.length; i++) {
    hash ^= input.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193);
  }
  return hash >>> 0;
}

function cleanLabelSource(title: string, url: string): string {
  const parsed = parseUrlInfo(url);
  if (parsed.hostname) {
    const stripped = parsed.hostname.replace(/^www\./, "");
    const firstSegment = stripped.split(".")[0];
    if (firstSegment) return firstSegment;
    return stripped;
  }
  return title.trim();
}

export function getSiteVisual(title: string, url: string): SiteVisual {
  const source = cleanLabelSource(title, url) || title.trim() || "P";
  const words = source
    .replace(/[^A-Za-z0-9\s-]/g, " ")
    .split(/[\s-]+/)
    .filter(Boolean);

  let initials: string;
  if (words.length >= 2) {
    initials = `${words[0]![0] ?? ""}${words[1]![0] ?? ""}`.toUpperCase();
  } else {
    const word = words[0] ?? source;
    initials = word.slice(0, 2).toUpperCase();
  }

  const key = parseUrlInfo(url).hostname || title.trim().toLowerCase() || "p";
  const tone = (fnv1a(key) % 6) as SiteVisualTone;
  return { initials: initials || "P", tone };
}

export const PASSLUMA_ICONS_ORIGIN = "https://icons.passluma.com";

const PRIVATE_ICON_HOST_SUFFIXES = [
  ".local",
  ".localhost",
  ".internal",
  ".lan",
  ".home",
  ".corp",
  ".intranet",
  ".arpa",
];

/**
 * SEC-27: Returns true only for public ICANN internet hostnames (never IPs, localhost,
 * .onion, .ts.net, .localdomain, single-label hosts, or non-ICANN suffixes) so private
 * domains are never disclosed to the icon proxy.
 */
export function isPublicIconHostname(hostname: string): boolean {
  const normalized = hostname.trim().toLowerCase().replace(/\.$/, "");
  if (!normalized || normalized.length > 253 || !normalized.includes(".")) {
    return false;
  }
  if (normalized === "localhost") return false;
  if (normalized.startsWith("[") || /^[0-9.]+$/.test(normalized)) return false;
  if (!/^[a-z0-9.-]+$/.test(normalized)) return false;
  if (normalized.startsWith(".") || normalized.includes("..")) return false;
  if (
    PRIVATE_ICON_HOST_SUFFIXES.some((suffix) => normalized.endsWith(suffix)) ||
    normalized.endsWith(".onion") ||
    normalized.endsWith(".ts.net") ||
    normalized.endsWith(".localdomain")
  ) {
    return false;
  }
  const parsed = parseDomain(normalized, { allowPrivateDomains: false });
  return Boolean(parsed.domain && parsed.isIcann && !parsed.isIp);
}

const APP_REVERSE_DNS_TLDS = new Set([
  "com",
  "org",
  "net",
  "io",
  "co",
  "in",
  "app",
  "dev",
  "ai",
  "tv",
  "me",
  "uk",
  "de",
  "fr",
  "jp",
  "ca",
  "au",
  "sg",
  "nl",
  "ch",
  "eu",
  "gg",
  "edu",
  "gov",
]);

function extractMobileAppDomain(raw: string): string | undefined {
  const trimmed = raw.trim().toLowerCase();
  if (!trimmed) return undefined;
  let candidate = trimmed;
  // Support android://<cert-hash>@com.example.app, androidapp://com.example.app, app://com.example.app
  const schemeMatch = /^(?:android|androidapp|ios|app):\/\/(?:[^@/]+@)?([a-z0-9._-]+)/i.exec(
    trimmed,
  );
  if (schemeMatch?.[1]) {
    candidate = schemeMatch[1];
  }
  const parts = candidate.split(".").filter(Boolean);
  if (parts.length >= 2 && APP_REVERSE_DNS_TLDS.has(parts[0]!)) {
    const domain = `${parts[1]}.${parts[0]}`;
    if (isPublicIconHostname(domain)) return domain;
  }
  return undefined;
}

/**
 * Builds a privacy-preserving PassLuma rich icon URL for public website logins
 * and mobile app package identifiers (e.g. `android://...@com.whatsapp` -> `whatsapp.com`).
 * Returns undefined for IPs, local/private hosts, or invalid URLs.
 */
export function buildRichIconUrl(
  url: string,
  iconsOrigin: string = PASSLUMA_ICONS_ORIGIN,
): string | undefined {
  const base = iconsOrigin.replace(/\/+$/, "");
  const appDomain = extractMobileAppDomain(url);
  if (appDomain) {
    return `${base}/v1/icon?domain=${encodeURIComponent(appDomain)}`;
  }
  const hostname = parseUrlInfo(url).hostname;
  if (!hostname || !isPublicIconHostname(hostname)) return undefined;
  // SEC-27: Send only the registrable eTLD+1 domain (never tenant/internal subdomains).
  const parsed = parseDomain(hostname, { allowPrivateDomains: false });
  const domain = parsed.domain ?? hostname.replace(/^www\./, "");
  if (!isPublicIconHostname(domain)) return undefined;
  return `${base}/v1/icon?domain=${encodeURIComponent(domain)}`;
}
