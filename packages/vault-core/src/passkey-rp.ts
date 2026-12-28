import { parse as parseDomain } from "tldts";
import type { PasskeyRecordPlaintext } from "@passluma/crypto";

const DNS_HOST_PATTERN =
  /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*$/;

/**
 * Normalizes and syntactically validates a WebAuthn RP ID (effective domain).
 * Rejects schemes, ports, paths, IP literals, leading/trailing dots, and whitespace.
 */
export function normalizeRpId(rawRpId: string): string | null {
  if (typeof rawRpId !== "string") return null;
  const trimmed = rawRpId.trim().toLowerCase();
  if (!trimmed || trimmed.length > 255) return null;
  if (!DNS_HOST_PATTERN.test(trimmed)) return null;
  const parsed = parseDomain(trimmed, { allowPrivateDomains: true });
  if (parsed.isIp) return null;
  return trimmed;
}

function parseWebAuthnOrigin(origin: string): {
  origin: string;
  hostname: string;
  domain: string | null;
} | null {
  if (typeof origin !== "string" || !origin) return null;
  let url: URL;
  try {
    url = new URL(origin);
  } catch {
    return null;
  }
  if (url.origin !== origin) return null;
  const hostname = url.hostname.toLowerCase();
  const isLocalhost =
    hostname === "localhost" || hostname.endsWith(".localhost");
  if (url.protocol !== "https:" && !(url.protocol === "http:" && isLocalhost)) {
    return null;
  }
  const parsed = parseDomain(hostname, { allowPrivateDomains: true });
  if (parsed.isIp || !DNS_HOST_PATTERN.test(hostname)) return null;
  return {
    origin: url.origin,
    hostname,
    domain: parsed.domain,
  };
}

/**
 * Enforces W3C WebAuthn effective domain / RP ID boundary rules:
 * - Origin must be a secure HTTPS origin (or http://localhost for local dev).
 * - Origin host and RP ID must not be IP addresses.
 * - RP ID must equal the origin host or be a registrable domain suffix of it.
 * - RP ID must NEVER be a public suffix (e.g. "com", "co.uk") or private suffix (e.g. "github.io").
 */
export function isValidRpIdForOrigin(rpId: string, origin: string): boolean {
  const normalized = normalizeRpId(rpId);
  if (!normalized) return false;
  const parsedOrigin = parseWebAuthnOrigin(origin);
  if (!parsedOrigin) return false;

  const { hostname, domain: originDomain } = parsedOrigin;
  if (normalized !== hostname && !hostname.endsWith(`.${normalized}`)) {
    return false;
  }

  if (normalized === "localhost") {
    return hostname === "localhost";
  }

  const parsedRp = parseDomain(normalized, { allowPrivateDomains: true });
  if (parsedRp.isIp || !parsedRp.domain || !originDomain) {
    return false;
  }

  // Ensures rpId is not a public/private suffix and shares the exact registrable domain (eTLD+1).
  return parsedRp.domain === originDomain;
}

/**
 * Resolves the effective RP ID for a WebAuthn call given optional requested rpId and caller origin.
 * Returns null if the origin is ineligible or the requested rpId violates WebAuthn domain rules.
 */
export function resolveEffectiveRpId(
  requestedRpId: string | undefined,
  origin: string,
): string | null {
  const parsedOrigin = parseWebAuthnOrigin(origin);
  if (!parsedOrigin) return null;
  const effective =
    requestedRpId === undefined || requestedRpId === ""
      ? parsedOrigin.hostname
      : requestedRpId;
  const normalized = normalizeRpId(effective);
  if (!normalized) return null;
  return isValidRpIdForOrigin(normalized, parsedOrigin.origin)
    ? normalized
    : null;
}

type PasskeyRecordContainer = {
  itemId: string;
  plaintext: PasskeyRecordPlaintext;
};

/**
 * Exact WebAuthn rpId matching for navigator.credentials.get().
 * Optionally filters by allowCredentialIds (base64url) and always excludes trashed items.
 */
export function matchPasskeysForRequest<T extends PasskeyRecordContainer>(
  items: readonly T[],
  rpId: string,
  allowCredentialIds?: readonly string[],
): T[] {
  const normalized = normalizeRpId(rpId);
  if (!normalized) return [];
  const allowed =
    allowCredentialIds && allowCredentialIds.length > 0
      ? new Set(allowCredentialIds)
      : null;

  return items.filter(({ plaintext }) => {
    if (plaintext.trashedAt) return false;
    if (plaintext.rpId.toLowerCase() !== normalized) return false;
    if (allowed && !allowed.has(plaintext.credentialId)) return false;
    return true;
  });
}
