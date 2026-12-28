/**
 * Privacy-preserving rich icon proxy for icons.passluma.com.
 *
 * Uses a two-tier icon architecture:
 * - Clients never send requests directly to third-party sites in their vault.
 * - All user-identifying headers (Cookie, Authorization, Referer, IP) are stripped.
 * - Only validated public internet domains are allowed (no IPs, localhost, .local, .internal, .onion).
 * - Redirect hops are manually validated against HTTPS + public domain allowlist (SEC-8).
 * - Response bodies are streamed with a hard 128 KiB byte cap and verified by image magic bytes (SEC-8).
 * - Cached 7 days at the edge (negative 404s cached 5 minutes to prevent amplification).
 */

const MAX_ICON_BYTES = 128 * 1024;
const MAX_REDIRECT_HOPS = 3;
const CACHE_TTL_SECONDS = 7 * 24 * 60 * 60;
const NEGATIVE_CACHE_TTL_SECONDS = 5 * 60;
const ALLOWED_MIME =
  /^image\/(?:png|x-png|jpeg|webp|gif|avif|x-icon|vnd\.microsoft\.icon)$/i;

const PRIVATE_SUFFIXES = [
  ".local",
  ".localhost",
  ".localdomain",
  ".internal",
  ".lan",
  ".home",
  ".corp",
  ".intranet",
  ".arpa",
  ".private",
  ".onion",
  ".ts.net",
  ".svc",
  ".cluster",
  ".example",
  ".invalid",
  ".test",
];

export function normalizePublicDomain(raw: string | null): string | null {
  if (!raw) return null;
  const host = raw.trim().toLowerCase().replace(/\.$/, "").replace(/^www\./, "");
  if (!host || host.length > 253 || !host.includes(".")) return null;
  if (host === "localhost") return null;
  if (host.startsWith("[") || /^[0-9.]+$/.test(host)) return null;
  if (!/^[a-z0-9.-]+$/.test(host)) return null;
  if (host.startsWith(".") || host.includes("..")) return null;
  if (PRIVATE_SUFFIXES.some((suffix) => host.endsWith(suffix))) return null;
  const labels = host.split(".");
  // Reject numeric TLD (blocks decimal/hex/octal IPv4 encodings like 0x7f.0.0.1)
  const tld = labels[labels.length - 1] ?? "";
  if (/^\d+$/.test(tld) || /^0x[0-9a-f]+$/i.test(tld)) return null;
  if (
    labels.some(
      (label) =>
        label.length === 0 ||
        label.length > 63 ||
        label.startsWith("-") ||
        label.endsWith("-") ||
        /^0x[0-9a-f]+$/i.test(label),
    )
  ) {
    return null;
  }
  return host;
}

export function validateUpstreamHttpsUrl(rawUrl: string): string | null {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== "https:") return null;
    if (parsed.username || parsed.password) return null;
    if (parsed.port !== "" && parsed.port !== "443") return null;
    if (!normalizePublicDomain(parsed.hostname)) return null;
    return parsed.toString();
  } catch {
    return null;
  }
}

export function detectSafeRasterMime(bytes: Uint8Array): string | null {
  if (bytes.byteLength < 4) return null;
  // PNG: 89 50 4E 47 0D 0A 1A 0A
  if (
    bytes.byteLength >= 8 &&
    bytes[0] === 0x89 &&
    bytes[1] === 0x50 &&
    bytes[2] === 0x4e &&
    bytes[3] === 0x47 &&
    bytes[4] === 0x0d &&
    bytes[5] === 0x0a &&
    bytes[6] === 0x1a &&
    bytes[7] === 0x0a
  ) {
    return "image/png";
  }
  // JPEG: FF D8 FF
  if (bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) {
    return "image/jpeg";
  }
  // GIF: GIF87a or GIF89a
  if (
    bytes.byteLength >= 6 &&
    bytes[0] === 0x47 &&
    bytes[1] === 0x49 &&
    bytes[2] === 0x46 &&
    bytes[3] === 0x38 &&
    (bytes[4] === 0x37 || bytes[4] === 0x39) &&
    bytes[5] === 0x61
  ) {
    return "image/gif";
  }
  // WebP: RIFF....WEBP
  if (
    bytes.byteLength >= 12 &&
    bytes[0] === 0x52 &&
    bytes[1] === 0x49 &&
    bytes[2] === 0x46 &&
    bytes[3] === 0x46 &&
    bytes[8] === 0x57 &&
    bytes[9] === 0x45 &&
    bytes[10] === 0x42 &&
    bytes[11] === 0x50
  ) {
    return "image/webp";
  }
  // ICO: 00 00 01 00
  if (
    bytes[0] === 0x00 &&
    bytes[1] === 0x00 &&
    bytes[2] === 0x01 &&
    bytes[3] === 0x00
  ) {
    return "image/x-icon";
  }
  // AVIF: ....ftypavif / ....ftypavis
  if (
    bytes.byteLength >= 12 &&
    bytes[4] === 0x66 &&
    bytes[5] === 0x74 &&
    bytes[6] === 0x79 &&
    bytes[7] === 0x70 &&
    bytes[8] === 0x61 &&
    bytes[9] === 0x76 &&
    bytes[10] === 0x69 &&
    (bytes[11] === 0x66 || bytes[11] === 0x73)
  ) {
    return "image/avif";
  }
  return null;
}

async function readBoundedBody(
  res: Response,
  maxBytes: number,
): Promise<Uint8Array | null> {
  const declaredLen = Number(res.headers.get("content-length") ?? "0");
  if (Number.isFinite(declaredLen) && declaredLen > maxBytes) {
    await res.body?.cancel?.().catch(() => {});
    return null;
  }
  if (!res.body || typeof res.body.getReader !== "function") {
    const buf = new Uint8Array(await res.arrayBuffer());
    return buf.byteLength > 0 && buf.byteLength <= maxBytes ? buf : null;
  }
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value || value.byteLength === 0) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        return null;
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  if (total === 0) return null;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

const SECURITY_HEADERS: Record<string, string> = {
  "X-Content-Type-Options": "nosniff",
  "Cross-Origin-Resource-Policy": "cross-origin",
  "Referrer-Policy": "no-referrer",
  "Content-Security-Policy": "default-src 'none'; sandbox",
};

async function fetchRasterIcon(
  upstreamUrl: string,
  fetchImpl: typeof fetch,
): Promise<{ bytes: Uint8Array; contentType: string } | null> {
  try {
    let currentUrl = validateUpstreamHttpsUrl(upstreamUrl);
    if (!currentUrl) return null;

    let res: Response | null = null;
    for (let hop = 0; hop <= MAX_REDIRECT_HOPS; hop++) {
      res = await fetchImpl(currentUrl, {
        method: "GET",
        redirect: "manual",
        headers: {
          // Anonymized outbound request: no cookies, no user agent fingerprint, no referer.
          Accept: "image/png,image/webp,image/jpeg,image/x-icon;q=0.8,*/*;q=0.1",
        },
        signal: AbortSignal.timeout(3500),
      });
      if (res.status >= 300 && res.status < 400) {
        const location = res.headers.get("location");
        await res.body?.cancel?.().catch(() => {});
        if (!location || hop === MAX_REDIRECT_HOPS) return null;
        let nextResolved: string;
        try {
          nextResolved = new URL(location, currentUrl).toString();
        } catch {
          return null;
        }
        const validatedNext = validateUpstreamHttpsUrl(nextResolved);
        if (!validatedNext) return null;
        currentUrl = validatedNext;
        continue;
      }
      break;
    }

    if (!res || !res.ok) {
      await res?.body?.cancel?.().catch(() => {});
      return null;
    }
    const rawType = res.headers.get("content-type")?.split(";")[0]?.trim() ?? "";
    if (!ALLOWED_MIME.test(rawType)) {
      await res.body?.cancel?.().catch(() => {});
      return null;
    }
    const buf = await readBoundedBody(res, MAX_ICON_BYTES);
    if (!buf) return null;
    const detectedMime = detectSafeRasterMime(buf);
    if (!detectedMime) return null;
    return { bytes: buf, contentType: detectedMime };
  } catch {
    return null;
  }
}

export async function handleIconRequest(
  request: Request,
  fetchImpl: typeof fetch = fetch,
): Promise<Response> {
  if (request.method !== "GET" && request.method !== "HEAD") {
    return new Response("Method Not Allowed", {
      status: 405,
      headers: SECURITY_HEADERS,
    });
  }

  const url = new URL(request.url);
  if (url.pathname === "/health") {
    return new Response(JSON.stringify({ ok: true }), {
      status: 200,
      headers: { ...SECURITY_HEADERS, "Content-Type": "application/json" },
    });
  }

  if (url.pathname !== "/v1/icon") {
    return new Response("Not Found", {
      status: 404,
      headers: SECURITY_HEADERS,
    });
  }

  const domain = normalizePublicDomain(url.searchParams.get("domain"));
  if (!domain) {
    return new Response("Invalid domain", {
      status: 400,
      headers: { ...SECURITY_HEADERS, "Cache-Control": "public, max-age=3600" },
    });
  }

  // Edge cache lookup (Cloudflare Workers Cache API) using canonicalized key (strips user query/headers)
  const canonicalUrl = `${url.origin}/v1/icon?domain=${encodeURIComponent(domain)}`;
  const cacheStorage = (globalThis as { caches?: { default?: Cache } }).caches
    ?.default;
  const cacheKey = new Request(canonicalUrl, { method: "GET" });
  if (cacheStorage) {
    const cached = await cacheStorage.match(cacheKey);
    if (cached) {
      return request.method === "HEAD"
        ? new Response(null, { status: cached.status, headers: cached.headers })
        : cached;
    }
  }

  // Try crisp high-res icon sources in order; never forward any user identity.
  const candidates = [
    `https://www.google.com/s2/favicons?domain=${encodeURIComponent(domain)}&sz=128`,
    `https://${domain}/apple-touch-icon.png`,
    `https://${domain}/favicon.ico`,
  ];

  for (const candidate of candidates) {
    const icon = await fetchRasterIcon(candidate, fetchImpl);
    if (icon) {
      const headers = new Headers({
        ...SECURITY_HEADERS,
        "Content-Type": icon.contentType,
        "Cache-Control": `public, max-age=${CACHE_TTL_SECONDS}, immutable`,
      });
      const response = new Response(new Uint8Array(icon.bytes), {
        status: 200,
        headers,
      });
      if (cacheStorage) {
        await cacheStorage.put(cacheKey, response.clone());
      }
      return request.method === "HEAD"
        ? new Response(null, { status: 200, headers })
        : response;
    }
  }

  const notFound = new Response("Icon not found", {
    status: 404,
    headers: {
      ...SECURITY_HEADERS,
      "Cache-Control": `public, max-age=${NEGATIVE_CACHE_TTL_SECONDS}`,
    },
  });
  if (cacheStorage) {
    await cacheStorage.put(cacheKey, notFound.clone());
  }
  return request.method === "HEAD"
    ? new Response(null, { status: 404, headers: notFound.headers })
    : notFound;
}

export default {
  fetch(request: Request): Promise<Response> {
    return handleIconRequest(request);
  },
};
