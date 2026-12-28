const S3_PRESIGNED_HOST_RE =
  /^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]\.s3(?:\.[a-z]{2}(?:-[a-z]+)+-\d)?\.amazonaws\.com$/i;

export async function fetchWithTimeout(
  fetchFn: typeof fetch,
  input: string | URL,
  init: RequestInit = {},
  timeoutMs = 15_000,
): Promise<Response> {
  const controller = new AbortController();
  const externalSignal = init.signal;
  const onExternalAbort = () => controller.abort();
  if (externalSignal) {
    if (externalSignal.aborted) {
      controller.abort();
    } else {
      externalSignal.addEventListener("abort", onExternalAbort, { once: true });
    }
  }
  const timer = setTimeout(() => {
    controller.abort();
  }, timeoutMs);
  try {
    const res = await fetchFn(input, {
      ...init,
      signal: controller.signal,
    });
    // React Native's whatwg-fetch polyfill ignores `redirect: "error"`; enforce
    // origin/redirect verification post-response as defense in depth.
    if (init.redirect === "error") {
      if (res.redirected) {
        throw new Error("Blocked unexpected HTTP redirect.");
      }
      if (res.url) {
        const requestedOrigin = new URL(
          typeof input === "string" ? input : input.toString(),
        ).origin;
        const responseOrigin = new URL(res.url).origin;
        if (responseOrigin !== requestedOrigin) {
          throw new Error("Blocked unexpected cross-origin redirect.");
        }
      }
    }
    return res;
  } finally {
    clearTimeout(timer);
    if (externalSignal) {
      externalSignal.removeEventListener("abort", onExternalAbort);
    }
  }
}

/**
 * Validates that a presigned attachment upload/download URL uses HTTPS without
 * embedded credentials and points either to the configured PassLuma API origin
 * or an AWS S3 bucket host.
 */
export function isAllowedAttachmentPresignedUrl(
  urlString: string,
  apiOrigin?: string | null,
): boolean {
  try {
    const parsed = new URL(urlString);
    if (parsed.protocol !== "https:") return false;
    if (parsed.username || parsed.password) return false;
    if (apiOrigin) {
      try {
        if (parsed.origin === new URL(apiOrigin).origin) return true;
      } catch {
        // Ignore malformed apiOrigin and fall through to S3 host check.
      }
    }
    if (parsed.port !== "" && parsed.port !== "443") return false;
    if (parsed.hostname.includes("..")) return false;
    return S3_PRESIGNED_HOST_RE.test(parsed.hostname);
  } catch {
    return false;
  }
}
