import { describe, expect, it, vi } from "vitest";
import {
  detectSafeRasterMime,
  handleIconRequest,
  normalizePublicDomain,
  validateUpstreamHttpsUrl,
} from "./index.js";

const VALID_PNG = new Uint8Array([
  0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d,
]);

describe("icons worker security hardening (SEC-8)", () => {
  it("rejects IP literals, hex IPv4 encodings, private suffixes, and .onion", () => {
    expect(normalizePublicDomain("github.com")).toBe("github.com");
    expect(normalizePublicDomain("www.example.com")).toBe("example.com");
    expect(normalizePublicDomain("127.0.0.1")).toBeNull();
    expect(normalizePublicDomain("0x7f.0.0.1")).toBeNull();
    expect(normalizePublicDomain("0x7f000001.com")).toBeNull();
    expect(normalizePublicDomain("foo.123")).toBeNull();
    expect(normalizePublicDomain("secret.onion")).toBeNull();
    expect(normalizePublicDomain("nas.ts.net")).toBeNull();
    expect(normalizePublicDomain("printer.localdomain")).toBeNull();
    expect(validateUpstreamHttpsUrl("http://github.com/favicon.ico")).toBeNull();
    expect(validateUpstreamHttpsUrl("https://github.com:8443/favicon.ico")).toBeNull();
    expect(validateUpstreamHttpsUrl("https://user@github.com/favicon.ico")).toBeNull();
  });

  it("blocks redirect-based SSRF to non-HTTPS or private hosts", async () => {
    const fetchMock = vi.fn().mockImplementation(async (url: string) => {
      if (url.startsWith("https://www.google.com/s2/favicons")) {
        return new Response(null, {
          status: 302,
          headers: { location: "http://169.254.169.254/latest/meta-data/" },
        });
      }
      if (url === "https://evil.com/apple-touch-icon.png") {
        return new Response(null, {
          status: 302,
          headers: { location: "https://internal.local/secret.png" },
        });
      }
      return new Response(null, { status: 404 });
    });

    const res = await handleIconRequest(
      new Request("https://icons.passluma.com/v1/icon?domain=evil.com"),
      fetchMock as unknown as typeof fetch,
    );
    expect(res.status).toBe(404);
    // Must never follow redirect into metadata IP or .local host
    for (const call of fetchMock.mock.calls) {
      expect(String(call[0])).not.toContain("169.254.169.254");
      expect(String(call[0])).not.toContain("internal.local");
    }
  });

  it("aborts oversized chunked streams without buffering unbounded memory", async () => {
    let chunksPulled = 0;
    let canceled = false;
    const hugeStream = new ReadableStream<Uint8Array>({
      pull(controller) {
        chunksPulled++;
        const chunk = new Uint8Array(32 * 1024);
        chunk.set(VALID_PNG, 0);
        controller.enqueue(chunk);
        if (chunksPulled > 20) controller.close();
      },
      cancel() {
        canceled = true;
      },
    });

    const fetchMock = vi.fn().mockImplementation(async (url: string) => {
      if (url.startsWith("https://www.google.com/s2/favicons")) {
        // Chunked response: no Content-Length header, streams > 128 KiB
        return new Response(hugeStream, {
          status: 200,
          headers: { "content-type": "image/png" },
        });
      }
      return new Response(null, { status: 404 });
    });

    const res = await handleIconRequest(
      new Request("https://icons.passluma.com/v1/icon?domain=stream.com"),
      fetchMock as unknown as typeof fetch,
    );
    expect(res.status).toBe(404);
    expect(canceled).toBe(true);
    expect(chunksPulled).toBeLessThanOrEqual(6);
  });

  it("rejects spoofed image content-type with non-image magic bytes and accepts valid PNG", async () => {
    expect(detectSafeRasterMime(new TextEncoder().encode("<svg></svg>"))).toBeNull();
    expect(detectSafeRasterMime(VALID_PNG)).toBe("image/png");

    const fetchMock = vi.fn().mockImplementation(async (url: string) => {
      if (url.startsWith("https://www.google.com/s2/favicons")) {
        return new Response("<script>alert(1)</script>", {
          status: 200,
          headers: { "content-type": "image/png" },
        });
      }
      if (url === "https://good.com/apple-touch-icon.png") {
        return new Response(VALID_PNG, {
          status: 200,
          headers: { "content-type": "image/png" },
        });
      }
      return new Response(null, { status: 404 });
    });

    const res = await handleIconRequest(
      new Request("https://icons.passluma.com/v1/icon?domain=good.com"),
      fetchMock as unknown as typeof fetch,
    );
    expect(res.status).toBe(200);
    expect(res.headers.get("content-type")).toBe("image/png");
  });
});
