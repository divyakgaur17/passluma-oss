import { describe, expect, it, vi } from "vitest";
import {
  fetchWithTimeout,
  isAllowedAttachmentPresignedUrl,
} from "./fetch-timeout";

describe("fetchWithTimeout", () => {
  it("resolves normally when the request finishes before the timeout", async () => {
    const fetchMock = vi.fn(async () => new Response("ok", { status: 200 }));
    const res = await fetchWithTimeout(
      fetchMock as unknown as typeof fetch,
      "https://api.passluma.com/api/v1/health",
      { method: "GET" },
      1_000,
    );
    expect(res.status).toBe(200);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [, init] = fetchMock.mock.calls[0] as unknown as [string, RequestInit];
    expect(init.signal).toBeInstanceOf(AbortSignal);
    expect(init.signal?.aborted).toBe(false);
  });

  it("aborts hanging requests when timeout elapses", async () => {
    const fetchMock = vi.fn(
      (_input: string | URL, init?: RequestInit) =>
        new Promise<Response>((_resolve, reject) => {
          init?.signal?.addEventListener("abort", () => {
            reject(new DOMException("Aborted", "AbortError"));
          });
        }),
    );
    await expect(
      fetchWithTimeout(
        fetchMock as unknown as typeof fetch,
        "https://api.passluma.com/api/v1/vault",
        { method: "GET" },
        20,
      ),
    ).rejects.toMatchObject({ name: "AbortError" });
  });

  it("propagates external signal aborts immediately", async () => {
    const external = new AbortController();
    external.abort();
    let sawAborted = false;
    const fetchMock = vi.fn(async (_input: string | URL, init?: RequestInit) => {
      sawAborted = Boolean(init?.signal?.aborted);
      return new Response("aborted", { status: 499 });
    });
    await fetchWithTimeout(
      fetchMock as unknown as typeof fetch,
      "https://api.passluma.com/api/v1/vault",
      { signal: external.signal },
      5_000,
    );
    expect(sawAborted).toBe(true);
  });

  it("rejects redirected or cross-origin responses when redirect is error (RN whatwg-fetch defense)", async () => {
    const redirectedMock = vi.fn(async () => {
      const res = new Response("ok", { status: 200 });
      Object.defineProperty(res, "redirected", { value: true });
      return res;
    });
    await expect(
      fetchWithTimeout(
        redirectedMock as unknown as typeof fetch,
        "https://api.passluma.com/api/v1/vault",
        { redirect: "error" },
        1_000,
      ),
    ).rejects.toThrow("Blocked unexpected HTTP redirect.");

    const crossOriginMock = vi.fn(async () => {
      const res = new Response("ok", { status: 200 });
      Object.defineProperty(res, "url", { value: "https://evil.example/steal" });
      return res;
    });
    await expect(
      fetchWithTimeout(
        crossOriginMock as unknown as typeof fetch,
        "https://api.passluma.com/api/v1/vault",
        { redirect: "error" },
        1_000,
      ),
    ).rejects.toThrow("Blocked unexpected cross-origin redirect.");
  });
});

describe("isAllowedAttachmentPresignedUrl", () => {
  it("allows regional and standard AWS S3 HTTPS URLs and matching API origin", () => {
    expect(
      isAllowedAttachmentPresignedUrl(
        "https://passluma-prod-attachments.s3.ap-south-1.amazonaws.com/vault/att1?X-Amz-Signature=abc",
      ),
    ).toBe(true);
    expect(
      isAllowedAttachmentPresignedUrl(
        "https://passluma-prod-attachments.s3.amazonaws.com/vault/att1",
      ),
    ).toBe(true);
    expect(
      isAllowedAttachmentPresignedUrl(
        "https://api.passluma.com/storage/att1",
        "https://api.passluma.com",
      ),
    ).toBe(true);
  });

  it("rejects non-HTTPS, credentials, non-443 ports, malformed hosts, untrusted domains, and local/private hosts", () => {
    expect(
      isAllowedAttachmentPresignedUrl(
        "http://passluma-prod-attachments.s3.ap-south-1.amazonaws.com/att1",
      ),
    ).toBe(false);
    expect(
      isAllowedAttachmentPresignedUrl(
        "https://user:pass@passluma-prod-attachments.s3.ap-south-1.amazonaws.com/att1",
      ),
    ).toBe(false);
    expect(
      isAllowedAttachmentPresignedUrl(
        "https://passluma-prod-attachments.s3.ap-south-1.amazonaws.com:8443/att1",
      ),
    ).toBe(false);
    expect(
      isAllowedAttachmentPresignedUrl(
        "https://bad..bucket.s3.ap-south-1.amazonaws.com/att1",
      ),
    ).toBe(false);
    expect(
      isAllowedAttachmentPresignedUrl(
        "https://passluma-prod-attachments.s3.notaregion.amazonaws.com/att1",
      ),
    ).toBe(false);
    expect(
      isAllowedAttachmentPresignedUrl("https://evil.example/att1", "https://api.passluma.com"),
    ).toBe(false);
    expect(
      isAllowedAttachmentPresignedUrl("https://169.254.169.254/latest/meta-data/"),
    ).toBe(false);
    expect(isAllowedAttachmentPresignedUrl("not-a-url")).toBe(false);
  });
});
