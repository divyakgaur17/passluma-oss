import { describe, expect, it, vi } from "vitest";

vi.mock("expo-file-system", () => ({
  File: class {},
  Paths: { cache: "/tmp" },
}));
vi.mock("react-native", () => ({
  Platform: { OS: "ios" },
  Share: { share: vi.fn() },
}));

import { buildRecoveryKeyPdf } from "./export-helpers";

describe("buildRecoveryKeyPdf", () => {
  it("builds a valid PDF 1.4 document with escaped email and recovery key", () => {
    const bytes = buildRecoveryKeyPdf(
      "alice@passluma.com",
      "ABCD-EFGH-IJKL-MNOP",
      "2026-12-19",
    );
    const text = new TextDecoder().decode(bytes);
    expect(text.startsWith("%PDF-1.4\n")).toBe(true);
    expect(text.trimEnd().endsWith("%%EOF")).toBe(true);
    expect(text).toContain("PassLuma Account Recovery Key");
    expect(text).toContain("alice@passluma.com");
    expect(text).toContain("ABCD-EFGH-IJKL-MNOP");
    expect(text).toContain("xref\n0 7\n");
  });
});
