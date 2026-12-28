import { afterEach, describe, expect, it, vi } from "vitest";
import {
  buildShareAccessUrl,
  sendShareInviteEmail,
} from "./src/handlers/share-email.js";

describe("PassLuma automatic share invite emails", () => {
  const originalFrom = process.env.SECURITY_EMAIL_FROM;
  const originalOrigin = process.env.PASSLUMA_WEB_ORIGIN;

  afterEach(() => {
    if (originalFrom === undefined) delete process.env.SECURITY_EMAIL_FROM;
    else process.env.SECURITY_EMAIL_FROM = originalFrom;
    if (originalOrigin === undefined) delete process.env.PASSLUMA_WEB_ORIGIN;
    else process.env.PASSLUMA_WEB_ORIGIN = originalOrigin;
  });

  it("builds Get Access Now URLs without any secret fragment", () => {
    const directUrl = buildShareAccessUrl({
      shareId: "shr_1234567890abcdef",
      recipientEmail: "bob@example.com",
    });
    expect(directUrl).toBe(
      "https://passluma.com/shared?shareId=shr_1234567890abcdef&email=bob%40example.com",
    );
    expect(directUrl).not.toContain("#claim=");
  });

  it("sends zero-knowledge PassLuma SES email from passluma.com with generic label and no claim secret", async () => {
    process.env.SECURITY_EMAIL_FROM = "auth@passluma.com";
    const send = vi.fn().mockResolvedValue({});

    await sendShareInviteEmail({
      senderEmail: "alice@example.com",
      recipientEmail: "bob@example.com",
      shareId: "shr_1234567890abcdef",
      itemType: "login",
      sesClient: { send },
    });

    expect(send).toHaveBeenCalledTimes(1);
    const cmd = send.mock.calls[0]?.[0] as {
      input: {
        FromEmailAddress: string;
        Destination: { ToAddresses: string[] };
        Content: {
          Simple: {
            Subject: { Data: string };
            Body: { Html: { Data: string }; Text: { Data: string } };
          };
        };
      };
    };
    expect(cmd.input.FromEmailAddress).toBe("auth@passluma.com");
    expect(cmd.input.Destination.ToAddresses).toEqual(["bob@example.com"]);
    expect(cmd.input.Content.Simple.Subject.Data).toBe(
      "alice@example.com sent you a password",
    );
    expect(cmd.input.Content.Simple.Body.Html.Data).toContain(
      "Encrypted login",
    );
    expect(cmd.input.Content.Simple.Body.Html.Data).toContain("Get access now");
    expect(cmd.input.Content.Simple.Body.Html.Data).toContain(
      "https://passluma.com/shared?shareId=shr_1234567890abcdef&amp;email=bob%40example.com",
    );
    expect(cmd.input.Content.Simple.Body.Html.Data).not.toContain("#claim=");
  });
});
