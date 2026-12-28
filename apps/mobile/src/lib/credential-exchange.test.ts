import { describe, expect, it } from "vitest";
import { parseCredentialExchangeBatches } from "./credential-exchange";

describe("iOS 26 FIDO Credential Exchange mapper", () => {
  it("maps logins with TOTP, notes, Wi-Fi, passports, and strips CVV/PIN on cards (INV-07)", () => {
    const payload = JSON.stringify([
      {
        exporterDisplayName: "Passwords",
        items: [
          {
            kind: "LOGIN",
            title: "Crunchyroll",
            url: "https://crunchyroll.com",
            username: "alex@example.test",
            email: "alex@example.test",
            password: "CorrectHorseBatteryStaple!",
            totp: "otpauth://totp/Crunchyroll?secret=JBSWY3DPEHPK3PXP&issuer=Crunchyroll",
            notes: "Anime account",
            favorite: true,
          },
          {
            kind: "PAYMENT_CARD",
            title: "Travel Card",
            cardholderName: "Alex Rivera",
            cardNumber: "4111 2222 3333 4444",
            expirationMonth: 9,
            expirationYear: 2029,
            verificationNumber: "999",
            pin: "1234",
          },
          {
            kind: "WIFI_CREDENTIAL",
            title: "Studio Wi-Fi",
            ssid: "Studio5G",
            password: "wifi-secret-password",
            wifiSecurity: "WPA3-Personal",
          },
          {
            kind: "GOVERNMENT_ID",
            title: "Passport",
            documentType: "passport",
            holderName: "Alex Rivera",
            documentNumber: "P1234567",
          },
          {
            kind: "PASSKEY",
            title: "GitHub",
            rpId: "github.com",
            userName: "alex@example.test",
            userDisplayName: "Alex Rivera",
            userHandle: "dXNlci1oYW5kbGU",
            credentialId: "Y3JlZC1pZA",
            privateKeyPkcs8: "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEH",
            publicKeySpki: "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE",
          },
        ],
      },
    ]);

    const batches = parseCredentialExchangeBatches(payload, 1_700_000_000_000);
    expect(batches).toHaveLength(1);
    expect(batches[0]?.exporterDisplayName).toBe("Passwords");
    expect(batches[0]?.entries).toHaveLength(5);

    const [login, card, wifi, passport, passkey] = batches[0]!.entries;
    expect(login?.item.schema).toBe(1);
    if (login && login.item.schema === 1) {
      expect(login.item.title).toBe("Crunchyroll");
      expect(login.item.email).toBe("alex@example.test");
      expect(login.item.totp).toContain("JBSWY3DPEHPK3PXP");
    }

    const serializedCard = JSON.stringify(card?.item);
    expect(serializedCard).not.toContain("999");
    expect(serializedCard).not.toContain("1234");
    expect(card?.item.schema === 2 && card.item.type).toBe("PAYMENT_CARD");

    expect(
      wifi?.item.schema === 2 &&
        wifi.item.type === "WIFI_CREDENTIAL" &&
        wifi.item.securityType,
    ).toBe("WPA3");
    expect(
      passport?.item.schema === 2 &&
        passport.item.type === "GOVERNMENT_ID" &&
        passport.item.documentType,
    ).toBe("passport");
    expect(passkey?.item.schema === 2 && passkey.item.type).toBe("PASSKEY");
    if (passkey && passkey.item.schema === 2 && passkey.item.type === "PASSKEY") {
      expect(passkey.item.rpId).toBe("github.com");
      expect(passkey.item.credentialId).toBe("Y3JlZC1pZA");
      expect(passkey.item.privateKeyPkcs8).toBe(
        "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEH",
      );
    }
  });
});
