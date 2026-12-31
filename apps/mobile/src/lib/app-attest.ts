import { NativeModules, Platform } from "react-native";
import { requestInAppTurnstileToken } from "./turnstile-bridge";

export type AppleAppAttestProof = {
  keyId: string;
  challenge: string;
  attestation?: string;
  assertion?: string;
};

export type AndroidPlayIntegrityProof = {
  challenge: string;
  token: string;
};

export type MobileAttestProof =
  | AppleAppAttestProof
  | { kind: "appAttest"; proof: AppleAppAttestProof }
  | { kind: "playIntegrity"; proof: AndroidPlayIntegrityProof };

type PassLumaNativeAttestModule = {
  isAppAttestSupported?: () => Promise<boolean>;
  attestEmailAuth?: (
    challenge: string,
    email: string,
    forceReattest: boolean,
  ) => Promise<AppleAppAttestProof>;
};

type PassLumaAndroidIntegrityModule = {
  requestPlayIntegrityToken?: (
    nonceBase64Url: string,
    cloudProjectNumber: string,
  ) => Promise<string>;
};

export type MobileAttestProvider =
  | ((
      challenge: string,
      email: string,
      forceReattest: boolean,
    ) => Promise<MobileAttestProof>)
  | {
      mode: "attest";
      attest: (
        challenge: string,
        email: string,
        forceReattest: boolean,
      ) => Promise<MobileAttestProof>;
      fallbackVerify?: (email: string) => Promise<string>;
    }
  | {
      mode: "turnstile";
      verify: (email: string) => Promise<string>;
    };

function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]!);
  }
  const b64 =
    typeof globalThis.btoa === "function"
      ? globalThis.btoa(binary)
      : Buffer.from(bytes).toString("base64");
  return b64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export async function computePlayIntegrityNonce(
  challenge: string,
  email: string,
): Promise<string> {
  const payload = new TextEncoder().encode(JSON.stringify({ challenge, email }));
  const digest = await globalThis.crypto.subtle.digest("SHA-256", payload);
  return bytesToBase64Url(new Uint8Array(digest));
}

/**
 * Returns the mobile email-auth verification provider:
 * - Physical iOS devices: native Apple App Attest (`PassLumaClipboard.attestEmailAuth`)
 * - Android devices with Play Integrity bridge: native Google Play Integrity
 *   (`PassLumaAutofill.requestPlayIntegrityToken`)
 * - Simulators / fallback environments: in-app Cloudflare Turnstile
 *   modal (`TurnstileModalHost` via `react-native-webview`).
 */
export async function getMobileAttestProvider(): Promise<MobileAttestProvider | null> {
  if (Platform.OS === "ios") {
    const mod = NativeModules.PassLumaClipboard as
      | PassLumaNativeAttestModule
      | undefined;
    if (mod?.isAppAttestSupported && mod?.attestEmailAuth) {
      try {
        const supported = await mod.isAppAttestSupported();
        if (supported) {
          return async (challenge, email, forceReattest) => ({
            kind: "appAttest",
            proof: await mod.attestEmailAuth!(challenge, email, forceReattest),
          });
        }
      } catch {
        // Fall through to in-app Cloudflare Turnstile check
      }
    }
  }

  if (Platform.OS === "android") {
    const mod = NativeModules.PassLumaAutofill as
      | PassLumaAndroidIntegrityModule
      | undefined;
    const cloudProjectNumber = (
      process.env.EXPO_PUBLIC_PLAY_INTEGRITY_CLOUD_PROJECT_NUMBER ?? ""
    ).trim();
    if (mod?.requestPlayIntegrityToken) {
      return {
        mode: "attest",
        attest: async (challenge, email) => {
          const nonce = await computePlayIntegrityNonce(challenge, email);
          const token = await mod.requestPlayIntegrityToken!(
            nonce,
            cloudProjectNumber,
          );
          return {
            kind: "playIntegrity",
            proof: { challenge, token },
          };
        },
        fallbackVerify: () => requestInAppTurnstileToken(),
      };
    }
  }

  return {
    mode: "turnstile",
    verify: () => requestInAppTurnstileToken(),
  };
}
