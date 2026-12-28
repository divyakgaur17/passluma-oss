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

export type MobileAttestProvider =
  | ((
      challenge: string,
      email: string,
      forceReattest: boolean,
    ) => Promise<MobileAttestProof>)
  | {
      mode: "turnstile";
      verify: (email: string) => Promise<string>;
    };

/**
 * Returns the mobile email-auth verification provider:
 * - Physical iOS devices: native Apple App Attest (`PassLumaClipboard.attestEmailAuth`)
 * - Android & other environments (e.g., iOS Simulator): in-app
 *   Cloudflare Turnstile modal (`TurnstileModalHost` via `react-native-webview`).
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

  return {
    mode: "turnstile",
    verify: () => requestInAppTurnstileToken(),
  };
}
