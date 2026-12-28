import type {
  PasskeyAssertionResponseData,
  PasskeyCoseAlgorithm,
  PasskeyCreateResponseData,
} from "@passluma/crypto";
import type { ThemePreference } from "@passluma/vault-core";

export const PASSKEY_WINDOW_CHANNEL = "passluma-webauthn-v1" as const;

export const INLINE_PASSKEY_BRIDGE_KEY = Symbol.for(
  "passluma.inlinePasskeyBridge.v1",
);

export type SerializedCreatePublicKeyOptions = {
  rp: {
    id?: string | undefined;
    name: string;
  };
  user: {
    id: string;
    name: string;
    displayName: string;
  };
  challenge: string;
  pubKeyCredParams?: Array<{ type: string; alg: number }> | undefined;
  excludeCredentials?: Array<{ type: string; id: string }> | undefined;
  authenticatorSelection?:
    | {
        authenticatorAttachment?: string | undefined;
        residentKey?: string | undefined;
        requireResidentKey?: boolean | undefined;
        userVerification?: string | undefined;
      }
    | undefined;
  attestation?: string | undefined;
  timeout?: number | undefined;
};

export type SerializedGetPublicKeyOptions = {
  rpId?: string | undefined;
  challenge: string;
  allowCredentials?: Array<{ type: string; id: string }> | undefined;
  userVerification?: string | undefined;
  timeout?: number | undefined;
  mediation?: string | undefined;
};

export type PasskeyCandidateSummary = {
  itemId: string;
  credentialId: string;
  rpId: string;
  rpName: string;
  userName: string;
  userDisplayName: string;
  algorithm: PasskeyCoseAlgorithm;
  createdAt: string;
  lastUsedAt?: string | undefined;
};

export type PopupPasskeySummary = {
  itemId: string;
  title: string;
  rpId: string;
  rpName: string;
  origin?: string | undefined;
  userName: string;
  userDisplayName: string;
  algorithm: PasskeyCoseAlgorithm;
  createdAt: string;
  updatedAt: string;
  lastUsedAt?: string | undefined;
};

export type WebAuthnBeginCreateReply =
  | { action: "fallback" }
  | { action: "error"; name: string; message: string }
  | {
      action: "prompt";
      requestId: string;
      promptToken: string;
      theme: ThemePreference;
    };

export type WebAuthnBeginGetReply =
  | { action: "fallback" }
  | { action: "error"; name: string; message: string }
  | {
      action: "prompt";
      requestId: string;
      promptToken: string;
      theme: ThemePreference;
      conditional?: boolean | undefined;
      requiresVerification?: boolean | undefined;
      rpId?: string | undefined;
      candidates?: PasskeyCandidateSummary[] | undefined;
    };

export type ClaimedPasskeyPrompt =
  | {
      origin: string;
      kind: "create";
      requestId: string;
      theme: ThemePreference;
      accountEmail?: string | undefined;
      locked: boolean;
      requiresVerification?: boolean | undefined;
      rpId: string;
      rpName: string;
      userName: string;
      userDisplayName: string;
      replacesExisting: boolean;
    }
  | {
      origin: string;
      kind: "get";
      requestId: string;
      theme: ThemePreference;
      accountEmail?: string | undefined;
      rpId: string;
      locked: boolean;
      requiresVerification?: boolean | undefined;
      conditional?: boolean | undefined;
      candidates: PasskeyCandidateSummary[];
    };

export type WebAuthnApproveCreateReply =
  | { ok: true; response: PasskeyCreateResponseData }
  | { ok: false; name: string; message: string; retryable?: boolean };

export type WebAuthnApproveGetReply =
  | { ok: true; response: PasskeyAssertionResponseData }
  | { ok: false; name: string; message: string; retryable?: boolean };

export type WebAuthnUnlockForGetReply =
  | { ok: true; action: "fallback" }
  | { ok: true; action: "candidates"; candidates: PasskeyCandidateSummary[] }
  | { ok: false; name: string; message: string; retryable?: boolean };

export type PageToBridgeMessage =
  | {
      channel: typeof PASSKEY_WINDOW_CHANNEL;
      direction: "page-to-bridge";
      id: string;
      kind: "check-enabled";
    }
  | {
      channel: typeof PASSKEY_WINDOW_CHANNEL;
      direction: "page-to-bridge";
      id: string;
      kind: "create";
      options: SerializedCreatePublicKeyOptions;
    }
  | {
      channel: typeof PASSKEY_WINDOW_CHANNEL;
      direction: "page-to-bridge";
      id: string;
      kind: "get";
      options: SerializedGetPublicKeyOptions;
    }
  | {
      channel: typeof PASSKEY_WINDOW_CHANNEL;
      direction: "page-to-bridge";
      id: string;
      kind: "abort";
    };

export type BridgeToPageMessage =
  | {
      channel: typeof PASSKEY_WINDOW_CHANNEL;
      direction: "bridge-to-page";
      id: string;
      kind: "check-enabled";
      enabled: boolean;
    }
  | {
      channel: typeof PASSKEY_WINDOW_CHANNEL;
      direction: "bridge-to-page";
      id: string;
      kind: "create";
      outcome:
        | { status: "ok"; response: PasskeyCreateResponseData }
        | { status: "fallback" }
        | { status: "error"; name: string; message: string };
    }
  | {
      channel: typeof PASSKEY_WINDOW_CHANNEL;
      direction: "bridge-to-page";
      id: string;
      kind: "get";
      outcome:
        | { status: "ok"; response: PasskeyAssertionResponseData }
        | { status: "fallback" }
        | { status: "error"; name: string; message: string };
    };

export type PromptFrameToBridgeMessage =
  | { type: "ready"; height: number }
  | { type: "resize"; height: number }
  | { type: "dismiss-conditional" }
  | {
      type: "resolve-create";
      outcome: Extract<BridgeToPageMessage, { kind: "create" }>["outcome"];
    }
  | {
      type: "resolve-get";
      outcome: Extract<BridgeToPageMessage, { kind: "get" }>["outcome"];
    };

export type InlineConditionalPasskeyState = {
  requestId: string;
  rpId: string;
  candidates: PasskeyCandidateSummary[];
  promptDismissed: boolean;
};

export type InlinePasskeyBridge = {
  getConditionalState: () => InlineConditionalPasskeyState | null;
  approve: (itemId: string) => Promise<boolean>;
  useDifferentPasskey: () => void;
  subscribe: (listener: () => void) => () => void;
};
