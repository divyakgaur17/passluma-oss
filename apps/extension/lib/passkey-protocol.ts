import { z } from "zod";
export {
  INLINE_PASSKEY_BRIDGE_KEY,
  PASSKEY_WINDOW_CHANNEL,
  type BridgeToPageMessage,
  type ClaimedPasskeyPrompt,
  type InlineConditionalPasskeyState,
  type InlinePasskeyBridge,
  type PageToBridgeMessage,
  type PasskeyCandidateSummary,
  type PopupPasskeySummary,
  type PromptFrameToBridgeMessage,
  type SerializedCreatePublicKeyOptions,
  type SerializedGetPublicKeyOptions,
  type WebAuthnApproveCreateReply,
  type WebAuthnApproveGetReply,
  type WebAuthnBeginCreateReply,
  type WebAuthnBeginGetReply,
  type WebAuthnUnlockForGetReply,
} from "./passkey-constants";

const base64UrlField = z
  .string()
  .min(1)
  .max(2048)
  .regex(/^[A-Za-z0-9_-]+$/);

export const serializedCreateOptionsSchema = z.object({
  rp: z.object({
    id: z.string().max(255).optional(),
    name: z.string().max(256).default(""),
  }),
  user: z.object({
    id: z
      .string()
      .min(1)
      .max(128)
      .regex(/^[A-Za-z0-9_-]+$/),
    name: z.string().max(512).default(""),
    displayName: z.string().max(256).default(""),
  }),
  challenge: base64UrlField,
  pubKeyCredParams: z
    .array(
      z.object({
        type: z.string().max(32),
        alg: z.number().int(),
      }),
    )
    .max(32)
    .optional(),
  excludeCredentials: z
    .array(
      z.object({
        type: z.string().max(32),
        id: base64UrlField,
      }),
    )
    .max(128)
    .optional(),
  authenticatorSelection: z
    .object({
      authenticatorAttachment: z.string().max(32).optional(),
      residentKey: z.string().max(32).optional(),
      requireResidentKey: z.boolean().optional(),
      userVerification: z.string().max(32).optional(),
    })
    .optional(),
  attestation: z.string().max(32).optional(),
  timeout: z.number().int().positive().max(600_000).optional(),
});

export const serializedGetOptionsSchema = z.object({
  rpId: z.string().max(255).optional(),
  challenge: base64UrlField,
  allowCredentials: z
    .array(
      z.object({
        type: z.string().max(32),
        id: base64UrlField,
      }),
    )
    .max(128)
    .optional(),
  userVerification: z.string().max(32).optional(),
  timeout: z.number().int().positive().max(600_000).optional(),
  mediation: z.string().max(32).optional(),
});

export const webAuthnApproveCreateSchema = z.object({
  requestId: z.uuid(),
  masterPassword: z.string().min(1).max(1024).optional(),
});

export const webAuthnApproveGetSchema = z.object({
  requestId: z.uuid(),
  itemId: z.string().min(8).max(128),
  masterPassword: z.string().min(1).max(1024).optional(),
});

export const webAuthnUnlockForGetSchema = z.object({
  requestId: z.uuid(),
  masterPassword: z.string().min(1).max(1024),
});

export const webAuthnCancelSchema = z.object({
  requestId: z.uuid(),
});
