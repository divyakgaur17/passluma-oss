import { ACCOUNT_EVENT_TYPES, ACCOUNT_EVENT_LIMIT } from "@passluma/crypto";
import { z } from "zod";

export const accountEventsSchema = z
  .array(
    z.object({
      id: z.uuid(),
      type: z.enum(ACCOUNT_EVENT_TYPES),
      occurredAt: z.number().int().nonnegative(),
    }),
  )
  .max(ACCOUNT_EVENT_LIMIT);

const sealedBytesSchema = z.object({
  nonce: z.string().regex(/^[A-Za-z0-9_-]{16}$/),
  ciphertext: z.string().regex(/^[A-Za-z0-9_-]{22,65536}$/),
});

export const syncedNotificationStateSchema = z.object({
  vaultId: z.string().regex(/^[A-Za-z0-9_-]{8,128}$/),
  keyVersion: z.number().int().min(1).max(1_000_000),
  wrappedKey: z.object({
    nonce: z.string().regex(/^[A-Za-z0-9_-]{16}$/),
    ciphertext: z.string().regex(/^[A-Za-z0-9_-]{40,256}$/),
  }),
  receipts: sealedBytesSchema,
  updatedAt: z.number().int().nonnegative(),
});

export type SyncedNotificationState = z.infer<
  typeof syncedNotificationStateSchema
>;
