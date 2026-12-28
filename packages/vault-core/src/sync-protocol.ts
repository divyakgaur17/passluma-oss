import {
  validateRecordEnvelopeV1,
  type RecordEnvelopeV1,
  type VaultOwner,
} from "@passluma/crypto";
import { z } from "zod";

export type SyncVault = {
  owner: VaultOwner;
  vaultId: string;
  keyVersion: number;
};

export type SyncMutation = {
  vaultId: string;
  keyVersion: number;
  itemId: string;
  mutationId: string;
  expectedRevision: number;
  submittedAt: number;
  removedAttachmentIds?: string[];
} & (
  | { kind: "delete" }
  | {
      kind: "upsert";
      clientRevision: number;
      envelope: RecordEnvelopeV1;
      requiredReaderVersion?: 1 | 2;
      attachmentIds?: string[];
      stagedAttachmentIds?: string[];
    }
);

const positive = z.number().int().positive();
const change = z.object({
  itemId: z.string().regex(/^[\w-]{8,128}$/),
  revision: positive,
  sequence: positive,
});
const envelope = z
  .object({
    version: z.literal(1),
    nonce: z.string(),
    ciphertext: z.string(),
  })
  .strict()
  .transform((value) => validateRecordEnvelopeV1(value));

export const syncHubInfoSchema = z.object({
  wsUrl: z.string().url().startsWith("wss://"),
  token: z.string().min(16).max(512),
  expiresAt: positive,
});

export const syncPageSchema = z.object({
  vaultId: z.string(),
  keyVersion: positive.optional(),
  mode: z.enum(["snapshot", "changes"]),
  head: z.number().int().nonnegative(),
  changes: z
    .array(
      z.discriminatedUnion("kind", [
        change.extend({ kind: z.literal("delete"), deletedAt: positive }),
        change.extend({ kind: z.literal("fence") }),
        change.extend({
          kind: z.literal("upsert"),
          keyVersion: positive,
          clientRevision: positive,
          envelope,
        }),
      ]),
    )
    .max(100),
  nextCursor: z.string().regex(/^[\w-]{1,384}\.[\w-]{43}$/),
  hasMore: z.boolean(),
  syncHub: syncHubInfoSchema.optional(),
});

export const syncAckSchema = change;

export const syncBatchPushSchema = z.object({
  results: z.array(
    z.object({
      status: z.number().int(),
      body: z.record(z.string(), z.unknown()),
    }),
  ),
});

export type SyncHubInfo = z.infer<typeof syncHubInfoSchema>;
export type SyncPage = z.infer<typeof syncPageSchema>;
export type SyncChange = z.infer<typeof syncPageSchema>["changes"][number];
export type SyncAck = z.infer<typeof syncAckSchema>;
