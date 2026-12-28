// Account event wire contract shared by the extension and Lambda.
export const ACCOUNT_EVENT_TYPES = [
  "browser_registered",
  "browser_recovered",
  "browser_revoked",
  "password_changed",
  "recovery_key_changed",
  "recovery_key_removed",
  "vault_key_rotated",
  "authenticator_enabled",
  "authenticator_disabled",
] as const;
export type AccountEventType = (typeof ACCOUNT_EVENT_TYPES)[number];
export type AccountSecurityEvent = {
  id: string;
  type: AccountEventType;
  occurredAt: number;
};
export const ACCOUNT_EVENT_LIMIT = 50;
export const ACCOUNT_EVENT_RETENTION_SECONDS = 30 * 86400;
