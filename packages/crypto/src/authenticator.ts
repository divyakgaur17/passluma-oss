export type AuthenticatorMode = "new_browser" | "every_sign_in";

export const AUTHENTICATOR_RECOVERY_CODE_COUNT = 10;
export const AUTHENTICATOR_RECOVERY_CODE_LENGTH = 29;

export function normalizeAuthenticatorRecoveryCode(
  code: string,
): string | null {
  const value = code.trim().toUpperCase();
  if (/^[A-F0-9]{24}$/.test(value)) return value;
  return /^(?:[A-F0-9]{4}-){5}[A-F0-9]{4}$/.test(value)
    ? value.replaceAll("-", "")
    : null;
}
