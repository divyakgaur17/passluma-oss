import {
  accountEventsSchema,
  syncedNotificationStateSchema,
  type SyncedNotificationState,
} from "./account-events-schema";
import {
  normalizeAuthenticatorRecoveryCode,
  type AuthenticatorMode,
} from "@passluma/crypto";
import * as oauth from "oauth4webapi";
import { findDeviceKey, prepareCandidateKey } from "./device-key";
import { requestVault } from "./vault-messages";
import { EnrollmentError } from "./device-enrollment";

const pairingPattern = /^[\w-]{22}\.[\w-]{43}$/;
const totpPattern = /^\d{6}$/;
type Owner = { issuer: string; subject: string };

export type DeviceSummary = {
  deviceId: string;
  status: string;
  registration: "first" | "additional";
  registeredAt: string;
  lastSessionAt?: string;
  lastSessionIp?: string;
  platform?: string;
  revokedAt?: string;
};

export type DeviceInventory = {
  authenticatorState: "disabled" | "enrolled";
  authenticatorMode?: AuthenticatorMode;
  currentDeviceId: string;
  devices: DeviceSummary[];
};

export type ApiHttpMethod = "GET" | "POST" | "PATCH" | "DELETE";

export async function signedDeviceRequest(params: {
  owner: Owner;
  endpoint: string;
  token: string;
  pair: CryptoKeyPair;
  method: ApiHttpMethod;
  path: string;
  input?: object;
  extraHeaders?: Record<string, string>;
  signQuery?: boolean;
  onRevoked?: () => Promise<void>;
  abortSignal?: AbortSignal;
}): Promise<{
  ok: boolean;
  status: number;
  result: Record<string, unknown> | null;
}> {
  const { owner, endpoint, token, pair, method, path, input, extraHeaders } =
    params;
  const body = method === "GET" ? undefined : JSON.stringify(input ?? {});
  const url = new URL(path, endpoint);
  async function digest(value: string) {
    const hash = await crypto.subtle.digest(
      "SHA-256",
      new TextEncoder().encode(value),
    );
    return btoa(String.fromCharCode(...new Uint8Array(hash)))
      .replaceAll("+", "-")
      .replaceAll("/", "_")
      .replace(/=+$/, "");
  }
  const bodyHash = await digest(body ?? "");
  const queryHash = params.signQuery
    ? await digest(url.search.slice(1))
    : undefined;
  const DPoP = oauth.DPoP({}, pair, {
    [oauth.modifyAssertion]: (_header, payload) => {
      payload.body_hash = bodyHash;
      if (queryHash !== undefined) payload.query_hash = queryHash;
    },
  });
  const headers = new Headers(extraHeaders);
  if (body !== undefined) headers.set("Content-Type", "application/json");
  const response = await oauth.protectedResourceRequest(
    token,
    method,
    url,
    headers,
    body,
    {
      DPoP,
      signal: () =>
        params.abortSignal
          ? AbortSignal.any([params.abortSignal, AbortSignal.timeout(10000)])
          : AbortSignal.timeout(10000),
      [oauth.customFetch]: (url, options) => {
        const reqHeaders = new Headers(options.headers);
        // API Gateway authenticates Cognito. Lambda checks the additional DPoP proof.
        reqHeaders.set("Authorization", "Bearer " + token);
        return fetch(url, {
          method: options.method ?? method,
          ...(body !== undefined ? { body } : {}),
          ...(options.signal ? { signal: options.signal } : {}),
          headers: reqHeaders,
          credentials: "omit",
          redirect: "error",
          cache: "no-store",
        });
      },
    },
  );
  if (response.status === 204) {
    return { ok: true, status: 204, result: null };
  }
  const result = (await response.json().catch(() => null)) as Record<
    string,
    unknown
  > | null;
  if (!response.ok && result?.error === "device_revoked") {
    try {
      if (params.onRevoked) await params.onRevoked();
      else {
        const cleared = await requestVault({ action: "lock-device", owner });
        if ("error" in cleared) throw new Error(cleared.error);
      }
    } catch {
      throw new EnrollmentError(
        "This browser’s device access was revoked. Couldn’t clear its local vault cache.",
        "device_revoked",
      );
    }
    throw new EnrollmentError(
      "This browser’s device access was revoked. Its local vault cache was cleared.",
      "device_revoked",
    );
  }
  return { ok: response.ok, status: response.status, result };
}

export function throwKnownDeviceError(
  errorCode: unknown,
  fallbackMessage = "Device service unavailable",
): never {
  if (errorCode === "authenticator_required")
    throw new EnrollmentError(
      "Verify this session with your 6-digit authenticator code first.",
      "authenticator_required",
    );
  if (errorCode === "invalid_authenticator_code")
    throw new EnrollmentError(
      "That authenticator code didn’t match. Enter a fresh 6-digit code.",
    );
  if (errorCode === "invalid_recovery_code")
    throw new EnrollmentError(
      "That 2FA recovery code is invalid or has already been used.",
    );
  if (errorCode === "authenticator_rate_limited")
    throw new EnrollmentError(
      "Too many incorrect authenticator codes. Wait 15 minutes and try again.",
    );
  if (errorCode === "authenticator_already_enrolled")
    throw new EnrollmentError("An authenticator is already enrolled.");
  if (errorCode === "authenticator_not_enrolled")
    throw new EnrollmentError("No authenticator is enrolled for this account.");
  if (errorCode === "authenticator_enrollment_unavailable")
    throw new EnrollmentError(
      "Authenticator setup expired or changed. Start setup again.",
      "authenticator_enrollment_unavailable",
    );
  if (errorCode === "device_already_revoked")
    throw new EnrollmentError("This device was already revoked.");
  if (errorCode === "recent_sign_in_required")
    throw new EnrollmentError(
      "Sign out and sign in again with an email code to continue.",
      "recent_sign_in_required",
    );
  if (errorCode === "approval_in_progress")
    throw new EnrollmentError(
      "Another browser has a pending request. Wait five minutes and try again.",
    );
  if (errorCode === "approval_unavailable")
    throw new EnrollmentError(
      "This request has expired or was already used. Check the new browser.",
    );
  if (errorCode === "device_authorization_denied")
    throw new EnrollmentError(
      "Device access was denied. Check this browser’s registration and sign in again if needed.",
      "browser_unregistered",
    );
  if (errorCode === "vault_already_initialized")
    throw new EnrollmentError(
      "This account already has a synced vault. Unlock it with your master password.",
    );
  if (errorCode === "vault_revision_conflict")
    throw new EnrollmentError(
      "The vault changed on another browser. Refresh and try again.",
      "vault_revision_conflict",
    );
  if (errorCode === "recovery_not_configured")
    throw new EnrollmentError(
      "No recovery key has been generated for this vault yet.",
      "recovery_not_configured",
    );
  if (errorCode === "invalid_recovery_proof")
    throw new EnrollmentError(
      "That recovery key didn’t match the account’s recovery verifier.",
    );
  if (
    errorCode === "challenge_unavailable" ||
    errorCode === "recovery_state_changed"
  )
    throw new EnrollmentError(
      "Recovery challenge expired or changed. Try again.",
    );
  if (errorCode === "device_already_active")
    throw new EnrollmentError(
      "This browser is already active on this account.",
    );
  throw new Error(fallbackMessage);
}

export function deviceAccess(owner: Owner, endpoint: string, token: string) {
  async function signedRequest(
    pair: CryptoKeyPair,
    method: ApiHttpMethod,
    path: string,
    input?: object,
    extraHeaders?: Record<string, string>,
  ) {
    const response = await signedDeviceRequest({
      owner,
      endpoint,
      token,
      pair,
      method,
      path,
      ...(input !== undefined ? { input } : {}),
      ...(extraHeaders !== undefined ? { extraHeaders } : {}),
    });
    if (response.status === 204) return undefined;
    if (!response.ok) {
      throwKnownDeviceError(response.result?.error);
    }
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    return response.result as Record<string, any> | null;
  }

  async function registeredKey() {
    const pair = await findDeviceKey(owner);
    if (!pair)
      throw new EnrollmentError(
        "Register this browser or request approval from a registered browser.",
        "browser_unregistered",
      );
    return pair;
  }

  async function open(pair: CryptoKeyPair) {
    const result = await signedRequest(
      pair,
      "POST",
      "/api/v1/devices/session",
      {},
    );
    if (
      typeof result?.session !== "string" ||
      !/^[\w-]{43}$/.test(result.session) ||
      !["first", "additional"].includes(result.registration) ||
      !Number.isSafeInteger(result.expiresAt) ||
      result.expiresAt <= Date.now() / 1000
    )
      throw new Error("Invalid device session");
    return {
      handle: result.session as string,
      registration: result.registration as "first" | "additional",
      expiresAt: result.expiresAt as number,
    };
  }
  return {
    async check() {
      return open(await registeredKey());
    },
    async request() {
      const pair = await prepareCandidateKey(owner);
      const result = await signedRequest(
        pair,
        "POST",
        "/api/v1/devices/approval/request",
        {},
      );
      if (
        typeof result?.pairing !== "string" ||
        !pairingPattern.test(result.pairing) ||
        result.pairing.split(".")[1] !==
          (await oauth.DPoP({}, pair).calculateThumbprint()) ||
        !Number.isSafeInteger(result.expiresAt)
      )
        throw new Error("Invalid pairing response");
      return {
        pairing: result.pairing as string,
        expiresAt: result.expiresAt as number,
      };
    },
    async approve(pairing: string, session: string, totpCode?: string) {
      if (!pairingPattern.test(pairing))
        throw new EnrollmentError(
          "Paste the complete pairing code from your new browser.",
        );
      const pair = await registeredKey();
      if (totpCode) {
        if (!totpPattern.test(totpCode))
          throw new EnrollmentError("Enter a 6-digit authenticator code.");
        await signedRequest(pair, "POST", "/api/v1/authenticator/verify", {
          code: totpCode,
          purpose: "approval",
          target: pairing,
        });
      }
      const result = await signedRequest(
        pair,
        "POST",
        "/api/v1/devices/approval/confirm",
        { session, pairing },
      );
      if (
        result?.deviceStatus !== "active" ||
        result.deviceId !== pairing.split(".")[1]
      )
        throw new Error("Invalid approval response");
    },
    async listAccountEvents() {
      const result = await signedRequest(await registeredKey(), "GET", "/api/v1/account/events");
      const events = accountEventsSchema.parse(result?.events);
      const parsedState = syncedNotificationStateSchema.safeParse(
        result?.notificationState,
      );
      return {
        events,
        ...(parsedState.success ? { notificationState: parsedState.data } : {}),
      };
    },
    async saveNotificationState(state: SyncedNotificationState) {
      await signedRequest(
        await registeredKey(),
        "POST",
        "/api/v1/account/notifications",
        state,
      );
    },
    async listDevices(): Promise<DeviceInventory> {
      const pair = await registeredKey();
      const result = await signedRequest(pair, "GET", "/api/v1/devices");
      if (
        !result ||
        !["disabled", "enrolled"].includes(result.authenticatorState) ||
        typeof result.currentDeviceId !== "string" ||
        !Array.isArray(result.devices)
      )
        throw new Error("Invalid device list");
      return result as DeviceInventory;
    },
    async revokeDevice(deviceId: string, totpCode?: string) {
      if (!/^[\w-]{43}$/.test(deviceId))
        throw new EnrollmentError("Invalid device identifier.");
      if (totpCode !== undefined && !totpPattern.test(totpCode))
        throw new EnrollmentError("Enter a 6-digit authenticator code.");
      const pair = await registeredKey();
      await signedRequest(
        pair,
        "POST",
        `/api/v1/devices/${deviceId}/revoke`,
        totpCode ? { totpCode } : {},
        { "Idempotency-Key": crypto.randomUUID() },
      );
    },
    async enrollAuthenticator() {
      const pair = await registeredKey();
      const result = await signedRequest(
        pair,
        "POST",
        "/api/v1/authenticator/enroll",
        {},
      );
      if (
        typeof result?.secret !== "string" ||
        !Number.isSafeInteger(result.expiresAt)
      )
        throw new Error("Invalid authenticator setup response");
      return {
        secret: result.secret as string,
        expiresAt: result.expiresAt as number,
      };
    },
    async confirmAuthenticator(
      code: string,
      mode: AuthenticatorMode,
      recoveryCodeHashes: string[],
      setupId: string,
    ) {
      if (!totpPattern.test(code))
        throw new EnrollmentError("Enter a 6-digit authenticator code.");
      const pair = await registeredKey();
      const result = await signedRequest(
        pair,
        "POST",
        "/api/v1/authenticator/confirm",
        { code, mode, recoveryCodeHashes },
        { "Idempotency-Key": setupId },
      );
      if (result?.authenticatorState !== "enrolled")
        throw new Error("Invalid authenticator confirmation");
    },
    async verifyAuthenticator(code: string) {
      if (!totpPattern.test(code) && !normalizeAuthenticatorRecoveryCode(code))
        throw new EnrollmentError(
          "Enter an authenticator code or a 2FA recovery code.",
        );
      const pair = await registeredKey();
      const result = await signedRequest(
        pair,
        "POST",
        "/api/v1/authenticator/verify",
        { code, purpose: "session" },
      );
      if (result?.verified !== true || !Number.isSafeInteger(result.expiresAt))
        throw new Error("Invalid authenticator verification");
      return { expiresAt: result.expiresAt as number };
    },
    async disableAuthenticator(code: string) {
      if (!totpPattern.test(code) && !normalizeAuthenticatorRecoveryCode(code))
        throw new EnrollmentError(
          "Enter an authenticator code or a 2FA recovery code.",
        );
      const pair = await registeredKey();
      const result = await signedRequest(
        pair,
        "POST",
        "/api/v1/authenticator/disable",
        { code },
        { "Idempotency-Key": crypto.randomUUID() },
      );
      if (result?.authenticatorState !== "disabled")
        throw new Error("Invalid authenticator disable response");
    },
    async deleteAccount(totpCode?: string) {
      if (totpCode !== undefined && !totpPattern.test(totpCode))
        throw new EnrollmentError("Enter a 6-digit authenticator code.");
      const pair = await registeredKey();
      const result = await signedRequest(
        pair,
        "DELETE",
        "/api/v1/user/me",
        totpCode ? { totpCode } : {},
        { "Idempotency-Key": crypto.randomUUID() },
      );
      if (result?.accountStatus !== "deleting")
        throw new Error("Invalid account deletion response");
      await requestVault({ action: "purge-account", owner });
      return result as {
        accountStatus: "deleting";
        deletionRequestedAt: string;
        deletionScheduledFor: string;
      };
    },
  };
}
