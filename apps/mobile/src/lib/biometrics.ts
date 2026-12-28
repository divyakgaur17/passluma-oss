import * as LocalAuthentication from "expo-local-authentication";
import { Platform } from "react-native";
import {
  clearBiometricRecoverySecret,
  clearBiometricVaultKey,
  loadBiometricRecoverySecret,
  loadBiometricVaultKey,
  saveBiometricBundle,
  saveBiometricRecoverySecret,
} from "./secure-storage";

export type BiometricCapability = {
  available: boolean;
  label: string;
};

function isBiometricCancelError(err: unknown): boolean {
  const msg = (err instanceof Error ? err.message : String(err)).toLowerCase();
  return (
    msg === "biometric_cancelled" ||
    msg.includes("user canceled") ||
    msg.includes("user cancelled") ||
    msg.includes("user_cancel") ||
    msg.includes("system_cancel") ||
    msg.includes("app_cancel") ||
    msg.includes("negative button")
  );
}

export async function getBiometricCapability(): Promise<BiometricCapability> {
  const [hasHardware, isEnrolled, types] = await Promise.all([
    LocalAuthentication.hasHardwareAsync(),
    LocalAuthentication.isEnrolledAsync(),
    LocalAuthentication.supportedAuthenticationTypesAsync(),
  ]);
  if (!hasHardware || !isEnrolled) {
    return { available: false, label: "Biometrics" };
  }
  const hasFace = types.includes(
    LocalAuthentication.AuthenticationType.FACIAL_RECOGNITION,
  );
  return {
    available: true,
    label: hasFace ? "Face ID" : "Biometrics",
  };
}

async function verifyBiometricEnrollment(promptMessage: string): Promise<void> {
  const cap = await getBiometricCapability();
  if (!cap.available) {
    throw new Error("No enrolled biometrics detected on this device.");
  }
  // Explicitly authenticate right away so iOS asks for Face ID permission & scans immediately
  // (SecItemAdd with kSecAccessControlBiometryCurrentSet alone does not prompt until first read).
  const auth = await LocalAuthentication.authenticateAsync({
    promptMessage,
    cancelLabel: "Cancel",
    disableDeviceFallback: true,
  });
  if (!auth.success) {
    if (
      auth.error === "user_cancel" ||
      auth.error === "system_cancel" ||
      auth.error === "app_cancel"
    ) {
      throw new Error("BIOMETRIC_CANCELLED");
    }
    throw new Error(
      `Allow ${cap.label} for PassLuma in your device settings and try again.`,
    );
  }
}

/**
 * Enables biometric unlock (and optional biometric recovery) using AT MOST ONE
 * OS biometric prompt across both iOS and Android:
 * - iOS: `verifyBiometricEnrollment` prompts once; `SecItemAdd` writes silently.
 * - Android: `SecureStore.setItemAsync(..., { requireAuthentication: true })`
 *   natively shows Android `BiometricPrompt` directly for the single combined bundle,
 *   so we skip the redundant pre-prompt `LocalAuthentication.authenticateAsync`.
 */
export async function enableBiometricSecrets(input: {
  vaultKeyBase64: string;
  recoveryPassword?: string;
  skipPrompt?: boolean;
}): Promise<void> {
  const cap = await getBiometricCapability();
  if (!cap.available) {
    throw new Error("No enrolled biometrics detected on this device.");
  }
  const prompt = `Enable ${cap.label} for PassLuma`;
  if (Platform.OS !== "android" && !input.skipPrompt) {
    await verifyBiometricEnrollment(prompt);
  }
  try {
    await saveBiometricBundle(
      {
        vaultKey: input.vaultKeyBase64,
        ...(input.recoveryPassword
          ? { recoverySecret: input.recoveryPassword }
          : {}),
      },
      prompt,
    );
  } catch (err) {
    if (isBiometricCancelError(err)) {
      throw new Error("BIOMETRIC_CANCELLED", { cause: err });
    }
    throw err;
  }
}

export async function enableBiometricUnlock(
  vaultKeyBase64: string,
  options?: { skipPrompt?: boolean },
): Promise<void> {
  await enableBiometricSecrets({
    vaultKeyBase64,
    ...(options?.skipPrompt ? { skipPrompt: true } : {}),
  });
}

export async function enableBiometricRecovery(
  masterPassword: string,
  options?: { skipPrompt?: boolean },
): Promise<void> {
  const cap = await getBiometricCapability();
  if (!cap.available) {
    throw new Error("No enrolled biometrics detected on this device.");
  }
  if (Platform.OS !== "android" && !options?.skipPrompt) {
    await verifyBiometricEnrollment(
      `Enable biometric recovery with ${cap.label}`,
    );
  }
  try {
    await saveBiometricRecoverySecret(masterPassword);
  } catch (err) {
    if (isBiometricCancelError(err)) {
      throw new Error("BIOMETRIC_CANCELLED", { cause: err });
    }
    throw err;
  }
}

export async function loadBiometricRecoveryPassword(): Promise<string | null> {
  try {
    return await loadBiometricRecoverySecret();
  } catch (err) {
    if (isPermanentBiometricInvalidation(err)) {
      await clearBiometricRecoverySecret().catch(() => undefined);
    }
    return null;
  }
}

export async function disableBiometricRecovery(): Promise<void> {
  await clearBiometricRecoverySecret();
}

function isPermanentBiometricInvalidation(err: unknown): boolean {
  const msg = err instanceof Error ? err.message.toLowerCase() : String(err).toLowerCase();
  return (
    msg.includes("keypermanentlyinvalidated") ||
    msg.includes("permanently invalidated") ||
    msg.includes("biometry") && msg.includes("changed") ||
    msg.includes("errsecitemnotfound")
  );
}

/**
 * Returns the wrapped vaultKey if biometric authentication succeeds.
 * Only clears the stored wrapper on permanent OS invalidation (e.g. biometrics changed);
 * user cancellation or transient lockout preserves the key and falls back to Master Password (F-09).
 */
export async function unlockWithBiometrics(): Promise<string | null> {
  try {
    return await loadBiometricVaultKey();
  } catch (err) {
    if (isPermanentBiometricInvalidation(err)) {
      await clearBiometricVaultKey().catch(() => undefined);
    }
    return null;
  }
}

export async function disableBiometricUnlock(): Promise<void> {
  await clearBiometricVaultKey();
}

export type ItemAuthResult = {
  status: "authenticated" | "cancelled" | "unavailable" | "failed";
  label: string;
};

/**
 * Prompts Face ID / Touch ID / device biometrics to unlock a protected vault item
 * (e.g., a protected Secure Note), matching the biometric item unlock flow.
 */
export async function authenticateProtectedItem(
  promptMessage = "Unlock protected item",
): Promise<ItemAuthResult> {
  const cap = await getBiometricCapability();
  if (!cap.available) {
    return { status: "unavailable", label: cap.label };
  }
  try {
    const auth = await LocalAuthentication.authenticateAsync({
      promptMessage,
      cancelLabel: "Cancel",
      fallbackLabel: "Use Passcode",
      disableDeviceFallback: false,
    });
    if (auth.success) {
      return { status: "authenticated", label: cap.label };
    }
    if (
      auth.error === "user_cancel" ||
      auth.error === "system_cancel" ||
      auth.error === "app_cancel"
    ) {
      return { status: "cancelled", label: cap.label };
    }
    if (auth.error === "not_enrolled" || auth.error === "not_available") {
      return { status: "unavailable", label: cap.label };
    }
    return { status: "failed", label: cap.label };
  } catch (err) {
    if (isBiometricCancelError(err)) {
      return { status: "cancelled", label: cap.label };
    }
    return { status: "failed", label: cap.label };
  }
}
