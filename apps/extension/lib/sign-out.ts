import {
  requestVault,
  type SignOutMode,
  type SignOutStatus,
} from "./vault-messages";

export async function startSignOutFlow(): Promise<
  | { kind: "signed-out"; tokenRevoked: boolean }
  | { kind: "prompt"; status: SignOutStatus }
  | { kind: "error"; message: string }
> {
  const statusResult = await requestVault({ action: "sign-out-status" });
  if ("error" in statusResult) {
    return { kind: "error", message: statusResult.error };
  }
  if (!("signOut" in statusResult)) {
    return {
      kind: "error",
      message: "Couldn’t inspect the local vault cache.",
    };
  }
  const { signOut } = statusResult;
  if (
    signOut.unsyncedCount > 0 ||
    signOut.localOnlyCount > 0 ||
    signOut.blocked
  ) {
    return { kind: "prompt", status: signOut };
  }
  return completeSignOutFlow("discard-cache");
}

export async function completeSignOutFlow(
  mode: SignOutMode,
): Promise<
  | { kind: "signed-out"; tokenRevoked: boolean }
  | { kind: "error"; message: string }
> {
  const result = await requestVault({ action: "sign-out", mode });
  if ("error" in result) {
    return { kind: "error", message: result.error };
  }
  if ("signedOut" in result && result.signedOut) {
    return { kind: "signed-out", tokenRevoked: result.tokenRevoked !== false };
  }
  return { kind: "error", message: "Couldn’t finish signing out. Try again." };
}
