import { prepareCandidateKey } from "./device-key";

const route = "/api/v1/devices/register";
const proofPrefix = "PassLuma first device v1\n";

export class EnrollmentError extends Error {
  constructor(
    message: string,
    readonly code?:
      | "browser_unregistered"
      | "first_device_exists"
      | "authenticator_required"
      | "authenticator_enrollment_unavailable"
      | "browser_sign_in_unavailable"
      | "vault_not_found"
      | "device_already_active"
      | "recent_sign_in_required"
      | "browser_challenge_expired"
      | "vault_revision_conflict"
      | "recovery_not_configured"
      | "device_revoked",
  ) {
    super(message);
  }
}

export async function enrollFirstDevice(
  owner: { issuer: string; subject: string },
  endpoint: string,
  accessToken: string,
) {
  async function post(path: string, body: object) {
    const response = await fetch(endpoint + path, {
      method: "POST",
      headers: {
        Authorization: "Bearer " + accessToken,
        "Content-Type": "application/json",
      },
      body: JSON.stringify(body),
      credentials: "omit",
      redirect: "error",
      cache: "no-store",
      signal: AbortSignal.timeout(10000),
    });
    const result = await response.json();
    if (!response.ok) {
      switch (result?.error) {
        case "recent_sign_in_required":
          throw new EnrollmentError(
            "Verify your email again to continue.",
            "recent_sign_in_required",
          );
        case "first_device_already_registered":
          throw new EnrollmentError(
            "Approve this browser from a browser you’ve already set up.",
            "first_device_exists",
          );
        case "forbidden":
          throw new EnrollmentError(
            "Couldn’t set up this browser yet. Try again, or pair it if you already use PassLuma elsewhere.",
          );
        case "enrollment_in_progress":
          throw new EnrollmentError(
            "Another enrollment is in progress. Wait two minutes and try again.",
          );
      }
      throw new Error("Device enrollment request failed");
    }
    return result;
  }
  const pair = await prepareCandidateKey(owner);
  const { x, y } = await crypto.subtle.exportKey("jwk", pair.publicKey);
  const pending = await post(route + "/challenge", { x, y });
  if (pending?.deviceStatus === "active") return;
  const challenge = pending?.challenge;
  if (typeof challenge !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(challenge))
    throw new Error("Invalid enrollment challenge");
  const signature = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    pair.privateKey,
    new TextEncoder().encode(proofPrefix + challenge),
  );
  const proof = btoa(String.fromCharCode(...new Uint8Array(signature)))
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replace(/=+$/, "");
  const registered = await post(route, { challenge, signature: proof });
  if (registered?.deviceStatus !== "active")
    throw new Error("Unknown device enrollment status");
}
