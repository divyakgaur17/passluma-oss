export type MobileRuntimeConfig = {
  region: string;
  poolId: string;
  clientId: string;
  apiOrigin: string;
  issuer: string;
};

/**
 * Loads validated public runtime configuration from Expo build env vars
 * (`EXPO_PUBLIC_PASSLUMA_*`). Returns `null` when running in offline/local preview mode.
 */
export function loadMobileRuntimeConfig(
  env?: Record<string, string | undefined>,
): MobileRuntimeConfig | null {
  // Use static dot-notation when reading process.env so Expo Metro inlines EXPO_PUBLIC_* at bundle time.
  const region = (
    env ? env.EXPO_PUBLIC_PASSLUMA_REGION : process.env.EXPO_PUBLIC_PASSLUMA_REGION
  )?.trim();
  const poolId = (
    env ? env.EXPO_PUBLIC_PASSLUMA_POOL_ID : process.env.EXPO_PUBLIC_PASSLUMA_POOL_ID
  )?.trim();
  const clientId = (
    env ? env.EXPO_PUBLIC_PASSLUMA_CLIENT_ID : process.env.EXPO_PUBLIC_PASSLUMA_CLIENT_ID
  )?.trim();
  const apiOrigin = (
    env
      ? env.EXPO_PUBLIC_PASSLUMA_API_ORIGIN
      : process.env.EXPO_PUBLIC_PASSLUMA_API_ORIGIN
  )
    ?.trim()
    .replace(/\/+$/, "");

  if (!region || !poolId || !clientId || !apiOrigin) {
    return null;
  }
  if (!/^[a-z]{2}-[a-z]+-[0-9]$/.test(region)) {
    throw new Error("Invalid EXPO_PUBLIC_PASSLUMA_REGION");
  }
  if (!poolId.startsWith(`${region}_`)) {
    throw new Error("EXPO_PUBLIC_PASSLUMA_POOL_ID must match region");
  }
  if (!/^[a-z0-9]{1,128}$/.test(clientId)) {
    throw new Error("Invalid EXPO_PUBLIC_PASSLUMA_CLIENT_ID");
  }
  if (!/^https:\/\/[a-z0-9.-]+(?::\d+)?$/i.test(apiOrigin)) {
    throw new Error("EXPO_PUBLIC_PASSLUMA_API_ORIGIN must be an HTTPS origin");
  }

  return {
    region,
    poolId,
    clientId,
    apiOrigin,
    issuer: `https://cognito-idp.${region}.amazonaws.com/${poolId}`,
  };
}
