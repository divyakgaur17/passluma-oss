export type DesktopRuntimeConfig = {
  apiOrigin: string;
  region: string;
  userPoolId: string;
  clientId: string;
  turnstileVerifyUrl: string;
  syncHubDefaultUrl: string;
};

export const LOCAL_VAULT_OWNER = {
  issuer: "passluma:local",
  subject: "desktop-local",
} as const;

export function loadDesktopConfig(
  env: Record<string, string | undefined> =
    (import.meta as unknown as { env?: Record<string, string | undefined> })
      .env ?? {},
): DesktopRuntimeConfig {
  const apiOrigin = (
    env.VITE_PASSLUMA_API_ORIGIN ?? "https://api.passluma.com"
  ).replace(/\/+$/, "");
  const region = (env.VITE_PASSLUMA_REGION ?? "ap-south-1").trim();
  const userPoolId = (env.VITE_PASSLUMA_POOL_ID ?? "").trim();
  const clientId = (env.VITE_PASSLUMA_CLIENT_ID ?? "").trim();
  const turnstileVerifyUrl = (
    env.VITE_PASSLUMA_TURNSTILE_VERIFY_URL ??
    "https://passluma.com/verify-browser.html"
  ).trim();
  const syncHubDefaultUrl = (
    env.VITE_PASSLUMA_SYNC_HUB_URL ?? "wss://sync.passluma.com"
  ).trim();

  return {
    apiOrigin,
    region,
    userPoolId,
    clientId,
    turnstileVerifyUrl,
    syncHubDefaultUrl,
  };
}

export function isCloudConfigReady(config: DesktopRuntimeConfig): boolean {
  return Boolean(
    config.apiOrigin.startsWith("https://") &&
      config.region &&
      config.userPoolId &&
      config.clientId,
  );
}

export function cognitoIssuer(config: DesktopRuntimeConfig): string {
  return `https://cognito-idp.${config.region}.amazonaws.com/${config.userPoolId}`;
}
