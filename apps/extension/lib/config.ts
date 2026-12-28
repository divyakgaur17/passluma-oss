export type AuthConfig = {
  region: string;
  poolId: string;
  clientId: string;
  domainPrefix: string;
  profileEndpoint?: string;
  attachmentsEndpoint?: string;
  shareLinkOrigin?: string;
  deviceEnrollment?: boolean;
  deviceSessions?: boolean;
  accountManagement?: boolean;
  vaultApi?: boolean;
  vaultSync?: boolean;
  vaultSharing?: boolean;
  fileAttachments?: boolean;
  secureNotesPilotSubject?: string;
  inlineSignIn?: boolean;
  emailAuthStart?: boolean;
  browserSignIn?: boolean;
  trustedBrowserClientId?: string;
  turnstileVerifyUrl?: string;
};

export type VaultFeatureFlags = {
  sharingCenter: boolean;
  fileAttachments: boolean;
};

export function resolveVaultFeatureFlags(
  config: AuthConfig | null | undefined,
): VaultFeatureFlags {
  return {
    sharingCenter: config?.vaultSharing !== false,
    fileAttachments: config?.fileAttachments !== false,
  };
}

export function parseAuthConfig(input: unknown): AuthConfig {
  if (!input || typeof input !== "object")
    throw new Error("Invalid Cognito configuration");
  const { region, poolId, clientId, domainPrefix } = input as Record<
    string,
    unknown
  >;
  if (
    typeof region !== "string" ||
    !/^[a-z]{2}-[a-z]+-[0-9]$/.test(region) ||
    typeof poolId !== "string" ||
    !poolId.startsWith(region + "_") ||
    !/^[a-z0-9-]+_[A-Za-z0-9]+$/.test(poolId) ||
    typeof clientId !== "string" ||
    !/^[a-z0-9]{1,128}$/.test(clientId) ||
    typeof domainPrefix !== "string" ||
    !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(domainPrefix)
  )
    throw new Error(
      "Check region, poolId, clientId and domainPrefix in the Cognito build configuration",
    );
  const raw = input as Record<string, unknown>;
  const profileEndpoint = raw.profileEndpoint;
  const rawAttachmentsEndpoint = raw.attachmentsEndpoint;
  const deviceEnrollment = raw.deviceEnrollment;
  const deviceSessions = raw.deviceSessions;
  const accountManagement = raw.accountManagement;
  const vaultApi = raw.vaultApi;
  const vaultSync = raw.vaultSync;
  const vaultSharing = raw.vaultSharing;
  const fileAttachments = raw.fileAttachments;
  if (vaultSharing !== undefined && typeof vaultSharing !== "boolean") {
    throw new Error("Invalid vaultSharing feature flag");
  }
  if (fileAttachments !== undefined && typeof fileAttachments !== "boolean") {
    throw new Error("Invalid fileAttachments feature flag");
  }
  let attachmentsEndpoint: string | undefined;
  if (rawAttachmentsEndpoint !== undefined) {
    if (
      typeof rawAttachmentsEndpoint !== "string" ||
      !new RegExp(
        "^https://[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]\\.s3\\." +
          region +
          "\\.amazonaws\\.com$",
      ).test(rawAttachmentsEndpoint)
    ) {
      throw new Error("Invalid attachments S3 endpoint");
    }
    attachmentsEndpoint = rawAttachmentsEndpoint;
  }
  const secureNotesPilotSubject = raw.secureNotesPilotSubject;
  if (
    secureNotesPilotSubject !== undefined &&
    (typeof secureNotesPilotSubject !== "string" ||
      !/^[A-Za-z0-9_-]{1,128}$/.test(secureNotesPilotSubject))
  )
    throw new Error("Secure Notes pilot requires a single account subject");
  const inlineSignIn = raw.inlineSignIn;
  const emailAuthStart = raw.emailAuthStart;
  const browserSignIn = raw.browserSignIn;
  const trustedBrowserClientId = raw.trustedBrowserClientId;
  let shareLinkOrigin: string | undefined;
  const rawShareLinkOrigin = raw.shareLinkOrigin;
  if (rawShareLinkOrigin !== undefined) {
    let validOrigin = false;
    if (typeof rawShareLinkOrigin === "string") {
      try {
        const parsed = new URL(rawShareLinkOrigin);
        validOrigin =
          parsed.protocol === "https:" &&
          !parsed.username &&
          !parsed.password &&
          parsed.origin === rawShareLinkOrigin;
      } catch {
        validOrigin = false;
      }
    }
    if (!validOrigin) {
      throw new Error("Share link origin must be a clean HTTPS origin");
    }
    shareLinkOrigin = rawShareLinkOrigin as string;
  }
  const rawTurnstileVerifyUrl = raw.turnstileVerifyUrl;
  let turnstileVerifyUrl: string | undefined;
  if (rawTurnstileVerifyUrl !== undefined) {
    let validTurnstile = false;
    if (typeof rawTurnstileVerifyUrl === "string") {
      try {
        const parsed = new URL(rawTurnstileVerifyUrl);
        validTurnstile =
          parsed.protocol === "https:" && !parsed.username && !parsed.password;
      } catch {
        validTurnstile = false;
      }
    }
    if (!validTurnstile) {
      throw new Error("Turnstile verification URL must be a clean HTTPS URL");
    }
    turnstileVerifyUrl = rawTurnstileVerifyUrl as string;
  }
  if (
    trustedBrowserClientId !== undefined &&
    (typeof trustedBrowserClientId !== "string" ||
      !/^[a-z0-9]{1,128}$/.test(trustedBrowserClientId) ||
      trustedBrowserClientId === clientId ||
      !browserSignIn)
  )
    throw new Error(
      "Trusted-browser sign-in requires a dedicated Cognito client and new-browser sign-in",
    );
  if (
    browserSignIn !== undefined &&
    (typeof browserSignIn !== "boolean" ||
      (browserSignIn && (!inlineSignIn || !vaultSync)))
  )
    throw new Error(
      "New-browser sign-in requires inline sign-in and vault sync",
    );
  if (
    emailAuthStart !== undefined &&
    (typeof emailAuthStart !== "boolean" || (emailAuthStart && !inlineSignIn))
  )
    throw new Error("Backend email auth start requires inline sign-in");
  if (
    inlineSignIn !== undefined &&
    (typeof inlineSignIn !== "boolean" || (inlineSignIn && !vaultApi))
  )
    throw new Error("Inline sign-in requires the cloud vault API");
  if (
    vaultSync !== undefined &&
    (typeof vaultSync !== "boolean" || (vaultSync && !vaultApi))
  )
    throw new Error("Vault sync requires the Vault API");
  if (
    vaultApi !== undefined &&
    (typeof vaultApi !== "boolean" || (vaultApi && !accountManagement))
  )
    throw new Error("Vault API requires account management");
  if (
    accountManagement !== undefined &&
    (typeof accountManagement !== "boolean" ||
      (accountManagement && !deviceSessions))
  )
    throw new Error("Account management requires device sessions");
  if (
    deviceSessions !== undefined &&
    (typeof deviceSessions !== "boolean" ||
      (deviceSessions && !deviceEnrollment))
  )
    throw new Error("Device sessions require device enrollment");
  if (deviceEnrollment !== undefined && typeof deviceEnrollment !== "boolean")
    throw new Error("Invalid device enrollment configuration");
  if (deviceEnrollment && !profileEndpoint)
    throw new Error("Device enrollment requires the profile API");
  if (profileEndpoint != null) {
    if (
      typeof profileEndpoint !== "string" ||
      !new RegExp(
        "^(?:https://[a-z0-9]{10}\\.execute-api\\." +
          region +
          "\\.amazonaws\\.com|https://api\\.passluma\\.com)$",
      ).test(profileEndpoint)
    )
      throw new Error("Invalid profile API endpoint");
    return {
      region,
      poolId,
      clientId,
      domainPrefix,
      profileEndpoint,
      ...(attachmentsEndpoint ? { attachmentsEndpoint } : {}),
      ...(shareLinkOrigin ? { shareLinkOrigin } : {}),
      ...(vaultApi ? { vaultApi } : {}),
      ...(vaultSync ? { vaultSync } : {}),
      ...(vaultSharing !== undefined ? { vaultSharing } : {}),
      ...(fileAttachments !== undefined ? { fileAttachments } : {}),
      ...(secureNotesPilotSubject ? { secureNotesPilotSubject } : {}),
      ...(inlineSignIn ? { inlineSignIn } : {}),
      ...(emailAuthStart ? { emailAuthStart } : {}),
      ...(browserSignIn ? { browserSignIn } : {}),
      ...(trustedBrowserClientId ? { trustedBrowserClientId } : {}),
      ...(turnstileVerifyUrl ? { turnstileVerifyUrl } : {}),
      ...(accountManagement ? { accountManagement } : {}),
      ...(deviceSessions ? { deviceSessions } : {}),
      ...(deviceEnrollment ? { deviceEnrollment } : {}),
    };
  }
  return {
    region,
    poolId,
    clientId,
    domainPrefix,
    ...(vaultSharing !== undefined ? { vaultSharing } : {}),
    ...(fileAttachments !== undefined ? { fileAttachments } : {}),
  };
}

export function origins(config: AuthConfig) {
  return {
    idp: "https://cognito-idp." + config.region + ".amazonaws.com",
    login:
      "https://" +
      config.domainPrefix +
      ".auth." +
      config.region +
      ".amazoncognito.com",
  };
}
