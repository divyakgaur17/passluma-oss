const accountScopes = [
  "passluma/profile.read",
  "passluma/devices.enroll",
  "passluma/account.manage",
  "passluma/vault.access",
];
const cognitoScope = "aws.cognito.signin.user.admin";

type Event = {
  version: string;
  triggerSource: string;
  callerContext: { clientId: string };
  request: { scopes?: string[]; userAttributes: Record<string, string> };
  response: {
    claimsAndScopeOverrideDetails?: {
      accessTokenGeneration: {
        scopesToAdd: string[];
        scopesToSuppress: string[];
      };
    };
  };
};

export function handler(event: Event): Event {
  const { scopes, userAttributes } = event.request;
  const allowedClient =
    event.callerContext.clientId === process.env.INLINE_CLIENT_ID ||
    (Boolean(process.env.TRUSTED_BROWSER_CLIENT_ID) &&
      event.callerContext.clientId === process.env.TRUSTED_BROWSER_CLIENT_ID) ||
    (Boolean(process.env.MOBILE_CLIENT_ID) &&
      event.callerContext.clientId === process.env.MOBILE_CLIENT_ID);
  if (
    event.version !== "2" ||
    !process.env.INLINE_CLIENT_ID ||
    !allowedClient ||
    userAttributes.email_verified !== "true" ||
    !userAttributes.email ||
    ![
      "TokenGeneration_Authentication",
      "TokenGeneration_RefreshTokens",
    ].includes(event.triggerSource) ||
    scopes?.length !== 1 ||
    scopes[0] !== cognitoScope
  )
    return event;

  event.response.claimsAndScopeOverrideDetails = {
    accessTokenGeneration: {
      scopesToAdd: accountScopes,
      scopesToSuppress: [cognitoScope],
    },
  };
  return event;
}
