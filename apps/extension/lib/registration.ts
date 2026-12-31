import {
  CognitoIdentityProviderClient,
  SignUpCommand,
  ConfirmSignUpCommand,
  ResendConfirmationCodeCommand,
} from "@aws-sdk/client-cognito-identity-provider";
import type { AuthConfig } from "./config";

export function registration(config: AuthConfig) {
  const client = new CognitoIdentityProviderClient({
    region: config.region,
    maxAttempts: 1,
  });
  const user = (email: string) => ({
    Username: email.trim(),
    ClientId: config.clientId,
  });
  return {
    async start(email: string) {
      await client.send(
        new SignUpCommand({
          ...user(email),
          UserAttributes: [{ Name: "email", Value: email.trim() }],
        }),
      );
    },
    async confirm(email: string, code: string) {
      const result = await client.send(
        new ConfirmSignUpCommand({
          ...user(email),
          ConfirmationCode: code.trim(),
        }),
      );
      return result.Session;
    },
    async resend(email: string) {
      await client.send(new ResendConfirmationCodeCommand(user(email)));
    },
  };
}

export class EmailAuthError extends Error {
  constructor(name: string, message: string) {
    super(message);
    this.name = name;
  }
}

export function isExistingAccountError(error: unknown) {
  return error instanceof Error && error.name === "UsernameExistsException";
}

export function registrationError(error: unknown) {
  switch (error instanceof Error && error.name) {
    case "CodeMismatchException":
    case "InvalidCodeException":
      return "That code didn’t match. Check the email and try again.";
    case "ExpiredCodeException":
      return "That code expired. Request a new code.";
    case "HumanVerificationRequiredException":
      return "Complete the browser security verification and try again.";
    case "SignInTabUnavailable":
      return "Couldn’t open the sign-in tab. Try opening PassLuma again.";
    case "SafariIdentityAccessRequiredException":
      return "Allow PassLuma to access the Cognito identity provider in Safari Settings, then retry your code.";
    case "SafariApiAccessRequiredException":
      return "Allow PassLuma on api.passluma.com in Safari Settings, then try again.";
    case "SafariSiteAccessRequiredException":
      return "Allow PassLuma on passluma.com in Safari Settings to complete security verification.";
    case "ServiceUnavailableException":
      return "PassLuma’s sign-in service is temporarily unavailable. Try again in a moment.";
    case "SessionVerificationException":
      return "Couldn’t verify your sign-in session. Request a new code and try again.";
    case "LimitExceededException":
    case "TooManyRequestsException":
      return "Too many attempts. Wait a few minutes before trying again.";
    case "UsernameExistsException":
      return "If you already have an account with this email, sign in to receive a verification code.";
    case "EmailInvalidException":
      return "Enter a valid email address and try again.";
    case "AccountDisabledException":
      return "This account isn’t active. Contact support or use a different email.";
    case "CodeDeliveryFailedException":
      return "Couldn’t send a verification code to that email address.";
    case "SignInUnavailableException":
      return "Email sign-in is unavailable for this account right now.";
    case "UserNotFoundException":
    case "NotAuthorizedException":
      return "Check your email address or code and try again.";
    default:
      return "Couldn’t complete the request. Check your connection and try again.";
  }
}
