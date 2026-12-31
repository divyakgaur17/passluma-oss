import { useActionToast } from "../../components/action-toast";
import { useEffect, useState, type FormEvent } from "react";
import { browser } from "wxt/browser";
import { Check, ChevronDown } from "lucide-react";
import {
  Button,
  Checkbox,
  Input,
  PasswordInput,
  PassLumaLoader,
  buttonVariants,
} from "@passluma/ui";
import { AuthBrand } from "../../components/auth-screen-shell";
import type { EmailChallenge } from "../../lib/inline-auth";
import {
  challengeFromStartResult,
  consumePendingAuthError,
  readPendingChallenge,
  writePendingChallenge,
  type PopupEmailStartResult,
} from "../../lib/popup-challenge";
import { registrationError } from "../../lib/registration";
import {
  isSafariExtensionRuntime,
  safariGetHostSyncState,
} from "../../lib/safari-native-bridge";

export function PopupAuthGate({
  theme,
  stateName,
  accountEmail,
  trustedBrowserEmail,
  trustedBrowserEmails = [],
  onUseEmailVerification,
  onSelectRememberedAccount,
  inlineSignIn,
  hasVaultApi,
  hasAccounts,
  password,
  onPasswordChange,
  keepUnlocked,
  onToggleKeepUnlocked,
  busy,
  error,
  onUnlock,
  onBiometricUnlock,
  onStartEmailSignIn,
  onVerifyEmailCode,
  onSignOut,
  emptyVaultStatus = "unlock",
}: {
  theme: "light" | "dark";
  stateName: "empty" | "locked" | undefined;
  accountEmail: string | null;
  trustedBrowserEmail: string | undefined;
  trustedBrowserEmails?: string[];
  onUseEmailVerification: () => void;
  onSelectRememberedAccount?: (email: string) => boolean;
  inlineSignIn: boolean;
  hasVaultApi: boolean;
  hasAccounts: boolean;
  password: string;
  onPasswordChange: (value: string) => void;
  keepUnlocked: boolean;
  onToggleKeepUnlocked: (checked: boolean) => void;
  busy: boolean;
  error: string;
  onUnlock: (event: FormEvent) => Promise<string | void>;
  onBiometricUnlock?: () => Promise<void>;
  onStartEmailSignIn?: (email: string) => Promise<PopupEmailStartResult | void>;
  onVerifyEmailCode?: (
    challenge: EmailChallenge,
    code: string,
  ) => Promise<void>;
  onSignOut?: () => Promise<void>;
  emptyVaultStatus?: "checking" | "setup" | "unlock";
}) {
  const [forceEmailVerification, setForceEmailVerification] = useState(false);
  const [emailInput, setEmailInput] = useState("");
  const [emailError, setEmailError] = useState<string>();
  const [otpInput, setOtpInput] = useState("");
  const [pendingChallenge, setPendingChallenge] =
    useState<EmailChallenge | null>(null);
  const [authBusy, setAuthBusy] = useState(false);
  const [safariBiometricsAvailable, setSafariBiometricsAvailable] =
    useState(false);
  const showAuthError = useActionToast("error");
  const showAuthNotice = useActionToast();

  useEffect(() => {
    if (
      stateName !== "locked" ||
      !onBiometricUnlock ||
      !isSafariExtensionRuntime()
    ) {
      setSafariBiometricsAvailable(false);
      return;
    }
    let active = true;
    void safariGetHostSyncState().then((host) => {
      if (active) setSafariBiometricsAvailable(host.biometricsAvailable);
    });
    return () => {
      active = false;
    };
  }, [stateName, onBiometricUnlock]);

  useEffect(() => {
    if (stateName !== "empty" || accountEmail || !inlineSignIn) return;
    void consumePendingAuthError().then((pendingError) => {
      if (!pendingError) return;
      if (trustedBrowserEmail) showAuthError(pendingError);
      else setEmailError(pendingError);
    });
    if (trustedBrowserEmail) return;
    void readPendingChallenge().then((loaded) => {
      if (loaded) {
        setPendingChallenge(loaded);
        setEmailInput(loaded.email);
      }
    });
  }, [stateName, accountEmail, trustedBrowserEmail, inlineSignIn, showAuthError]);

  useEffect(() => {
    if (accountEmail) {
      void writePendingChallenge(null);
      setPendingChallenge(null);
      setOtpInput("");
    }
  }, [accountEmail]);

  async function openRegistrationTab(email: string, alreadyOpened = false) {
    await writePendingChallenge(null);
    setPendingChallenge(null);
    setOtpInput("");
    showAuthNotice("Confirmation code sent. Finish setup in the opened tab.");
    if (alreadyOpened) return;
    const url =
      browser.runtime.getURL("/account.html") +
      "?" +
      new URLSearchParams({ email, codeSent: "1" }).toString() +
      "#register";
    if (browser.tabs?.create) {
      await browser.tabs.create({ url });
    } else {
      window.open(url, "_blank", "noopener,noreferrer");
    }
  }

  async function handleStartSignIn(event: FormEvent) {
    event.preventDefault();
    if (!onStartEmailSignIn) return;
    const normalized = emailInput.trim();
    if (!normalized) return;
    if (!forceEmailVerification && onSelectRememberedAccount?.(normalized)) {
      return;
    }
    await requestEmailCode(normalized);
  }

  async function requestEmailCode(normalized: string) {
    if (!onStartEmailSignIn) return;
    setEmailInput(normalized);
    setEmailError(undefined);
    setAuthBusy(true);

    try {
      const started = await onStartEmailSignIn(normalized);
      if (!started) return;
      if (started.mode === "register") {
        await openRegistrationTab(started.email, started.tabOpened);
        return;
      }
      const nextChallenge = challengeFromStartResult(started)!;
      await writePendingChallenge(nextChallenge);
      setPendingChallenge(nextChallenge);
      setOtpInput("");
      showAuthNotice("Verification code sent. Check your email.");
    } catch (cause) {
      setEmailError(registrationError(cause));
    } finally {
      setAuthBusy(false);
    }
  }

  async function handleVerifyCode(event: FormEvent) {
    event.preventDefault();
    if (!onVerifyEmailCode || !pendingChallenge) return;
    setAuthBusy(true);

    try {
      await onVerifyEmailCode(pendingChallenge, otpInput.trim());
      await writePendingChallenge(null);
      setPendingChallenge(null);
      setOtpInput("");
    } catch (cause) {
      showAuthError(registrationError(cause));
    } finally {
      setAuthBusy(false);
    }
  }

  async function handleResendCode() {
    if (!onStartEmailSignIn || !pendingChallenge) return;
    setAuthBusy(true);

    try {
      const next = await onStartEmailSignIn(pendingChallenge.email);
      if (!next) return;
      if (next.mode === "register") {
        await openRegistrationTab(next.email, next.tabOpened);
        return;
      }
      const nextChallenge = challengeFromStartResult(next)!;
      await writePendingChallenge(nextChallenge);
      setPendingChallenge(nextChallenge);
      setOtpInput("");
      showAuthNotice("A new verification code was requested.");
    } catch (cause) {
      showAuthError(registrationError(cause));
    } finally {
      setAuthBusy(false);
    }
  }

  async function handleChangeEmail() {
    await writePendingChallenge(null);
    setPendingChallenge(null);
    setOtpInput("");
  }

  async function handleSignOut() {
    if (!onSignOut) return;
    setAuthBusy(true);

    try {
      await onSignOut();
    } catch (cause) {
      showAuthError(
        cause instanceof Error && cause.message
          ? cause.message
          : "Couldn’t sign out. Try again.",
      );
    } finally {
      setAuthBusy(false);
    }
  }

  const displayEmail = accountEmail ?? trustedBrowserEmail;
  const checkingVault =
    stateName === "empty" &&
    !trustedBrowserEmail &&
    Boolean(accountEmail) &&
    hasVaultApi &&
    emptyVaultStatus === "checking";
  const needsVaultSetup =
    stateName === "empty" &&
    !trustedBrowserEmail &&
    Boolean(accountEmail) &&
    (!hasVaultApi || emptyVaultStatus === "setup");
  const showPassword =
    stateName === "locked" ||
    (stateName === "empty" &&
      (Boolean(trustedBrowserEmail) ||
        (hasVaultApi &&
          Boolean(accountEmail) &&
          !needsVaultSetup &&
          !checkingVault)));

  if (stateName === undefined || checkingVault) {
    return (
      <main
        data-theme={theme}
        className="pl-autofill-theme pl-auth popup-auth flex items-center justify-center bg-bg text-fg"
      >
        <PassLumaLoader size="md" label="Checking vault status…" />
      </main>
    );
  }

  return (
    <main
      data-theme={theme}
      className="pl-autofill-theme pl-auth flex popup-auth flex-col justify-between overflow-y-auto bg-bg px-6 pt-6 pb-5 text-fg"
    >
      <div className="popup-auth-content">
        <AuthBrand />

        {showPassword && (
          <div className="popup-auth-flow">
            <div className="popup-auth-account">
              <button
                type="button"
                popoverTarget="popup-account-options"
                disabled={busy || authBusy}
                className="popup-auth-account-trigger"
              >
                <span className="truncate">
                  {displayEmail ?? "Encrypted vault"}
                </span>
                <ChevronDown className="h-4 w-4 shrink-0" aria-hidden="true" />
              </button>
              <div
                id="popup-account-options"
                popover="auto"
                className="popup-auth-account-options"
              >
                {trustedBrowserEmails.length > 0 && !accountEmail
                  ? trustedBrowserEmails.map((email) => {
                      const active =
                        email.toLowerCase() === displayEmail?.toLowerCase();
                      return (
                        <button
                          key={email}
                          type="button"
                          className="popup-copy-item flex items-center justify-between gap-2"
                          disabled={busy || authBusy}
                          onClick={(event) => {
                            event.currentTarget
                              .closest<HTMLElement>("[popover]")
                              ?.hidePopover();
                            onSelectRememberedAccount?.(email);
                          }}
                        >
                          <span className="truncate" title={email}>
                            {email}
                          </span>
                          {active && (
                            <Check
                              className="h-3.5 w-3.5 shrink-0 text-accent-text"
                              aria-hidden="true"
                            />
                          )}
                        </button>
                      );
                    })
                  : displayEmail && (
                      <p
                        className="m-0 truncate px-3 py-2 text-sm"
                        title={displayEmail}
                      >
                        {displayEmail}
                      </p>
                    )}
                {(trustedBrowserEmail || (accountEmail && onSignOut)) && (
                  <button
                    type="button"
                    className="popup-copy-item"
                    disabled={busy || authBusy}
                    onClick={(event) => {
                      event.currentTarget
                        .closest<HTMLElement>("[popover]")
                        ?.hidePopover();
                      if (accountEmail) void handleSignOut();
                      else {
                        setEmailInput("");
                        setForceEmailVerification(false);
                        onUseEmailVerification();
                      }
                    }}
                  >
                    Use another account
                  </button>
                )}
                {hasAccounts && (
                  <a
                    href="account.html#register"
                    target="_blank"
                    rel="noreferrer"
                    className="popup-copy-item"
                  >
                    Create an account
                  </a>
                )}
              </div>
            </div>

            <h1 className="mt-1.5 mb-3.5 text-heading font-medium">
              Enter your Master Password
            </h1>

            <div className="popup-auth-password">
              <form
                onSubmit={async (event) => {
                  const email = await onUnlock(event);
                  if (!email) return;
                  setForceEmailVerification(true);
                  await requestEmailCode(email);
                }}
                className="space-y-3"
              >
                <PasswordInput
                  aria-label="Master Password"
                  aria-invalid={error ? true : undefined}
                  id="popup-master-password"
                  required
                  autoFocus
                  autoComplete="current-password"
                  maxLength={1024}
                  value={password}
                  onChange={(event) => onPasswordChange(event.target.value)}
                  disabled={busy}
                  className="h-11"
                />

                <label className="flex items-center gap-2.5 text-sm text-muted hover:text-fg cursor-pointer select-none">
                  <Checkbox
                    checked={keepUnlocked}
                    onChange={(event) =>
                      onToggleKeepUnlocked(event.currentTarget.checked)
                    }
                    disabled={busy}
                  />
                  <span>Keep me logged in for 14 days</span>
                </label>

                <div className="popup-auth-actions flex flex-col gap-2.5">
                  <Button
                    type="submit"
                    variant="primary"
                    className="w-full min-h-10"
                    disabled={busy || password.length === 0}
                  >
                    {busy ? "Logging in…" : "Log in"}
                  </Button>
                  {safariBiometricsAvailable && onBiometricUnlock && (
                    <Button
                      type="button"
                      variant="neutral"
                      className="w-full min-h-10"
                      disabled={busy || authBusy}
                      onClick={() => void onBiometricUnlock()}
                    >
                      Unlock with Touch ID
                    </Button>
                  )}
                  {hasVaultApi ? (
                    <a
                      href="vault.html#recover"
                      target="_blank"
                      rel="noreferrer"
                      className={buttonVariants({
                        variant: "neutral",
                        size: "md",
                        className: "w-full min-h-10",
                      })}
                    >
                      Forgot password?
                    </a>
                  ) : (
                    <a
                      href="vault.html"
                      target="_blank"
                      rel="noreferrer"
                      className={buttonVariants({
                        variant: "neutral",
                        size: "md",
                        className: "w-full min-h-10",
                      })}
                    >
                      Open vault
                    </a>
                  )}
                </div>
              </form>
            </div>
          </div>
        )}

        {needsVaultSetup && (
          <div className="space-y-4 text-center">
            <p className="text-xs text-muted">{accountEmail}</p>
            <div className="space-y-1.5">
              <h1 className="m-0 text-xl font-medium text-heading">
                Finish setting up your vault
              </h1>
              {hasVaultApi && (
                <p className="m-0 text-xs text-muted">
                  Create your master password in the vault tab to get started.
                </p>
              )}
            </div>
            <div className="space-y-2">
              <a
                href="vault.html"
                target="_blank"
                rel="noreferrer"
                className={buttonVariants({
                  variant: "primary",
                  className: "w-full min-h-10",
                })}
              >
                Open vault
              </a>
              {onSignOut && (
                <Button
                  type="button"
                  variant="secondary"
                  className="w-full min-h-10"
                  disabled={busy || authBusy}
                  onClick={() => void handleSignOut()}
                >
                  Use another account
                </Button>
              )}
            </div>
          </div>
        )}

        {stateName === "empty" &&
          !displayEmail &&
          inlineSignIn &&
          hasAccounts && (
            <div className="popup-auth-flow space-y-5">
              {pendingChallenge ? (
                <>
                  <div className="space-y-1 text-center">
                    <h1 className="m-0 text-xl font-medium text-heading">
                      Enter your verification code
                    </h1>
                    <p className="m-0 text-xs text-muted">
                      Check your inbox (expires after 15 minutes).
                    </p>
                    <p className="m-0 pt-1 text-xs text-fg truncate">
                      {pendingChallenge.email}
                    </p>
                    <button
                      type="button"
                      disabled={authBusy}
                      onClick={() => void handleChangeEmail()}
                      className="pl-auth-link text-xs"
                    >
                      Log in with a different account
                    </button>
                  </div>

                  <form
                    onSubmit={(event) => void handleVerifyCode(event)}
                    className="space-y-3"
                  >
                    <Input
                      floatingLabel="Verification code"
                      id="popup-otp"
                      type="text"
                      required
                      autoFocus
                      inputMode="numeric"
                      pattern="[0-9]+"
                      autoComplete="one-time-code"
                      autoCapitalize="none"
                      autoCorrect="off"
                      spellCheck={false}
                      placeholder="Verification code"
                      value={otpInput}
                      onChange={(event) => setOtpInput(event.target.value)}
                      disabled={authBusy}
                      className="h-11 text-center font-mono tracking-[0.2em]"
                    />

                    <Button
                      type="submit"
                      variant="primary"
                      className="w-full min-h-10"
                      disabled={authBusy}
                    >
                      {authBusy ? "Verifying…" : "Verify & continue"}
                    </Button>

                    <div className="flex items-center justify-between gap-2 text-xs">
                      <Button
                        type="button"
                        size="sm"
                        variant="ghost"
                        disabled={authBusy}
                        onClick={() => void handleResendCode()}
                      >
                        Resend code
                      </Button>
                      <a
                        href="account.html#sign-in"
                        target="_blank"
                        rel="noreferrer"
                        className="text-muted hover:text-fg px-2 py-1"
                      >
                        Open full tab
                      </a>
                    </div>
                  </form>
                </>
              ) : (
                <>
                  <div className="space-y-1 text-center">
                    <h1 className="m-0 text-xl font-medium text-heading">
                      Sign in to PassLuma
                    </h1>
                    <p className="m-0 text-xs text-muted">
                      Enter your email to unlock or set up your vault.
                    </p>
                  </div>

                  <form
                    onSubmit={(event) => void handleStartSignIn(event)}
                    className="space-y-3"
                  >
                    <Input
                      floatingLabel="Email address"
                      id="popup-email"
                      type="email"
                      required
                      autoFocus
                      autoComplete="email"
                      autoCapitalize="none"
                      autoCorrect="off"
                      spellCheck={false}
                      placeholder="Enter your email address"
                      value={emailInput}
                      error={emailError}
                      onChange={(event) => {
                        setEmailInput(event.target.value);
                        setEmailError(undefined);
                      }}
                      disabled={authBusy}
                      className="h-11"
                    />


                    <div className="popup-auth-actions space-y-2">
                      <Button
                        type="submit"
                        variant="primary"
                        className="w-full min-h-10"
                        disabled={authBusy}
                      >
                        {import.meta.env.BROWSER === "safari"
                          ? authBusy ? "Opening sign-in…" : "Continue in Safari"
                          : authBusy ? "Sending code…" : "Continue with email"}
                      </Button>
                      {trustedBrowserEmails.length > 0 && (
                        <button
                          type="button"
                          disabled={authBusy}
                          onClick={() => {
                            setForceEmailVerification(false);
                            onSelectRememberedAccount?.(
                              trustedBrowserEmails[0]!,
                            );
                          }}
                          className="pl-auth-link block w-full text-center text-xs pt-1"
                        >
                          Select a saved account
                        </button>
                      )}
                      <div className="flex items-center justify-center gap-2 pt-1 text-sm text-muted">
                        <span>New to PassLuma?</span>
                        <a
                          href="account.html#register"
                          target="_blank"
                          rel="noreferrer"
                          className="pl-auth-link"
                        >
                          Create an account
                        </a>
                      </div>
                    </div>
                  </form>
                </>
              )}
            </div>
          )}

        {stateName === "empty" &&
          !displayEmail &&
          (!inlineSignIn || !hasAccounts) && (
            <div className="popup-auth-flow space-y-5">
              <div className="space-y-1.5 text-center">
                <h1 className="m-0 text-xl font-medium text-heading">
                  Sign in to PassLuma
                </h1>
                <p className="m-0 text-xs text-muted leading-relaxed">
                  Verify with your email, then protect your local vault with a
                  master password.
                </p>
              </div>

              <div className="popup-auth-actions space-y-2">
                <a
                  href="account.html"
                  target="_blank"
                  rel="noreferrer"
                  className={buttonVariants({
                    variant: "primary",
                    size: "md",
                    className: "w-full min-h-10",
                  })}
                >
                  Open account
                </a>
                <a
                  href="vault.html"
                  target="_blank"
                  rel="noreferrer"
                  className={buttonVariants({
                    variant: "neutral",
                    size: "md",
                    className: "w-full min-h-10",
                  })}
                >
                  Open vault
                </a>
              </div>
            </div>
          )}
      </div>
    </main>
  );
}
