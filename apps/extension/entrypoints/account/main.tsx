import {
  ActionToastViewport,
  useActionToast,
} from "../../components/action-toast";
import { browser } from "wxt/browser";
import { useEffect, useState, type FormEvent } from "react";
import { createRoot } from "react-dom/client";
import { KeyRound, LogOut } from "lucide-react";
import {
  Button,
  buttonVariants,
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
  Input,
  PassLumaMark,
  PassLumaLoader,
  StatusBanner,
} from "@passluma/ui";
import { AuthScreenShell } from "../../components/auth-screen-shell";
import { AccountSelector } from "../../components/account-selector";
import {
  EmailAuthError,
  registration,
  registrationError,
} from "../../lib/registration";
import {
  safariEnsureOriginPermission,
  safariEnsureOriginPermissions,
  safariSupportsNativeNetwork,
} from "../../lib/safari-native-bridge";
import { accountSession, type AccountView } from "../../lib/account-session";
import {
  applyThemePreference,
  readPreferences,
  subscribePreferences,
} from "../../lib/preferences";
import { completeSignOutFlow, startSignOutFlow } from "../../lib/sign-out";
import {
  requestVault,
  type SignOutMode,
  type SignOutStatus,
} from "../../lib/vault-messages";
import { EnrollmentError } from "../../lib/device-enrollment";
import type { EmailChallenge } from "../../lib/inline-auth";
import {
  readPendingChallenge,
  writePendingChallenge,
} from "../../lib/popup-challenge";
import {
  AccountManagementCard,
  AdditionalDevicesCard,
  ProfileStatusControl,
} from "./account-panels";
import { ExtensionErrorBoundary } from "../../components/error-boundary";
import { SignOutDialog } from "../../components/sign-out-dialog";
import "../styles/app.css";

const config = __PASSLUMA_AUTH__;
const signup = config && registration(config);
const accounts = config && accountSession(config);

function DeviceEnrollment({ sessionId }: { sessionId: string }) {
  const [pending, setPending] = useState(false);
  const [registered, setRegistered] = useState(false);
  const showToast = useActionToast();
  const showError = useActionToast("error");
  async function enroll() {
    setPending(true);

    try {
      await accounts!.enroll(sessionId);
      setRegistered(true);
      showToast("This browser is registered.");
    } catch (cause) {
      showError(
        cause instanceof EnrollmentError
          ? cause.message
          : "Couldn’t register this browser. Try again.",
      );
    } finally {
      setPending(false);
    }
  }
  if (registered) return null;
  return (
    <div className="space-y-2">
      <Button
        variant="primary"
        disabled={pending}
        onClick={() => void enroll()}
      >
        Continue on this browser
      </Button>
      {pending && (
        <StatusBanner tone="info">Registering this browser…</StatusBanner>
      )}
    </div>
  );
}

function readAccountRoute(inlineEnabled: boolean) {
  const hash = window.location.hash;
  const params = new URLSearchParams(window.location.search);
  const rawEmail = params.get("email")?.trim() ?? "";
  const codeSent = params.get("codeSent") === "1";
  if (hash === "#register") {
    if (rawEmail && codeSent) {
      return {
        screen: "confirm" as const,
        email: rawEmail,
        message: "Check your inbox for a confirmation code.",
      };
    }
    return {
      screen: "register" as const,
      email: rawEmail,
      message: "",
    };
  }
  if (hash === "#sign-in" && inlineEnabled) {
    return {
      screen: "signin" as const,
      email: rawEmail,
      message: "",
    };
  }
  return {
    screen: "welcome" as const,
    email: "",
    message: "",
  };
}

function Account() {
  const wantsFreshSignIn = window.location.hash === "#sign-in";
  const forceEmailReverify =
    new URLSearchParams(window.location.search).get("reverify") === "1";
  const [initialRoute] = useState(() =>
    readAccountRoute(Boolean(config?.inlineSignIn)),
  );
  const [screen, setScreen] = useState<
    "welcome" | "register" | "confirm" | "signin" | "signincode"
  >(initialRoute.screen);
  const [email, setEmail] = useState(initialRoute.email);
  const [rememberedEmails, setRememberedEmails] = useState<string[]>([]);
  const [useOtherAccount, setUseOtherAccount] = useState(() =>
    Boolean(
      initialRoute.email ||
        new URLSearchParams(window.location.search).get("request") ||
        forceEmailReverify,
    ),
  );
  const [confirmedEmail, setConfirmedEmail] = useState("");
  const [challenge, setChallenge] = useState<EmailChallenge>();
  const [cachedVault, setCachedVault] = useState(false);
  const [openingVault, setOpeningVault] = useState(false);
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const showMessage = useActionToast();
  useEffect(() => {
    showMessage(initialRoute.message);
  }, [initialRoute.message, showMessage]);

  useEffect(() => {
    if (
      window.location.hash !== "#sign-in" ||
      new URLSearchParams(window.location.search).get("codeSent") !== "1" ||
      !config?.inlineSignIn
    ) {
      return;
    }
    void readPendingChallenge().then((loaded) => {
      if (!loaded) return;
      setScreen("signincode");
      setEmail(loaded.email);
      setChallenge(loaded);
      showMessage("Check your inbox for a verification code.");
    });
  }, [showMessage]);
  const showError = useActionToast("error");
  const [signOutPrompt, setSignOutPrompt] = useState<SignOutStatus | null>(
    null,
  );

  const [session, setSession] = useState<AccountView | null>(null);
  const [ready, setReady] = useState(!accounts);
  const [hasRememberedBrowser, setHasRememberedBrowser] = useState(false);
  const isExplicitAuthFlow =
    screen === "signin" ||
    screen === "signincode" ||
    screen === "register" ||
    screen === "confirm";
  const redirectToVault = Boolean(
    config?.browserSignIn &&
    ready &&
    !wantsFreshSignIn &&
    ((session && !isExplicitAuthFlow) ||
      (hasRememberedBrowser &&
        screen === "welcome" &&
        !confirmedEmail &&
        !window.location.hash)),
  );

  useEffect(() => {
    if (redirectToVault) {
      window.location.replace(
        window.location.hash === "#pair-browser"
          ? "vault.html#pair"
          : "vault.html",
      );
    }
  }, [redirectToVault]);

  useEffect(() => {
    void readPreferences().then((prefs) => applyThemePreference(prefs.theme));
    if (config?.deviceEnrollment) {
      void requestVault({ action: "status" })
        .then((result) => {
          setCachedVault(
            "state" in result &&
              (result.state === "locked" || result.state === "unlocked"),
          );
        })
        .catch(() => {});
    }
    return subscribePreferences((prefs) => applyThemePreference(prefs.theme));
  }, []);

  useEffect(() => {
    const onHashChange = () => {
      const next = readAccountRoute(Boolean(config?.inlineSignIn));
      if (
        next.screen === "register" ||
        next.screen === "confirm" ||
        next.screen === "signin"
      ) {
        setScreen(next.screen);
        if (next.email) setEmail(next.email);
        setChallenge(undefined);
        setCode("");
        showMessage(next.message);
      }
    };
    window.addEventListener("hashchange", onHashChange);
    return () => window.removeEventListener("hashchange", onHashChange);
  }, [showMessage]);

  useEffect(() => {
    if (!accounts) return;
    const source = accounts;
    let version = 0;
    let timer: ReturnType<typeof setTimeout>;
    async function update() {
      const request = ++version;
      clearTimeout(timer);
      setSession((previous) =>
        previous && previous.expiresAt <= Date.now() ? null : previous,
      );
      try {
        const active = await source.current();
        const trustedList = active
          ? []
          : await source.trustedBrowserEmails().catch(() => []);
        if (version !== request) return;
        setSession(active);
        setRememberedEmails(trustedList);
        setHasRememberedBrowser(trustedList.length > 0);
        if (active)
          timer = setTimeout(
            update,
            Math.max(0, active.expiresAt - Date.now()),
          );
      } catch {
        if (version !== request) return;
        setSession(null);
        setHasRememberedBrowser(false);
        showError(
          "Couldn’t read the account session. Reopen the account page.",
        );
      } finally {
        if (version === request) setReady(true);
      }
    }
    const unsubscribe = source.subscribe(() => {
      if (config?.deviceEnrollment) {
        void requestVault({ action: "status" })
          .then((result) => {
            setCachedVault(
              "state" in result &&
                (result.state === "locked" || result.state === "unlocked"),
            );
          })
          .catch(() => {});
      }
      void update();
    });
    window.addEventListener("focus", update);
    void update();
    return () => {
      version++;
      clearTimeout(timer);
      unsubscribe();
      window.removeEventListener("focus", update);
    };
  }, []);

  async function run(
    action: () => Promise<void>,
    describe: (cause: unknown) => string = registrationError,
  ) {
    setBusy(true);

    try {
      await action();
    } catch (cause) {
      console.error(
        "[PassLuma account]",
        cause instanceof Error ? cause.name : typeof cause,
      );
      showError(describe(cause));
    } finally {
      setBusy(false);
    }
  }

  function navigate(next: typeof screen) {
    if (window.location.search && next !== "confirm") {
      const targetHash =
        next === "register" ? "#register" : next === "signin" ? "#sign-in" : "";
      window.history.replaceState(null, "", "account.html" + targetHash);
    }
    setScreen(next);
    setConfirmedEmail("");
    setChallenge(undefined);
    setCode("");
  }

  async function openVaultAfterSignIn(
    active: AccountView,
    allowEnrollment = true,
  ) {
    if (!accounts || !config?.deviceEnrollment) return;
    let destination = "vault.html";
    if (config.browserSignIn && wantsFreshSignIn) {
      const vault = await requestVault({ action: "status" }).catch(
        () => undefined,
      );
      if (
        vault &&
        typeof vault === "object" &&
        "state" in vault &&
        vault.state === "unlocked"
      ) {
        const locked = await requestVault({ action: "lock" }).catch(
          () => undefined,
        );
        if (locked && typeof locked === "object" && "error" in locked) {
          throw new Error(locked.error);
        }
      }
    }
    if (config.vaultApi && !config.browserSignIn && allowEnrollment) {
      try {
        await accounts.checkDevice(active.sessionId);
      } catch (cause) {
        if (
          cause instanceof EnrollmentError &&
          cause.code === "browser_unregistered"
        ) {
          try {
            await accounts.enroll(active.sessionId);
          } catch (failure) {
            if (
              failure instanceof EnrollmentError &&
              failure.code === "first_device_exists"
            )
              destination += "#pair";
          }
        }
      }
    }
    window.location.replace(destination);
  }

  useEffect(() => {
    const id = new URLSearchParams(window.location.search).get("request");
    if (!id || screen !== "signin" || !accounts) return;
    window.history.replaceState(null, "", "account.html#sign-in");
    const key = `passluma.signIn.${id}`;
    void run(async () => {
      const pending = (await browser.storage.session.get(key))[key] as
        | { email: string; expiresAt: number }
        | undefined;
      await browser.storage.session.remove(key);
      if (pending && pending.expiresAt > Date.now() && typeof pending.email === "string") {
        await submitEmail(pending.email, { interactive: false });
      }
    });
  }, []);

  function submit(event: FormEvent) {
    event.preventDefault();
    void submitEmail(email, { interactive: true });
  }

  async function submitEmail(
    address: string,
    options?: { interactive?: boolean },
  ) {
    if (!signup) return;
    const normalizedEmail = address.trim();
    setEmail(normalizedEmail);
    await run(
      async () => {
        if (screen === "signin" && accounts) {
          if (config?.browserSignIn && !forceEmailReverify) {
            const trustedList = await accounts
              .trustedBrowserEmails()
              .catch(() => []);
            const matched = trustedList.find(
              (entry) => entry.toLowerCase() === normalizedEmail.toLowerCase(),
            );
            if (matched) {
              window.location.replace(
                `vault.html?account=${encodeURIComponent(matched)}`,
              );
              return;
            }
          }
          const allAllowed = await safariEnsureOriginPermissions(
            [config?.turnstileVerifyUrl, config?.profileEndpoint],
            options,
          );
          const turnstileAllowed =
            allAllowed ||
            ((await safariEnsureOriginPermission(
              config?.turnstileVerifyUrl,
              options,
            )) &&
              (await safariSupportsNativeNetwork()));
          if (!turnstileAllowed) {
            throw new EmailAuthError(
              "SafariSiteAccessRequiredException",
              "Allow PassLuma on passluma.com in Safari Settings to complete security verification.",
            );
          }
          const next = await accounts.startInlineSignIn(normalizedEmail);
          if (next.mode === "verify") {
            navigate("signincode");
            setEmail(next.email);
            setChallenge({
              email: next.email,
              verify: true,
              ...(next.challengeToken
                ? { challengeToken: next.challengeToken }
                : {}),
            });
            showMessage("Check your inbox for a verification code.");
          } else if (next.mode === "register") {
            window.history.replaceState(null, "", "account.html#register");
            navigate("confirm");
            setEmail(next.email);
            showMessage("Check your inbox for a confirmation code.");
          } else {
            navigate("signincode");
            setChallenge(next.challenge);
          }
        } else if (screen === "signincode" && accounts && challenge) {
          setOpeningVault(true);
          try {
            const signedIn = await accounts.completeInlineSignIn(
              challenge,
              code,
            );
            await writePendingChallenge(null);
            await openVaultAfterSignIn(signedIn);
          } catch (cause) {
            setOpeningVault(false);
            throw cause;
          }
        } else if (screen === "register") {
          await signup.start(normalizedEmail);
          navigate("confirm");
          showMessage("Check your inbox for a confirmation code.");
        } else {
          const confirmation = await signup.confirm(normalizedEmail, code);
          if (config?.inlineSignIn && accounts) {
            setOpeningVault(true);
            try {
              if (!confirmation) throw new Error("Signup session unavailable");
              await openVaultAfterSignIn(
                await accounts.continueSignup(normalizedEmail, confirmation),
              );
            } catch {
              setOpeningVault(false);
              navigate("signin");
              showMessage("Email confirmed. Sign in here to continue.");
            }
            return;
          }
          navigate("welcome");
          if (config?.vaultApi) {
            setConfirmedEmail(normalizedEmail.toLowerCase());
            showMessage(
              "Email confirmed. Continue to sign in and set up PassLuma on this browser.",
            );
          } else {
            showMessage("Email confirmed. Sign in to open your vault.");
          }
        }
      },
      (cause) => registrationError(cause),
    );
  }

  async function login(force = wantsFreshSignIn) {
    if (!accounts) return;
    if (config?.inlineSignIn) {
      if (
        !force &&
        !confirmedEmail &&
        (await accounts.trustedBrowserEmail().catch(() => undefined))
      ) {
        window.location.assign("vault.html");
        return;
      }
      navigate("signin");
      return;
    }
    setOpeningVault(Boolean(config?.deviceEnrollment));
    void run(
      async () => {
        const signedIn = await accounts.login({ force });
        await openVaultAfterSignIn(
          signedIn,
          !confirmedEmail || signedIn.email.toLowerCase() === confirmedEmail,
        );
      },
      () => {
        setOpeningVault(false);
        return "Sign-in didn’t finish. Try again when you’re ready.";
      },
    );
  }

  if (!config) {
    return (
      <AuthScreenShell>
        <h1>Account service unavailable</h1>
        <p className="text-muted">
          Sign-in is available in builds connected to the PassLuma account
          service.
        </p>
      </AuthScreenShell>
    );
  }

  if (!ready || openingVault || redirectToVault) {
    return (
      <PassLumaLoader
        fullScreen
        label={
          openingVault || redirectToVault
            ? "Opening your vault…"
            : "Checking your account…"
        }
      />
    );
  }

  if (session && !isExplicitAuthFlow && !wantsFreshSignIn) {
    return (
      <div className="min-h-dvh bg-bg text-fg py-8 px-4">
        <main className="mx-auto max-w-4xl space-y-6">
          <div className="pl-page-header">
            <div className="flex items-center gap-3">
              <PassLumaMark size={34} />
              <div>
                <h1 className="pl-page-title">Account</h1>
                <p className="text-sm text-muted m-0">
                  Signed in as {session.email}.
                </p>
              </div>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              {config.deviceEnrollment && (
                <a
                  className={buttonVariants({ variant: "primary", size: "md" })}
                  href="vault.html"
                >
                  <KeyRound className="h-4 w-4" aria-hidden="true" />
                  Open vault
                </a>
              )}
              <Button
                id="sign-out"
                variant="secondary"
                disabled={busy}
                onClick={() =>
                  void run(
                    async () => {
                      const outcome = await startSignOutFlow();
                      if (outcome.kind === "error")
                        throw new Error(outcome.message);
                      if (outcome.kind === "prompt") {
                        setSignOutPrompt(outcome.status);
                        return;
                      }
                      setCachedVault(false);
                      if (!outcome.tokenRevoked) {
                        showError(
                          "Signed out in this browser. The service could not confirm token revocation.",
                        );
                      }
                    },
                    (cause) =>
                      cause instanceof Error && cause.message
                        ? cause.message
                        : "Couldn’t clear your session. Try signing out again.",
                  )
                }
              >
                <LogOut className="h-4 w-4" aria-hidden="true" />
                Sign out
              </Button>
            </div>
          </div>
          <SignOutDialog
            prompt={signOutPrompt}
            busy={busy}
            onChoose={(mode: SignOutMode) =>
              void (async () => {
                setBusy(true);

                try {
                  const outcome = await completeSignOutFlow(mode);
                  if (outcome.kind === "error") {
                    showError(outcome.message);
                    return;
                  }
                  setSignOutPrompt(null);
                  setCachedVault(false);
                  if (!outcome.tokenRevoked) {
                    showError(
                      "Signed out in this browser. The service could not confirm token revocation.",
                    );
                  }
                } catch {
                  showError("Couldn’t sign out. Try again.");
                } finally {
                  setBusy(false);
                }
              })()
            }
            onCancel={() => {
              setSignOutPrompt(null);
            }}
          />

          {!config.browserSignIn && (
            <Card>
              <CardHeader>
                <CardTitle>Browser access</CardTitle>
                <CardDescription>
                  {config.vaultApi
                    ? "Open your vault to check this browser’s access."
                    : config.deviceSessions
                      ? "To set up a new account, continue on this browser. If you already use PassLuma elsewhere, request approval below."
                      : "You’re signed in across PassLuma tabs in this browser."}
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                {config.profileEndpoint && (
                  <ProfileStatusControl
                    key={session.sessionId}
                    accounts={accounts!}
                    sessionId={session.sessionId}
                  />
                )}
                {config.deviceEnrollment && !config.vaultApi && (
                  <DeviceEnrollment
                    key={session.sessionId}
                    sessionId={session.sessionId}
                  />
                )}
              </CardContent>
            </Card>
          )}

          {config.deviceSessions && !config.browserSignIn && (
            <AdditionalDevicesCard
              key={session.sessionId}
              accounts={accounts!}
              sessionId={session.sessionId}
              showTotpInput={Boolean(config?.accountManagement)}
              focusOnPairHash
            />
          )}

          {config.accountManagement && (
            <AccountManagementCard
              key={`manage-${session.sessionId}`}
              accounts={accounts!}
              sessionId={session.sessionId}
              email={session.email}
            />
          )}

          {config.browserSignIn && !cachedVault && (
            <a
              href="vault.html#recover"
              className="text-sm text-accent-text hover:underline"
            >
              Recover vault with a recovery key
            </a>
          )}

        </main>
      </div>
    );
  }

  return (
    <AuthScreenShell
      headerAction={
        screen === "register" || screen === "confirm" ? (
          <>
            <span className="text-muted hidden sm:inline">
              Already use PassLuma?
            </span>
            <Button
              variant="primary"
              size="sm"
              disabled={busy}
              onClick={() => void login()}
            >
              Log in
            </Button>
          </>
        ) : !confirmedEmail ? (
          <>
            <span className="text-muted hidden sm:inline">
              New to PassLuma?
            </span>
            <Button
              variant="primary"
              size="sm"
              disabled={busy}
              onClick={() => navigate("register")}
            >
              Create an account
            </Button>
          </>
        ) : undefined
      }
    >
      <div className="space-y-2">
        <h1 className="text-2xl font-medium tracking-tight text-heading m-0">
          {screen === "welcome"
            ? confirmedEmail
              ? "Set up your vault"
              : "Sign in to PassLuma"
            : screen === "register"
              ? "Start using PassLuma for free"
              : screen === "confirm"
                ? "Confirm your email"
                : screen === "signincode"
                  ? "Verify your email"
                  : "Sign in to PassLuma"}
        </h1>
        {screen !== "welcome" && (
          <p className="text-sm text-muted m-0">
            {screen === "register"
              ? "Enter the email you’d like to associate with your PassLuma account."
              : screen === "signin"
                ? "Enter your email to continue."
                : screen === "signincode"
                  ? "Enter the verification code sent to your email."
                  : config.inlineSignIn
                    ? "Enter the verification code sent to your email."
                    : "Enter the verification code sent to your email, then sign in."}
          </p>
        )}
      </div>

      {screen === "welcome" ? (
        <div className="space-y-4">
          <p className="text-sm text-muted m-0 leading-relaxed">
            {cachedVault
              ? "Unlock the vault saved in this browser with your master password."
              : "Sign in or create an account to open your encrypted vault."}
          </p>
          <div className="flex flex-wrap items-center gap-2.5 pt-1">
            {cachedVault && (
              <a
                href="vault.html"
                className={buttonVariants({
                  variant: "primary",
                  size: "md",
                })}
              >
                Open vault
              </a>
            )}
            <Button
              variant={cachedVault ? "secondary" : "primary"}
              onClick={() => void login()}
              disabled={busy}
            >
              {confirmedEmail
                ? "Continue to vault"
                : wantsFreshSignIn
                  ? "Sign in again"
                  : cachedVault
                    ? "Sign in online"
                    : "Sign in"}
            </Button>
            {confirmedEmail && (
              <Button
                variant="secondary"
                onClick={() => navigate("register")}
                disabled={busy}
              >
                Create an account
              </Button>
            )}
            {config.deviceEnrollment &&
              !cachedVault &&
              !config.inlineSignIn &&
              !config.vaultApi && (
                <a
                  href="vault.html"
                  className={buttonVariants({
                    variant: "ghost",
                    size: "md",
                  })}
                >
                  Open local vault
                </a>
              )}
          </div>
        </div>
      ) : screen === "signin" &&
        !useOtherAccount &&
        !forceEmailReverify &&
        rememberedEmails.length > 0 ? (
        <div className="space-y-5">
          <AccountSelector
            accounts={rememberedEmails}
            selectedEmail={rememberedEmails[0]!}
            disabled={busy}
            onSelectAccount={(selected) => {
              window.location.replace(
                `vault.html?account=${encodeURIComponent(selected)}`,
              );
            }}
            onUseOtherAccount={() => {
              setEmail("");
              setUseOtherAccount(true);
            }}
          />
        </div>
      ) : (
        <form onSubmit={submit} className="space-y-5">
          {screen === "signincode" ? (
            <div className="pl-auth-account">
              <p className="text-fg [overflow-wrap:anywhere]">{email}</p>
              <button
                type="button"
                disabled={busy}
                onClick={() => {
                  setUseOtherAccount(rememberedEmails.length === 0);
                  navigate("signin");
                }}
                className="pl-auth-link"
              >
                Log in with a different account
              </button>
            </div>
          ) : (
            <div className="space-y-1.5">
              <Input
                floatingLabel="Email address"
                id="account-email"
                name="email"
                type="email"
                autoComplete="username"
                enterKeyHint={screen === "confirm" ? undefined : "next"}
                autoCapitalize="none"
                autoCorrect="off"
                spellCheck={false}
                placeholder="Enter your email address…"
                required
                autoFocus={screen === "register" || screen === "signin"}
                value={email}
                readOnly={screen === "confirm"}
                disabled={busy}
                className={screen === "confirm" ? "h-11 text-muted" : "h-11"}
                onChange={(e) => {
                  setEmail(e.target.value);
                }}
              />
              {screen === "signin" &&
                !forceEmailReverify &&
                rememberedEmails.length > 0 && (
                  <div className="pt-1">
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => setUseOtherAccount(false)}
                      className="pl-auth-link"
                    >
                      Select a saved account
                    </button>
                  </div>
                )}
            </div>
          )}
          {(screen === "confirm" || screen === "signincode") && (
            <div className="space-y-1.5">
              <Input
                floatingLabel="Confirmation code"
                id="account-code"
                name="code"
                autoComplete="one-time-code"
                enterKeyHint="done"
                autoCapitalize="none"
                autoCorrect="off"
                spellCheck={false}
                inputMode="numeric"
                pattern="[0-9]+"
                placeholder="Verification code"
                required
                autoFocus
                value={code}
                disabled={busy}
                className="h-11 font-mono tracking-[0.25em]"
                onChange={(e) => setCode(e.target.value)}
              />
            </div>
          )}

          <div className="flex flex-wrap items-center justify-between gap-2 pt-3">
            <div className="flex flex-wrap items-center gap-1">
              {(screen === "confirm" || screen === "signincode") && (
                <>
                  <Button
                    type="button"
                    variant="ghost"
                    size="sm"
                    disabled={busy}
                    onClick={() =>
                      navigate(screen === "confirm" ? "register" : "signin")
                    }
                  >
                    ← Back
                  </Button>
                  <Button
                    type="button"
                    variant="ghost"
                    size="sm"
                    disabled={busy || !email.trim()}
                    onClick={() =>
                      void run(async () => {
                        if (screen === "signincode" && accounts) {
                          const allowed =
                            await safariEnsureOriginPermission(
                              config?.turnstileVerifyUrl,
                            );
                          if (!allowed) {
                            throw new EmailAuthError(
                              "SafariSiteAccessRequiredException",
                              "Allow PassLuma on passluma.com in Safari Settings to complete security verification.",
                            );
                          }
                          const next = await accounts.startInlineSignIn(email);
                          if (next.mode === "verify") {
                            setChallenge({
                              email: next.email,
                              verify: true,
                              ...(next.challengeToken
                                ? { challengeToken: next.challengeToken }
                                : {}),
                            });
                          } else if (next.mode === "register") {
                            window.history.replaceState(
                              null,
                              "",
                              "account.html#register",
                            );
                            navigate("confirm");
                            setEmail(next.email);
                            showMessage(
                              "Check your inbox for a confirmation code.",
                            );
                            return;
                          } else {
                            setChallenge(next.challenge);
                          }
                        } else {
                          await signup!.resend(email);
                        }
                        setCode("");
                        showMessage(
                          "A new code was requested. Check your inbox.",
                        );
                      })
                    }
                  >
                    Resend code
                  </Button>
                </>
              )}
            </div>

            <Button type="submit" variant="primary" disabled={busy}>
              {screen === "register"
                ? busy
                  ? "Sending…"
                  : "Next"
                : screen === "signin"
                  ? busy
                    ? "Sending…"
                    : "Send sign-in code"
                  : screen === "signincode"
                    ? busy
                      ? "Signing in…"
                      : "Sign in"
                    : busy
                      ? "Confirming…"
                      : "Confirm email"}
            </Button>
          </div>
        </form>
      )}

    </AuthScreenShell>
  );
}

createRoot(document.getElementById("root")!).render(
  <ExtensionErrorBoundary>
    <ActionToastViewport>
      <Account />
    </ActionToastViewport>
  </ExtensionErrorBoundary>,
);
