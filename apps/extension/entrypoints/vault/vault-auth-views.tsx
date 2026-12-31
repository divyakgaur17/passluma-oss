import { useActionToast } from "../../components/action-toast";
import { useEffect, useState, type FormEvent } from "react";
import { AUTHENTICATOR_RECOVERY_CODE_LENGTH } from "@passluma/crypto";
import { validateMasterPasswordStrength } from "@passluma/vault-core";
import { browser } from "wxt/browser";
import { ArrowRight } from "lucide-react";
import {
  Button,
  buttonVariants,
  Card,
  CardDescription,
  Checkbox,
  FieldHint,
  Input,
  PassLumaLoader,
  PasswordInput,
  PasswordStrengthMeter,
  StatusBanner,
} from "@passluma/ui";
import { AuthScreenShell } from "../../components/auth-screen-shell";
import { AccountSelector } from "../../components/account-selector";
import type { EmailChallenge, EmailStartResult } from "../../lib/inline-auth";
import { registrationError } from "../../lib/registration";
import {
  requestVault,
  type VaultUnlockedStatus,
} from "../../lib/vault-messages";
import {
  isSafariExtensionRuntime,
  safariGetHostSyncState,
} from "../../lib/safari-native-bridge";

const VAULT_PENDING_AUTH_KEY = "passluma.vault.pendingAuth.v1";
const PENDING_AUTH_TTL_MS = 14 * 60 * 1000;

type PendingVaultAuth =
  | {
      kind: "verify";
      email: string;
      challengeToken?: string;
      expiresAt: number;
    }
  | { kind: "signin"; challenge: EmailChallenge; expiresAt: number }
  | { kind: "register"; email: string; expiresAt: number };

async function readPendingVaultAuth(): Promise<PendingVaultAuth | null> {
  try {
    const data = await browser.storage.session.get(VAULT_PENDING_AUTH_KEY);
    const saved = data[VAULT_PENDING_AUTH_KEY] as PendingVaultAuth | undefined;
    if (!saved || saved.expiresAt <= Date.now()) {
      if (saved) await browser.storage.session.remove(VAULT_PENDING_AUTH_KEY);
      return null;
    }
    if (saved.kind === "verify" && saved.email) {
      return saved;
    }
    if (
      saved.kind === "signin" &&
      saved.challenge?.email &&
      saved.challenge?.session
    ) {
      return saved;
    }
    if (saved.kind === "register" && saved.email) {
      return saved;
    }
    return null;
  } catch {
    return null;
  }
}

async function writePendingVaultAuth(
  value: PendingVaultAuth | null,
): Promise<void> {
  try {
    if (!value) {
      await browser.storage.session.remove(VAULT_PENDING_AUTH_KEY);
    } else {
      await browser.storage.session.set({
        [VAULT_PENDING_AUTH_KEY]: value,
      });
    }
  } catch {
    // Ignore storage session failure if unavailable.
  }
}

export function RecoveryDeviceLossPanel({
  sessionId,
  busy,
  setBusy,
  onRecovered,
  onError,
}: {
  sessionId: string;
  busy: boolean;
  setBusy: (value: boolean) => void;
  onRecovered: (status: VaultUnlockedStatus) => void;
  onError: (message: string) => void;
}) {
  const [step, setStep] = useState<"intro" | "key" | "help">("intro");
  const [recoveryKey, setRecoveryKey] = useState("");
  const [totpCode, setTotpCode] = useState("");

  async function recover(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    onError("");
    try {
      const res = await requestVault({
        action: "recover-device",
        sessionId,
        recoveryKey: recoveryKey.trim(),
        ...(totpCode.trim() ? { totpCode: totpCode.trim() } : {}),
      });
      if ("error" in res) onError(res.error);
      else if ("state" in res && res.state === "unlocked") onRecovered(res);
    } catch {
      onError(
        "Couldn’t reach PassLuma. Check your connection and try recovery again.",
      );
    } finally {
      setRecoveryKey("");
      setTotpCode("");
      setBusy(false);
    }
  }

  function cancel() {
    setRecoveryKey("");
    setTotpCode("");
    onError("");
    setStep("intro");
  }

  return (
    <Card className="pl-auth-help space-y-5">
      <div className="space-y-2">
        <h1 className="text-heading">
          {step === "intro"
            ? "Recover access to your vault"
            : step === "help"
              ? "Can’t find your recovery key?"
              : "Enter your recovery key"}
        </h1>
        <CardDescription>
          {step === "intro"
            ? "Have your recovery key ready before you start. Your email is verified. If you enabled two-factor authentication, you’ll also need an authenticator or 2FA recovery code."
            : step === "help"
              ? "If you can still unlock PassLuma in another browser, open Settings → Security there to generate a new key. Without your master password or recovery key, PassLuma cannot decrypt your passwords."
              : "Use the 52-character recovery key you saved from PassLuma. It unlocks your encrypted vault and authorizes this browser."}
        </CardDescription>
      </div>
      <div>
        {step === "intro" ? (
          <div className="flex flex-wrap gap-2">
            <Button onClick={() => setStep("key")}>Start recovery</Button>
            <Button variant="secondary" onClick={() => setStep("help")}>
              Lost your key?
            </Button>
          </div>
        ) : step === "help" ? (
          <Button variant="secondary" onClick={cancel}>
            Back to recovery
          </Button>
        ) : (
          <form onSubmit={(event) => void recover(event)} className="space-y-4">
            <div className="space-y-1.5">
              <Input
                floatingLabel="Recovery key"
                id="loss-recovery-key"
                type="text"
                required
                autoComplete="off"
                autoCorrect="off"
                autoCapitalize="none"
                spellCheck={false}
                value={recoveryKey}
                onChange={(event) => setRecoveryKey(event.target.value)}
                disabled={busy}
                placeholder="AAAA-BBBB-..."
                className="font-mono"
              />
            </div>
            <div className="space-y-1.5">
              <Input
                floatingLabel="Authenticator or recovery code"
                id="loss-totp-code"
                type="text"
                spellCheck={false}
                autoComplete="one-time-code"
                maxLength={AUTHENTICATOR_RECOVERY_CODE_LENGTH}
                value={totpCode}
                onChange={(event) => setTotpCode(event.target.value)}
                disabled={busy}
              />
            </div>
            <div className="pl-auth-submit flex-wrap">
              <Button
                type="button"
                variant="secondary"
                disabled={busy}
                onClick={cancel}
              >
                Cancel
              </Button>
              <Button type="submit" variant="primary" disabled={busy}>
                {busy ? "Recovering…" : "Recover and enroll this browser"}
              </Button>
            </div>
          </form>
        )}
      </div>
    </Card>
  );
}

export function VaultAuthShell({
  stateName,
  hasRecoveryKey,
  setup,
  transfer,
  browserPasswordSignIn,
  onBrowserSignInRetry,
  freshSignInNeeded,
  showSignInEntry,
  trustedBrowserEmail,
  trustedBrowserEmails,
  browserSignInFailed,
  showDeviceRecovery,
  emergencyDeviceRecovery,
  onVerifyBrowser,
  setupNote,
  checkingBrowser,
  canPairBrowser,
  needsBrowserApproval,
  onContinueBrowser,
  hasVaultApi,
  inlineSignIn,
  accountEmail,
  offlineSession,
  onStartEmailSignIn,
  onVerifyEmailCode,
  onConfirmSignupCode,
  onResendSignupCode,
  onSignOut,
  sessionId,
  busy,
  error,
  onUnlockSuccess,
  onStateChange,
  setBusy,
  setError,
}: {
  stateName: "empty" | "locked" | undefined;
  hasRecoveryKey?: boolean | undefined;
  setup: boolean;
  transfer: boolean;
  browserPasswordSignIn: boolean;
  onBrowserSignInRetry: () => void;
  freshSignInNeeded: boolean;
  showSignInEntry: boolean;
  trustedBrowserEmail: string | undefined;
  trustedBrowserEmails?: string[] | undefined;
  browserSignInFailed: boolean;
  showDeviceRecovery: boolean;
  emergencyDeviceRecovery: boolean;
  onVerifyBrowser?: (code: string) => Promise<void>;
  setupNote: string;
  checkingBrowser: boolean;
  canPairBrowser: boolean;
  needsBrowserApproval: boolean;
  onContinueBrowser?: () => void;
  hasVaultApi: boolean;
  inlineSignIn?: boolean;
  accountEmail?: string | undefined;
  offlineSession?: boolean;
  onStartEmailSignIn?: (email: string) => Promise<EmailStartResult>;
  onVerifyEmailCode?: (
    challenge: EmailChallenge,
    code: string,
  ) => Promise<void>;
  onConfirmSignupCode?: (email: string, code: string) => Promise<void>;
  onResendSignupCode?: (email: string) => Promise<void>;
  onSignOut?: () => void | Promise<void>;
  sessionId: string;
  busy: boolean;
  error: string;
  onUnlockSuccess: (next: VaultUnlockedStatus) => void;
  onStateChange: (next: { state: "empty" | "locked"; email?: string }) => void;
  setBusy: (value: boolean) => void;
  setError: (msg: string) => void;
}) {
  const [password, setPassword] = useState("");
  const [safariBiometricsAvailable, setSafariBiometricsAvailable] =
    useState(false);

  useEffect(() => {
    if (stateName !== "locked" || !isSafariExtensionRuntime()) {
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
  }, [stateName]);

  async function handleBiometricUnlock() {
    setBusy(true);
    setError("");
    try {
      const response = await requestVault({ action: "unlock-biometric" });
      if ("error" in response) {
        setError(response.error);
      } else if ("state" in response && response.state === "unlocked") {
        onUnlockSuccess(response);
      } else if ("state" in response) {
        onStateChange(response);
      }
    } catch {
      setError("Couldn’t reach the vault. Try again.");
    } finally {
      setBusy(false);
    }
  }
  const [confirmation, setConfirmation] = useState("");
  const [keepUnlocked, setKeepUnlocked] = useState(false);
  const [recoveryUnlockKey, setRecoveryUnlockKey] = useState("");
  const [unlockWithRecovery, setUnlockWithRecovery] = useState(
    () => hasVaultApi && window.location.hash === "#recover",
  );
  const [acknowledged, setAcknowledged] = useState(false);
  const [browserCode, setBrowserCode] = useState("");
  const [useBackupCode, setUseBackupCode] = useState(false);
  const [emailInput, setEmailInput] = useState("");
  const [emailCode, setEmailCode] = useState("");
  const [pendingAuth, setPendingAuth] = useState<PendingVaultAuth | null>(null);
  const [authBusy, setAuthBusy] = useState(false);
  const showAuthError = useActionToast("error");
  const showAuthNotice = useActionToast();

  const rememberedEmails =
    trustedBrowserEmails && trustedBrowserEmails.length > 0
      ? trustedBrowserEmails
      : trustedBrowserEmail
        ? [trustedBrowserEmail]
        : [];

  const [selectedTrustedEmail, setSelectedTrustedEmail] = useState<
    string | undefined
  >(() => {
    const requested = new URLSearchParams(window.location.search)
      .get("account")
      ?.trim();
    if (requested) {
      window.history.replaceState(null, "", "vault.html" + window.location.hash);
      return requested;
    }
    return undefined;
  });

  const activeTrustedEmail = (() => {
    if (rememberedEmails.length === 0) return undefined;
    if (selectedTrustedEmail) {
      const matched = rememberedEmails.find(
        (email) => email.toLowerCase() === selectedTrustedEmail.toLowerCase(),
      );
      if (matched) return matched;
    }
    return rememberedEmails[0];
  })();

  const [emailEntry, setEmailEntry] = useState<
    "select" | "switch" | "verify" | null
  >(null);
  const trustedSignIn =
    stateName === "empty" &&
    !sessionId &&
    !emailEntry &&
    window.location.hash !== "#recover"
      ? activeTrustedEmail
      : undefined;

  useEffect(() => {
    if (sessionId) setEmailEntry(null);
  }, [sessionId]);

  const signedInOfflineEmpty =
    stateName === "empty" && !sessionId && Boolean(offlineSession);
  const emailSignInAvailable = Boolean(inlineSignIn && onStartEmailSignIn);
  const showInlineEmailAuth =
    stateName === "empty" &&
    !sessionId &&
    !offlineSession &&
    !trustedSignIn &&
    emailSignInAvailable &&
    !onVerifyBrowser;
  const showPasswordForm =
    !onVerifyBrowser &&
    (stateName === "locked" || setup || transfer || Boolean(trustedSignIn));
  const canUnlockWithRecovery =
    !setup &&
    hasVaultApi &&
    !browserPasswordSignIn &&
    !trustedSignIn &&
    (hasRecoveryKey !== false || Boolean(sessionId));
  const effectiveRecoveryUnlock = unlockWithRecovery && canUnlockWithRecovery;

  useEffect(() => {
    if (!showInlineEmailAuth) return;
    void readPendingVaultAuth().then((saved) => {
      if (saved) {
        setPendingAuth(saved);
        setEmailInput(
          saved.kind === "signin" ? saved.challenge.email : saved.email,
        );
      }
    });
  }, [showInlineEmailAuth]);

  useEffect(() => {
    if (sessionId) {
      void writePendingVaultAuth(null);
      setPendingAuth(null);
      setEmailCode("");
    }
  }, [sessionId]);

  async function handleEmailStart(event: FormEvent) {
    event.preventDefault();
    if (!onStartEmailSignIn) return;
    const normalized = emailInput.trim();
    if (!normalized) return;
    if (emailEntry !== "verify") {
      const rememberedMatch = rememberedEmails.find(
        (email) => email.toLowerCase() === normalized.toLowerCase(),
      );
      if (rememberedMatch) {
        setSelectedTrustedEmail(rememberedMatch);
        setEmailEntry(null);
        setError("");
        return;
      }
    }
    await requestEmailCode(normalized);
  }

  async function requestEmailCode(normalized: string) {
    if (!onStartEmailSignIn) return;
    setEmailInput(normalized);
    setAuthBusy(true);

    setError("");

    try {
      const started = await onStartEmailSignIn(normalized);
      const expiresAt = Date.now() + PENDING_AUTH_TTL_MS;
      const nextPending: PendingVaultAuth =
        started.mode === "verify"
          ? {
              kind: "verify",
              email: started.email,
              ...(started.challengeToken
                ? { challengeToken: started.challengeToken }
                : {}),
              expiresAt,
            }
          : started.mode === "register"
            ? { kind: "register", email: started.email, expiresAt }
            : { kind: "signin", challenge: started.challenge, expiresAt };
      await writePendingVaultAuth(nextPending);
      setPendingAuth(nextPending);
      setEmailCode("");
    } catch (cause) {
      showAuthError(registrationError(cause));
    } finally {
      setAuthBusy(false);
    }
  }

  async function handleEmailCodeSubmit(event: FormEvent) {
    event.preventDefault();
    if (!pendingAuth) return;
    setAuthBusy(true);

    try {
      const trimmed = emailCode.trim();
      if (pendingAuth.kind === "verify") {
        if (!onVerifyEmailCode)
          throw new Error("Email verification unavailable.");
        await onVerifyEmailCode(
          {
            email: pendingAuth.email,
            verify: true,
            ...(pendingAuth.challengeToken
              ? { challengeToken: pendingAuth.challengeToken }
              : {}),
          },
          trimmed,
        );
      } else if (pendingAuth.kind === "register") {
        if (!onConfirmSignupCode)
          throw new Error("Signup confirmation unavailable.");
        await onConfirmSignupCode(pendingAuth.email, trimmed);
      } else {
        if (!onVerifyEmailCode) throw new Error("Email sign-in unavailable.");
        await onVerifyEmailCode(pendingAuth.challenge, trimmed);
      }
      await writePendingVaultAuth(null);
      setPendingAuth(null);
      setEmailCode("");
    } catch (cause) {
      showAuthError(registrationError(cause));
    } finally {
      setAuthBusy(false);
    }
  }

  async function handleResendEmailCode() {
    if (!pendingAuth) return;
    setAuthBusy(true);

    try {
      if (pendingAuth.kind === "register") {
        if (!onResendSignupCode) throw new Error("Resend unavailable.");
        await onResendSignupCode(pendingAuth.email);
        showAuthNotice(
          `A new confirmation code was sent to ${pendingAuth.email}.`,
        );
      } else if (onStartEmailSignIn) {
        const targetEmail =
          pendingAuth.kind === "verify"
            ? pendingAuth.email
            : pendingAuth.challenge.email;
        const started = await onStartEmailSignIn(targetEmail);
        const expiresAt = Date.now() + PENDING_AUTH_TTL_MS;
        const nextPending: PendingVaultAuth =
          started.mode === "verify"
            ? {
                kind: "verify",
                email: started.email,
                ...(started.challengeToken
                  ? { challengeToken: started.challengeToken }
                  : {}),
                expiresAt,
              }
            : started.mode === "register"
              ? { kind: "register", email: started.email, expiresAt }
              : { kind: "signin", challenge: started.challenge, expiresAt };
        await writePendingVaultAuth(nextPending);
        setPendingAuth(nextPending);
        showAuthNotice("A new verification code was requested.");
      }
      setEmailCode("");
    } catch (cause) {
      showAuthError(registrationError(cause));
    } finally {
      setAuthBusy(false);
    }
  }

  async function handleChangeEmail() {
    await writePendingVaultAuth(null);
    setPendingAuth(null);
    setEmailCode("");
  }

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (setup) {
      if (password !== confirmation) {
        setError("The master passwords don’t match.");
        return;
      }
      const strengthCheck = validateMasterPasswordStrength(password);
      if (!strengthCheck.ok) {
        setError(strengthCheck.message);
        return;
      }
    }

    setBusy(true);
    setError("");

    const request = setup
      ? requestVault({ action: "setup", sessionId, password })
      : browserPasswordSignIn
        ? requestVault({ action: "sign-in-browser", sessionId, password })
        : effectiveRecoveryUnlock
          ? requestVault({
              action: "unlock-recovery",
              recoveryKey: recoveryUnlockKey.trim(),
              ...(sessionId ? { sessionId } : {}),
            })
          : requestVault({
              action: "unlock",
              password,
              keepUnlocked,
              ...(sessionId ? { sessionId } : {}),
              ...(trustedSignIn ? { trustedBrowserEmail: trustedSignIn } : {}),
            });

    setPassword("");
    setConfirmation("");
    setRecoveryUnlockKey("");
    try {
      const response = await request;
      if ("error" in response) {
        if (
          response.browserVerificationRequired &&
          trustedSignIn &&
          emailSignInAvailable
        ) {
          setEmailEntry("verify");
          await requestEmailCode(trustedSignIn);
          return;
        }
        setError(response.error);
        if (response.retryBrowserSignIn) onBrowserSignInRetry();
      } else if ("state" in response && response.state === "unlocked") {
        onUnlockSuccess(response);
      } else if ("state" in response) {
        onStateChange(response);
      }
    } catch {
      setError("Couldn’t reach the vault. Try again.");
    } finally {
      setBusy(false);
    }
  }

  async function verifyBrowser(event: FormEvent) {
    event.preventDefault();
    if (!onVerifyBrowser) return;
    setBusy(true);
    setError("");
    try {
      await onVerifyBrowser(browserCode.trim());
    } catch (cause) {
      setError(
        cause instanceof Error
          ? cause.message
          : "Couldn’t verify this browser. Try again.",
      );
    } finally {
      setBrowserCode("");
      setBusy(false);
    }
  }

  const pendingEmail =
    pendingAuth?.kind === "signin"
      ? pendingAuth.challenge.email
      : (pendingAuth?.email ?? "");
  const recoveryBelow =
    stateName === "empty" &&
    !setup &&
    !transfer &&
    !trustedSignIn &&
    !onVerifyBrowser &&
    !showInlineEmailAuth &&
    !signedInOfflineEmpty &&
    hasVaultApi &&
    showDeviceRecovery &&
    Boolean(sessionId);
  const hideCardForEmergency = Boolean(
    recoveryBelow && emergencyDeviceRecovery,
  );

  const headerAction =
    sessionId || offlineSession ? (
      <>
        <a
          href="account.html"
          className="text-xs sm:text-sm text-muted hover:text-fg transition-colors"
        >
          Manage account
        </a>
        {onSignOut && !checkingBrowser && (!showPasswordForm || setup) && (
          <Button
            type="button"
            variant="ghost"
            size="sm"
            disabled={busy || authBusy}
            onClick={() => void onSignOut()}
          >
            Use a different account
          </Button>
        )}
      </>
    ) : !setup ? (
      <>
        <span className="text-muted hidden sm:inline">New to PassLuma?</span>
        <a
          href="account.html#register"
          className={buttonVariants({ variant: "primary", size: "sm" })}
        >
          Create an account
        </a>
      </>
    ) : undefined;

  const isCheckingVault =
    stateName === "empty" &&
    !setup &&
    !transfer &&
    !trustedSignIn &&
    !onVerifyBrowser &&
    !showInlineEmailAuth &&
    !signedInOfflineEmpty &&
    !emergencyDeviceRecovery &&
    checkingBrowser;

  if ((stateName === undefined && !error) || isCheckingVault) {
    return (
      <PassLumaLoader
        fullScreen
        label={isCheckingVault ? "Checking your vault…" : "Opening your vault…"}
      />
    );
  }

  return (
    <AuthScreenShell
      headerAction={headerAction}
      hideCard={hideCardForEmergency}
      belowCard={
        recoveryBelow ? (
          <>
            <RecoveryDeviceLossPanel
              sessionId={sessionId}
              busy={busy}
              setBusy={setBusy}
              onRecovered={onUnlockSuccess}
              onError={setError}
            />
          </>
        ) : undefined
      }
    >
      {stateName === undefined && error && (
        <>
          <h1>Couldn’t open the vault</h1>
          <StatusBanner tone="danger">{error}</StatusBanner>
          <div className="pl-auth-submit">
            <Button
              variant="primary"
              onClick={() => window.location.reload()}
            >
              Try again
            </Button>
          </div>
        </>
      )}

      {onVerifyBrowser && (
        <div className="space-y-5">
          <div className="space-y-1.5">
            <h1 className="text-2xl font-medium tracking-tight text-heading m-0">
              Verify your sign-in
            </h1>
            {accountEmail && (
              <p className="text-sm text-fg font-medium m-0">{accountEmail}</p>
            )}
            <p className="text-sm text-muted m-0">
              {useBackupCode
                ? "Enter an unused 2FA recovery code."
                : "Enter the six-digit code from your authenticator app."}
            </p>
          </div>
          <form
            onSubmit={(event) => void verifyBrowser(event)}
            className="space-y-4"
          >
            <div className="space-y-1.5">
              <Input
                floatingLabel={
                  useBackupCode ? "2FA recovery code" : "Authenticator code"
                }
                id="browser-code"
                name="browserCode"
                inputMode={useBackupCode ? "text" : "numeric"}
                autoComplete="one-time-code"
                enterKeyHint="done"
                pattern={useBackupCode ? undefined : "[0-9]{6}"}
                maxLength={
                  useBackupCode ? AUTHENTICATOR_RECOVERY_CODE_LENGTH : 6
                }
                required
                autoFocus
                disabled={busy}
                aria-invalid={error ? true : undefined}
                spellCheck={false}
                className="h-11 font-mono tracking-[0.25em]"
                value={browserCode}
                onChange={(event) => setBrowserCode(event.target.value)}
              />
            </div>
            <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
              <Button
                type="button"
                variant="ghost"
                size="sm"
                disabled={busy}
                onClick={() => {
                  setError("");
                  setBrowserCode("");
                  setUseBackupCode((value) => !value);
                }}
              >
                {useBackupCode
                  ? "Use an authenticator code"
                  : "Use a recovery code"}
              </Button>
              <Button type="submit" variant="primary" disabled={busy}>
                {busy ? "Verifying…" : "Continue"}
              </Button>
            </div>
          </form>
        </div>
      )}

      {showInlineEmailAuth &&
        (pendingAuth ? (
          <div className="space-y-5">
            <div className="space-y-1.5">
              <h1 className="text-2xl font-medium tracking-tight text-heading m-0">
                Verify your email
              </h1>
              <p className="text-sm text-muted m-0">
                Enter the verification code sent to your email. If you don’t see
                it, check your spam folder.
              </p>
            </div>
            <div className="pl-auth-account">
              <p className="text-fg [overflow-wrap:anywhere]">{pendingEmail}</p>
              <button
                type="button"
                disabled={busy || authBusy}
                onClick={() => {
                  void handleChangeEmail();
                  if (rememberedEmails.length > 0) setEmailEntry("select");
                }}
                className="pl-auth-link"
              >
                Log in with a different account
              </button>
            </div>
            <form
              key="email-code"
              onSubmit={(event) => void handleEmailCodeSubmit(event)}
              className="space-y-4"
            >
              <div className="space-y-1.5">
                <Input
                  floatingLabel="Verification code"
                  id="vault-auth-code"
                  name="code"
                  type="text"
                  required
                  autoFocus
                  inputMode="numeric"
                  pattern="[0-9]+"
                  autoComplete="one-time-code"
                  enterKeyHint="done"
                  autoCapitalize="none"
                  autoCorrect="off"
                  spellCheck={false}
                  placeholder="Enter code"
                  value={emailCode}
                  onChange={(event) => setEmailCode(event.target.value)}
                  disabled={busy || authBusy}
                  className="h-11 font-mono tracking-[0.25em]"
                />
              </div>
              <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  disabled={busy || authBusy}
                  onClick={() => void handleResendEmailCode()}
                >
                  Resend code
                </Button>
                <Button
                  type="submit"
                  variant="primary"
                  disabled={busy || authBusy}
                >
                  {authBusy ? "Verifying…" : "Verify & continue"}
                </Button>
              </div>
            </form>
          </div>
        ) : emailEntry === "select" && rememberedEmails.length > 0 ? (
          <div className="space-y-5">
            <h1 className="text-2xl font-medium tracking-tight text-heading m-0">
              Sign in to PassLuma
            </h1>
            <AccountSelector
              accounts={rememberedEmails}
              selectedEmail={activeTrustedEmail ?? rememberedEmails[0]!}
              disabled={busy || authBusy}
              onSelectAccount={(email) => {
                setSelectedTrustedEmail(email);
                setEmailEntry(null);
                setError("");
                setPassword("");
              }}
              onUseOtherAccount={() => {
                setEmailInput("");
                setEmailEntry("switch");
                setError("");
              }}
            />
          </div>
        ) : (
          <div className="space-y-5">
            <div className="space-y-1.5">
              <h1 className="text-2xl font-medium tracking-tight text-heading m-0">
                Sign in to PassLuma
              </h1>
              <p className="text-sm text-muted m-0">
                Enter your email address to continue.
              </p>
            </div>
            <form
              key="email-address"
              onSubmit={(event) => void handleEmailStart(event)}
              className="space-y-5"
            >
              <div className="space-y-1.5">
                <Input
                  floatingLabel="Email address"
                  id="vault-auth-email"
                  name="email"
                  type="email"
                  required
                  autoFocus
                  autoComplete="username"
                  enterKeyHint="next"
                  autoCapitalize="none"
                  autoCorrect="off"
                  spellCheck={false}
                  placeholder="Enter your email address…"
                  value={emailInput}
                  onChange={(event) => setEmailInput(event.target.value)}
                  disabled={busy || authBusy}
                  className="h-11"
                />
              </div>
              <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                {rememberedEmails.length > 0 ? (
                  <button
                    type="button"
                    disabled={busy || authBusy}
                    onClick={() => {
                      setEmailEntry("select");
                      setError("");
                    }}
                    className="pl-auth-link"
                  >
                    Select a saved account
                  </button>
                ) : (
                  <span />
                )}
                <Button
                  type="submit"
                  variant="primary"
                  disabled={busy || authBusy}
                >
                  {authBusy ? "Sending code…" : "Continue with email"}
                </Button>
              </div>
            </form>
          </div>
        ))}

      {signedInOfflineEmpty && !showInlineEmailAuth && !onVerifyBrowser && (
        <div className="space-y-5">
          <div className="space-y-1.5">
            <h1 className="text-2xl font-medium tracking-tight text-heading m-0">
              Offline session
            </h1>
            <p className="text-sm text-muted m-0 leading-relaxed">
              {accountEmail
                ? `You’re offline as ${accountEmail}, with no local vault cache yet.`
                : "Reconnect to the network or sign in with your email."}
            </p>
          </div>
          <div className="flex flex-wrap items-center justify-end gap-2 pt-1">
            <Button
              type="button"
              variant="secondary"
              disabled={busy}
              onClick={onBrowserSignInRetry}
            >
              Retry connection
            </Button>
            {onSignOut && (
              <Button
                type="button"
                variant="primary"
                disabled={busy}
                onClick={() => void onSignOut()}
              >
                Sign in with another email
              </Button>
            )}
          </div>
        </div>
      )}

      {stateName === "empty" &&
        !setup &&
        !transfer &&
        !trustedSignIn &&
        !onVerifyBrowser &&
        !showInlineEmailAuth &&
        !signedInOfflineEmpty &&
        !emergencyDeviceRecovery && (
          <div className="space-y-5">
            <div className="space-y-1.5">
              <h1 className="text-2xl font-medium tracking-tight text-heading m-0">
                {checkingBrowser
                  ? "Checking your vault…"
                  : freshSignInNeeded
                    ? "Sign in again"
                    : browserSignInFailed
                      ? "Open your vault"
                      : showSignInEntry
                        ? "Sign in to PassLuma"
                        : needsBrowserApproval
                          ? "Approve this browser"
                          : onContinueBrowser
                            ? "Set up this browser"
                            : "Browser setup required"}
              </h1>
              {!checkingBrowser && (
                <p className="text-sm text-muted m-0 leading-relaxed">
                  {setupNote ||
                    (needsBrowserApproval
                      ? "Use a browser you’ve already set up to approve this one."
                      : onContinueBrowser
                        ? "Continue to set up this browser."
                        : showSignInEntry
                          ? "Sign in to open your vault."
                          : "Open your account to set up the vault in this browser.")}
                </p>
              )}
            </div>
            {!checkingBrowser && (
              <div className="space-y-4">
                {browserSignInFailed ? (
                  <div className="flex justify-end">
                    <Button variant="primary" onClick={onBrowserSignInRetry}>
                      Try again
                    </Button>
                  </div>
                ) : onContinueBrowser ? (
                  <div className="flex flex-wrap items-center justify-end gap-2">
                    {canPairBrowser && (
                      <a
                        href="account.html#pair-browser"
                        className={buttonVariants({
                          variant: "secondary",
                          size: "md",
                        })}
                      >
                        Pair an existing account
                      </a>
                    )}
                    <Button
                      variant="primary"
                      disabled={busy}
                      onClick={onContinueBrowser}
                    >
                      {busy
                        ? "Setting up this browser…"
                        : "Continue on this browser"}
                    </Button>
                  </div>
                ) : (
                  <div className="flex justify-end">
                    <a
                      href={
                        needsBrowserApproval
                          ? "account.html#pair-browser"
                          : freshSignInNeeded
                            ? "account.html?reverify=1#sign-in"
                            : !sessionId
                              ? "account.html#sign-in"
                              : "account.html"
                      }
                      className={buttonVariants({
                        variant: "primary",
                        size: "md",
                      })}
                    >
                      {needsBrowserApproval
                        ? "Pair this browser"
                        : freshSignInNeeded
                          ? "Sign in again"
                          : showSignInEntry
                            ? "Sign in"
                            : "Open account"}
                    </a>
                  </div>
                )}
              </div>
            )}
          </div>
        )}

      {showPasswordForm && (
        <div className="space-y-5">
          <div>
            <h1 className="text-heading">
              {setup
                ? "Create your master password"
                : effectiveRecoveryUnlock
                  ? "Unlock with your recovery key"
                  : "Unlock PassLuma"}
            </h1>

            {(accountEmail || trustedSignIn) && (
              <div className="pl-auth-account">
                <p className="text-fg">{trustedSignIn ?? accountEmail}</p>
                {!setup && (trustedSignIn || onSignOut) && (
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => {
                      if (trustedSignIn) {
                        setEmailInput("");
                        setEmailEntry(
                          rememberedEmails.length > 0 ? "select" : "switch",
                        );
                        setError("");
                        setPassword("");
                      } else {
                        void onSignOut?.();
                      }
                    }}
                    className="pl-auth-link"
                  >
                    Log in with a different account
                  </button>
                )}
              </div>
            )}
          </div>

          <form onSubmit={(event) => void submit(event)} className="space-y-5">
            {!effectiveRecoveryUnlock || browserPasswordSignIn ? (
              <div className="space-y-2">
                <PasswordInput
                  floatingLabel="Master password"
                  placeholder="Enter your master password"
                  aria-invalid={error ? true : undefined}
                  id="vault-master-password"
                  name="password"
                  required
                  autoFocus={!setup}
                  autoComplete={setup ? "new-password" : "current-password"}
                  enterKeyHint={setup ? "next" : "done"}
                  maxLength={1024}
                  value={password}
                  onChange={(event) => setPassword(event.target.value)}
                  disabled={busy}
                  className="h-11"
                />
                {setup && password && (
                  <PasswordStrengthMeter password={password} mode="master" />
                )}
              </div>
            ) : (
              <div className="space-y-1.5">
                <Input
                  floatingLabel="Recovery key"
                  placeholder="Enter your recovery key"
                  aria-invalid={error ? true : undefined}
                  id="vault-recovery-key"
                  name="recoveryKey"
                  type="text"
                  required
                  autoFocus
                  autoComplete="off"
                  autoCorrect="off"
                  autoCapitalize="none"
                  spellCheck={false}
                  enterKeyHint="done"
                  value={recoveryUnlockKey}
                  onChange={(event) => setRecoveryUnlockKey(event.target.value)}
                  disabled={busy}
                  className="h-11 font-mono"
                />
                <FieldHint>
                  52-character Base32 recovery key generated in Settings.
                </FieldHint>
              </div>
            )}

            {setup && (
              <>
                <div className="space-y-1.5">
                  <PasswordInput
                    floatingLabel="Confirm master password"
                    placeholder="Re-enter your master password"
                    id="vault-confirm-master-password"
                    name="confirmPassword"
                    required
                    autoComplete="new-password"
                    enterKeyHint="done"
                    maxLength={1024}
                    value={confirmation}
                    onChange={(event) => setConfirmation(event.target.value)}
                    disabled={busy}
                    className="h-11"
                  />
                </div>
                <label className="flex items-start gap-2.5 text-xs text-muted cursor-pointer leading-relaxed pt-0.5">
                  <Checkbox
                    required
                    checked={acknowledged}
                    onChange={(event) =>
                      setAcknowledged(event.currentTarget.checked)
                    }
                    disabled={busy}
                    className="mt-0.5"
                  />
                  <span>
                    {hasVaultApi
                      ? "I understand I must keep my master password safe."
                      : "I understand local vault recovery is unavailable."}
                  </span>
                </label>
              </>
            )}

            {((!setup && !browserPasswordSignIn && !effectiveRecoveryUnlock) ||
              canUnlockWithRecovery) && (
              <div className="pl-auth-options">
                {!setup &&
                !browserPasswordSignIn &&
                !effectiveRecoveryUnlock ? (
                  <label className="flex items-center gap-2.5 text-sm text-fg cursor-pointer">
                    <Checkbox
                      checked={keepUnlocked}
                      aria-describedby={
                        keepUnlocked
                          ? "vault-remembered-unlock-hint"
                          : undefined
                      }
                      onChange={(event) =>
                        setKeepUnlocked(event.currentTarget.checked)
                      }
                      disabled={busy}
                    />
                    <span>Keep me unlocked for 14 days</span>
                  </label>
                ) : null}
                {canUnlockWithRecovery && (
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => {
                      setError("");
                      setUnlockWithRecovery((prev) => !prev);
                    }}
                    className="pl-auth-link"
                  >
                    {effectiveRecoveryUnlock
                      ? "Use master password"
                      : "Forgot your password?"}
                    {!effectiveRecoveryUnlock && (
                      <ArrowRight size={16} aria-hidden="true" />
                    )}
                  </button>
                )}
              </div>
            )}

            {keepUnlocked &&
              !setup &&
              !browserPasswordSignIn &&
              !effectiveRecoveryUnlock && (
                <FieldHint id="vault-remembered-unlock-hint">
                  Only use this on a private browser you control.
                </FieldHint>
              )}
            <div className="pl-auth-submit flex flex-col gap-2.5">
              <Button type="submit" variant="primary" disabled={busy}>
                {trustedSignIn
                  ? busy
                    ? "Signing in…"
                    : "Sign in"
                  : busy
                    ? setup
                      ? "Setting up vault…"
                      : "Unlocking…"
                    : setup
                      ? "Set up vault"
                      : "Unlock vault"}
              </Button>
              {safariBiometricsAvailable &&
                stateName === "locked" &&
                !setup &&
                !browserPasswordSignIn &&
                !effectiveRecoveryUnlock && (
                  <Button
                    type="button"
                    variant="neutral"
                    disabled={busy}
                    onClick={() => void handleBiometricUnlock()}
                  >
                    Unlock with Touch ID
                  </Button>
                )}
            </div>
          </form>
        </div>
      )}
    </AuthScreenShell>
  );
}
