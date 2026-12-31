import { useEffect, useRef, useState, type FormEvent } from "react";
import {
  ArrowRight,
  ChevronLeft,
  Eye,
  EyeOff,
  Fingerprint,
  Mail,
} from "lucide-react";
import { PassLumaMark, PasswordStrengthMeter } from "@passluma/ui";
import type { BiometricsStatus } from "../lib/native-bridge";

export type AuthStep = "email" | "otp" | "unlock" | "setup-vault";

export type UnlockScreenProps = {
  step: AuthStep;
  hasBiometricKey: boolean;
  biometrics: BiometricsStatus;
  accountEmail?: string;
  pendingOtpEmail?: string | null;
  lockReason?: string | null;
  requireTotp?: boolean;
  busy: boolean;
  securityCheckActive: boolean;
  error: string | null;
  onStartCloudEmail: (email: string) => Promise<void>;
  onVerifyCloudOtp: (code: string) => Promise<void>;
  onCancelOtp: () => void;
  pinEnabled: boolean;
  onUnlockPin: (pin: string) => Promise<boolean>;
  onUnlockPassword: (password: string, totpCode?: string) => Promise<void>;
  onUnlockBiometrics: (options?: { silentCancel?: boolean }) => Promise<boolean>;
  onInitializeCloudVault: (password: string) => Promise<void>;
  onSwitchAccount: () => void;
};

export function UnlockScreen(props: UnlockScreenProps) {
  const [pin, setPin] = useState("");
  const [email, setEmail] = useState(props.accountEmail ?? "");
  const [otpCode, setOtpCode] = useState("");
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [totpCode, setTotpCode] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [showHelp, setShowHelp] = useState(false);
  const [localError, setLocalError] = useState<string | null>(null);
  const [resending, setResending] = useState(false);
  const [resendCooldown, setResendCooldown] = useState(0);
  const [resendNotice, setResendNotice] = useState<string | null>(null);

  useEffect(() => {
    if (props.step !== "otp") {
      setResendCooldown(0);
      setResendNotice(null);
      setResending(false);
      return;
    }
    setResendCooldown(30);
  }, [props.step, props.pendingOtpEmail]);

  useEffect(() => {
    if (resendCooldown <= 0) return;
    const timer = setTimeout(() => {
      setResendCooldown((prev) => Math.max(0, prev - 1));
    }, 1000);
    return () => clearTimeout(timer);
  }, [resendCooldown]);

  async function handleResendOtp() {
    const targetEmail = props.pendingOtpEmail?.trim();
    if (!targetEmail || props.busy || resending || resendCooldown > 0) return;
    setResending(true);
    setLocalError(null);
    setResendNotice(null);
    try {
      await props.onStartCloudEmail(targetEmail);
      setOtpCode("");
      setResendCooldown(30);
      setResendNotice("A new verification code has been sent.");
    } finally {
      setResending(false);
    }
  }

  const canAutoBiometrics =
    props.step === "unlock" &&
    props.hasBiometricKey &&
    props.biometrics.available &&
    !props.requireTotp;
  const [biometricScreenActive, setBiometricScreenActive] =
    useState(canAutoBiometrics);
  const autoPromptFiredRef = useRef(false);
  const onUnlockBiometricsRef = useRef(props.onUnlockBiometrics);
  onUnlockBiometricsRef.current = props.onUnlockBiometrics;

  useEffect(() => {
    if (!canAutoBiometrics) {
      setBiometricScreenActive(false);
      autoPromptFiredRef.current = false;
      return;
    }
    setBiometricScreenActive(true);
    if (autoPromptFiredRef.current) return;

    let cancelled = false;
    let timer: ReturnType<typeof setTimeout> | undefined;

    const fireOnceWhenFocused = () => {
      if (cancelled || autoPromptFiredRef.current) return;
      if (document.hidden || !document.hasFocus()) return;
      autoPromptFiredRef.current = true;
      window.removeEventListener("focus", fireOnceWhenFocused);
      timer = setTimeout(() => {
        void onUnlockBiometricsRef
          .current({ silentCancel: true })
          .then((unlocked) => {
            if (!cancelled && !unlocked) {
              setBiometricScreenActive(false);
            }
          })
          .catch(() => {
            if (!cancelled) setBiometricScreenActive(false);
          });
      }, 180);
    };

    if (!document.hidden && document.hasFocus()) {
      fireOnceWhenFocused();
    } else {
      window.addEventListener("focus", fireOnceWhenFocused);
    }

    return () => {
      cancelled = true;
      window.removeEventListener("focus", fireOnceWhenFocused);
      if (timer !== undefined) clearTimeout(timer);
    };
  }, [canAutoBiometrics, props.accountEmail]);

  const biometryLabel =
    props.biometrics.biometryType === "touch_id"
      ? "Unlock with Touch ID"
      : props.biometrics.biometryType === "watch"
        ? "Unlock with Apple Watch"
        : "Unlock with Biometrics";

  const lockedWithLabel =
    props.biometrics.biometryType === "touch_id"
      ? "Locked with Touch ID"
      : props.biometrics.biometryType === "watch"
        ? "Locked with Apple Watch"
        : "Locked with Biometrics";

  const displayError = localError ?? props.error;

  async function triggerBiometricsPrompt() {
    setLocalError(null);
    setBiometricScreenActive(true);
    const unlocked = await props
      .onUnlockBiometrics({ silentCancel: true })
      .catch(() => false);
    if (!unlocked) {
      setBiometricScreenActive(false);
    }
  }

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setLocalError(null);

    if (props.step === "email") {
      if (!email.trim()) return;
      await props.onStartCloudEmail(email.trim());
      return;
    }

    if (props.step === "otp") {
      if (!otpCode.trim()) return;
      await props.onVerifyCloudOtp(otpCode.trim());
      setOtpCode("");
      return;
    }

    if (props.step === "unlock") {
      if (!password) return;
      if (props.requireTotp && !totpCode.trim()) return;
      await props.onUnlockPassword(
        password,
        props.requireTotp ? totpCode.trim() : undefined,
      );
      setPassword("");
      setTotpCode("");
      return;
    }

    if (props.step === "setup-vault") {
      if (password.length < 10) {
        setLocalError("Master Password must be at least 10 characters.");
        return;
      }
      if (password !== confirmPassword) {
        setLocalError("Master Passwords do not match.");
        return;
      }
      await props.onInitializeCloudVault(password);
      setPassword("");
      setConfirmPassword("");
    }
  }

  // Exact Screenshot 4: Email verification (OTP)
  if (props.step === "otp" && props.pendingOtpEmail) {
    return (
      <div className="flex h-full w-full flex-col bg-[var(--background)] text-[var(--text-primary)]">
        <div className="pl-desktop-drag relative flex h-16 shrink-0 items-center justify-center px-5 pt-4">
          <button
            type="button"
            aria-label="Back"
            onClick={() => {
              setOtpCode("");
              setLocalError(null);
              setShowHelp(false);
              props.onCancelOtp();
            }}
            className="pl-mac-circle-btn pl-desktop-no-drag absolute left-5 top-8"
          >
            <ChevronLeft size={18} />
          </button>
          <span className="text-[14px] font-semibold text-[var(--text-heading)]">
            Log in
          </span>
        </div>

        <form
          onSubmit={handleSubmit}
          className="mx-auto flex w-full max-w-[400px] flex-1 flex-col justify-between px-4 pb-10 pt-16"
        >
          <div>
            <div className="mb-5 flex h-12 w-12 items-center justify-center rounded-[14px] bg-[var(--surface-hover)] text-[var(--text-primary)]">
              <Mail size={22} />
            </div>

            <h1 className="text-[22px] font-semibold tracking-[-0.02em] text-[var(--text-heading)]">
              Now, let&apos;s verify this email
            </h1>
            <p className="mt-2 text-[13.5px] leading-relaxed text-[var(--text-secondary)]">
              Enter the code sent to{" "}
              <strong className="font-semibold text-[var(--text-primary)]">
                {props.pendingOtpEmail}
              </strong>
              , or your authenticator token if you use{" "}
              <strong className="font-semibold text-[var(--text-primary)]">
                two-factor authentication (2FA)
              </strong>
              .
            </p>

            {displayError && (
              <div className="mt-4 rounded-[12px] border border-[var(--danger)]/40 bg-[var(--status-danger-surface)] px-3.5 py-2.5 text-[13px] text-[var(--danger)]">
                {displayError}
              </div>
            )}

            {resendNotice && !displayError && (
              <div className="mt-4 rounded-[12px] border border-[var(--border)] bg-[var(--surface)] px-3.5 py-2.5 text-[13px] text-[var(--accent-text)]">
                {resendNotice}
              </div>
            )}

            <div className="mt-5">
              <div className="pl-auth-input-box">
                <label
                  htmlFor="cloud-otp"
                  className="block text-[11px] font-medium text-[var(--accent-text)]"
                >
                  Verification code*
                </label>
                <input
                  id="cloud-otp"
                  type="text"
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  value={otpCode}
                  onChange={(e) => setOtpCode(e.target.value)}
                  placeholder="Enter code"
                  autoFocus
                  disabled={props.busy}
                  className="pl-mac-inline-input mt-0.5 tracking-[0.12em]"
                />
              </div>

              <div className="mt-3 flex items-center justify-between gap-3">
                <button
                  type="button"
                  onClick={() => setShowHelp((v) => !v)}
                  className="inline-flex items-center gap-1 text-[13px] font-medium text-[var(--accent-text)] hover:underline"
                >
                  Trouble signing in
                  <ArrowRight size={14} />
                </button>
                <button
                  type="button"
                  disabled={props.busy || resending || resendCooldown > 0}
                  onClick={() => void handleResendOtp()}
                  className="rounded-[10px] border border-[var(--border)] bg-[var(--surface)] px-3 py-1.5 text-[12.5px] font-medium text-[var(--text-primary)] transition hover:bg-[var(--surface-hover)] disabled:cursor-not-allowed disabled:opacity-50"
                >
                  {resending
                    ? "Sending…"
                    : resendCooldown > 0
                      ? `Resend code (${resendCooldown}s)`
                      : "Resend code"}
                </button>
              </div>

              {showHelp && (
                <div className="mt-3 rounded-[12px] border border-[var(--border)] bg-[var(--surface)] p-3.5 text-[12.5px] leading-relaxed text-[var(--text-secondary)]">
                  Check your spam folder or wait a moment for the email to
                  arrive, then use Resend code if needed.
                </div>
              )}
            </div>
          </div>

          <button
            type="submit"
            disabled={props.busy || !otpCode.trim()}
            className="pl-mac-pill-btn w-full"
          >
            {props.busy ? "Verifying…" : "Next"}
          </button>
        </form>
      </div>
    );
  }

  // Exact Screenshot 1: Locked with Touch ID screen (auto-prompts native Touch ID, falls back to Master Password on cancel)
  if (canAutoBiometrics && biometricScreenActive) {
    return (
      <div className="pl-anim-view relative flex h-full w-full flex-col bg-[var(--background)] text-[var(--text-primary)]">
        <div className="pl-desktop-drag relative flex h-[72px] shrink-0 items-center justify-center px-5 pb-2 pt-8">
          <button
            type="button"
            aria-label="Switch account"
            onClick={() => {
              setPassword("");
              setConfirmPassword("");
              setLocalError(null);
              setShowHelp(false);
              props.onSwitchAccount();
            }}
            className="pl-mac-circle-btn pl-desktop-no-drag absolute left-4 top-8"
          >
            <ChevronLeft size={18} />
          </button>
        </div>

        <div className="flex flex-1 flex-col items-center justify-center px-6 pb-20">
          <button
            type="button"
            disabled={props.busy}
            onClick={() => void triggerBiometricsPrompt()}
            className="group flex flex-col items-center gap-4 rounded-2xl p-6 transition hover:opacity-90 active:scale-[0.98]"
          >
            <span className="text-[13.5px] font-medium text-[var(--text-secondary)]">
              {lockedWithLabel}
            </span>
            <Fingerprint
              size={44}
              strokeWidth={1.5}
              className="text-[var(--text-secondary)] transition group-hover:text-[var(--text-primary)]"
            />
          </button>
          <button
            type="button"
            onClick={() => setBiometricScreenActive(false)}
            className="mt-4 text-[13px] font-medium text-[var(--accent-text)] transition hover:opacity-80"
          >
            Use Master Password
          </button>
        </div>
      </div>
    );
  }

  // Exact Screenshot 2: Minimal centered Email / Master Password / Setup screen
  return (
    <div
      key={props.step}
      className="pl-anim-view relative flex h-full w-full flex-col bg-[var(--background)] text-[var(--text-primary)]"
    >
      <div className="pl-desktop-drag relative flex h-[72px] shrink-0 items-center justify-center px-5 pb-2 pt-8">
        {(props.step === "unlock" || props.step === "setup-vault") && (
          <button
            type="button"
            aria-label="Switch account"
            onClick={() => {
              setPassword("");
              setConfirmPassword("");
              setLocalError(null);
              setShowHelp(false);
              props.onSwitchAccount();
            }}
            className="pl-mac-circle-btn pl-desktop-no-drag absolute left-4 top-8"
          >
            <ChevronLeft size={18} />
          </button>
        )}
      </div>

      <div className="flex flex-1 items-center justify-center px-6 pb-16">
        <div className="w-full max-w-[368px]">
          <div className="mb-7 flex flex-col items-center text-center">
            <div className="flex items-center gap-2.5">
              <PassLumaMark size={28} className="rounded-[7px]" />
              <span className="text-[17px] font-bold tracking-[0.14em] text-[var(--accent-text)]">
                PASSLUMA
              </span>
            </div>
            {props.step !== "email" && props.accountEmail && (
              <p className="mt-2 text-[13.5px] text-[var(--text-secondary)]">
                {props.accountEmail}
              </p>
            )}
          </div>

          {props.lockReason && props.step === "unlock" && (
            <div className="mb-4 rounded-[12px] border border-[var(--border)] bg-[var(--surface)] px-3.5 py-2.5 text-center text-[12.5px] text-[var(--text-secondary)]">
              {props.lockReason}
            </div>
          )}

          {displayError && (
            <div className="mb-4 rounded-[12px] border border-[var(--danger)]/40 bg-[var(--status-danger-surface)] px-3.5 py-2.5 text-[13px] text-[var(--danger)]">
              {displayError}
            </div>
          )}

          <form onSubmit={handleSubmit} className="space-y-4">
            {props.step === "email" ? (
              <div className="pl-auth-input-box">
                <label
                  htmlFor="cloud-email"
                  className="block text-[11px] font-medium text-[var(--accent-text)]"
                >
                  Email address
                </label>
                <input
                  id="cloud-email"
                  type="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="Enter your email address"
                  autoFocus
                  disabled={props.busy}
                  className="pl-mac-inline-input mt-0.5"
                />
              </div>
            ) : (
              <>
                <div className="pl-auth-input-box">
                  <label
                    htmlFor="master-password"
                    className="block text-[11px] font-medium text-[var(--accent-text)]"
                  >
                    {props.step === "setup-vault"
                      ? "Create Master Password"
                      : "Master Password"}
                  </label>
                  <div className="mt-0.5 flex items-center gap-2">
                    <input
                      id="master-password"
                      type={showPassword ? "text" : "password"}
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      placeholder={
                        props.step === "setup-vault"
                          ? "Create Master Password"
                          : "Enter Master Password"
                      }
                      autoFocus
                      disabled={props.busy}
                      className="pl-mac-inline-input"
                    />
                    <button
                      type="button"
                      onClick={() => setShowPassword((v) => !v)}
                      aria-label={
                        showPassword
                          ? "Hide master password"
                          : "Show master password"
                      }
                      className="shrink-0 rounded p-0.5 text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                    >
                      {showPassword ? <EyeOff size={16} /> : <Eye size={16} />}
                    </button>
                  </div>
                </div>

                {props.step === "unlock" && props.requireTotp && (
                  <div className="pl-auth-input-box">
                    <label
                      htmlFor="enroll-totp"
                      className="block text-[11px] font-medium text-[var(--accent-text)]"
                    >
                      Authenticator code
                    </label>
                    <input
                      id="enroll-totp"
                      type="text"
                      inputMode="numeric"
                      value={totpCode}
                      onChange={(e) => setTotpCode(e.target.value)}
                      placeholder="Enter 6-digit code"
                      disabled={props.busy}
                      className="pl-mac-inline-input mt-0.5 tracking-[0.12em]"
                    />
                  </div>
                )}

                {props.step === "setup-vault" && password.length > 0 && (
                  <PasswordStrengthMeter password={password} mode="master" />
                )}

                {props.step === "setup-vault" && (
                  <div className="pl-auth-input-box">
                    <label
                      htmlFor="confirm-master-password"
                      className="block text-[11px] font-medium text-[var(--accent-text)]"
                    >
                      Confirm Master Password
                    </label>
                    <input
                      id="confirm-master-password"
                      type={showPassword ? "text" : "password"}
                      value={confirmPassword}
                      onChange={(e) => setConfirmPassword(e.target.value)}
                      placeholder="Re-enter Master Password"
                      disabled={props.busy}
                      className="pl-mac-inline-input mt-0.5"
                    />
                  </div>
                )}
              </>
            )}

            <button
              type="submit"
              disabled={
                props.busy ||
                (props.step === "email"
                  ? !email.trim()
                  : props.step === "setup-vault"
                    ? !password || !confirmPassword
                    : !password ||
                      (Boolean(props.requireTotp) && !totpCode.trim()))
              }
              className="pl-mac-pill-btn w-full"
            >
              {props.busy
                ? props.securityCheckActive
                  ? "Verifying…"
                  : props.step === "email"
                    ? "Sending code…"
                    : props.step === "setup-vault"
                      ? "Creating…"
                      : "Logging in…"
                : props.step === "email"
                  ? "Next"
                  : props.step === "setup-vault"
                    ? "Continue"
                    : "Log in"}
            </button>

            {props.step === "unlock" &&
              props.hasBiometricKey &&
              props.biometrics.available && (
                <button
                  type="button"
                  disabled={props.busy}
                  onClick={() => void triggerBiometricsPrompt()}
                  className="flex h-[42px] w-full items-center justify-center gap-2 rounded-full border border-[var(--border)] bg-[var(--surface)] text-[14px] font-medium text-[var(--text-primary)] transition hover:bg-[var(--surface-hover)]"
                >
                  <Fingerprint
                    size={17}
                    className="text-[var(--accent-text)]"
                  />
                  {biometryLabel}
                </button>
              )}
          </form>

          {props.step === "unlock" && props.pinEnabled && (
            <form
              className="my-3 flex gap-2"
              onSubmit={(e) => {
                e.preventDefault();
                if (!props.busy && pin.length === 6) {
                  void props.onUnlockPin(pin);
                  setPin("");
                }
              }}
            >
              <input
                type="password"
                autoComplete="off"
                inputMode="numeric"
                required
                pattern="[0-9]{6}"
                maxLength={6}
                value={pin}
                onChange={(e) => setPin(e.target.value.replace(/[^0-9]/g, ""))}
                aria-label="6-digit PIN"
                placeholder="6-digit PIN"
                className="pl-mac-card min-w-0 flex-1 px-3"
              />
              <button
                className="pl-mac-pill-secondary"
                disabled={props.busy || pin.length !== 6}
              >
                Unlock with PIN
              </button>
            </form>
          )}
          {props.step === "unlock" && (
            <div className="mt-5 flex flex-col items-center gap-3 text-center">
              <button
                type="button"
                onClick={() => setShowHelp((v) => !v)}
                className="text-[13px] font-medium text-[var(--accent-text)] hover:underline"
              >
                Forgot your password?
              </button>

              {showHelp && (
                <div className="w-full rounded-[12px] border border-[var(--border)] bg-[var(--surface)] p-3.5 text-left text-[12.5px] leading-relaxed text-[var(--text-secondary)]">
                  If you enabled biometric recovery, unlock with Touch ID, then
                  open Settings → Security → Change Master Password → Use Touch
                  ID. You can also use your Account Recovery Key in the mobile
                  app or browser extension.
                </div>
              )}
            </div>
          )}
        </div>
      </div>

      {/* Dimmed backdrop while the native Security check window is open */}
      {props.securityCheckActive && (
        <div className="fixed inset-0 z-40 bg-black/55 backdrop-blur-[1px]" />
      )}
    </div>
  );
}

/**
 * Exact Screenshot 5: "Make PassLuma fast and easy" Biometrics onboarding
 */
export function BiometricsOnboardingScreen({
  biometrics,
  busy,
  onComplete,
}: {
  biometrics: BiometricsStatus;
  busy: boolean;
  onComplete: (enableTouchId: boolean) => Promise<void>;
}) {
  const [touchIdOn, setTouchIdOn] = useState(true);

  const [showHowItWorks, setShowHowItWorks] = useState(false);

  const bioTitle =
    biometrics.biometryType === "touch_id"
      ? "Touch ID"
      : biometrics.biometryType === "watch"
        ? "Apple Watch"
        : "Biometrics";

  return (
    <div className="flex h-full w-full flex-col bg-[var(--background)] text-[var(--text-primary)]">
      <div className="pl-desktop-drag h-12 shrink-0" />
      <div className="flex flex-1 items-center justify-center px-6 pb-16">
        <div className="w-full max-w-[390px]">
          <h1 className="mb-5 text-[18px] font-semibold tracking-[-0.01em] text-[var(--text-heading)]">
            Make PassLuma fast and easy
          </h1>

          <div className="pl-mac-card px-4 py-1">
            <div className="flex items-center justify-between gap-4 py-3.5">
              <div>
                <div className="text-[14px] font-medium text-[var(--text-heading)]">
                  {bioTitle}
                </div>
                <div className="mt-0.5 text-[12px] text-[var(--text-secondary)]">
                  Unlock PassLuma with one touch.
                </div>
              </div>
              <button
                type="button"
                role="switch"
                aria-checked={touchIdOn}
                aria-label={`Enable ${bioTitle}`}
                onClick={() => setTouchIdOn((v) => !v)}
                className="pl-mac-switch"
              >
                <span className="pl-mac-switch-thumb" />
              </button>
            </div>

            <p className="border-t border-[var(--border-subtle)] py-3 text-xs text-[var(--text-secondary)]">
              To recover a forgotten Master Password with Touch ID, enable
              biometric recovery in Settings → Security after setup.
            </p>

            <div className="border-t border-[var(--border-subtle)] py-3">
              <button
                type="button"
                onClick={() => setShowHowItWorks((v) => !v)}
                className="inline-flex items-center gap-1.5 text-[13px] font-medium text-[var(--accent-text)] hover:underline"
              >
                How it works
                <ArrowRight size={14} />
              </button>
              {showHowItWorks && (
                <p className="mt-2 text-[12px] leading-relaxed text-[var(--text-secondary)]">
                  Unlock PassLuma quickly on this Mac using Touch ID or Apple
                  Watch. Your biometric data stays on your Mac.
                </p>
              )}
            </div>
          </div>

          <button
            type="button"
            disabled={busy}
            onClick={() => void onComplete(touchIdOn)}
            className="pl-mac-pill-btn mt-6 w-full"
          >
            {busy ? "Setting up…" : "Continue"}
          </button>
        </div>
      </div>
    </div>
  );
}
