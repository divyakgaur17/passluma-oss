import { useActionToast } from "../../components/action-toast";
import { useState, type FormEvent } from "react";
import { QRCodeCanvas } from "qrcode.react";
import { Download } from "lucide-react";
import {
  AUTHENTICATOR_RECOVERY_CODE_COUNT,
  AUTHENTICATOR_RECOVERY_CODE_LENGTH,
  normalizeAuthenticatorRecoveryCode,
  randomBytes,
  sha256Base64Url,
  type AuthenticatorMode,
} from "@passluma/crypto";
import { Badge, Button, Input, ModalDialog, PasswordInput } from "@passluma/ui";
import { EnrollmentError } from "../../lib/device-enrollment";
import { requestVault } from "../../lib/vault-messages";
import type { AccountManager } from "./account-panels";

type Step = "password" | "mode" | "scan" | "verify" | "done" | "turn-off";

const titles: Record<Step, string> = {
  password: "Confirm your master password",
  mode: "When should PassLuma ask for a code?",
  scan: "Add PassLuma to your authenticator",
  verify: "Verify your authenticator",
  done: "Two-factor authentication is on",
  "turn-off": "Turn off two-factor authentication?",
};

export function TwoFactorSettings({
  accounts,
  sessionId,
  email,
  enabled,
  currentMode,
  disabled,
  variant = "card",
  onChange,
}: {
  accounts: AccountManager;
  sessionId: string;
  email: string;
  enabled: boolean;
  currentMode: AuthenticatorMode;
  disabled: boolean;
  variant?: "card" | "row";
  onChange: (state: "disabled" | "enrolled", mode?: AuthenticatorMode) => void;
}) {
  const [step, setStep] = useState<Step>("password");
  const [intent, setIntent] = useState<"enable" | "disable">();
  const [setup, setSetup] = useState<{ secret: string; expiresAt: number }>();
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [mode, setMode] = useState<AuthenticatorMode>("new_browser");
  const [recoveryCodes, setRecoveryCodes] = useState<string[]>([]);
  const [setupId, setSetupId] = useState("");
  const [busy, setBusy] = useState(false);
  const showError = useActionToast("error");
  const showMessage = useActionToast();

  function close() {
    setIntent(undefined);
    setSetup(undefined);
    setRecoveryCodes([]);
    setSetupId("");
    setStep("password");
    setPassword("");
    setCode("");
  }

  function start(next: "enable" | "disable") {
    setMode("new_browser");
    setIntent(next);
  }

  function downloadCodes() {
    const url = URL.createObjectURL(
      new Blob(
        ["PassLuma 2FA recovery codes\n\n", recoveryCodes.join("\n") + "\n"],
        { type: "text/plain" },
      ),
    );
    const link = document.createElement("a");
    link.href = url;
    link.download = "passluma-2fa-recovery-codes.txt";
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;

    if (step === "scan") {
      setStep("verify");
      return;
    }
    setBusy(true);
    try {
      if (step === "password") {
        setPassword("");
        const result = await requestVault({
          action: "confirm-master-password",
          sessionId,
          password,
        });
        if ("error" in result) {
          showError(result.error);
          return;
        }
        if (!("masterPasswordConfirmed" in result)) {
          showError("Unlock your vault and try again.");
          return;
        }
        setStep(intent === "enable" ? "mode" : "turn-off");
      } else if (step === "mode") {
        setSetup(await accounts.enrollAuthenticator(sessionId));
        setSetupId(crypto.randomUUID());
        setRecoveryCodes(
          Array.from({ length: AUTHENTICATOR_RECOVERY_CODE_COUNT }, () =>
            Array.from(randomBytes(12), (byte) =>
              byte.toString(16).padStart(2, "0"),
            )
              .join("")
              .toUpperCase()
              .replace(/(.{4})(?=.)/g, "$1-"),
          ),
        );
        setStep("scan");
      } else if (step === "verify") {
        const hashes = await Promise.all(
          recoveryCodes.map((value) =>
            sha256Base64Url(value.replaceAll("-", "")),
          ),
        );
        await accounts.confirmAuthenticator(
          sessionId,
          code,
          mode,
          hashes,
          setupId,
        );
        setCode("");
        setSetup(undefined);
        onChange("enrolled", mode);
        setStep("done");
      } else if (step === "turn-off") {
        await accounts.disableAuthenticator(sessionId, code.trim());
        onChange("disabled");
        close();
        showMessage("Two-factor authentication is off.");
      }
    } catch (cause) {
      if (
        cause instanceof EnrollmentError &&
        cause.code === "authenticator_enrollment_unavailable"
      ) {
        setSetup(undefined);
        setRecoveryCodes([]);
        setSetupId("");
        setCode("");
        setStep("password");
      }
      showError(
        cause instanceof EnrollmentError
          ? cause.message
          : "Couldn’t update two-factor authentication. Try again.",
      );
    } finally {
      setBusy(false);
    }
  }

  const showCode = step === "verify" || step === "turn-off";
  const validCode =
    /^[0-9]{6}$/.test(code.trim()) ||
    (step === "turn-off" && normalizeAuthenticatorRecoveryCode(code) !== null);
  const setupUri = setup
    ? `otpauth://totp/PassLuma:${encodeURIComponent(email)}?secret=${setup.secret}&issuer=PassLuma`
    : "";

  const summary = enabled
    ? currentMode === "new_browser"
      ? "Required on new browsers and sensitive actions"
      : "Required on every online sign-in"
    : "Protect your account with an authenticator app";

  const trigger =
    variant === "row" ? (
      <div className="vault-settings-row">
        <div className="vault-settings-row-info">
          <div className="flex flex-wrap items-center gap-2">
            <span className="vault-settings-row-title">
              Two-factor authentication
            </span>
            <Badge variant={enabled ? "success" : "neutral"}>
              {enabled ? "On" : "Off"}
            </Badge>
          </div>
          <p className="vault-settings-row-desc">{summary}</p>
        </div>
        <div className="vault-settings-row-control">
          <Button
            size="sm"
            variant={enabled ? "secondary" : "primary"}
            onClick={() => start(enabled ? "disable" : "enable")}
            disabled={disabled}
          >
            {enabled ? "Turn off 2FA" : "Set up 2FA"}
          </Button>
        </div>
      </div>
    ) : (
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            <h3
              id="two-factor-title"
              className="m-0 text-base font-medium text-heading"
            >
              Two-factor authentication
            </h3>
            <Badge variant={enabled ? "success" : "neutral"}>
              {enabled ? "On" : "Off"}
            </Badge>
          </div>
          <p className="m-0 text-sm text-muted">
            {enabled
              ? currentMode === "new_browser"
                ? "Codes required for new browsers and sensitive actions."
                : "Codes required for online sign-ins and sensitive actions."
              : "Use an authenticator app to protect your account."}
          </p>
        </div>
        <Button
          variant={enabled ? "secondary" : "primary"}
          onClick={() => start(enabled ? "disable" : "enable")}
          disabled={disabled}
        >
          {enabled ? "Turn off 2FA" : "Set up 2FA"}
        </Button>
      </div>
    );

  const modal = (
    <ModalDialog
      open={Boolean(intent)}
      title={titles[step]}
      onClose={close}
      dismissible={!busy}
      focusOnTitleChange
      className="pl-auth pl-auth-dialog w-[min(32rem,calc(100vw-2rem))] max-h-[calc(100dvh-2rem)] overflow-y-auto"
    >
      {step === "done" ? (
        <div className="space-y-4">
          <p className="m-0 text-sm text-muted">
            Save these one-time recovery codes somewhere you can access
            without PassLuma. Each code can replace an authenticator code once
            when you sign in.
          </p>
          <ul
            aria-label="2FA recovery codes"
            className="m-0 grid list-none gap-2 rounded-lg border border-border-subtle bg-bg p-3 font-mono text-xs text-fg sm:grid-cols-2"
          >
            {recoveryCodes.map((value) => (
              <li key={value}>{value}</li>
            ))}
          </ul>
          <Button
            variant="secondary"
            onClick={downloadCodes}
            className="w-full"
          >
            <Download className="h-4 w-4" aria-hidden="true" />
            Download recovery codes
          </Button>
          <div className="flex justify-end">
            <Button onClick={close}>Done</Button>
          </div>
        </div>
      ) : (
        <form className="space-y-4" onSubmit={(event) => void submit(event)}>
          {intent === "enable" && (
            <p className="m-0 text-xs font-medium text-muted">
              Step{" "}
              {step === "password"
                ? 1
                : step === "mode"
                  ? 2
                  : step === "scan"
                    ? 3
                    : 4}{" "}
              of 4
            </p>
          )}
          {step === "password" && (
            <div className="space-y-2">
              <p className="m-0 text-sm text-muted">
                Confirm your password to change this security setting.
              </p>
              <PasswordInput
                floatingLabel="Master password"
                placeholder="Enter your master password"
                id="two-factor-password"
                autoComplete="current-password"
                required
                value={password}
                disabled={busy}
                onChange={(event) => setPassword(event.target.value)}
              />
            </div>
          )}
          {step === "mode" && (
            <fieldset className="m-0 space-y-2 border-0 p-0">
              <legend className="sr-only">Authenticator frequency</legend>
              <label className="flex cursor-pointer items-start gap-3 rounded-lg border border-border-subtle p-3 text-sm">
                <input
                  type="radio"
                  name="two-factor-mode"
                  className="mt-1"
                  checked={mode === "new_browser"}
                  disabled={busy}
                  onChange={() => setMode("new_browser")}
                />
                <span>
                  <strong className="block text-heading">
                    New browsers only
                  </strong>
                  Require a code when authorizing a browser.
                </span>
              </label>
              <label className="flex cursor-pointer items-start gap-3 rounded-lg border border-border-subtle p-3 text-sm">
                <input
                  type="radio"
                  name="two-factor-mode"
                  className="mt-1"
                  checked={mode === "every_sign_in"}
                  disabled={busy}
                  onChange={() => setMode("every_sign_in")}
                />
                <span>
                  <strong className="block text-heading">
                    Every online sign-in
                  </strong>
                  Require a code when starting a new online session, including
                  on authorized browsers.
                </span>
              </label>
              <p className="m-0 pt-1 text-xs text-muted">
                Both options require a code for sensitive actions. An offline
                vault unlock still uses your master password.
              </p>
            </fieldset>
          )}
          {step === "scan" && setup && (
            <div className="space-y-3">
              <p className="m-0 text-sm text-muted">
                Scan this QR code with your authenticator app before{" "}
                {new Date(setup.expiresAt * 1000).toLocaleTimeString()}.
              </p>
              <div className="flex justify-center rounded-lg border border-border-subtle bg-bg p-4">
                <QRCodeCanvas
                  value={setupUri}
                  size={176}
                  marginSize={4}
                  role="img"
                  aria-label="PassLuma authenticator setup QR code"
                />
              </div>
              <div className="space-y-1.5">
                <Input
                  floatingLabel="Manual setup key"
                  id="two-factor-key"
                  readOnly
                  value={setup.secret}
                  className="font-mono text-xs"
                  onFocus={(event) => event.currentTarget.select()}
                />
              </div>
            </div>
          )}
          {showCode && (
            <div className="space-y-2">
              {step === "turn-off" && (
                <p className="m-0 text-sm text-muted">
                  Turning off 2FA removes the authenticator check for future
                  online sessions. Enter a fresh authenticator code or a 2FA
                  recovery code to confirm.
                </p>
              )}
              <Input
                floatingLabel={
                  step === "turn-off"
                    ? "Authenticator or 2FA recovery code"
                    : "6-digit authenticator code"
                }
                id="two-factor-code"
                autoComplete="one-time-code"
                inputMode={step === "verify" ? "numeric" : "text"}
                pattern={step === "verify" ? "[0-9]{6}" : undefined}
                maxLength={
                  step === "verify" ? 6 : AUTHENTICATOR_RECOVERY_CODE_LENGTH
                }
                spellCheck={false}
                required
                className="font-mono tracking-[0.25em]"
                value={code}
                disabled={busy}
                onChange={(event) =>
                  setCode(
                    step === "verify"
                      ? event.target.value.replace(/\D/g, "")
                      : event.target.value,
                  )
                }
              />
            </div>
          )}
          <div className="flex flex-wrap justify-end gap-2">
            {(step === "verify" || step === "scan") && (
              <Button
                type="button"
                variant="secondary"
                disabled={busy}
                onClick={() => {
                  setCode("");
                  setStep(step === "verify" ? "scan" : "mode");
                }}
              >
                Back
              </Button>
            )}
            <Button
              type="button"
              variant="secondary"
              onClick={close}
              disabled={busy}
            >
              Cancel
            </Button>
            <Button
              type="submit"
              variant={step === "turn-off" ? "destructive" : "primary"}
              disabled={
                busy ||
                (step === "password" && !password) ||
                (showCode && !validCode)
              }
            >
              {step === "verify"
                ? "Turn on 2FA"
                : step === "turn-off"
                  ? "Turn off 2FA"
                  : "Continue"}
            </Button>
          </div>
        </form>
      )}
    </ModalDialog>
  );

  return variant === "row" ? (
    <>
      {trigger}
      {modal}
    </>
  ) : (
    <section
      aria-labelledby="two-factor-title"
      className="space-y-3 rounded-lg border border-border-subtle bg-bg p-4"
    >
      {trigger}
      {modal}
    </section>
  );
}
