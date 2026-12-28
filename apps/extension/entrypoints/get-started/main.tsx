import { useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import { ExtensionErrorBoundary } from "../../components/error-boundary";
import { browser } from "wxt/browser";
import {
  ArrowRight,
  CheckCircle2,
  KeyRound,
  Pin,
  Puzzle,
  ShieldCheck,
  Upload,
} from "lucide-react";
import {
  Badge,
  Button,
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
  Checkbox,
  PassLumaMark,
  buttonVariants,
} from "@passluma/ui";
import {
  applyThemePreference,
  readPreferences,
  subscribePreferences,
} from "../../lib/preferences";
import { requestVault, type VaultResult } from "../../lib/vault-messages";
import "../styles/app.css";

const PIN_ACK_KEY = "passluma.getStartedPinned.v1";

function GetStartedApp() {
  const [status, setStatus] = useState<VaultResult | null>(null);
  const [pinChecked, setPinChecked] = useState(false);

  useEffect(() => {
    void readPreferences().then((prefs) => applyThemePreference(prefs.theme));
    const unsubscribe = subscribePreferences((next) =>
      applyThemePreference(next.theme),
    );
    void requestVault({ action: "status" })
      .then(setStatus)
      .catch(() => setStatus(null));
    void browser.storage.local
      .get(PIN_ACK_KEY)
      .then((stored) => setPinChecked(stored?.[PIN_ACK_KEY] === true))
      .catch(() => {});
    return unsubscribe;
  }, []);

  async function togglePinAck(checked: boolean) {
    setPinChecked(checked);
    await browser.storage.local.set({ [PIN_ACK_KEY]: checked }).catch(() => {});
  }

  const vaultReady = Boolean(
    status &&
    "state" in status &&
    (status.state === "unlocked" || status.state === "locked"),
  );

  return (
    <div className="min-h-dvh bg-bg text-fg">
      <header className="border-b border-border bg-bg">
        <div className="mx-auto flex max-w-3xl items-center justify-between gap-4 px-5 py-4">
          <div className="flex items-center gap-2.5">
            <PassLumaMark size={26} />
            <span className="text-base font-medium tracking-tight text-heading">
              PassLuma
            </span>
          </div>
          <a
            href="vault.html"
            className={buttonVariants({ variant: "primary", size: "sm" })}
          >
            Open vault
            <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
          </a>
        </div>
      </header>

      <main className="mx-auto max-w-3xl space-y-6 px-5 py-10 sm:py-12">
        <div className="space-y-2">
          <h1 className="m-0 text-2xl sm:text-3xl font-semibold tracking-tight text-heading">
            Welcome to PassLuma
          </h1>
          <p className="m-0 max-w-xl text-sm leading-relaxed text-muted">
            You&apos;re almost ready to sign in faster everywhere. Follow these
            quick steps to get set up in under a minute.
          </p>
        </div>

        <Card>
          <CardHeader className="pb-3">
            <div className="flex items-center justify-between gap-2">
              <CardTitle className="flex items-center gap-2 text-base">
                <Pin className="h-4 w-4 text-accent-text" aria-hidden="true" />
                Pin PassLuma to your Chrome toolbar
              </CardTitle>
              {pinChecked && (
                <Badge variant="success" className="gap-1">
                  <CheckCircle2 className="h-3 w-3" aria-hidden="true" />
                  Pinned
                </Badge>
              )}
            </div>
            <CardDescription>
              Keep PassLuma one click away whenever you sign in or create a new
              account.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <ol className="m-0 list-none space-y-3 p-0 text-sm text-fg">
              <li className="flex items-start gap-3">
                <span
                  aria-hidden="true"
                  className="mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-elevated text-xs font-medium text-muted border border-border-subtle"
                >
                  1
                </span>
                <span>
                  Click the{" "}
                  <span className="inline-flex items-center gap-1 rounded-md border border-border-subtle bg-elevated px-1.5 py-0.5 text-xs font-medium align-middle">
                    <Puzzle className="h-3.5 w-3.5" aria-hidden="true" />
                    Extensions
                  </span>{" "}
                  icon in the top-right corner of your browser.
                </span>
              </li>
              <li className="flex items-start gap-3">
                <span
                  aria-hidden="true"
                  className="mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-elevated text-xs font-medium text-muted border border-border-subtle"
                >
                  2
                </span>
                <span>
                  Find <strong>PassLuma</strong> and click the{" "}
                  <span className="inline-flex items-center gap-1 rounded-md border border-border-subtle bg-elevated px-1.5 py-0.5 text-xs font-medium align-middle">
                    <Pin className="h-3.5 w-3.5" aria-hidden="true" />
                    Pin
                  </span>{" "}
                  button next to it.
                </span>
              </li>
              <li className="flex items-start gap-3">
                <span
                  aria-hidden="true"
                  className="mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-elevated text-xs font-medium text-muted border border-border-subtle"
                >
                  3
                </span>
                <span>
                  Click the PassLuma icon anytime to fill logins, save new
                  accounts, or generate strong passwords.
                </span>
              </li>
            </ol>

            <div className="border-t border-border-subtle pt-3">
              <label className="flex items-center gap-2.5 text-sm text-fg cursor-pointer select-none">
                <Checkbox
                  checked={pinChecked}
                  onChange={(event) =>
                    void togglePinAck(event.currentTarget.checked)
                  }
                />
                <span>I pinned PassLuma to my toolbar</span>
              </label>
            </div>
          </CardContent>
        </Card>

        <section
          aria-label="Get started checklist"
          className="grid gap-4 sm:grid-cols-2"
        >
          <Card className="flex flex-col justify-between">
            <CardHeader>
              <div className="flex items-center justify-between gap-2">
                <CardTitle className="flex items-center gap-2 text-base">
                  <KeyRound
                    className="h-4 w-4 text-accent-text"
                    aria-hidden="true"
                  />
                  Set up your vault
                </CardTitle>
                {vaultReady && (
                  <Badge variant="success" className="gap-1">
                    <CheckCircle2 className="h-3 w-3" aria-hidden="true" />
                    Ready
                  </Badge>
                )}
              </div>
              <CardDescription>
                Create one Master Password to lock and protect all of your
                logins privately on your device.
              </CardDescription>
            </CardHeader>
            <CardContent>
              <a
                href="vault.html"
                className={buttonVariants({ variant: "primary", size: "sm" })}
              >
                {vaultReady ? "Open your vault" : "Get started"}
              </a>
            </CardContent>
          </Card>

          <Card className="flex flex-col justify-between">
            <CardHeader>
              <CardTitle className="flex items-center gap-2 text-base">
                <Upload
                  className="h-4 w-4 text-accent-text"
                  aria-hidden="true"
                />
                Bring your passwords over
              </CardTitle>
              <CardDescription>
                Already saved logins in Chrome, Dashlane, Bitwarden, or
                1Password? Import them in a few clicks.
              </CardDescription>
            </CardHeader>
            <CardContent>
              <a
                href="vault.html#import"
                className={buttonVariants({
                  variant: "secondary",
                  size: "sm",
                })}
              >
                Import passwords
              </a>
            </CardContent>
          </Card>
        </section>

        <Card>
          <CardContent className="flex flex-col gap-4 py-5 sm:flex-row sm:items-center sm:justify-between">
            <div className="flex items-start gap-3">
              <ShieldCheck
                className="mt-0.5 h-5 w-5 shrink-0 text-accent-text"
                aria-hidden="true"
              />
              <div className="space-y-0.5">
                <p className="m-0 text-sm font-medium text-heading">
                  Keep your account protected
                </p>
                <p className="m-0 text-xs leading-relaxed text-muted">
                  Save a backup recovery key or check for weak passwords
                  whenever you&apos;re ready.
                </p>
              </div>
            </div>
            <div className="flex flex-wrap items-center gap-2 shrink-0">
              <a
                href="vault.html#settings"
                className={buttonVariants({
                  variant: "secondary",
                  size: "sm",
                })}
              >
                Settings
              </a>
              <a
                href="vault.html#health"
                className={buttonVariants({ variant: "ghost", size: "sm" })}
              >
                Password Health
              </a>
              <Button
                type="button"
                size="sm"
                variant="ghost"
                onClick={() => window.close()}
              >
                Done
              </Button>
            </div>
          </CardContent>
        </Card>
      </main>
    </div>
  );
}

createRoot(document.getElementById("root")!).render(
  <ExtensionErrorBoundary>
    <GetStartedApp />
  </ExtensionErrorBoundary>,
);
