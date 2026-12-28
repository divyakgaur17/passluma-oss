import { useActionToast } from "../../components/action-toast";
import { useState, type FormEvent } from "react";
import { Copy, Download } from "lucide-react";
import {
  formatRecoveryKey,
  generateRecoverySecret,
  parseRecoveryKey,
} from "@passluma/crypto";
import {
  Badge,
  Button,
  Input,
  ModalDialog,
  PasswordInput,
} from "@passluma/ui";
import { copyWithAutoClear } from "../../lib/preferences";
import {
  requestVault,
  type VaultUnlockedStatus,
} from "../../lib/vault-messages";
import { downloadBlobFile } from "./vault-shared";

type Step = "generate" | "save" | "confirm" | "disable" | "done";

export function VaultRecoverySettings({
  status,
  sessionId,
  clipboardClearSeconds,
  busy,
  setBusy,
  onStatusUpdate,
}: {
  status: VaultUnlockedStatus;
  sessionId: string;
  clipboardClearSeconds: number;
  busy: boolean;
  setBusy: (busy: boolean) => void;
  onStatusUpdate: (status: VaultUnlockedStatus) => void;
}) {
  const [step, setStep] = useState<Step>();
  const [revision, setRevision] = useState<number>();
  const [key, setKey] = useState("");
  const [confirmation, setConfirmation] = useState("");
  const [password, setPassword] = useState("");
  const showMessage = useActionToast();
  const showError = useActionToast("error");
  const [saving, setSaving] = useState(false);
  const enabled = Boolean(status.hasRecoveryKey);

  function start(next: "generate" | "disable") {
    setRevision(status.revision);
    setStep(next);
  }

  function close() {
    setStep(undefined);
    setKey("");
    setConfirmation("");
    setPassword("");
  }

  function generate() {
    const raw = generateRecoverySecret();
    try {
      setKey(formatRecoveryKey(raw));
      setStep("save");
    } finally {
      raw.fill(0);
    }
  }

  async function copy() {
    try {
      await copyWithAutoClear(key, clipboardClearSeconds, true);
      showMessage("Recovery key copied.");
    } catch {
      showError("Couldn’t copy. Download the key or write it down.");
    }
  }

  function download() {
    downloadBlobFile(
      new Blob([key + "\n"], { type: "text/plain" }),
      "passluma-recovery-key.txt",
    );
    showMessage(
      "Keep the downloaded key somewhere you can access without PassLuma.",
    );
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (saving) return;
    if (revision === undefined) {
      showError("Reload the vault to check its revision.");
      return;
    }
    const disable = step === "disable";
    if (!disable) {
      let parsed: Uint8Array | undefined;
      try {
        parsed = parseRecoveryKey(confirmation);
        if (formatRecoveryKey(parsed) !== key)
          throw new Error("Mismatched key");
      } catch {
        showError("The key doesn’t match. Go back to check your copy.");
        return;
      } finally {
        parsed?.fill(0);
      }
    }
    const masterPassword = password;
    setPassword("");

    setSaving(true);
    setBusy(true);
    try {
      const result = await requestVault({
        action: "rotate-recovery",
        ...(sessionId ? { sessionId } : {}),
        expectedRevision: revision,
        password: masterPassword,
        ...(disable ? { disable: true as const } : { recoveryKey: key }),
      });
      if ("error" in result) {
        if (sessionId) {
          const refreshed = await requestVault({
            action: "refresh-vault",
            sessionId,
          }).catch(() => undefined);
          if (
            refreshed &&
            "state" in refreshed &&
            refreshed.state === "unlocked" &&
            refreshed.revision !== revision
          ) {
            onStatusUpdate(refreshed);
            close();
            showError(
              "Recovery changed on another browser. Review the current settings and try again.",
            );
            return;
          }
        }
        showError(result.error);
        return;
      }
      if (!("state" in result) || result.state !== "unlocked") {
        showError(
          "The vault locked. Unlock it and check Recovery before trying again.",
        );
        return;
      }
      onStatusUpdate(result);
      setKey("");
      setConfirmation("");
      showMessage(
        disable
          ? "Recovery key turned off."
          : "Recovery key confirmed and active.",
      );
      setStep("done");
    } catch {
      showError(
        "Couldn’t confirm the update. Reopen Recovery to check its status.",
      );
    } finally {
      setSaving(false);
      setBusy(false);
    }
  }

  const titles = {
    generate: enabled ? "Replace your recovery key" : "Set up a recovery key",
    save: "Save your recovery key",
    confirm: "Verify your saved copy",
    disable: "Turn off recovery key",
    done: "Recovery settings updated",
  };

  return (
    <>
      <div className="vault-settings-row">
        <div className="vault-settings-row-info">
          <div className="flex flex-wrap items-center gap-2">
            <span className="vault-settings-row-title">Recovery key</span>
            <Badge variant={enabled ? "success" : "neutral"}>
              {enabled ? "Active" : "Off"}
            </Badge>
          </div>
          <p className="vault-settings-row-desc">
            {sessionId
              ? "Regain access if you forget your master password."
              : "Sign in to manage your recovery key."}
          </p>
        </div>
        <div className="vault-settings-row-control">
          {enabled && (
            <Button
              type="button"
              size="sm"
              variant="secondary"
              disabled={busy}
              onClick={() => start("generate")}
            >
              Replace key
            </Button>
          )}
          <input
            type="checkbox"
            role="switch"
            aria-checked={enabled}
            aria-label="Recovery key"
            checked={enabled}
            disabled={busy}
            onChange={() => start(enabled ? "disable" : "generate")}
            className="pl-switch"
          />
        </div>
      </div>
      {step && (
        <ModalDialog
          open
          onClose={close}
          dismissible={!saving}
          focusOnTitleChange
          title={titles[step]}
          className="pl-auth pl-auth-dialog w-[min(33rem,calc(100vw-2rem))]"
        >
          {step === "generate" && (
            <>
              <p className="m-0 text-sm text-muted">
                {enabled
                  ? "Your previous key will stop working for cloud recovery after you confirm the replacement."
                  : "PassLuma generates this key on your device. Keep a copy somewhere you can reach if you lose access to your vault."}
              </p>
              <div className="flex flex-wrap justify-end gap-2">
                <Button variant="secondary" onClick={close}>
                  Cancel
                </Button>
                <Button variant="primary" onClick={generate}>
                  Generate key
                </Button>
              </div>
            </>
          )}
          {step === "save" && (
            <>
              <p className="m-0 text-sm text-muted">
                Copy, download, or write down this key before continuing.
              </p>
              <output
                aria-label="Generated recovery key"
                className="block break-normal rounded-lg border border-border-subtle bg-bg p-3 font-mono text-sm text-fg select-all"
              >
                {key}
              </output>
              <div className="flex flex-wrap gap-2">
                <Button variant="secondary" onClick={() => void copy()}>
                  <Copy className="size-4" aria-hidden="true" /> Copy key
                </Button>
                <Button variant="secondary" onClick={download}>
                  <Download className="size-4" aria-hidden="true" /> Download
                  key
                </Button>
              </div>
              <div className="flex justify-end">
                <Button
                  variant="primary"
                  onClick={() => {
                    setStep("confirm");
                  }}
                >
                  Continue
                </Button>
              </div>
            </>
          )}
          {(step === "confirm" || step === "disable") && (
            <form
              onSubmit={(event) => void submit(event)}
              className="space-y-4"
            >
              {step === "confirm" ? (
                <div className="space-y-1">
                  <Input
                    floatingLabel="Recovery key from your saved copy"
                    id="confirm-recovery-key"
                    autoComplete="off"
                    spellCheck={false}
                    required
                    maxLength={256}
                    value={confirmation}
                    onChange={(event) =>
                      setConfirmation(event.currentTarget.value)
                    }
                    disabled={saving}
                  />
                </div>
              ) : (
                <p className="m-0 text-sm text-muted">
                  Your existing key will stop working for cloud recovery. Other
                  browsers may accept an older key offline until they update
                  their vault.
                </p>
              )}
              <div className="space-y-1">
                <PasswordInput
                  floatingLabel="Master password"
                  placeholder="Enter your master password"
                  id="recovery-master-pw"
                  autoComplete="current-password"
                  required
                  maxLength={1024}
                  value={password}
                  onChange={(event) => setPassword(event.currentTarget.value)}
                  disabled={saving}
                />
              </div>
              <div className="flex flex-wrap justify-end gap-2">
                <Button
                  type="button"
                  variant="secondary"
                  disabled={saving}
                  onClick={() => {
                    if (step === "disable") close();
                    else {
                      setPassword("");
                      setConfirmation("");

                      setStep("save");
                    }
                  }}
                >
                  {step === "disable" ? "Cancel" : "Back"}
                </Button>
                <Button
                  type="submit"
                  variant={step === "disable" ? "destructive" : "primary"}
                  disabled={saving}
                >
                  {saving
                    ? "Saving…"
                    : step === "disable"
                      ? "Turn off recovery key"
                      : "Activate recovery key"}
                </Button>
              </div>
            </form>
          )}
          {step === "done" && (
            <>
              <div className="flex justify-end">
                <Button variant="primary" onClick={close}>
                  Done
                </Button>
              </div>
            </>
          )}
        </ModalDialog>
      )}
    </>
  );
}
