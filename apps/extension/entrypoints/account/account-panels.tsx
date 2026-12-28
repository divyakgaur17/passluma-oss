import { useActionToast } from "../../components/action-toast";
import { useEffect, useState } from "react";
import { AUTHENTICATOR_RECOVERY_CODE_LENGTH } from "@passluma/crypto";
import { Monitor, Shield, Smartphone, Trash2 } from "lucide-react";
import {
  Badge,
  Button,
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
  Checkbox,
  FieldHint,
  Input,
  Label,
  StatusBanner,
} from "@passluma/ui";
import type { accountSession } from "../../lib/account-session";
import type { DeviceInventory } from "../../lib/device-access";
import { EnrollmentError } from "../../lib/device-enrollment";
import { TwoFactorSettings } from "./two-factor-settings";

export type AccountManager = ReturnType<typeof accountSession>;

export function ProfileStatusControl({
  accounts,
  sessionId,
}: {
  accounts: AccountManager;
  sessionId: string;
}) {
  const [status, setStatus] = useState("");
  async function load() {
    setStatus("Loading profile…");
    try {
      await accounts.profile(sessionId);
      setStatus("Account status: active");
    } catch {
      setStatus("Couldn’t load your profile. Try again later.");
    }
  }
  return (
    <div className="space-y-2">
      <Button
        variant="secondary"
        disabled={status === "Loading profile…"}
        onClick={() => void load()}
      >
        Check account status
      </Button>
      {status && (
        <StatusBanner
          tone={
            status === "Account status: active"
              ? "success"
              : status.startsWith("Couldn’t")
                ? "danger"
                : "info"
          }
        >
          {status}
        </StatusBanner>
      )}
    </div>
  );
}

export function AdditionalDevicesCard({
  accounts,
  sessionId,
  showTotpInput,
  focusOnPairHash = false,
}: {
  accounts: AccountManager;
  sessionId: string;
  showTotpInput: boolean;
  focusOnPairHash?: boolean;
}) {
  const [busy, setBusy] = useState(false);
  const [input, setInput] = useState("");
  const [approvalCode, setApprovalCode] = useState("");
  const [ticket, setTicket] = useState<{
    pairing: string;
    expiresAt: number;
  }>();
  const showMessage = useActionToast();
  const showError = useActionToast("error");

  useEffect(() => {
    if (focusOnPairHash && window.location.hash === "#pair-browser") {
      document.getElementById("pair-browser")?.scrollIntoView();
      document
        .getElementById("request-browser-approval")
        ?.focus({ preventScroll: true });
    }
  }, [focusOnPairHash]);

  useEffect(() => {
    if (!ticket) return;
    const timer = setTimeout(
      () => {
        setTicket(undefined);
        showMessage(
          "The pairing code expired. Request a new one if this browser still needs approval.",
        );
      },
      Math.max(0, ticket.expiresAt * 1000 - Date.now()),
    );
    return () => clearTimeout(timer);
  }, [ticket]);

  async function run(action: () => Promise<void>) {
    setBusy(true);

    try {
      await action();
    } catch (cause) {
      showError(
        cause instanceof EnrollmentError
          ? cause.message
          : "Couldn’t reach the device service. Try again.",
      );
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card id="pair-browser">
      <CardHeader>
        <div className="flex items-center gap-2">
          <Smartphone className="h-4 w-4 text-accent-text" aria-hidden="true" />
          <CardTitle>Additional devices</CardTitle>
        </div>
        <CardDescription>
          Pair another browser or approve a pairing code issued by your new
          device.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <div className="flex flex-wrap gap-2">
          <Button
            id="request-browser-approval"
            variant="secondary"
            disabled={busy}
            onClick={() =>
              void run(async () => {
                setTicket(await accounts.requestApproval(sessionId));
              })
            }
          >
            Request approval for this browser
          </Button>
          <Button
            variant="secondary"
            disabled={busy}
            onClick={() =>
              void run(async () => {
                await accounts.checkDevice(sessionId);
                setTicket(undefined);
                showMessage("This browser has an active device session.");
              })
            }
          >
            Check this browser’s access
          </Button>
        </div>

        {ticket && (
          <div className="rounded-lg border border-border-subtle bg-bg p-3.5 space-y-2">
            <Label htmlFor="pairing-code-output">
              Pairing code for this browser
            </Label>
            <Input
              id="pairing-code-output"
              readOnly
              value={ticket.pairing}
              className="font-mono text-xs"
              onFocus={(e) => e.currentTarget.select()}
            />
            <FieldHint>
              Copy this code to your registered browser before{" "}
              {new Date(ticket.expiresAt * 1000).toLocaleTimeString()}.
            </FieldHint>
          </div>
        )}

        <form
          className="space-y-3 border-t border-border-subtle pt-4"
          onSubmit={(e) => {
            e.preventDefault();
            void run(async () => {
              const code = approvalCode.trim() || undefined;
              await accounts.approveDevice(sessionId, input.trim(), code);
              setInput("");
              setApprovalCode("");
              showMessage(
                "Browser approved. Check access on your new browser.",
              );
            });
          }}
        >
          <div className="space-y-1.5">
            <Label htmlFor="pairing-code-input">
              Pairing code from your new browser
            </Label>
            <Input
              id="pairing-code-input"
              required
              autoComplete="off"
              spellCheck={false}
              value={input}
              maxLength={80}
              onChange={(e) => setInput(e.target.value)}
              disabled={busy}
              className="font-mono text-xs"
            />
          </div>
          {showTotpInput && (
            <div className="space-y-1.5">
              <Label htmlFor="approval-totp-input">
                Authenticator code (if enrolled)
              </Label>
              <Input
                id="approval-totp-input"
                autoComplete="one-time-code"
                inputMode="numeric"
                pattern="[0-9]{6}"
                maxLength={6}
                value={approvalCode}
                onChange={(e) => setApprovalCode(e.target.value)}
                disabled={busy}
              />
            </div>
          )}
          <FieldHint>
            Approve only a code you copied from your own new browser. Approval
            gives that browser device access to your account.
          </FieldHint>
          <Button
            type="submit"
            variant="primary"
            disabled={busy || !input.trim()}
          >
            Approve new browser
          </Button>
        </form>

      </CardContent>
    </Card>
  );
}

export function deviceDate(value?: string) {
  const date = new Date(value ?? "");
  return Number.isNaN(date.getTime())
    ? "Unavailable"
    : date.toLocaleString(undefined, {
        dateStyle: "medium",
        timeStyle: "short",
      });
}

export function deviceDisplayName(platform?: string) {
  return platform && platform !== "Unknown platform"
    ? `Browser on ${platform}`
    : "Browser";
}

export function sortedActiveDevices(inventory: DeviceInventory) {
  return inventory.devices
    .filter((device) => device.status !== "revoked")
    .sort(
      (left, right) =>
        Number(right.deviceId === inventory.currentDeviceId) -
          Number(left.deviceId === inventory.currentDeviceId) ||
        (right.lastSessionAt ?? right.registeredAt).localeCompare(
          left.lastSessionAt ?? left.registeredAt,
        ),
    );
}

/** Loads and refreshes authorized device inventory for a signed-in account session. */
export function useDeviceInventory(
  accounts: AccountManager | null,
  sessionId: string,
  enabled = true,
) {
  const [inventory, setInventory] = useState<DeviceInventory>();
  const [inventoryError, setInventoryError] = useState("");
  const [verificationRequired, setVerificationRequired] = useState(false);

  useEffect(() => {
    if (!accounts || !sessionId || !enabled) return;
    let active = true;
    setInventoryError("");
    void Promise.resolve(accounts.listDevices(sessionId)).then(
      (devices) => {
        if (active) {
          setInventory(devices);
          setVerificationRequired(false);
        }
      },
      (cause: unknown) => {
        if (!active) return;
        setVerificationRequired(
          cause instanceof EnrollmentError &&
            cause.code === "authenticator_required",
        );
        setInventoryError(
          cause instanceof EnrollmentError &&
            cause.code === "browser_unregistered"
            ? "Unlock your vault to view authorized devices."
            : cause instanceof EnrollmentError
              ? cause.message
              : "Couldn’t load authorized devices.",
        );
      },
    );
    return () => {
      active = false;
    };
  }, [accounts, sessionId, enabled]);

  async function refresh(overrideSessionId?: string) {
    const activeId = overrideSessionId || sessionId;
    if (!accounts || !activeId) return;
    setInventory(await accounts.listDevices(activeId));
    setInventoryError("");
    setVerificationRequired(false);
  }

  return {
    inventory,
    setInventory,
    inventoryError,
    verificationRequired,
    setVerificationRequired,
    refresh,
  };
}

export function AccountManagementCard({
  accounts,
  sessionId,
  email,
}: {
  accounts: AccountManager;
  sessionId: string;
  email: string;
}) {
  const [busy, setBusy] = useState(false);
  const {
    inventory,
    setInventory,
    inventoryError,
    verificationRequired,
    setVerificationRequired,
    refresh,
  } = useDeviceInventory(accounts, sessionId);
  const [revokeTarget, setRevokeTarget] = useState("");
  const [totpCode, setTotpCode] = useState("");
  const [sensitiveCode, setSensitiveCode] = useState("");
  const [confirmDelete, setConfirmDelete] = useState(false);
  const showMessage = useActionToast();
  const showError = useActionToast("error");

  async function run(action: () => Promise<void>) {
    setBusy(true);

    try {
      await action();
    } catch (cause) {
      if (
        cause instanceof EnrollmentError &&
        cause.code === "authenticator_required"
      ) {
        setInventory(undefined);
        setVerificationRequired(true);
      }
      showError(
        cause instanceof EnrollmentError
          ? cause.message
          : "Couldn’t complete that account request. Try again.",
      );
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card>
      <CardHeader>
        <div className="flex items-center gap-2">
          <Shield className="h-4 w-4 text-accent-text" aria-hidden="true" />
          <CardTitle>Security and devices</CardTitle>
        </div>
        <CardDescription>
          Manage two-factor authentication and review the browsers authorized
          for your account.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-5">
        {inventory && (
          <TwoFactorSettings
            key={sessionId}
            accounts={accounts}
            sessionId={sessionId}
            email={email}
            enabled={inventory.authenticatorState === "enrolled"}
            currentMode={inventory.authenticatorMode ?? "every_sign_in"}
            disabled={busy}
            onChange={(authenticatorState, authenticatorMode) => {
              setInventory(
                (current) =>
                  current && {
                    devices: current.devices,
                    currentDeviceId: current.currentDeviceId,
                    authenticatorState,
                    ...(authenticatorMode ? { authenticatorMode } : {}),
                  },
              );
              setTotpCode("");
              setSensitiveCode("");
            }}
          />
        )}
        <section
          aria-labelledby="authorized-devices-title"
          className="space-y-3"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3
              id="authorized-devices-title"
              className="m-0 text-base font-medium text-heading"
            >
              Authorized devices
            </h3>
            <Button
              size="sm"
              variant="secondary"
              disabled={busy}
              onClick={() => void run(refresh)}
            >
              Refresh devices
            </Button>
          </div>
          {inventoryError && (
            <StatusBanner tone="info">{inventoryError}</StatusBanner>
          )}
          {!inventory && !inventoryError && !verificationRequired && (
            <p role="status" className="text-sm text-muted">
              Loading devices…
            </p>
          )}
          {inventory && (
            <ul className="m-0 list-none divide-y divide-border-subtle rounded-lg border border-border-subtle p-0">
              {sortedActiveDevices(inventory).map((device) => {
                  const current = device.deviceId === inventory.currentDeviceId;
                  const name = deviceDisplayName(device.platform);
                  return (
                    <li
                      key={device.deviceId}
                      className="flex flex-wrap items-start gap-3 p-4 text-sm"
                    >
                      <Monitor
                        className="mt-0.5 h-5 w-5 shrink-0 text-muted"
                        aria-hidden="true"
                      />
                      <div className="min-w-0 flex-1 space-y-1">
                        <div className="flex flex-wrap items-center gap-2 font-medium text-heading">
                          {name}
                          {current && (
                            <Badge variant="success">This browser</Badge>
                          )}
                          {device.status !== "active" && (
                            <Badge variant="neutral">{device.status}</Badge>
                          )}
                        </div>
                        <p className="m-0 text-muted">
                          Authorized {deviceDate(device.registeredAt)}
                        </p>
                        <p className="m-0 text-muted">
                          Last verified session{" "}
                          {deviceDate(device.lastSessionAt)}
                        </p>
                        <p className="m-0 text-muted">
                          Last IP address{" "}
                          {device.lastSessionIp ? (
                            <span className="font-mono [overflow-wrap:anywhere]">
                              {device.lastSessionIp}
                            </span>
                          ) : (
                            "Unavailable"
                          )}
                        </p>
                        <p className="m-0 font-mono text-xs text-muted">
                          {device.deviceId.slice(0, 8)}
                        </p>
                      </div>
                      {!current &&
                        device.status === "active" &&
                        (revokeTarget === device.deviceId ? (
                          <div className="flex flex-wrap gap-2">
                            <Button
                              size="sm"
                              variant="secondary"
                              disabled={busy}
                              onClick={() => setRevokeTarget("")}
                            >
                              Cancel
                            </Button>
                            <Button
                              size="sm"
                              variant="dangerOutline"
                              disabled={busy}
                              onClick={() =>
                                void run(async () => {
                                  await accounts.revokeDevice(
                                    sessionId,
                                    device.deviceId,
                                    false,
                                    sensitiveCode.trim() || undefined,
                                  );
                                  setRevokeTarget("");
                                  setSensitiveCode("");
                                  showMessage("Device revoked.");
                                  await refresh();
                                })
                              }
                            >
                              Confirm revoke
                            </Button>
                          </div>
                        ) : (
                          <Button
                            size="sm"
                            variant="secondary"
                            disabled={busy}
                            aria-label={`Revoke ${name}, ${device.deviceId.slice(0, 8)}`}
                            onClick={() => setRevokeTarget(device.deviceId)}
                          >
                            Revoke
                          </Button>
                        ))}
                    </li>
                  );
                })}
            </ul>
          )}
        </section>
        {(verificationRequired ||
          (inventory?.authenticatorState === "enrolled" &&
            inventory.authenticatorMode !== "new_browser")) && (
          <form
            className="space-y-3 rounded-lg border border-border-subtle bg-bg p-4"
            onSubmit={(e) => {
              e.preventDefault();
              void run(async () => {
                await accounts.verifyAuthenticator(sessionId, totpCode.trim());
                setTotpCode("");
                showMessage("Session verified.");
                await refresh();
              });
            }}
          >
            <div className="space-y-1.5">
              <Label htmlFor="verify-session-totp">
                Authenticator or 2FA recovery code
              </Label>
              <Input
                id="verify-session-totp"
                autoComplete="one-time-code"
                maxLength={AUTHENTICATOR_RECOVERY_CODE_LENGTH}
                spellCheck={false}
                required
                value={totpCode}
                onChange={(e) => setTotpCode(e.target.value)}
                disabled={busy}
              />
            </div>
            <Button
              type="submit"
              variant="secondary"
              disabled={busy || !totpCode.trim()}
            >
              Verify session
            </Button>
          </form>
        )}

        {inventory?.authenticatorState === "enrolled" && (
          <div className="space-y-3 rounded-lg border border-border-subtle bg-bg p-4">
            <div className="space-y-1.5">
              <Label htmlFor="sensitive-totp-code">
                Authenticator code for device revocation or account deletion
              </Label>
              <Input
                id="sensitive-totp-code"
                autoComplete="one-time-code"
                inputMode="numeric"
                pattern="[0-9]{6}"
                maxLength={6}
                value={sensitiveCode}
                onChange={(e) => setSensitiveCode(e.target.value)}
                disabled={busy}
              />
            </div>
          </div>
        )}

        <form
          className="space-y-3 rounded-lg border border-danger-text/30 bg-danger-soft/55 p-4"
          onSubmit={(e) => {
            e.preventDefault();
            void run(async () => {
              await accounts.deleteAccount(
                sessionId,
                sensitiveCode.trim() || undefined,
              );
              setSensitiveCode("");
            });
          }}
        >
          <div className="flex items-center gap-2 text-danger-text font-medium text-sm">
            <Trash2 className="h-4 w-4" aria-hidden="true" />
            <span>Danger zone</span>
          </div>
          <label className="flex items-start gap-2.5 text-sm text-fg cursor-pointer">
            <Checkbox
              checked={confirmDelete}
              onChange={(e) => setConfirmDelete(e.target.checked)}
              disabled={busy}
              className="mt-0.5"
            />
            <span>
              I understand this permanently disables my account and schedules
              data deletion.
            </span>
          </label>
          <Button
            type="submit"
            variant="destructive"
            disabled={busy || !confirmDelete}
          >
            Delete account
          </Button>
        </form>

      </CardContent>
    </Card>
  );
}
