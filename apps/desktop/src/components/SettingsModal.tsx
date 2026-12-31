import { invoke } from "@tauri-apps/api/core";
import type { DesktopApiClient, DeviceSummary } from "../lib/api-client";
import { DesktopApiError } from "../lib/api-client";
import { useEffect, useRef, useState } from "react";
import {
  ChevronLeft,
  ChevronRight,
  Lock,
  LogOut,
  RefreshCw,
  Upload,
  X,
} from "lucide-react";
import type { BiometricsStatus } from "../lib/native-bridge";
import type { SyncHubConnectionState } from "../lib/sync-engine";

export type SettingsModalProps = {
  richIcons: boolean;
  onRichIcons: (enabled: boolean) => void;
  recoveryEnabled: boolean;
  onSetRecovery: (password: string) => Promise<void>;
  pinEnabled: boolean;
  onPin: (pin: string) => Promise<void>;
  client: DesktopApiClient | null;
  universalClipboard: boolean;
  onUniversalClipboard: (enabled: boolean) => void;
  lockOnExit: boolean;
  onLockOnExit: (enabled: boolean) => void;
  onUpdateKey: (current: string, next?: string) => Promise<string>;
  onBackup: (password: string, file?: File) => Promise<string>;
  onVerify: (password: string) => Promise<void>;
  onExport: () => Promise<void>;
  open: boolean;
  onClose: () => void;
  accountEmail?: string;
  syncState: SyncHubConnectionState;
  itemCount: number;
  biometrics: BiometricsStatus;
  biometricsEnrolled: boolean;
  autoLockOnSleep: boolean;
  autoLockMinutes: number;
  clipboardClearSeconds: number;
  theme: "system" | "light" | "dark";
  onToggleBiometrics: (enabled: boolean) => Promise<void>;
  onChangeAutoLockOnSleep: (enabled: boolean) => void;
  onChangeAutoLockMinutes: (minutes: number) => void;
  onChangeClipboardClearSeconds: (seconds: number) => void;
  onChangeTheme: (theme: "system" | "light" | "dark") => void;
  onSyncNow: () => Promise<void>;
  onImportCsvFile: (file: File) => void;
  onLockNow: () => void;
  onLogOut: () => Promise<void>;
};

const subpages = {
  feedback: ["Rate PassLuma", "root"],
  touch: ["Biometric recovery", "security"],
  pin: ["Use PIN", "security"],
  autofill: ["AutoFill", "root"],
  backup: ["Encrypted backup", "general"],
  export: ["Export data", "general"],
  recovery: ["Recovery key", "security"],
  password: ["Change Master Password", "security"],
  devices: ["Manage activity", "security"],
  factor: ["Two-factor authentication", "security"],
  delete: ["Delete my account", "help"],
} as const;
type SettingsPage =
  keyof typeof subpages | "root" | "account" | "general" | "security" | "help";

export function SettingsModal(props: SettingsModalProps) {
  const [page, setPage] = useState<SettingsPage>("root");
  const [working, setWorking] = useState(false);
  const [status, setStatus] = useState("");
  const [summary, setSummary] = useState<DeviceSummary>();
  const [emails, setEmails] = useState<boolean>();
  const [key, setKey] = useState("");
  const [secret, setSecret] = useState("");
  const [code, setCode] = useState("");
  const [useRecovery, setUseRecovery] = useState(false);
  const [backupFile, setBackupFile] = useState<File>();
  const parent =
    page in subpages ? subpages[page as keyof typeof subpages][1] : "root";
  const client = props.client;
  useEffect(() => {
    setStatus("");
    setSecret("");
    setUseRecovery(false);
    setCode("");
    setKey("");
    setBackupFile(undefined);
    setSummary(undefined);
    setEmails(undefined);
    if (!props.open) return;
    if (!client) {
      if (["devices", "factor", "delete", "account"].includes(page))
        setStatus("Sign in online to manage your account.");
      return;
    }
    let active = true;
    if (page === "account")
      void client
        .profile()
        .then((profile) => {
          if (active) setEmails(profile.marketingEmailsEnabled ?? false);
        })
        .catch(() => {
          if (active) setStatus("Couldn’t load email preferences.");
        });
    if (page === "devices" || page === "factor" || page === "delete")
      void client
        .devices()
        .then((result) => {
          if (active) setSummary(result);
        })
        .catch(() => {
          if (active) setStatus("Couldn’t load device activity.");
        });
    return () => {
      active = false;
    };
  }, [page, props.open, client]);

  async function run(task: () => Promise<void>) {
    if (working) return;
    setWorking(true);
    setStatus("");
    try {
      await task();
    } catch (error) {
      setStatus(
        error instanceof DesktopApiError
          ? "Request failed: " + error.code
          : error instanceof Error
            ? error.message
            : "Couldn’t complete this action.",
      );
    } finally {
      setWorking(false);
    }
  }
  function row(label: string, action: () => void, detail?: string) {
    return (
      <button
        key={label}
        type="button"
        disabled={working}
        className="flex w-full items-center justify-between gap-3 px-4 py-3.5 text-left text-sm hover:bg-[var(--surface-hover)]"
        onClick={action}
      >
        <span>
          {label}
          {detail && (
            <small className="block text-[var(--text-secondary)]">
              {detail}
            </small>
          )}
        </span>
        <ChevronRight size={16} />
      </button>
    );
  }
  function support(label: string, page: string) {
    return row(
      label,
      () =>
        void run(async () => {
          await invoke("open_support", { page });
        }),
    );
  }
  function toggle(
    label: string,
    value: boolean,
    change: (next: boolean) => void,
  ) {
    return (
      <label className="flex items-center justify-between px-4 py-3.5 text-sm">
        {label}
        <input
          type="checkbox"
          checked={value}
          disabled={working}
          onChange={(e) => change(e.target.checked)}
        />
      </label>
    );
  }
  const [confirmLogout, setConfirmLogout] = useState(false);
  const [syncing, setSyncing] = useState(false);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    if (!props.open) {
      setPage("root");
      setConfirmLogout(false);
      return;
    }
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !working) {
        if (page !== "root") {
          setPage(parent);
        } else {
          props.onClose();
        }
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [page, props, working, parent]);

  if (!props.open) return null;

  const titleByPage: Record<string, string> = {
    ...Object.fromEntries(
      Object.entries(subpages).map(([id, [label]]) => [id, label]),
    ),
    root: "Settings",
    account: "Account summary",
    general: "General",
    security: "Security",
    help: "Help",
  };

  return (
    <div
      className="pl-mac-modal-backdrop"
      onClick={working ? undefined : props.onClose}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-label={titleByPage[page]}
        onClick={(e) => e.stopPropagation()}
        className="pl-mac-modal"
      >
        <div className="relative flex items-center justify-center px-4 pb-3 pt-4">
          <button
            type="button"
            aria-label={page === "root" ? "Close settings" : "Back"}
            disabled={working}
            onClick={() =>
              page === "root" ? props.onClose() : setPage(parent)
            }
            className="pl-mac-circle-btn absolute left-4 top-3.5"
          >
            {page === "root" ? <X size={16} /> : <ChevronLeft size={18} />}
          </button>
          <h2 className="text-[15px] font-semibold text-[var(--text-heading)]">
            {titleByPage[page]}
          </h2>
        </div>

        <div
          key={page}
          className="pl-desktop-scroll pl-anim-subpage flex-1 space-y-4 px-4 pb-5 pt-2"
        >
          {page === "root" && (
            <>
              <div className="pl-mac-card">
                {(
                  [
                    ["account", "Account summary"],
                    ["general", "General"],
                    ["security", "Security"],
                    ["help", "Help"],
                    ["autofill", "AutoFill"],
                  ] as const
                ).map(([target, label], idx) => (
                  <div key={target}>
                    {idx > 0 && <div className="pl-mac-card-divider" />}
                    <button
                      type="button"
                      disabled={working}
                      onClick={() => setPage(target)}
                      className="flex w-full items-center justify-between px-4 py-3.5 text-left text-[14.5px] font-medium text-[var(--text-heading)] transition hover:bg-[var(--surface-hover)]"
                    >
                      <span>{label}</span>
                      <ChevronRight
                        size={16}
                        className="text-[var(--text-muted)]"
                      />
                    </button>
                  </div>
                ))}
              </div>

              <div className="pl-mac-card">
                <input
                  ref={fileInputRef}
                  type="file"
                  accept=".csv,text/csv"
                  className="hidden"
                  onChange={(e) => {
                    const file = e.target.files?.[0];
                    if (file) {
                      props.onImportCsvFile(file);
                      e.target.value = "";
                    }
                  }}
                />
                <button
                  type="button"
                  onClick={() => fileInputRef.current?.click()}
                  className="flex w-full items-center justify-between px-4 py-3.5 text-left text-[14.5px] font-medium text-[var(--text-heading)] transition hover:bg-[var(--surface-hover)]"
                >
                  <span>Import logins from CSV</span>
                  <Upload size={15} className="text-[var(--accent-text)]" />
                </button>
                <div className="pl-mac-card-divider" />
                <button
                  type="button"
                  onClick={() => {
                    props.onClose();
                    props.onLockNow();
                  }}
                  className="flex w-full items-center justify-between px-4 py-3.5 text-left text-[14.5px] font-medium text-[var(--text-heading)] transition hover:bg-[var(--surface-hover)]"
                >
                  <span>Lock vault</span>
                  <Lock size={15} className="text-[var(--text-muted)]" />
                </button>
                <div className="pl-mac-card-divider" />
                {!confirmLogout ? (
                  <button
                    type="button"
                    onClick={() => setConfirmLogout(true)}
                    className="flex w-full items-center justify-between px-4 py-3.5 text-left text-[14.5px] font-medium text-[var(--danger)] transition hover:bg-[var(--surface-hover)]"
                  >
                    <span>Log out</span>
                    <LogOut size={15} />
                  </button>
                ) : (
                  <div className="flex items-center justify-between gap-2 px-4 py-3">
                    <span className="text-[12.5px] text-[var(--danger)]">
                      Log out on this Mac?
                    </span>
                    <div className="flex gap-1.5">
                      <button
                        type="button"
                        onClick={() => setConfirmLogout(false)}
                        className="pl-mac-pill-secondary h-7 px-3 text-[12px]"
                      >
                        Cancel
                      </button>
                      <button
                        type="button"
                        onClick={() => void props.onLogOut()}
                        className="h-7 rounded-full bg-[var(--danger)] px-3 text-[12px] font-semibold text-white"
                      >
                        Log out
                      </button>
                    </div>
                  </div>
                )}
              </div>

              <div className="pl-mac-card divide-y divide-[var(--border-subtle)]">
                {row(
                  "Invite friends",
                  () =>
                    void run(async () => {
                      await navigator.clipboard.writeText(
                        "Keep your passwords, passkeys and notes encrypted with PassLuma. https://passluma.com",
                      );
                      setStatus(
                        "Invitation copied. Paste it into a message to share.",
                      );
                    }),
                )}
                {row("Rate PassLuma", () => setPage("feedback"))}
              </div>
              <div className="px-1 pt-1 text-[11.5px] leading-relaxed text-[var(--text-muted)]">
                {props.accountEmail && <div>{props.accountEmail}</div>}
                <div>PassLuma v1.0.0</div>
              </div>
            </>
          )}

          {page === "account" && (
            <>
              <div className="pl-mac-card divide-y divide-[var(--border-subtle)]">
                {["Login email", "Contact email"].map((label) =>
                  row(
                    label,
                    () =>
                      void run(async () => {
                        await invoke("open_support", { page: "guide" });
                      }),
                    props.accountEmail + " · Contact support to change",
                  ),
                )}
                {client &&
                  emails !== undefined &&
                  toggle(
                    "Receive emails from PassLuma",
                    emails,
                    (next) =>
                      void run(async () =>
                        setEmails(
                          (await client.setEmailPreference(next))
                            .marketingEmailsEnabled,
                        ),
                      ),
                  )}
              </div>
              <div className="pl-mac-card divide-y divide-[var(--border-subtle)]">
                <div className="px-4 py-3.5">
                  <div className="text-[11.5px] text-[var(--text-muted)]">
                    Items in vault
                  </div>
                  <div className="mt-0.5 text-[14px] font-medium text-[var(--text-heading)]">
                    {props.itemCount} item{props.itemCount === 1 ? "" : "s"}
                  </div>
                </div>
                <div className="px-4 py-3.5">
                  <div className="text-[11.5px] text-[var(--text-muted)]">
                    Sync status
                  </div>
                  <div className="mt-0.5 text-[14px] font-medium capitalize text-[var(--text-heading)]">
                    {props.syncState}
                  </div>
                </div>
              </div>

              <button
                type="button"
                disabled={syncing}
                onClick={() => {
                  setSyncing(true);
                  void props.onSyncNow().finally(() => setSyncing(false));
                }}
                className="pl-mac-pill-btn w-full"
              >
                <RefreshCw
                  size={15}
                  className={syncing ? "animate-spin" : ""}
                />
                {syncing ? "Syncing…" : "Sync now"}
              </button>
            </>
          )}

          {page === "general" && (
            <div className="pl-mac-card divide-y divide-[var(--border-subtle)]">
              {row(
                "Restore your vault",
                () => setPage("backup"),
                "Import or create an encrypted backup",
              )}
              {row("Export data", () => setPage("export"))}
            </div>
          )}
          {page === "general" && (
            <div className="pl-mac-card">
              <div className="flex items-center justify-between gap-3 px-4 py-3.5">
                <div>
                  <div className="text-[14px] font-medium text-[var(--text-heading)]">
                    Appearance
                  </div>
                  <div className="text-[12px] text-[var(--text-secondary)]">
                    Choose Dark, Light, or System
                  </div>
                </div>
                <select
                  aria-label="Appearance"
                  value={props.theme}
                  onChange={(e) =>
                    props.onChangeTheme(
                      e.target.value as "system" | "light" | "dark",
                    )
                  }
                  className="rounded-lg border border-[var(--border)] bg-[var(--surface-hover)] px-2.5 py-1.5 text-[13px] text-[var(--text-primary)] outline-none"
                >
                  <option value="dark">Dark</option>
                  <option value="light">Light</option>
                  <option value="system">System</option>
                </select>
              </div>

              <div className="pl-mac-card-divider" />

              <div className="flex items-center justify-between gap-3 px-4 py-3.5">
                <div>
                  <div className="text-[14px] font-medium text-[var(--text-heading)]">
                    Clear clipboard
                  </div>
                  <div className="text-[12px] text-[var(--text-secondary)]">
                    Automatically clear copied passwords
                  </div>
                </div>
                <select
                  aria-label="Clear clipboard"
                  value={props.clipboardClearSeconds}
                  onChange={(e) =>
                    props.onChangeClipboardClearSeconds(Number(e.target.value))
                  }
                  className="rounded-lg border border-[var(--border)] bg-[var(--surface-hover)] px-2.5 py-1.5 text-[13px] text-[var(--text-primary)] outline-none"
                >
                  <option value={15}>15 sec</option>
                  <option value={30}>30 sec</option>
                  <option value={60}>60 sec</option>
                  <option value={120}>2 min</option>
                  <option value={300}>5 min</option>
                </select>
              </div>
            </div>
          )}

          {page === "general" && (
            <div className="pl-mac-card">
              {toggle(
                "Universal Clipboard",
                props.universalClipboard,
                props.onUniversalClipboard,
              )}
            </div>
          )}
          {page === "security" && (
            <div className="pl-mac-card divide-y divide-[var(--border-subtle)]">
              {toggle("Lock when hidden", props.lockOnExit, props.onLockOnExit)}
              <div>
                {toggle("Show rich icons", props.richIcons, props.onRichIcons)}
                <p className="px-4 pb-3 text-xs text-[var(--text-secondary)]">
                  Download site icons from PassLuma’s icon service.
                </p>
              </div>
            </div>
          )}
          {page === "security" && (
            <div className="pl-mac-card">
              <div className="flex items-center justify-between gap-4 px-4 py-3.5">
                <div>
                  <div className="text-[14px] font-medium text-[var(--text-heading)]">
                    Touch ID
                  </div>
                  <div className="text-[12px] text-[var(--text-secondary)]">
                    {props.biometrics.available
                      ? "Unlock PassLuma with one touch"
                      : "Unavailable on this Mac"}
                  </div>
                </div>
                <button
                  type="button"
                  role="switch"
                  aria-checked={props.biometricsEnrolled}
                  disabled={!props.biometrics.available}
                  onClick={() =>
                    void props.onToggleBiometrics(!props.biometricsEnrolled)
                  }
                  className="pl-mac-switch"
                >
                  <span className="pl-mac-switch-thumb" />
                </button>
              </div>

              <div className="pl-mac-card-divider" />

              <div className="flex items-center justify-between gap-4 px-4 py-3.5">
                <div>
                  <div className="text-[14px] font-medium text-[var(--text-heading)]">
                    Lock when Mac sleeps
                  </div>
                  <div className="text-[12px] text-[var(--text-secondary)]">
                    Lock PassLuma on sleep or screen lock
                  </div>
                </div>
                <button
                  type="button"
                  role="switch"
                  aria-checked={props.autoLockOnSleep}
                  onClick={() =>
                    props.onChangeAutoLockOnSleep(!props.autoLockOnSleep)
                  }
                  className="pl-mac-switch"
                >
                  <span className="pl-mac-switch-thumb" />
                </button>
              </div>

              <div className="pl-mac-card-divider" />

              <div className="flex items-center justify-between gap-3 px-4 py-3.5">
                <div>
                  <div className="text-[14px] font-medium text-[var(--text-heading)]">
                    Auto-lock
                  </div>
                  <div className="text-[12px] text-[var(--text-secondary)]">
                    Lock after inactivity
                  </div>
                </div>
                <select
                  aria-label="Auto-lock"
                  value={props.autoLockMinutes}
                  onChange={(e) =>
                    props.onChangeAutoLockMinutes(Number(e.target.value))
                  }
                  className="rounded-lg border border-[var(--border)] bg-[var(--surface-hover)] px-2.5 py-1.5 text-[13px] text-[var(--text-primary)] outline-none"
                >
                  <option value={0}>Never (until quit)</option>
                  <option value={5}>5 min</option>
                  <option value={15}>15 min</option>
                  <option value={30}>30 min</option>
                  <option value={60}>1 hour</option>
                </select>
              </div>
            </div>
          )}

          {page === "security" && (
            <>
              <h3 className="px-1 text-xs text-[var(--text-secondary)]">
                Account
              </h3>
              <div className="pl-mac-card divide-y divide-[var(--border-subtle)]">
                {row(
                  "Use PIN",
                  () => setPage("pin"),
                  props.pinEnabled ? "On" : "Off",
                )}
                {row(
                  "Biometric recovery",
                  () => setPage("touch"),
                  props.recoveryEnabled ? "On" : "Off",
                )}
                {row("Recovery key", () => setPage("recovery"))}
                {row("Change Master Password", () => setPage("password"))}
                {row("Manage activity", () => setPage("devices"))}
                {row("Two-factor authentication", () => setPage("factor"))}
                {row("Log out from this device", () => {
                  setPage("root");
                  setConfirmLogout(true);
                })}
              </div>
              <h3 className="px-1 text-xs text-[var(--text-secondary)]">
                Cryptography
              </h3>
              <div className="pl-mac-card p-4 text-sm">
                Key derivation function · Argon2id
              </div>
            </>
          )}
          {page === "feedback" && (
            <div className="pl-mac-card p-4 text-sm">
              <p>
                Thanks for using PassLuma. Tell us how the Mac app is working
                for you.
              </p>
              {support("Send feedback", "guide")}
            </div>
          )}
          {page === "autofill" && (
            <div className="pl-mac-card space-y-3 p-4 text-sm">
              <p>1. Open Safari → Settings → Extensions and enable PassLuma.</p>
              <p>
                2. Open System Settings → General → AutoFill &amp; Passwords.
                Turn on AutoFill Passwords and Passkeys and select PassLuma.
              </p>
              {support("How-to Guide", "guide")}
            </div>
          )}
          {page === "help" && (
            <>
              <div className="pl-mac-card divide-y divide-[var(--border-subtle)]">
                {support("How-to Guide", "guide")}
                {support("Troubleshooting", "troubleshooting")}
              </div>
              <div className="pl-mac-card divide-y divide-[var(--border-subtle)]">
                {support("Privacy Policy", "privacy")}
                {support("PassLuma Terms of Service", "terms")}
              </div>
              <div className="pl-mac-card text-[var(--danger)]">
                {row("Delete my account", () => setPage("delete"))}
              </div>
            </>
          )}
          {page === "touch" && (
            <form
              className="pl-mac-card grid gap-4 p-4 text-sm"
              onSubmit={(e) => {
                e.preventDefault();
                const data = new FormData(e.currentTarget);
                void run(async () => {
                  const password = String(data.get("master"));
                  if (!props.recoveryEnabled) await props.onVerify(password);
                  await props.onSetRecovery(
                    props.recoveryEnabled ? "" : password,
                  );
                  setPage("security");
                });
              }}
            >
              <p>
                Save your Master Password in this Mac’s Keychain protected by
                Touch ID. If you forget it, unlock with Touch ID and choose
                Security → Change Master Password → Use Touch ID. Changing your
                enrolled fingerprints invalidates recovery.
              </p>
              {props.recoveryEnabled ? (
                <button disabled={working} className="pl-mac-pill-secondary">
                  Disable biometric recovery
                </button>
              ) : props.biometricsEnrolled ? (
                <>
                  <input
                    type="password"
                    name="master"
                    autoComplete="current-password"
                    aria-label="Master Password"
                    required
                    placeholder="Master Password"
                    className="pl-mac-inline-input"
                  />
                  <button disabled={working} className="pl-mac-pill-btn">
                    Enable biometric recovery
                  </button>
                </>
              ) : (
                <p>Enable Touch ID unlock first.</p>
              )}
            </form>
          )}
          {page === "pin" && (
            <form
              className="pl-mac-card grid gap-4 p-4 text-sm"
              onSubmit={(e) => {
                e.preventDefault();
                const form = e.currentTarget;
                const data = new FormData(form);
                void run(async () => {
                  if (data.get("pin") !== data.get("repeat"))
                    throw new Error("PINs don’t match.");
                  await props.onVerify(String(data.get("master")));
                  await props.onPin(String(data.get("pin")));
                  form.reset();
                  setPage("security");
                });
              }}
            >
              <p>
                Use six digits to unlock on this Mac. After five failed attempts
                you’ll need your Master Password or Touch ID.
              </p>
              <input
                className="pl-mac-inline-input"
                type="password"
                name="master"
                autoComplete="current-password"
                aria-label="Master Password"
                required
                placeholder="Master Password"
              />
              {["pin", "repeat"].map((name) => (
                <input
                  key={name}
                  className="pl-mac-inline-input"
                  type="password"
                  aria-label={name === "pin" ? "New PIN" : "Confirm PIN"}
                  name={name}
                  required
                  pattern="[0-9]{6}"
                  maxLength={6}
                  inputMode="numeric"
                  autoComplete="off"
                  placeholder={name === "pin" ? "New PIN" : "Confirm PIN"}
                />
              ))}
              <button disabled={working} className="pl-mac-pill-btn">
                Save PIN
              </button>
              {props.pinEnabled && (
                <button
                  type="button"
                  disabled={working}
                  onClick={() =>
                    void run(async () => {
                      await props.onPin("");
                      setPage("security");
                    })
                  }
                >
                  Disable PIN
                </button>
              )}
            </form>
          )}
          {page === "export" && (
            <form
              onSubmit={(e) => {
                e.preventDefault();
                const form = e.currentTarget;
                const data = new FormData(form);
                void run(async () => {
                  await props.onVerify(String(data.get("master")));
                  form.reset();
                  await props.onExport();
                  setStatus("Archive saved.");
                });
              }}
              className="pl-mac-card grid gap-4 p-4 text-sm"
            >
              <p>
                Anyone with the CSV files can read the exported data, including
                passwords. Store them securely.
              </p>
              <input
                className="pl-mac-inline-input"
                type="password"
                name="master"
                autoComplete="current-password"
                aria-label="Master Password"
                required
                placeholder="Master Password"
              />
              <button
                disabled={working}
                className="pl-mac-pill-secondary"
                type="submit"
              >
                Export CSV archive
              </button>
              {row("Encrypted backup", () => setPage("backup"))}
            </form>
          )}
          {page === "backup" && (
            <form
              className="pl-mac-card grid gap-4 p-4 text-sm"
              onSubmit={(e) => {
                e.preventDefault();
                const form = e.currentTarget;
                const data = new FormData(form);
                void run(async () => {
                  await props.onVerify(String(data.get("master")));
                  setStatus(
                    await props.onBackup(
                      String(data.get("password")),
                      backupFile,
                    ),
                  );
                  form.reset();
                  setBackupFile(undefined);
                });
              }}
            >
              <label>
                Restore from an encrypted backup
                <input
                  type="file"
                  className="block w-full py-2"
                  accept=".json"
                  onChange={(e) => setBackupFile(e.target.files?.[0])}
                />
              </label>
              <p>
                {backupFile
                  ? "Only missing items will be added. Existing items are kept."
                  : "Leave the file empty to create an encrypted backup."}
              </p>
              <input
                className="pl-mac-inline-input"
                type="password"
                name="master"
                autoComplete="current-password"
                aria-label="Master Password"
                required
                placeholder="Master Password"
              />
              <input
                className="pl-mac-inline-input"
                type="password"
                aria-label="Backup password"
                autoComplete="off"
                name="password"
                required
                placeholder="Backup password"
              />
              <button disabled={working} className="pl-mac-pill-btn">
                {backupFile
                  ? "Restore missing items"
                  : "Export encrypted backup"}
              </button>
            </form>
          )}
          {(page === "password" || page === "recovery") && (
            <form
              key={page}
              className="pl-mac-card grid gap-4 p-4 text-sm"
              onSubmit={(e) => {
                e.preventDefault();
                const form = e.currentTarget;
                const data = new FormData(form);
                void run(async () => {
                  const next = String(data.get("next"));
                  if (page === "password" && !next)
                    throw new Error("Enter your new Master Password.");
                  if (page === "password" && next !== data.get("confirm"))
                    throw new Error("Passwords don’t match.");
                  const result = await props.onUpdateKey(
                    String(data.get("current") ?? ""),
                    page === "password" ? next : undefined,
                  );
                  form.reset();
                  setKey(result);
                  setStatus(
                    result
                      ? "Store this key safely before leaving this screen."
                      : "Master Password changed.",
                  );
                });
              }}
            >
              {page === "recovery" && (
                <p>
                  Generating a new recovery key invalidates the previous key.
                  Save the new key before closing.
                </p>
              )}
              {key ? (
                <output className="select-text break-all font-mono">
                  {key}
                </output>
              ) : (
                <>
                  {page === "password" && props.recoveryEnabled && (
                    <button
                      type="button"
                      className="text-[var(--accent-text)]"
                      onClick={() => setUseRecovery(!useRecovery)}
                    >
                      {useRecovery
                        ? "Use current Master Password"
                        : "Use Touch ID"}
                    </button>
                  )}
                  {!(
                    page === "password" &&
                    props.recoveryEnabled &&
                    useRecovery
                  ) && (
                    <input
                      type="password"
                      required
                      autoComplete="current-password"
                      className="pl-mac-inline-input"
                      name="current"
                      aria-label="Current Master Password"
                      placeholder="Current Master Password"
                    />
                  )}
                  {page === "password" && (
                    <>
                      <input
                        type="password"
                        required
                        autoComplete="new-password"
                        className="pl-mac-inline-input"
                        name="next"
                        aria-label="New Master Password"
                        placeholder="New Master Password"
                      />
                      <input
                        type="password"
                        required
                        autoComplete="new-password"
                        className="pl-mac-inline-input"
                        name="confirm"
                        aria-label="Confirm password"
                        placeholder="Confirm new password"
                      />
                    </>
                  )}
                  <button disabled={working} className="pl-mac-pill-btn">
                    {page === "password"
                      ? "Change Master Password"
                      : "Generate new recovery key"}
                  </button>
                </>
              )}
            </form>
          )}
          {page === "devices" && client && summary && (
            <div className="pl-mac-card divide-y divide-[var(--border-subtle)]">
              {summary.devices.length === 0 && (
                <p className="p-4">No recent activity.</p>
              )}
              {summary.devices.map((device) => (
                <div
                  key={device.deviceId}
                  className="flex items-center justify-between p-4 text-sm"
                >
                  <div>
                    {device.label || device.deviceId.slice(0, 8)}
                    <small className="block">
                      {device.status} ·{" "}
                      {new Date(
                        device.lastSeenAt ?? device.createdAt,
                      ).toLocaleString()}
                    </small>
                  </div>
                  {device.deviceId === summary.currentDeviceId
                    ? "This Mac"
                    : device.status === "active" && (
                        <button
                          className="text-[var(--danger)]"
                          disabled={working}
                          onClick={() => {
                            if (
                              window.confirm(
                                "Remove this device’s vault access?",
                              )
                            )
                              void run(async () => {
                                await client.revokeDevice(
                                  device.deviceId,
                                  code,
                                );
                                setCode("");
                                setSummary(await client.devices());
                              });
                          }}
                        >
                          Revoke
                        </button>
                      )}
                </div>
              ))}
            </div>
          )}
          {page === "factor" && client && summary && (
            <div className="pl-mac-card grid gap-3 p-4 text-sm">
              <p>
                Two-factor authentication is{" "}
                {summary.authenticatorState === "enrolled" ? "on" : "off"} for
                your account.
              </p>
              {summary.authenticatorState !== "enrolled" && !secret ? (
                <button
                  className="pl-mac-pill-btn"
                  disabled={working}
                  onClick={() =>
                    void run(async () =>
                      setSecret((await client.enrollAuthenticator()).secret),
                    )
                  }
                >
                  Set up authenticator
                </button>
              ) : (
                <>
                  {secret && (
                    <p>
                      Enter this setup key in your authenticator app.
                      <strong className="block select-text break-all font-mono">
                        {secret}
                      </strong>
                    </p>
                  )}
                  <button
                    className="pl-mac-pill-secondary"
                    disabled={working || !/^[0-9]{6}$/.test(code)}
                    onClick={() =>
                      void run(async () => {
                        await client.setAuthenticator(code, !secret);
                        setSecret("");
                        setCode("");
                        setSummary(await client.devices());
                      })
                    }
                  >
                    {secret
                      ? "Confirm code"
                      : "Disable two-factor authentication"}
                  </button>
                </>
              )}
            </div>
          )}
          {page === "delete" && client && summary && (
            <form
              className="pl-mac-card grid gap-3 p-4 text-sm"
              onSubmit={(e) => {
                e.preventDefault();
                const masterPassword = String(
                  new FormData(e.currentTarget).get("master"),
                );
                if (code && code.length !== 6) {
                  setStatus("Enter a six-digit authenticator code.");
                  return;
                }
                void run(async () => {
                  await props.onVerify(masterPassword);
                  await client.deleteAccount(code);
                  await props.onLogOut();
                });
              }}
            >
              <p>
                All synced vault items will be scheduled for deletion. This
                Mac’s local vault will be erased immediately.
              </p>
              <input
                className="pl-mac-inline-input"
                type="password"
                name="master"
                autoComplete="current-password"
                aria-label="Master Password"
                required
                placeholder="Master Password"
              />
              <input
                className="pl-mac-inline-input"
                aria-label="Type DELETE to confirm"
                required
                pattern="DELETE"
                placeholder="Type DELETE to confirm"
              />
              <button
                className="text-[var(--danger)]"
                disabled={
                  working ||
                  (summary.authenticatorState === "enrolled" &&
                    code.length !== 6)
                }
              >
                Delete my account
              </button>
            </form>
          )}
          {(page === "delete" ||
            (page === "devices" &&
              summary?.authenticatorState === "enrolled") ||
            (page === "factor" &&
              (secret || summary?.authenticatorState === "enrolled"))) && (
            <input
              className="pl-mac-card w-full p-3"
              type="text"
              inputMode="numeric"
              maxLength={6}
              aria-label="Authenticator code"
              value={code}
              onChange={(e) => setCode(e.target.value.replace(/[^0-9]/g, ""))}
              placeholder="Authenticator code (if enabled)"
            />
          )}
          {working && <p role="status">Working…</p>}
          {status && (
            <p role="status" className="select-text px-2 text-sm">
              {status}
            </p>
          )}
          {page === "help" && (
            <div className="pl-mac-card divide-y divide-[var(--border-subtle)] text-[13px]">
              <div className="px-4 py-3.5">
                <div className="font-semibold text-[var(--text-heading)]">
                  Keyboard shortcuts
                </div>
                <div className="mt-2 space-y-1.5 text-[var(--text-secondary)]">
                  <div className="flex justify-between">
                    <span>Search vault</span>
                    <kbd className="rounded bg-[var(--surface-hover)] px-1.5 py-0.5 font-mono text-[11.5px] text-[var(--text-primary)]">
                      ⌘K
                    </kbd>
                  </div>
                  <div className="flex justify-between">
                    <span>Add new item</span>
                    <kbd className="rounded bg-[var(--surface-hover)] px-1.5 py-0.5 font-mono text-[11.5px] text-[var(--text-primary)]">
                      ⌘N
                    </kbd>
                  </div>
                  <div className="flex justify-between">
                    <span>Quick Access</span>
                    <kbd className="rounded bg-[var(--surface-hover)] px-1.5 py-0.5 font-mono text-[11.5px] text-[var(--text-primary)]">
                      ⌘⇧L
                    </kbd>
                  </div>
                  <div className="flex justify-between">
                    <span>Lock vault</span>
                    <kbd className="rounded bg-[var(--surface-hover)] px-1.5 py-0.5 font-mono text-[11.5px] text-[var(--text-primary)]">
                      ⌘L
                    </kbd>
                  </div>
                </div>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
