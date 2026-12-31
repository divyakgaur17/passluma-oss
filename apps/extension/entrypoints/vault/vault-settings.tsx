import {
  useEffect,
  useRef,
  useState,
  type ChangeEvent,
  type FormEvent,
  type KeyboardEvent,
  type ReactNode,
} from "react";
import {
  Check,
  Copy,
  Download,
  KeyRound,
  Monitor,
  Moon,
  Sun,
  Upload,
} from "lucide-react";
import {
  AUTHENTICATOR_RECOVERY_CODE_LENGTH,
  MIN_MASTER_PASSWORD_LENGTH,
} from "@passluma/crypto";
import {
  THEME_OPTIONS,
  buildZipArchive,
  exportVaultCsvFiles,
  validateMasterPasswordStrength,
  type ThemePreference,
  type VaultPreferences,
} from "@passluma/vault-core";
import {
  Badge,
  Button,
  Checkbox,
  Input,
  Label,
  ModalDialog,
  PageHeader,
  PasswordInput,
  PasswordStrengthMeter,
  StatusBanner,
  Textarea,
  buttonVariants,
} from "@passluma/ui";
import { EnrollmentError } from "../../lib/device-enrollment";
import {
  applyBrowserPasswordManagerOverride,
  getBrowserPasswordManagerStatus,
  type BrowserPasswordManagerStatus,
} from "../../lib/browser-password-manager";
import type { EmailChallenge } from "../../lib/inline-auth";
import { safariEnsureOriginPermission } from "../../lib/safari-native-bridge";
import {
  requestVault,
  type DecryptedCollection,
  type DecryptedUniversalItem,
  type DecryptedVaultItem,
  type VaultUnlockedStatus,
} from "../../lib/vault-messages";
import { useVaultUiStore, type SettingsTab } from "../../lib/vault-ui-store";
import {
  AdditionalDevicesCard,
  deviceDate,
  deviceDisplayName,
  sortedActiveDevices,
  useDeviceInventory,
  type AccountManager,
} from "../account/account-panels";
import { TwoFactorSettings } from "../account/two-factor-settings";
import { VaultRecoverySettings } from "./vault-recovery-settings";
import { downloadBlobFile } from "./vault-shared";
import { VaultSyncPanel } from "./vault-sync-panel";

function SettingsSection({
  title,
  headingId,
  action,
  region,
  children,
}: {
  title: string;
  headingId?: string;
  action?: ReactNode;
  region?: boolean;
  children: ReactNode;
}) {
  return (
    <section
      className="vault-settings-section"
      aria-labelledby={region ? headingId : undefined}
      role={region ? "region" : undefined}
    >
      <div className="flex items-center justify-between gap-2">
        <h3 id={headingId} className="pl-section-label">
          {title}
        </h3>
        {action}
      </div>
      <div className="vault-settings-list">{children}</div>
    </section>
  );
}

function SettingsRow({
  title,
  description,
  htmlFor,
  badge,
  children,
}: {
  title: string;
  description?: string | undefined;
  htmlFor?: string;
  badge?: ReactNode;
  children?: ReactNode;
}) {
  return (
    <div className="vault-settings-row">
      <div className="vault-settings-row-info">
        <div className="flex flex-wrap items-center gap-2">
          {htmlFor ? (
            <label htmlFor={htmlFor} className="vault-settings-row-title cursor-pointer">
              {title}
            </label>
          ) : (
            <span className="vault-settings-row-title">{title}</span>
          )}
          {badge}
        </div>
        {description && <p className="vault-settings-row-desc">{description}</p>}
      </div>
      {children && <div className="vault-settings-row-control">{children}</div>}
    </div>
  );
}

export function VaultSettingsPanel({
  accounts,
  sessionId,
  accountEmail,
  offlineSession,
  canRetryConnection,
  status,
  items,
  vaultItems,
  collections,
  prefs,
  onUpdatePrefs,
  hasVaultApi,
  busy,
  setBusy,
  onStatusUpdate,
  onItemsChanged,
  onLogout,
  onRetryConnection,
  onError,
  onNotice,
}: {
  accounts: AccountManager | null;
  sessionId: string;
  accountEmail?: string | undefined;
  offlineSession: boolean;
  canRetryConnection: boolean;
  status: VaultUnlockedStatus;
  items: readonly DecryptedVaultItem[];
  vaultItems?: readonly DecryptedUniversalItem[];
  collections?: readonly DecryptedCollection[];
  prefs: VaultPreferences;
  onUpdatePrefs: (patch: Partial<VaultPreferences>) => Promise<void>;
  hasVaultApi: boolean;
  busy: boolean;
  setBusy: (value: boolean) => void;
  onStatusUpdate: (status: VaultUnlockedStatus) => void;
  onItemsChanged: () => Promise<void>;
  onLogout: () => void;
  onRetryConnection: () => void;
  onError: (message: string) => void;
  onNotice: (message: string) => void;
}) {
  const { settingsTab, setSettingsTab } = useVaultUiStore();
  const [systemDark, setSystemDark] = useState(
    () => window.matchMedia("(prefers-color-scheme: dark)").matches,
  );
  const [pausedOrigins, setPausedOrigins] = useState<string[]>([]);
  const [emailChallenge, setEmailChallenge] = useState<EmailChallenge>();
  const [emailVerifyCode, setEmailVerifyCode] = useState("");
  const pendingAccountActionRef = useRef<
    ((activeSessionId: string) => Promise<void>) | null
  >(null);

  // Security modals
  const [passwordModalOpen, setPasswordModalOpen] = useState(false);
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmNewPassword, setConfirmNewPassword] = useState("");

  const [rotateModalOpen, setRotateModalOpen] = useState(false);
  const [rotateKeyPassword, setRotateKeyPassword] = useState("");
  const [rotateKeyNewPassword, setRotateKeyNewPassword] = useState("");
  const [confirmRotateKeyNewPassword, setConfirmRotateKeyNewPassword] =
    useState("");
  const [rotatedRecoveryKey, setRotatedRecoveryKey] = useState("");
  const [copiedRotatedRecovery, setCopiedRotatedRecovery] = useState(false);

  const [upgradeModalOpen, setUpgradeModalOpen] = useState(false);
  const [upgradePassword, setUpgradePassword] = useState("");

  // Account & devices state
  const accountManagementEnabled = Boolean(
    accounts && sessionId && __PASSLUMA_AUTH__?.accountManagement,
  );
  const {
    inventory,
    setInventory,
    inventoryError,
    verificationRequired,
    setVerificationRequired,
    refresh: refreshDevices,
  } = useDeviceInventory(
    accounts,
    sessionId,
    accountManagementEnabled &&
      (settingsTab === "account" || settingsTab === "security"),
  );
  const [revokeTarget, setRevokeTarget] = useState("");
  const [revokeTotp, setRevokeTotp] = useState("");
  const [verifyTotpCode, setVerifyTotpCode] = useState("");
  const [deleteModalOpen, setDeleteModalOpen] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [deleteTotp, setDeleteTotp] = useState("");

  // Backup & export modals
  const [csvExportModalOpen, setCsvExportModalOpen] = useState(false);
  const [exportModalOpen, setExportModalOpen] = useState(false);
  const [backupPassword, setBackupPassword] = useState("");
  const [confirmBackupPassword, setConfirmBackupPassword] = useState("");
  const [serializedBackup, setSerializedBackup] = useState("");

  const [importModalOpen, setImportModalOpen] = useState(false);
  const [importPassword, setImportPassword] = useState("");
  const [importPayload, setImportPayload] = useState("");

  const onStatusUpdateRef = useRef(onStatusUpdate);
  const statusRef = useRef(status);
  onStatusUpdateRef.current = onStatusUpdate;
  statusRef.current = status;

  useEffect(() => {
    const mq = window.matchMedia("(prefers-color-scheme: dark)");
    const listener = () => setSystemDark(mq.matches);
    mq.addEventListener("change", listener);
    return () => mq.removeEventListener("change", listener);
  }, []);

  useEffect(() => {
    if (
      settingsTab !== "security" ||
      !hasVaultApi ||
      status.vaultMode !== "cloud" ||
      !sessionId
    ) {
      return;
    }
    let active = true;
    void requestVault({ action: "refresh-vault", sessionId })
      .then((res) => {
        if (
          active &&
          "state" in res &&
          res.state === "unlocked" &&
          (res.revision !== statusRef.current.revision ||
            res.hasRecoveryKey !== statusRef.current.hasRecoveryKey)
        ) {
          onStatusUpdateRef.current(res);
        }
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [settingsTab, hasVaultApi, status.vaultMode, sessionId]);

  const [browserPmStatus, setBrowserPmStatus] =
    useState<BrowserPasswordManagerStatus | null>(null);

  useEffect(() => {
    if (settingsTab !== "general") return;
    let active = true;
    void requestVault({ action: "list-paused-autofill-origins" })
      .then((res) => {
        if (active && "pausedOrigins" in res) {
          setPausedOrigins(res.pausedOrigins);
        }
      })
      .catch(() => {});
    void getBrowserPasswordManagerStatus()
      .then((next) => {
        if (active) setBrowserPmStatus(next);
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [settingsTab]);

  async function handleResumeOrigin(origin: string) {
    setBusy(true);
    onError("");
    try {
      const res = await requestVault({
        action: "resume-inline-autofill",
        origin,
      });
      if ("error" in res) {
        onError(res.error);
      } else {
        setPausedOrigins((prev) => prev.filter((item) => item !== origin));
        onNotice(`Resumed autofill on ${origin}.`);
      }
    } finally {
      setBusy(false);
    }
  }

  async function handleUpgrade(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    onError("");
    try {
      const res = await requestVault({
        action: "upgrade-cloud",
        sessionId,
        password: upgradePassword,
      });
      if ("error" in res) onError(res.error);
      else if ("state" in res && res.state === "unlocked") {
        onStatusUpdate(res);
        setUpgradeModalOpen(false);
        onNotice("Vault synced to cloud.");
      }
    } finally {
      setUpgradePassword("");
      setBusy(false);
    }
  }

  async function handleChangePassword(event: FormEvent) {
    event.preventDefault();
    onError("");
    if (newPassword !== confirmNewPassword) {
      onError("New master passwords do not match.");
      return;
    }
    const strengthCheck = validateMasterPasswordStrength(newPassword);
    if (!strengthCheck.ok) {
      onError(strengthCheck.message);
      return;
    }
    setBusy(true);
    try {
      const res = await requestVault({
        action: "change-password",
        ...(sessionId ? { sessionId } : {}),
        currentPassword,
        newPassword,
      });
      if ("error" in res) {
        onError(res.error);
      } else if ("state" in res && res.state === "unlocked") {
        onStatusUpdate(res);
        setPasswordModalOpen(false);
        onNotice(
          status.vaultMode === "cloud"
            ? "Master password updated and wrapped vault key re-uploaded."
            : "Master password updated.",
        );
      }
    } catch {
      onError("Couldn’t confirm the password update. Try again.");
    } finally {
      setCurrentPassword("");
      setNewPassword("");
      setConfirmNewPassword("");
      setBusy(false);
    }
  }

  async function handleRotateKey(event: FormEvent) {
    event.preventDefault();
    onError("");
    if (rotateKeyNewPassword) {
      if (rotateKeyNewPassword !== confirmRotateKeyNewPassword) {
        onError("New master passwords do not match.");
        return;
      }
      const strengthCheck =
        validateMasterPasswordStrength(rotateKeyNewPassword);
      if (!strengthCheck.ok) {
        onError(strengthCheck.message);
        return;
      }
    }
    setBusy(true);
    try {
      const res = await requestVault({
        action: "rotate-key",
        sessionId,
        currentPassword: rotateKeyPassword,
        ...(rotateKeyNewPassword ? { newPassword: rotateKeyNewPassword } : {}),
      });
      if ("error" in res) {
        onError(res.error);
      } else if ("state" in res && res.state === "unlocked") {
        onStatusUpdate(res);
        if ("recoveryKeyFormatted" in res && res.recoveryKeyFormatted) {
          setRotatedRecoveryKey(res.recoveryKeyFormatted);
          setCopiedRotatedRecovery(false);
        } else {
          setRotatedRecoveryKey("");
          setRotateModalOpen(false);
        }
        onNotice(
          "recoveryKeyFormatted" in res && res.recoveryKeyFormatted
            ? "Vault encryption key rotated and recovery key regenerated. Save your updated recovery key below."
            : "Vault encryption key rotated and all credentials re-encrypted.",
        );
      }
    } finally {
      setRotateKeyPassword("");
      setRotateKeyNewPassword("");
      setConfirmRotateKeyNewPassword("");
      setBusy(false);
    }
  }

  function downloadRotatedRecoveryKey() {
    if (!rotatedRecoveryKey) return;
    downloadBlobFile(
      new Blob(
        [
          `PassLuma Emergency Recovery Key\nGenerated: ${new Date().toISOString()}\n\n${rotatedRecoveryKey}\n`,
        ],
        { type: "text/plain" },
      ),
      `passluma-recovery-key-${new Date().toISOString().slice(0, 10)}.txt`,
    );
  }

  async function copyRotatedRecoveryKey() {
    if (!rotatedRecoveryKey) return;
    await navigator.clipboard.writeText(rotatedRecoveryKey);
    setCopiedRotatedRecovery(true);
  }

  async function runAccountAction(
    action: (activeSessionId: string) => Promise<void>,
  ) {
    setBusy(true);
    onError("");
    try {
      await action(sessionId);
    } catch (cause) {
      if (
        cause instanceof EnrollmentError &&
        cause.code === "recent_sign_in_required" &&
        accounts &&
        activeEmail &&
        __PASSLUMA_AUTH__?.inlineSignIn
      ) {
        try {
          const allowed = await safariEnsureOriginPermission(
            __PASSLUMA_AUTH__?.turnstileVerifyUrl,
          );
          if (!allowed) {
            onError(
              "Allow PassLuma on passluma.com in Safari Settings to complete security verification.",
            );
            return;
          }
          const started = await accounts.startInlineSignIn(activeEmail);
          if (started.mode === "signin") {
            pendingAccountActionRef.current = action;
            setEmailVerifyCode("");
            setEmailChallenge(started.challenge);
            return;
          }
        } catch {
          // Fall through to show the original verification prompt.
        }
      }
      if (
        cause instanceof EnrollmentError &&
        cause.code === "authenticator_required"
      ) {
        setInventory(undefined);
        setVerificationRequired(true);
      }
      onError(
        cause instanceof EnrollmentError
          ? cause.message
          : "Couldn’t complete that account request. Try again.",
      );
    } finally {
      setBusy(false);
    }
  }

  async function handleExport(event: FormEvent) {
    event.preventDefault();
    onError("");
    if (backupPassword !== confirmBackupPassword) {
      onError("Backup passphrases do not match.");
      return;
    }
    const strengthCheck = validateMasterPasswordStrength(backupPassword);
    if (!strengthCheck.ok) {
      onError(strengthCheck.message);
      return;
    }
    setBusy(true);
    try {
      const res = await requestVault({
        action: "export-backup",
        backupPassword,
      });
      if ("error" in res) onError(res.error);
      else if ("serializedBackup" in res) {
        setSerializedBackup(res.serializedBackup);
        onNotice("Encrypted backup generated. Save it in a safe place.");
      }
    } finally {
      setBackupPassword("");
      setConfirmBackupPassword("");
      setBusy(false);
    }
  }

  function handleCsvZipExport() {
    const colNames = new Map(
      (collections ?? []).map((c) => [c.itemId, c.plaintext.title] as const),
    );
    const plaintexts = [
      ...items.map((item) => item.plaintext),
      ...(vaultItems ?? [])
        .filter((item) => item.plaintext.schema === 2)
        .map((item) => item.plaintext),
    ];
    const csvFiles = exportVaultCsvFiles(plaintexts, colNames);
    const zipBytes = buildZipArchive(csvFiles);
    downloadBlobFile(
      new Blob([zipBytes], { type: "application/zip" }),
      "passluma-credential-export.zip",
    );
    setCsvExportModalOpen(false);
    onNotice("Exported vault items to CSV.");
  }

  function downloadBackupFile() {
    if (!serializedBackup) return;
    downloadBlobFile(
      new Blob([serializedBackup], { type: "application/json" }),
      `passluma-backup-${new Date().toISOString().slice(0, 10)}.json`,
    );
  }

  async function handleBackupFileUpload(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    if (!file) return;
    const text = await file.text();
    setImportPayload(text);
    onNotice(`Loaded ${file.name}. Enter passphrase to import.`);
  }

  async function handleImport(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    onError("");
    try {
      const res = await requestVault({
        action: "import-backup",
        backupPassword: importPassword,
        serializedBackup: importPayload,
      });
      if ("error" in res) onError(res.error);
      else if ("importedCount" in res) {
        setImportPayload("");
        setImportModalOpen(false);
        await onItemsChanged();
        onNotice(`Imported ${res.importedCount} encrypted credential(s).`);
      }
    } finally {
      setImportPassword("");
      setBusy(false);
    }
  }

  const tabs: Array<{ id: SettingsTab; label: string }> = [
    { id: "general", label: "General" },
    { id: "security", label: "Security" },
    { id: "account", label: "Account & devices" },
    { id: "backup", label: "Backup & sync" },
  ];

  function handleTabListKeyDown(event: KeyboardEvent<HTMLDivElement>) {
    let targetIndex: number | undefined;
    const currentIndex = tabs.findIndex((tab) => tab.id === settingsTab);
    if (event.key === "ArrowRight") {
      targetIndex = (currentIndex + 1) % tabs.length;
    } else if (event.key === "ArrowLeft") {
      targetIndex = (currentIndex - 1 + tabs.length) % tabs.length;
    } else if (event.key === "Home") {
      targetIndex = 0;
    } else if (event.key === "End") {
      targetIndex = tabs.length - 1;
    }
    if (targetIndex === undefined) return;
    event.preventDefault();
    const nextTab = tabs[targetIndex]!;
    setSettingsTab(nextTab.id);
    const nextButton = event.currentTarget.querySelector<HTMLElement>(
      `#settings-tab-${nextTab.id}`,
    );
    nextButton?.focus();
    nextButton?.scrollIntoView({ block: "nearest", inline: "nearest" });
  }

  const themeLabels: Record<ThemePreference, string> = {
    system: "System",
    light: "Light",
    dark: "Dark",
  };

  const activeEmail = accountEmail ?? status.email;
  const twoFactorEnrolled = inventory?.authenticatorState === "enrolled";
  const revokeDeviceTarget =
    twoFactorEnrolled && inventory && revokeTarget
      ? sortedActiveDevices(inventory).find((d) => d.deviceId === revokeTarget)
      : undefined;

  return (
    <div className="pl-page-section vault-settings">
      <PageHeader title="Settings" />

      <div className="space-y-6">
        <div
          role="tablist"
          aria-label="Settings"
          onKeyDown={handleTabListKeyDown}
          className="vault-settings-tabs"
        >
          {tabs.map((tab) => {
            const active = settingsTab === tab.id;
            return (
              <button
                key={tab.id}
                id={`settings-tab-${tab.id}`}
                type="button"
                role="tab"
                aria-selected={active}
                tabIndex={active ? 0 : -1}
                onClick={() => setSettingsTab(tab.id)}
                className="vault-settings-tab"
              >
                {tab.label}
              </button>
            );
          })}
        </div>

        <div
          role="tabpanel"
          aria-labelledby={`settings-tab-${settingsTab}`}
          className="space-y-6"
        >
          {settingsTab === "general" && (
            <>
              <SettingsSection title="Appearance">
                <SettingsRow title="Theme">
                  <fieldset className="border-0 p-0 m-0">
                    <legend className="visually-hidden">Theme</legend>
                    <div className="vault-segmented">
                      {THEME_OPTIONS.map((option) => {
                        const Icon =
                          option === "light"
                            ? Sun
                            : option === "dark"
                              ? Moon
                              : Monitor;
                        return (
                          <label
                            key={option}
                            className="vault-segmented-option"
                            title={
                              option === "system"
                                ? `System (${systemDark ? "dark" : "light"})`
                                : themeLabels[option]
                            }
                          >
                            <input
                              type="radio"
                              name="passluma-theme"
                              value={option}
                              checked={prefs.theme === option}
                              onChange={() =>
                                void onUpdatePrefs({ theme: option })
                              }
                            />
                            <Icon className="size-3.5 shrink-0" aria-hidden="true" />
                            <span>{themeLabels[option]}</span>
                          </label>
                        );
                      })}
                    </div>
                  </fieldset>
                </SettingsRow>
                <SettingsRow
                  title="Show rich icons"
                  htmlFor="settings-show-rich-icons"
                  description="Download and display website icons on your logins via icons.passluma.com (public domains only)."
                >
                  <input
                    id="settings-show-rich-icons"
                    type="checkbox"
                    role="switch"
                    aria-checked={prefs.showRichIcons}
                    checked={prefs.showRichIcons}
                    disabled={busy}
                    onChange={(event) => {
                      void onUpdatePrefs({
                        showRichIcons: event.currentTarget.checked,
                      });
                    }}
                    className="pl-switch"
                  />
                </SettingsRow>
                <SettingsRow
                  title="Compromised password checks"
                  htmlFor="settings-breach-checks-enabled"
                  description="Check passwords against Have I Been Pwned using k-anonymity (only a 5-character SHA-1 prefix is sent with padding; passwords never leave your browser)."
                >
                  <input
                    id="settings-breach-checks-enabled"
                    type="checkbox"
                    role="switch"
                    aria-checked={prefs.breachChecksEnabled}
                    checked={prefs.breachChecksEnabled}
                    disabled={busy}
                    onChange={(event) => {
                      void onUpdatePrefs({
                        breachChecksEnabled: event.currentTarget.checked,
                      });
                    }}
                    className="pl-switch"
                  />
                </SettingsRow>
              </SettingsSection>

              <SettingsSection title="Browser & autofill">
                {browserPmStatus?.supported && (
                  <SettingsRow
                    title="Use PassLuma as default password manager"
                    htmlFor="settings-browser-pm-override"
                    description={
                      browserPmStatus.levelOfControl ===
                      "controlled_by_other_extensions"
                        ? "Another password manager extension currently controls browser password prompts."
                        : "Turns off your browser's built-in password save prompt so PassLuma handles logins cleanly"
                    }
                  >
                    <input
                      id="settings-browser-pm-override"
                      type="checkbox"
                      role="switch"
                      aria-checked={browserPmStatus.enabled}
                      checked={browserPmStatus.enabled}
                      disabled={
                        busy ||
                        browserPmStatus.levelOfControl ===
                          "controlled_by_other_extensions" ||
                        browserPmStatus.levelOfControl === "not_controllable"
                      }
                      onChange={(event) => {
                        const enabled = event.currentTarget.checked;
                        void applyBrowserPasswordManagerOverride(enabled).then(
                          (next) => {
                            setBrowserPmStatus(next);
                            onNotice(
                              enabled
                                ? "PassLuma is now controlling browser password prompts."
                                : "Browser's built-in password prompts restored.",
                            );
                          },
                        );
                      }}
                      className="pl-switch"
                    />
                  </SettingsRow>
                )}

                <SettingsRow
                  title="Website passkeys"
                  htmlFor="settings-passkeys-enabled"
                  description="Prompt to save and sign in with passkeys"
                >
                  <input
                    id="settings-passkeys-enabled"
                    type="checkbox"
                    role="switch"
                    aria-checked={prefs.passkeysEnabled}
                    checked={prefs.passkeysEnabled}
                    disabled={busy}
                    onChange={(event) => {
                      const enabled = event.currentTarget.checked;
                      void onUpdatePrefs({ passkeysEnabled: enabled }).then(() =>
                        onNotice(
                          enabled
                            ? "Website passkeys enabled."
                            : "Website passkeys paused.",
                        ),
                      );
                    }}
                    className="pl-switch"
                  />
                </SettingsRow>

                {pausedOrigins.length === 0 ? (
                  <SettingsRow
                    title="Autofill site exceptions"
                    description="Active on all HTTPS websites"
                  />
                ) : (
                  <>
                    <SettingsRow
                      title="Autofill site exceptions"
                      description="Websites where inline autofill is paused"
                    />
                    {pausedOrigins.map((origin) => (
                      <SettingsRow key={origin} title={origin}>
                        <Button
                          type="button"
                          size="sm"
                          variant="neutral"
                          disabled={busy}
                          onClick={() => void handleResumeOrigin(origin)}
                        >
                          Resume
                        </Button>
                      </SettingsRow>
                    ))}
                  </>
                )}
              </SettingsSection>
            </>
          )}

          {settingsTab === "security" && (
            <>
              {hasVaultApi && status.vaultMode === "cloud" && !sessionId && (
                <StatusBanner tone="info">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span>
                      {canRetryConnection
                        ? "Reconnect or sign in to update cloud security settings."
                        : "Sign in to update cloud security settings."}
                    </span>
                    <div className="flex flex-wrap gap-2">
                      <a
                        href="account.html#sign-in"
                        className={buttonVariants({
                          variant: "primary",
                          size: "sm",
                        })}
                      >
                        Sign in
                      </a>
                      {canRetryConnection && (
                        <Button
                          type="button"
                          size="sm"
                          variant="secondary"
                          disabled={busy}
                          onClick={onRetryConnection}
                        >
                          Retry
                        </Button>
                      )}
                    </div>
                  </div>
                </StatusBanner>
              )}

              <SettingsSection title="Authentication & recovery">
                {(status.vaultMode === "local" || (hasVaultApi && sessionId)) && (
                  <SettingsRow
                    title="Master password"
                    description="Change the password used to unlock your vault"
                  >
                    <Button
                      type="button"
                      size="sm"
                      variant="secondary"
                      disabled={busy}
                      onClick={() => {
                        setCurrentPassword("");
                        setNewPassword("");
                        setConfirmNewPassword("");
                        setPasswordModalOpen(true);
                      }}
                    >
                      Change
                    </Button>
                  </SettingsRow>
                )}

                {accountManagementEnabled &&
                  accounts &&
                  (inventory && activeEmail ? (
                    <TwoFactorSettings
                      key={sessionId}
                      variant="row"
                      accounts={accounts}
                      sessionId={sessionId}
                      email={activeEmail}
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
                              ...(authenticatorMode
                                ? { authenticatorMode }
                                : {}),
                            },
                        );
                        setVerifyTotpCode("");
                      }}
                    />
                  ) : verificationRequired ? (
                    <SettingsRow
                      title="Two-factor authentication"
                      description="Verify your session in Account & devices to manage 2FA"
                    >
                      <Button
                        type="button"
                        size="sm"
                        variant="secondary"
                        onClick={() => setSettingsTab("account")}
                      >
                        Verify session
                      </Button>
                    </SettingsRow>
                  ) : null)}

                {hasVaultApi &&
                  (status.vaultMode === "cloud" ? (
                    <VaultRecoverySettings
                      status={status}
                      sessionId={sessionId}
                      clipboardClearSeconds={prefs.clipboardClearSeconds}
                      busy={busy}
                      setBusy={setBusy}
                      onStatusUpdate={onStatusUpdate}
                    />
                  ) : (
                    <SettingsRow
                      title="Recovery key"
                      description="Requires a synced cloud vault"
                    />
                  ))}

                {hasVaultApi && status.vaultMode === "cloud" && sessionId && (
                  <SettingsRow
                    title="Encryption key"
                    description="Generate a new vault key and re-encrypt saved items"
                  >
                    <Button
                      type="button"
                      size="sm"
                      variant="secondary"
                      disabled={busy}
                      onClick={() => {
                        setRotateKeyPassword("");
                        setRotateKeyNewPassword("");
                        setConfirmRotateKeyNewPassword("");
                        setRotatedRecoveryKey("");
                        setRotateModalOpen(true);
                      }}
                    >
                      Rotate key
                    </Button>
                  </SettingsRow>
                )}

                {hasVaultApi && status.vaultMode === "local" && sessionId && (
                  <SettingsRow
                    title="Cloud sync"
                    description="Sync this browser’s local vault with your account"
                  >
                    <Button
                      type="button"
                      size="sm"
                      variant="primary"
                      disabled={busy}
                      onClick={() => {
                        setUpgradePassword("");
                        setUpgradeModalOpen(true);
                      }}
                    >
                      Enable cloud sync
                    </Button>
                  </SettingsRow>
                )}
              </SettingsSection>
            </>
          )}

          {settingsTab === "account" && (
            <>
              <SettingsSection title="Account">
                <SettingsRow
                  title={activeEmail ?? "Local vault"}
                  description={
                    offlineSession
                      ? "Offline · Changes will sync when reconnected"
                      : !accounts
                        ? "Stored locally in this browser"
                        : undefined
                  }
                  badge={
                    <Badge
                      variant={
                        sessionId
                          ? "success"
                          : offlineSession
                            ? "warning"
                            : "neutral"
                      }
                    >
                      {!accounts
                        ? "Local-only"
                        : sessionId
                          ? "Connected"
                          : offlineSession
                            ? "Offline"
                            : "Signed out"}
                    </Badge>
                  }
                >
                  {accounts && !sessionId && canRetryConnection && (
                    <Button
                      type="button"
                      size="sm"
                      variant="secondary"
                      disabled={busy}
                      onClick={onRetryConnection}
                    >
                      Retry connection
                    </Button>
                  )}
                  {accounts && (sessionId || offlineSession) && (
                    <Button
                      type="button"
                      size="sm"
                      variant="secondary"
                      disabled={busy}
                      onClick={onLogout}
                    >
                      Log Out
                    </Button>
                  )}
                </SettingsRow>

                {accountManagementEnabled && (
                  <SettingsRow
                    title="Delete account"
                    description="Permanently disable your account and schedule data deletion"
                  >
                    <Button
                      type="button"
                      size="sm"
                      variant="dangerOutline"
                      disabled={busy}
                      onClick={() => {
                        setConfirmDelete(false);
                        setDeleteTotp("");
                        setDeleteModalOpen(true);
                      }}
                    >
                      Delete account
                    </Button>
                  </SettingsRow>
                )}
              </SettingsSection>

              {accounts &&
                sessionId &&
                __PASSLUMA_AUTH__?.deviceSessions &&
                !__PASSLUMA_AUTH__?.browserSignIn && (
                  <AdditionalDevicesCard
                    accounts={accounts}
                    sessionId={sessionId}
                    showTotpInput={Boolean(
                      __PASSLUMA_AUTH__?.accountManagement,
                    )}
                  />
                )}

              {accountManagementEnabled && accounts && (
                <SettingsSection
                  title="Authorized devices"
                  headingId="authorized-devices-title"
                  region
                  action={
                    <Button
                      type="button"
                      size="sm"
                      variant="ghost"
                      disabled={busy}
                      onClick={() =>
                        void runAccountAction((activeSession) =>
                          refreshDevices(activeSession),
                        )
                      }
                    >
                      Refresh devices
                    </Button>
                  }
                >
                  {inventoryError && (
                    <div className="p-4">
                      <StatusBanner tone="info">{inventoryError}</StatusBanner>
                    </div>
                  )}

                  {!inventory && !inventoryError && !verificationRequired && (
                    <p role="status" className="m-0 px-5 py-4 text-sm text-muted">
                      Loading devices…
                    </p>
                  )}

                  {verificationRequired && (
                    <form
                      className="flex flex-wrap items-end gap-3 p-4"
                      onSubmit={(e) => {
                        e.preventDefault();
                        void runAccountAction(async (activeSession) => {
                          await accounts.verifyAuthenticator(
                            activeSession,
                            verifyTotpCode.trim(),
                          );
                          setVerifyTotpCode("");
                          onNotice("Session verified.");
                          await refreshDevices(activeSession);
                        });
                      }}
                    >
                      <div className="min-w-0 flex-1 space-y-1.5">
                        <Label htmlFor="settings-verify-totp">
                          Authenticator or 2FA recovery code
                        </Label>
                        <Input
                          id="settings-verify-totp"
                          autoComplete="one-time-code"
                          maxLength={AUTHENTICATOR_RECOVERY_CODE_LENGTH}
                          spellCheck={false}
                          required
                          value={verifyTotpCode}
                          onChange={(e) => setVerifyTotpCode(e.target.value)}
                          disabled={busy}
                        />
                      </div>
                      <Button
                        type="submit"
                        size="sm"
                        variant="secondary"
                        disabled={busy || !verifyTotpCode.trim()}
                      >
                        Verify session
                      </Button>
                    </form>
                  )}

                  {inventory && (
                    <ul className="m-0 list-none divide-y divide-border-subtle p-0">
                      {sortedActiveDevices(inventory).map((device) => {
                        const current =
                          device.deviceId === inventory.currentDeviceId;
                        const name = deviceDisplayName(device.platform);
                        return (
                          <li
                            key={device.deviceId}
                            className="vault-settings-row"
                          >
                            <div className="flex min-w-0 flex-1 items-start gap-3">
                              <Monitor
                                className="mt-0.5 size-4 shrink-0 text-icon-secondary"
                                aria-hidden="true"
                              />
                              <div className="min-w-0 flex-1">
                                <div className="flex flex-wrap items-center gap-2">
                                  <span className="vault-settings-row-title">
                                    {name}
                                  </span>
                                  {current && (
                                    <Badge variant="success">This browser</Badge>
                                  )}
                                  {device.status !== "active" && (
                                    <Badge variant="neutral">
                                      {device.status}
                                    </Badge>
                                  )}
                                </div>
                                <p className="vault-settings-row-desc flex flex-wrap gap-x-3 gap-y-0.5">
                                  <span>
                                    Last verified session{" "}
                                    {deviceDate(device.lastSessionAt)}
                                  </span>
                                  <span>
                                    Last IP address{" "}
                                    {device.lastSessionIp ? (
                                      <span className="font-mono [overflow-wrap:anywhere]">
                                        {device.lastSessionIp}
                                      </span>
                                    ) : (
                                      "Unavailable"
                                    )}
                                  </span>
                                </p>
                              </div>
                            </div>
                            {!current && device.status === "active" && (
                              <div className="vault-settings-row-control">
                                {!twoFactorEnrolled &&
                                revokeTarget === device.deviceId ? (
                                  <>
                                    <Button
                                      type="button"
                                      size="sm"
                                      variant="secondary"
                                      disabled={busy}
                                      onClick={() => setRevokeTarget("")}
                                    >
                                      Cancel
                                    </Button>
                                    <Button
                                      type="button"
                                      size="sm"
                                      variant="dangerOutline"
                                      disabled={busy}
                                      onClick={() =>
                                        void runAccountAction(
                                          async (activeSession) => {
                                            await accounts.revokeDevice(
                                              activeSession,
                                              device.deviceId,
                                              false,
                                            );
                                            setRevokeTarget("");
                                            onNotice("Device revoked.");
                                            await refreshDevices(activeSession);
                                          },
                                        )
                                      }
                                    >
                                      Confirm revoke
                                    </Button>
                                  </>
                                ) : (
                                  <Button
                                    type="button"
                                    size="sm"
                                    variant="secondary"
                                    disabled={busy}
                                    aria-label={`Revoke ${name}, ${device.deviceId.slice(0, 8)}`}
                                    onClick={() => {
                                      setRevokeTotp("");
                                      setRevokeTarget(device.deviceId);
                                    }}
                                  >
                                    Revoke
                                  </Button>
                                )}
                              </div>
                            )}
                          </li>
                        );
                      })}
                    </ul>
                  )}
                </SettingsSection>
              )}
            </>
          )}

          {settingsTab === "backup" && (
            <>
              {__PASSLUMA_AUTH__?.vaultSync && status.vaultMode === "cloud" && (
                <VaultSyncPanel onError={onError} />
              )}

              <SettingsSection title="Data & backup">
                <SettingsRow
                  title="Export to CSV"
                  description="Download your vault items as a ZIP archive"
                >
                  <Button
                    type="button"
                    size="sm"
                    variant="secondary"
                    disabled={busy}
                    onClick={() => setCsvExportModalOpen(true)}
                  >
                    Export to CSV
                  </Button>
                </SettingsRow>

                <SettingsRow
                  title="Export encrypted backup"
                  description="Create a passphrase-protected JSON backup"
                >
                  <Button
                    type="button"
                    size="sm"
                    variant="secondary"
                    disabled={busy}
                    onClick={() => {
                      setSerializedBackup("");
                      setBackupPassword("");
                      setConfirmBackupPassword("");
                      setExportModalOpen(true);
                    }}
                  >
                    Export backup
                  </Button>
                </SettingsRow>

                <SettingsRow
                  title="Import encrypted backup"
                  description="Restore items from an encrypted JSON backup"
                >
                  <Button
                    type="button"
                    size="sm"
                    variant="secondary"
                    disabled={busy}
                    onClick={() => {
                      setImportPassword("");
                      setImportPayload("");
                      setImportModalOpen(true);
                    }}
                  >
                    Import backup
                  </Button>
                </SettingsRow>
              </SettingsSection>
            </>
          )}
        </div>
      </div>

      <ModalDialog
        open={passwordModalOpen}
        dismissible={!busy}
        title="Change master password"
        onClose={() => setPasswordModalOpen(false)}
      >
        <form
          onSubmit={(event) => void handleChangePassword(event)}
          className="space-y-4"
        >
          <div className="space-y-1.5">
            <Label htmlFor="change-current-pw">Current master password</Label>
            <PasswordInput
              id="change-current-pw"
              required
              autoComplete="current-password"
              value={currentPassword}
              onChange={(event) => setCurrentPassword(event.target.value)}
              disabled={busy}
            />
          </div>
          <div className="space-y-2">
            <Label htmlFor="change-new-pw">
              New master password ({MIN_MASTER_PASSWORD_LENGTH}+ characters)
            </Label>
            <PasswordInput
              id="change-new-pw"
              required
              autoComplete="new-password"
              value={newPassword}
              onChange={(event) => setNewPassword(event.target.value)}
              disabled={busy}
            />
            <PasswordStrengthMeter password={newPassword} mode="master" />
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="change-confirm-pw">Confirm new master password</Label>
            <PasswordInput
              id="change-confirm-pw"
              required
              autoComplete="new-password"
              value={confirmNewPassword}
              onChange={(event) => setConfirmNewPassword(event.target.value)}
              disabled={busy}
            />
            {confirmNewPassword && confirmNewPassword !== newPassword && (
              <p className="text-xs text-danger-text m-0">
                Passwords do not match.
              </p>
            )}
          </div>
          <div className="flex flex-wrap justify-end gap-2">
            <Button
              type="button"
              variant="secondary"
              disabled={busy}
              onClick={() => setPasswordModalOpen(false)}
            >
              Cancel
            </Button>
            <Button type="submit" variant="primary" disabled={busy}>
              Change master password
            </Button>
          </div>
        </form>
      </ModalDialog>

      <ModalDialog
        open={rotateModalOpen}
        dismissible={!busy}
        title="Rotate encryption key"
        description="Re-encrypts your vault with a new 256-bit key."
        onClose={() => {
          setRotateModalOpen(false);
          setRotatedRecoveryKey("");
        }}
      >
        {rotatedRecoveryKey ? (
          <div className="space-y-4">
            <p className="text-xs text-muted m-0">
              Key rotation replaced your previous recovery key. Save this
              updated key offline before closing.
            </p>
            <pre className="m-0 rounded border border-border-subtle bg-bg px-3 py-2 font-mono text-xs break-all select-all">
              {rotatedRecoveryKey}
            </pre>
            <div className="flex flex-wrap justify-between gap-2">
              <div className="flex flex-wrap gap-2">
                <Button
                  type="button"
                  size="sm"
                  variant="secondary"
                  onClick={() => void copyRotatedRecoveryKey()}
                >
                  {copiedRotatedRecovery ? (
                    <Check className="h-3.5 w-3.5" aria-hidden="true" />
                  ) : (
                    <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                  )}
                  {copiedRotatedRecovery ? "Copied" : "Copy key"}
                </Button>
                <Button
                  type="button"
                  size="sm"
                  variant="secondary"
                  onClick={downloadRotatedRecoveryKey}
                >
                  <Download className="h-3.5 w-3.5" aria-hidden="true" />
                  Download .txt
                </Button>
              </div>
              <Button
                type="button"
                variant="primary"
                onClick={() => {
                  setRotatedRecoveryKey("");
                  setRotateModalOpen(false);
                }}
              >
                Done
              </Button>
            </div>
          </div>
        ) : (
          <form
            onSubmit={(event) => void handleRotateKey(event)}
            className="space-y-4"
          >
            <div className="space-y-1.5">
              <Label htmlFor="rotate-key-current-pw">
                Current master password
              </Label>
              <PasswordInput
                id="rotate-key-current-pw"
                required
                autoComplete="current-password"
                value={rotateKeyPassword}
                onChange={(event) => setRotateKeyPassword(event.target.value)}
                disabled={busy}
              />
            </div>
            <div className="space-y-2">
              <Label htmlFor="rotate-key-new-pw">
                New master password (optional)
              </Label>
              <PasswordInput
                id="rotate-key-new-pw"
                autoComplete="new-password"
                placeholder="Leave blank to keep current password"
                value={rotateKeyNewPassword}
                onChange={(event) =>
                  setRotateKeyNewPassword(event.target.value)
                }
                disabled={busy}
              />
              {rotateKeyNewPassword && (
                <PasswordStrengthMeter
                  password={rotateKeyNewPassword}
                  mode="master"
                />
              )}
            </div>
            {rotateKeyNewPassword && (
              <div className="space-y-1.5">
                <Label htmlFor="rotate-key-confirm-pw">
                  Confirm new master password
                </Label>
                <PasswordInput
                  id="rotate-key-confirm-pw"
                  required
                  autoComplete="new-password"
                  value={confirmRotateKeyNewPassword}
                  onChange={(event) =>
                    setConfirmRotateKeyNewPassword(event.target.value)
                  }
                  disabled={busy}
                />
                {confirmRotateKeyNewPassword &&
                  confirmRotateKeyNewPassword !== rotateKeyNewPassword && (
                    <p className="text-xs text-danger-text m-0">
                      Passwords do not match.
                    </p>
                  )}
              </div>
            )}
            <div className="flex flex-wrap justify-end gap-2">
              <Button
                type="button"
                variant="secondary"
                disabled={busy}
                onClick={() => setRotateModalOpen(false)}
              >
                Cancel
              </Button>
              <Button type="submit" variant="primary" disabled={busy}>
                <KeyRound className="h-4 w-4" aria-hidden="true" />
                Rotate encryption key
              </Button>
            </div>
          </form>
        )}
      </ModalDialog>

      <ModalDialog
        open={upgradeModalOpen}
        dismissible={!busy}
        title="Upgrade to synced cloud vault"
        description="Re-encrypts this browser’s items for cloud sync."
        onClose={() => setUpgradeModalOpen(false)}
      >
        <form
          onSubmit={(event) => void handleUpgrade(event)}
          className="space-y-4"
        >
          <div className="space-y-1.5">
            <Label htmlFor="upgrade-password">Current master password</Label>
            <PasswordInput
              id="upgrade-password"
              required
              value={upgradePassword}
              onChange={(event) => setUpgradePassword(event.target.value)}
              disabled={busy}
            />
          </div>
          <div className="flex flex-wrap justify-end gap-2">
            <Button
              type="button"
              variant="secondary"
              disabled={busy}
              onClick={() => setUpgradeModalOpen(false)}
            >
              Cancel
            </Button>
            <Button type="submit" variant="primary" disabled={busy}>
              Enable cloud sync
            </Button>
          </div>
        </form>
      </ModalDialog>

      <ModalDialog
        open={Boolean(revokeDeviceTarget)}
        dismissible={!busy}
        title="Revoke device?"
        description={
          revokeDeviceTarget
            ? `Remove ${deviceDisplayName(revokeDeviceTarget.platform)} from your account.`
            : undefined
        }
        onClose={() => setRevokeTarget("")}
      >
        {revokeDeviceTarget && (
          <form
            className="space-y-4"
            onSubmit={(e) => {
              e.preventDefault();
              void runAccountAction(async (activeSession) => {
                await accounts!.revokeDevice(
                  activeSession,
                  revokeDeviceTarget.deviceId,
                  false,
                  revokeTotp.trim() || undefined,
                );
                setRevokeTarget("");
                setRevokeTotp("");
                onNotice("Device revoked.");
                await refreshDevices(activeSession);
              });
            }}
          >
            <div className="space-y-1.5">
              <Label htmlFor="revoke-device-totp">
                6-digit authenticator code
              </Label>
              <Input
                id="revoke-device-totp"
                autoComplete="one-time-code"
                inputMode="numeric"
                pattern="[0-9]{6}"
                maxLength={6}
                required
                value={revokeTotp}
                onChange={(e) => setRevokeTotp(e.target.value)}
                disabled={busy}
              />
            </div>
            <div className="flex flex-wrap justify-end gap-2">
              <Button
                type="button"
                variant="secondary"
                disabled={busy}
                onClick={() => setRevokeTarget("")}
              >
                Cancel
              </Button>
              <Button
                type="submit"
                variant="destructive"
                disabled={busy || !revokeTotp.trim()}
              >
                Confirm revoke
              </Button>
            </div>
          </form>
        )}
      </ModalDialog>

      <ModalDialog
        open={deleteModalOpen}
        dismissible={!busy}
        title="Delete account?"
        onClose={() => setDeleteModalOpen(false)}
      >
        <form
          className="space-y-4"
          onSubmit={(e) => {
            e.preventDefault();
            void runAccountAction(async (activeSession) => {
              await accounts!.deleteAccount(
                activeSession,
                deleteTotp.trim() || undefined,
              );
              setDeleteTotp("");
              setDeleteModalOpen(false);
            });
          }}
        >
          {twoFactorEnrolled && (
            <div className="space-y-1.5">
              <Label htmlFor="delete-account-totp">
                6-digit authenticator code
              </Label>
              <Input
                id="delete-account-totp"
                autoComplete="one-time-code"
                inputMode="numeric"
                pattern="[0-9]{6}"
                maxLength={6}
                required
                value={deleteTotp}
                onChange={(e) => setDeleteTotp(e.target.value)}
                disabled={busy}
              />
            </div>
          )}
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
          <div className="flex flex-wrap justify-end gap-2">
            <Button
              type="button"
              variant="secondary"
              disabled={busy}
              onClick={() => setDeleteModalOpen(false)}
            >
              Cancel
            </Button>
            <Button
              type="submit"
              variant="destructive"
              disabled={
                busy ||
                !confirmDelete ||
                (twoFactorEnrolled && !deleteTotp.trim())
              }
            >
              Delete account
            </Button>
          </div>
        </form>
      </ModalDialog>

      <ModalDialog
        open={csvExportModalOpen}
        dismissible={!busy}
        title="Export to CSV?"
        onClose={() => setCsvExportModalOpen(false)}
      >
        <div className="space-y-4">
          <StatusBanner tone="warning">
            This file is unencrypted and visible to anyone who can access it.
            Delete it after use.
          </StatusBanner>
          <div className="flex flex-wrap justify-end gap-2">
            <Button
              type="button"
              variant="secondary"
              disabled={busy}
              onClick={() => setCsvExportModalOpen(false)}
            >
              Cancel
            </Button>
            <Button
              type="button"
              variant="primary"
              disabled={busy}
              onClick={handleCsvZipExport}
            >
              <Download className="h-4 w-4" aria-hidden="true" />
              Download ZIP
            </Button>
          </div>
        </div>
      </ModalDialog>

      <ModalDialog
        open={exportModalOpen}
        dismissible={!busy}
        title="Export encrypted backup"
        onClose={() => setExportModalOpen(false)}
      >
        <div className="space-y-4">
          <form
            onSubmit={(event) => void handleExport(event)}
            className="space-y-4"
          >
            <div className="space-y-2">
              <Label htmlFor="export-backup-pw">
                Backup passphrase ({MIN_MASTER_PASSWORD_LENGTH}+ characters)
              </Label>
              <PasswordInput
                id="export-backup-pw"
                required
                autoComplete="new-password"
                value={backupPassword}
                onChange={(event) => setBackupPassword(event.target.value)}
                disabled={busy}
              />
              <PasswordStrengthMeter password={backupPassword} mode="master" />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="export-confirm-pw">
                Confirm backup passphrase
              </Label>
              <PasswordInput
                id="export-confirm-pw"
                required
                autoComplete="new-password"
                value={confirmBackupPassword}
                onChange={(event) =>
                  setConfirmBackupPassword(event.target.value)
                }
                disabled={busy}
              />
              {confirmBackupPassword &&
                confirmBackupPassword !== backupPassword && (
                  <p className="text-xs text-danger-text m-0">
                    Backup passphrases do not match.
                  </p>
                )}
            </div>
            <div className="flex flex-wrap justify-end gap-2">
              <Button
                type="button"
                variant="secondary"
                disabled={busy}
                onClick={() => setExportModalOpen(false)}
              >
                Cancel
              </Button>
              <Button type="submit" variant="primary" disabled={busy}>
                <Download className="h-4 w-4" aria-hidden="true" />
                Export encrypted backup
              </Button>
            </div>
          </form>

          {serializedBackup && (
            <div className="space-y-2 border-t border-border-subtle pt-3">
              <div className="flex items-center justify-between gap-2">
                <Label htmlFor="exported-backup-json">
                  Encrypted backup JSON
                </Label>
                <Button
                  size="sm"
                  variant="secondary"
                  onClick={downloadBackupFile}
                >
                  <Download className="h-3.5 w-3.5" aria-hidden="true" />
                  Download .json
                </Button>
              </div>
              <Textarea
                id="exported-backup-json"
                readOnly
                rows={4}
                value={serializedBackup}
                className="font-mono text-xs"
                onFocus={(event) => event.currentTarget.select()}
              />
            </div>
          )}
        </div>
      </ModalDialog>

      <ModalDialog
        open={importModalOpen}
        dismissible={!busy}
        title="Import encrypted backup"
        onClose={() => setImportModalOpen(false)}
      >
        <form
          onSubmit={(event) => void handleImport(event)}
          className="space-y-4"
        >
          <div className="space-y-1.5">
            <Label htmlFor="import-backup-file">Backup file (.json)</Label>
            <input
              id="import-backup-file"
              type="file"
              accept=".json,application/json"
              disabled={busy}
              onChange={(event) => void handleBackupFileUpload(event)}
              className="w-full text-sm text-muted file:mr-3 file:rounded-sm file:border file:border-border file:bg-elevated file:px-3 file:py-1.5 file:text-xs file:font-medium file:text-button-text hover:file:bg-pressed cursor-pointer"
            />
          </div>

          <div className="space-y-1.5">
            <Label htmlFor="import-backup-pw">Backup passphrase</Label>
            <PasswordInput
              id="import-backup-pw"
              required
              value={importPassword}
              onChange={(event) => setImportPassword(event.target.value)}
              disabled={busy}
            />
          </div>

          <div className="space-y-1.5">
            <Label htmlFor="import-backup-json">Or paste backup JSON</Label>
            <Textarea
              id="import-backup-json"
              required
              rows={3}
              value={importPayload}
              onChange={(event) => setImportPayload(event.target.value)}
              disabled={busy}
              className="font-mono text-xs"
            />
          </div>

          <div className="flex flex-wrap justify-end gap-2">
            <Button
              type="button"
              variant="secondary"
              disabled={busy}
              onClick={() => setImportModalOpen(false)}
            >
              Cancel
            </Button>
            <Button type="submit" variant="primary" disabled={busy}>
              <Upload className="h-4 w-4" aria-hidden="true" />
              Import encrypted backup
            </Button>
          </div>
        </form>
      </ModalDialog>

      <ModalDialog
        open={Boolean(emailChallenge)}
        dismissible={!busy}
        title="Verify your email"
        description={
          emailChallenge
            ? `Enter the verification code sent to ${emailChallenge.email} to continue.`
            : undefined
        }
        onClose={() => {
          pendingAccountActionRef.current = null;
          setEmailChallenge(undefined);
          setEmailVerifyCode("");
        }}
      >
        {emailChallenge && accounts && (
          <form
            className="space-y-4"
            onSubmit={(event) => {
              event.preventDefault();
              void (async () => {
                setBusy(true);
                onError("");
                try {
                  const signedIn = await accounts.completeInlineSignIn(
                    emailChallenge,
                    emailVerifyCode.trim(),
                  );
                  const pending = pendingAccountActionRef.current;
                  pendingAccountActionRef.current = null;
                  setEmailChallenge(undefined);
                  setEmailVerifyCode("");
                  if (pending) await pending(signedIn.sessionId);
                } catch (cause) {
                  if (
                    cause instanceof EnrollmentError &&
                    cause.code === "authenticator_required"
                  ) {
                    setInventory(undefined);
                    setVerificationRequired(true);
                  }
                  onError(
                    cause instanceof EnrollmentError || cause instanceof Error
                      ? cause.message
                      : "Verification failed. Check the code and try again.",
                  );
                } finally {
                  setBusy(false);
                }
              })();
            }}
          >
            <div className="space-y-1.5">
              <Label htmlFor="settings-email-otp">Email verification code</Label>
              <Input
                id="settings-email-otp"
                autoComplete="one-time-code"
                inputMode="numeric"
                maxLength={12}
                required
                value={emailVerifyCode}
                onChange={(event) => setEmailVerifyCode(event.target.value)}
                disabled={busy}
              />
            </div>
            <div className="flex flex-wrap justify-end gap-2">
              <Button
                type="button"
                variant="secondary"
                disabled={busy}
                onClick={() => {
                  pendingAccountActionRef.current = null;
                  setEmailChallenge(undefined);
                  setEmailVerifyCode("");
                }}
              >
                Cancel
              </Button>
              <Button
                type="submit"
                variant="primary"
                disabled={busy || !emailVerifyCode.trim()}
              >
                Verify &amp; continue
              </Button>
            </div>
          </form>
        )}
      </ModalDialog>
    </div>
  );
}
