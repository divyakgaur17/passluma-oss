import {
  ActionToastViewport,
  useActionToast,
  useDismissActionToasts,
} from "../../components/action-toast";
import { useLiveTotp } from "../../components/use-live-totp";
import { VaultPasswordGenerator } from "../../components/vault-password-generator";
import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type FormEvent,
} from "react";
import { createRoot } from "react-dom/client";
import { browser } from "wxt/browser";
import {
  Check,
  ChevronDown,
  ChevronUp,
  Copy,
  ExternalLink,
  HelpCircle,
  Laptop,
  Lock,
  LogOut,
  MessageSquareMore,
  MoreHorizontal,
  Plus,
  Search,
  ShieldCheck,
  SlidersHorizontal,
} from "lucide-react";
import {
  buildUniversalSearchIndex,
  buildVaultSearchIndex,
  DEFAULT_VAULT_PREFERENCES,
  filterAndSortVaultItems,
  credentialLoginIdentifier,
  isValidRpIdForOrigin,
  matchSuggestedCredentials,
  parseUrlInfo,
  searchUniversalVault,
  sortCredentialsByUsage,
  vaultItemCategory,
  type VaultPreferences,
} from "@passluma/vault-core";
import {
  Button,
  EmptyState,
  buttonVariants,
  Input,
  PassLumaMark,
  PasswordInput,
  RichIconsProvider,
  SiteAvatar,
  VaultHealthPulseIcon,
  VaultIdCardIcon,
  VaultItemIcon,
  VaultLockIcon,
  VaultPaymentIcon,
  VaultPersonalInfoIcon,
  VaultSecureNoteIcon,
  cn,
} from "@passluma/ui";
import { accountSession } from "../../lib/account-session";
import { EnrollmentError } from "../../lib/device-enrollment";
import type { PopupAuthStartResponse } from "../../lib/background/popup-auth";
import { readPendingChallenge } from "../../lib/popup-challenge";
import { parsePopupCopyUsage } from "../../lib/item-history";
import { EmailAuthError } from "../../lib/registration";
import {
  applyThemePreference,
  copyWithAutoClear,
  readPreferences,
  subscribePreferences,
} from "../../lib/preferences";
import { completeSignOutFlow, startSignOutFlow } from "../../lib/sign-out";
import {
  requestVault,
  type DecryptedUniversalItem,
  type DecryptedVaultItem,
  type SignOutMode,
  type SignOutStatus,
  type VaultResult,
} from "../../lib/vault-messages";
import type { PopupPasskeySummary } from "../../lib/passkey-protocol";
import "../styles/app.css";
import "./popup.css";
import { ExtensionErrorBoundary } from "../../components/error-boundary";
import { SignOutDialog } from "../../components/sign-out-dialog";
import { PopupAuthGate } from "./auth-gate";
import { AutofillPanel } from "./autofill-panel";
import { CopyCredentialMenu } from "./copy-credential-menu";
import { PopupCredentialDetail } from "./credential-detail";
import { SafariPermissionBanner } from "./safari-permission-banner";
import { SiteLoginPanel } from "./site-login-panel";
import {
  getPopupRowDisplay,
  getVaultItemType,
  groupPopupCategoryItems,
} from "./popup-vault-helpers";
import { PopupItemBadge, PopupVaultItemDetail } from "./vault-item-detail";

const config = __PASSLUMA_AUTH__;
const accounts = config?.deviceEnrollment ? accountSession(config) : null;
const extensionVersion = browser.runtime.getManifest?.().version ?? "1.1.4";
const SUPPORT_CENTER_URL = "https://passluma.com/support";

const popupTabs = [
  { id: "vault", label: "Vault", icon: ShieldCheck },
  { id: "autofill", label: "Autofill", icon: SlidersHorizontal },
  { id: "generator", label: "Generator", icon: MessageSquareMore },
  { id: "more", label: "More", icon: MoreHorizontal },
] as const;

const vaultSubTabs = [
  {
    id: "logins",
    label: "Logins",
    emptyTitle: "No saved logins",
    emptyDescription: "Add a login to start using your vault.",
    icon: VaultLockIcon,
  },
  {
    id: "payments",
    label: "Payments",
    emptyTitle: "No saved payments",
    emptyDescription: "Add a card, bank account, or UPI ID in your vault.",
    icon: VaultPaymentIcon,
  },
  {
    id: "notes",
    label: "Secure Notes",
    emptyTitle: "No secure notes",
    emptyDescription: "Your saved secure notes will appear here.",
    icon: VaultSecureNoteIcon,
  },
  {
    id: "personal",
    label: "Personal Info",
    emptyTitle: "No personal info",
    emptyDescription:
      "Your saved names, emails, phones, and addresses will appear here.",
    icon: VaultPersonalInfoIcon,
  },
  {
    id: "ids",
    label: "IDs",
    emptyTitle: "No saved IDs",
    emptyDescription: "Your saved items will appear here.",
    icon: VaultIdCardIcon,
  },
] as const;

type VaultSubTabId = (typeof vaultSubTabs)[number]["id"];

const PROTECT_UNLOCK_DURATION_MS = 5 * 60 * 1000;
const PROTECTED_UNLOCK_KEY = "passluma_protected_unlocked_until";

async function readProtectedUnlockedUntil(owner: string): Promise<number> {
  try {
    const raw = await browser.storage.session?.get(PROTECTED_UNLOCK_KEY);
    const val = raw?.[PROTECTED_UNLOCK_KEY] as
      | { until?: unknown; owner?: unknown }
      | undefined;
    if (
      val &&
      typeof val === "object" &&
      val.owner === owner &&
      typeof val.until === "number" &&
      Number.isFinite(val.until)
    ) {
      return val.until;
    }
    return 0;
  } catch {
    return 0;
  }
}

async function writeProtectedUnlockedUntil(
  until: number,
  owner?: string,
): Promise<void> {
  try {
    if (until > 0 && owner) {
      await browser.storage.session?.set({
        [PROTECTED_UNLOCK_KEY]: { until, owner },
      });
    } else {
      await browser.storage.session?.remove(PROTECTED_UNLOCK_KEY);
    }
  } catch {
    // Ignore session storage errors on unsupported runtimes.
  }
}

type SiteLoginStatus = Extract<
  VaultResult,
  { siteLogin: unknown }
>["siteLogin"];

function Popup() {
  const [status, setStatus] =
    useState<Exclude<VaultResult, { error: string }>>();
  const [accountEmail, setAccountEmail] = useState<string | null>(null);
  const [activeOrigin, setActiveOrigin] = useState<string | null>(null);
  const [siteLogin, setSiteLogin] = useState<SiteLoginStatus>(null);
  const [prefs, setPrefs] = useState<VaultPreferences>(
    DEFAULT_VAULT_PREFERENCES,
  );
  const [items, setItems] = useState<DecryptedVaultItem[]>([]);
  const [vaultItems, setVaultItems] = useState<DecryptedUniversalItem[]>([]);
  const [passkeys, setPasskeys] = useState<PopupPasskeySummary[]>([]);
  const [tab, setTab] = useState<(typeof popupTabs)[number]["id"]>("vault");
  const [vaultSubTab, setVaultSubTab] = useState<VaultSubTabId>("logins");
  const [noteSortAsc, setNoteSortAsc] = useState(true);
  const [query, setQuery] = useState("");
  const [password, setPassword] = useState("");
  const [keepUnlocked, setKeepUnlocked] = useState(false);
  const [useEmailVerification, setUseEmailVerification] = useState(false);
  const [selectedTrustedEmail, setSelectedTrustedEmail] = useState<
    string | undefined
  >(undefined);
  const [emptyVaultStatus, setEmptyVaultStatus] = useState<
    "checking" | "setup" | "unlock"
  >("unlock");
  const checkedVaultSessionRef = useRef<string | null>(null);
  const vaultCheckSeqRef = useRef(0);
  const verifyingInlineRef = useRef(false);
  const [busy, setBusy] = useState(false);
  const [error, setFormError] = useState("");
  const showError = useActionToast("error");
  const showToast = useActionToast();
  const dismissActionToasts = useDismissActionToasts();
  const setError = useCallback(
    (message: string) => {
      setFormError(message);
      showError(message);
    },
    [showError],
  );
  const [signOutPrompt, setSignOutPrompt] = useState<SignOutStatus | null>(
    null,
  );
  const showSignOutError = useActionToast("error");
  const [copiedId, setCopiedId] = useState("");
  const [selectedItemId, setSelectedItemId] = useState<string | null>(null);
  const [selectedVaultItemId, setSelectedVaultItemId] = useState<string | null>(
    null,
  );
  const [protectedUnlockedUntil, setProtectedUnlockedUntil] = useState(0);
  const [pendingUnlockItem, setPendingUnlockItem] =
    useState<DecryptedUniversalItem | null>(null);
  const [unlockMasterPassword, setUnlockMasterPassword] = useState("");
  const [unlockMasterBusy, setUnlockMasterBusy] = useState(false);
  const [unlockMasterError, setUnlockMasterError] = useState("");

  useEffect(() => {
    void readPreferences().then((loaded) => {
      setPrefs(loaded);
      applyThemePreference(loaded.theme);
    });
    return subscribePreferences((next) => setPrefs(next));
  }, []);

  useEffect(() => {
    const owner = accountEmail ?? "local";
    void readProtectedUnlockedUntil(owner).then(setProtectedUnlockedUntil);
  }, [accountEmail]);

  useEffect(() => {
    if (!config?.inlineSignIn) return;
    void readPendingChallenge().then((loaded) => {
      if (loaded) setUseEmailVerification(true);
    });
  }, []);

  useEffect(() => {
    if (!accounts) return;
    const syncAccount = (reloadVault: boolean) => {
      void accounts
        .status()
        .then((next) => {
          setAccountEmail(next.session?.email ?? next.savedEmail ?? null);
          if (reloadVault) void loadVault(true);
        })
        .catch(() => {
          setAccountEmail(null);
          if (reloadVault) void loadVault(true);
        });
    };
    syncAccount(false);
    return accounts.subscribe(() => syncAccount(true));
  }, []);

  const refreshSiteStatus = useCallback(async () => {
    try {
      const result = await requestVault({ action: "site-login-status" });
      setSiteLogin("siteLogin" in result ? result.siteLogin : null);
      setActiveOrigin(
        "activeOrigin" in result ? (result.activeOrigin ?? null) : null,
      );
    } catch {
      setSiteLogin(null);
      setActiveOrigin(null);
    }
  }, []);

  const loadUnlockedData = useCallback(
    async (backgroundRefresh = false) => {
      // PERF-7: Single combined IPC call replaces 3 sequential full-vault reads
      // and avoids running zxcvbn password-health / sharing / inbox work on popup open.
      let [reply] = await Promise.all([
        requestVault({ action: "list-popup-data", backgroundRefresh }).catch(
          () => null,
        ),
        refreshSiteStatus(),
      ]);
      if (reply && "error" in reply && reply.busy) {
        await new Promise((resolve) => setTimeout(resolve, 150));
        reply = await requestVault({
          action: "list-popup-data",
          backgroundRefresh,
        }).catch(() => null);
      }
      if (reply && "popupData" in reply) {
        setItems(reply.popupData.items);
        setVaultItems(reply.popupData.vaultItems);
        setPasskeys(reply.popupData.passkeys);
      } else if (reply && "error" in reply && reply.error) {
        setError(reply.error);
      }
    },
    [refreshSiteStatus],
  );

  async function loadVault(backgroundRefresh = false) {
    try {
      const reply = await requestVault({ action: "status" });
      if ("error" in reply) {
        setError(reply.error);
        return;
      }
      if ("state" in reply) {
        setStatus(reply);
        if (reply.state === "locked" && reply.email) {
          setAccountEmail((prev) => prev ?? reply.email ?? null);
        } else if (reply.state === "empty" && accounts) {
          const nextAccount = await accounts.status().catch(() => null);
          setAccountEmail(
            nextAccount?.session?.email ?? nextAccount?.savedEmail ?? null,
          );
        }
        if (reply.state === "unlocked") {
          await loadUnlockedData(backgroundRefresh);
        } else {
          setItems([]);
          setVaultItems([]);
          setPasskeys([]);
          setSelectedItemId(null);
          setSelectedVaultItemId(null);
          setPendingUnlockItem(null);
          setUnlockMasterPassword("");
          setUnlockMasterError("");
          setProtectedUnlockedUntil(0);
          void writeProtectedUnlockedUntil(0);
          setSiteLogin(null);
          setActiveOrigin(null);
        }
        return reply.state;
      }
    } catch {
      setStatus({ state: "empty" });
    }
  }

  useEffect(() => {
    void loadVault();
    void browser.runtime
      .sendMessage({ passLumaConsumeAutofillDestination: true })
      .then((selected) => {
        if (selected === true) setTab("autofill");
      })
      .catch(() => {});
    function onMessage(message: {
      vaultLocked?: boolean;
      vaultAccountChanged?: boolean;
      vaultSyncChanged?: boolean;
      itemsChanged?: boolean;
    }) {
      if (message.vaultSyncChanged && message.itemsChanged)
        void loadVault(true);
      if (
        message.vaultLocked === true ||
        message.vaultAccountChanged === true
      ) {
        dismissActionToasts?.();
        setItems([]);
        setVaultItems([]);
        setPasskeys([]);
        setSelectedItemId(null);
        setSelectedVaultItemId(null);
        setPendingUnlockItem(null);
        setUnlockMasterPassword("");
        setUnlockMasterError("");
        setProtectedUnlockedUntil(0);
        void writeProtectedUnlockedUntil(0);
        setPassword("");
        void loadVault(true);
      }
    }
    browser.runtime.onMessage.addListener(onMessage);
    return () => browser.runtime.onMessage.removeListener(onMessage);
  }, [dismissActionToasts]);

  useEffect(() => {
    if (!status || !("state" in status) || status.state !== "unlocked") return;
    const port = browser.runtime.connect({ name: "vault-state" });
    const reloadStatus = () => {
      dismissActionToasts?.();
      setItems([]);
      setPasskeys([]);
      setPassword("");
      setStatus(undefined);
      void loadVault(true);
    };
    const timer = status.remembered
      ? setTimeout(reloadStatus, Math.max(0, status.expiresAt - Date.now()))
      : undefined;
    const onDisconnect = () => {
      void requestVault({ action: "status" })
        .then((reply) => {
          if ("state" in reply && reply.state === "unlocked") {
            setStatus(reply);
            return;
          }
          reloadStatus();
        })
        .catch(() => reloadStatus());
    };
    port.onDisconnect.addListener(onDisconnect);
    return () => {
      if (timer !== undefined) clearTimeout(timer);
      port.onDisconnect.removeListener(onDisconnect);
      port.disconnect();
    };
  }, [dismissActionToasts, status]);

  const [systemLight, setSystemLight] = useState(
    () => matchMedia("(prefers-color-scheme: light)").matches,
  );
  useEffect(() => {
    const media = matchMedia("(prefers-color-scheme: light)");
    const changed = () => setSystemLight(media.matches);
    media.addEventListener("change", changed);
    return () => media.removeEventListener("change", changed);
  }, []);
  const theme =
    prefs.theme === "system" ? (systemLight ? "light" : "dark") : prefs.theme;

  const indexed = useMemo(() => buildVaultSearchIndex(items), [items]);
  const universalIndex = useMemo(
    () =>
      buildUniversalSearchIndex(
        vaultItems.filter((item) => !item.plaintext.trashedAt),
      ),
    [vaultItems],
  );
  const selectedItem = useMemo(
    () =>
      selectedItemId
        ? (items.find((item) => item.itemId === selectedItemId) ?? null)
        : null,
    [items, selectedItemId],
  );
  const selectedVaultItem = useMemo(
    () =>
      selectedVaultItemId
        ? (vaultItems.find((item) => item.itemId === selectedVaultItemId) ??
          null)
        : null,
    [vaultItems, selectedVaultItemId],
  );
  const suggestedMatches = useMemo(
    () =>
      activeOrigin
        ? sortCredentialsByUsage(matchSuggestedCredentials(items, activeOrigin))
        : [],
    [items, activeOrigin],
  );
  const suggestedPasskeys = useMemo(
    () =>
      activeOrigin
        ? passkeys.filter((pk) => isValidRpIdForOrigin(pk.rpId, activeOrigin))
        : [],
    [passkeys, activeOrigin],
  );
  const filteredItems = useMemo(
    () =>
      filterAndSortVaultItems(indexed, {
        query,
        filter: "all",
        sort: "updated",
      }),
    [indexed, query],
  );
  const activeVaultCategoryItems = useMemo(() => {
    if (vaultSubTab === "logins") return [];
    const active = vaultItems.filter(
      (item) =>
        !item.plaintext.trashedAt &&
        vaultItemCategory(getVaultItemType(item.plaintext)) === vaultSubTab,
    );
    const trimmed = query.trim();
    if (!trimmed) {
      return [...active].sort((a, b) =>
        b.plaintext.updatedAt.localeCompare(a.plaintext.updatedAt),
      );
    }
    const group = searchUniversalVault(universalIndex, trimmed, 100).find(
      (g) => g.key === vaultSubTab,
    );
    if (!group) return [];
    const byId = new Map(active.map((item) => [item.itemId, item]));
    return group.results
      .map((entry) => byId.get(entry.itemId))
      .filter((item): item is DecryptedUniversalItem => Boolean(item));
  }, [vaultItems, vaultSubTab, query, universalIndex]);
  const activeVaultCategoryGroups = useMemo(() => {
    if (vaultSubTab === "logins") return [];
    return groupPopupCategoryItems(
      vaultSubTab,
      activeVaultCategoryItems,
      noteSortAsc,
    );
  }, [vaultSubTab, activeVaultCategoryItems, noteSortAsc]);
  const activeVaultSubTab =
    vaultSubTabs.find((sub) => sub.id === vaultSubTab) ?? vaultSubTabs[0];

  async function handleUnlock(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError("");
    const currentPassword = password;
    setPassword("");
    try {
      const session = accounts
        ? await accounts.current().catch(() => null)
        : null;
      const res = await requestVault({
        action: "unlock",
        password: currentPassword,
        ...(session?.sessionId ? { sessionId: session.sessionId } : {}),
        ...(!session && trustedBrowserEmail ? { trustedBrowserEmail } : {}),
        keepUnlocked,
      });
      if ("error" in res) {
        if (res.vaultNotFound) {
          setEmptyVaultStatus("setup");
          setFormError("");
          return;
        }
        if (
          res.browserVerificationRequired &&
          trustedBrowserEmail &&
          config?.inlineSignIn &&
          accounts
        ) {
          setUseEmailVerification(true);
          return trustedBrowserEmail;
        }
        setError(res.error);
      } else if ("state" in res) {
        setStatus(res);
        if (res.state === "unlocked") {
          setKeepUnlocked(false);
          await loadUnlockedData();
        }
      }
    } catch {
      setError("Couldn’t unlock the vault. Try again.");
    } finally {
      setBusy(false);
    }
  }

  async function handleCopy(
    key: string,
    value: string,
    isSecret: boolean,
    toastMessage?: string,
  ) {
    try {
      await copyWithAutoClear(value, prefs.clipboardClearSeconds, isSecret);
    } catch {
      showError("Couldn’t copy to the clipboard.");
      return;
    }
    showToast(
      toastMessage ??
        (prefs.clipboardClearSeconds > 0
          ? `Copied to clipboard (clears after ${prefs.clipboardClearSeconds}s while this popup remains open and focused — use Autofill to avoid the clipboard).`
          : "Copied to clipboard."),
    );
    const usage = parsePopupCopyUsage(key);
    if (usage) {
      void requestVault({
        action: "record-item-usage",
        itemId: usage.itemId,
        event: usage.event,
      }).catch(() => {});
    }
    setCopiedId(key);
    setTimeout(() => setCopiedId((prev) => (prev === key ? "" : prev)), 2000);
  }

  function handleLock() {
    void requestVault({ action: "lock" }).then(
      (result) => {
        setItems([]);
        setVaultItems([]);
        setPasskeys([]);
        setSelectedItemId(null);
        setSelectedVaultItemId(null);
        setPendingUnlockItem(null);
        setUnlockMasterPassword("");
        setUnlockMasterError("");
        setProtectedUnlockedUntil(0);
        void writeProtectedUnlockedUntil(0);
        if ("error" in result) {
          setError(result.error);
          void loadVault(true);
        } else {
          setStatus(result);
        }
      },
      () => setError("Couldn’t reach the vault."),
    );
  }

  async function handleSignOut() {
    setBusy(true);
    setError("");

    try {
      const outcome = await startSignOutFlow();
      if (outcome.kind === "error") {
        setError(outcome.message);
        return;
      }
      if (outcome.kind === "prompt") {
        setSignOutPrompt(outcome.status);
        return;
      }
      setAccountEmail(null);
      setUseEmailVerification(false);
      setItems([]);
      setPasskeys([]);
      setPassword("");
      await loadVault(true);
    } catch {
      setError("Couldn’t sign out. Try again.");
    } finally {
      setBusy(false);
    }
  }

  async function handleConfirmSignOut(mode: SignOutMode) {
    setBusy(true);

    try {
      const outcome = await completeSignOutFlow(mode);
      if (outcome.kind === "error") {
        showSignOutError(outcome.message);
        return;
      }
      setSignOutPrompt(null);
      setAccountEmail(null);
      setUseEmailVerification(false);
      setItems([]);
      setPasskeys([]);
      setPassword("");
      await loadVault(true);
    } catch {
      showSignOutError("Couldn’t sign out. Try again.");
    } finally {
      setBusy(false);
    }
  }

  const openVaultSetupTab = useCallback(async () => {
    const url = browser.runtime.getURL("/vault.html");
    if (browser.tabs?.create) {
      await browser.tabs.create({ url });
    } else {
      window.open(url, "_blank", "noopener,noreferrer");
    }
  }, []);

  const resolveEmptyAccountVault = useCallback(
    async (sessionId: string, openSetupTab: boolean) => {
      if (!accounts) return;
      const seq = ++vaultCheckSeqRef.current;
      let nextStatus: "setup" | "unlock" = "unlock";
      if (!config?.vaultApi) {
        nextStatus = "setup";
      } else {
        try {
          await accounts.checkDevice(sessionId);
          const remote = await accounts.getVault(sessionId);
          if (!remote) nextStatus = "setup";
        } catch (err) {
          if (
            err instanceof EnrollmentError &&
            err.code === "browser_unregistered"
          ) {
            if (!config.browserSignIn) {
              nextStatus = "setup";
            } else {
              try {
                await accounts.prepareVaultBrowser(sessionId);
              } catch (failure) {
                if (
                  failure instanceof EnrollmentError &&
                  failure.code === "vault_not_found"
                ) {
                  nextStatus = "setup";
                }
              }
            }
          }
        }
      }
      if (vaultCheckSeqRef.current !== seq) return;
      setEmptyVaultStatus(nextStatus);
      if (nextStatus === "setup" && openSetupTab) {
        await openVaultSetupTab();
      }
    },
    [openVaultSetupTab],
  );

  const stateName = status && "state" in status ? status.state : undefined;
  const trustedBrowserEmails =
    status && "state" in status && status.state === "empty"
      ? (status.trustedBrowserEmails ??
        (status.trustedBrowserEmail ? [status.trustedBrowserEmail] : []))
      : [];
  const trustedBrowserEmail =
    !accountEmail && !useEmailVerification && trustedBrowserEmails.length > 0
      ? ((selectedTrustedEmail &&
          trustedBrowserEmails.find(
            (e) => e.toLowerCase() === selectedTrustedEmail.toLowerCase(),
          )) ??
        trustedBrowserEmails[0])
      : undefined;

  useEffect(() => {
    if (
      stateName !== "empty" ||
      !accountEmail ||
      trustedBrowserEmail ||
      !accounts
    ) {
      vaultCheckSeqRef.current++;
      checkedVaultSessionRef.current = null;
      setEmptyVaultStatus("unlock");
      return;
    }
    if (verifyingInlineRef.current) return;
    let cancelled = false;
    void accounts
      .current()
      .then((session) => {
        if (cancelled || verifyingInlineRef.current) return;
        if (!session) {
          setEmptyVaultStatus("unlock");
          return;
        }
        if (checkedVaultSessionRef.current === session.sessionId) return;
        checkedVaultSessionRef.current = session.sessionId;
        setEmptyVaultStatus("checking");
        void resolveEmptyAccountVault(session.sessionId, false);
      })
      .catch(() => {
        if (!cancelled) setEmptyVaultStatus("unlock");
      });
    return () => {
      cancelled = true;
    };
  }, [stateName, accountEmail, trustedBrowserEmail, resolveEmptyAccountVault]);

  if (stateName !== "unlocked") {
    return (
      <>
        <PopupAuthGate
          theme={theme}
          stateName={stateName}
          emptyVaultStatus={emptyVaultStatus}
          trustedBrowserEmail={trustedBrowserEmail}
          trustedBrowserEmails={trustedBrowserEmails}
          onSelectRememberedAccount={(email) => {
            const matched = trustedBrowserEmails.find(
              (entry) => entry.toLowerCase() === email.toLowerCase(),
            );
            if (!matched) return false;
            setSelectedTrustedEmail(matched);
            setUseEmailVerification(false);
            setError("");
            setPassword("");
            return true;
          }}
          onUseEmailVerification={() => {
            setUseEmailVerification(true);
            setError("");
            setPassword("");
          }}
          accountEmail={
            accountEmail ??
            (status && "state" in status && status.state === "locked"
              ? (status.email ?? null)
              : null)
          }
          inlineSignIn={Boolean(config?.inlineSignIn)}
          hasVaultApi={Boolean(config?.vaultApi)}
          hasAccounts={Boolean(accounts)}
          password={password}
          onPasswordChange={setPassword}
          keepUnlocked={keepUnlocked}
          onToggleKeepUnlocked={setKeepUnlocked}
          busy={busy}
          error={error}
          onUnlock={handleUnlock}
          onBiometricUnlock={async () => {
            setBusy(true);
            setError("");
            try {
              const res = await requestVault({ action: "unlock-biometric" });
              if ("error" in res) {
                setError(res.error);
              } else if ("state" in res) {
                setStatus(res);
                if (res.state === "unlocked") {
                  await loadVault(true);
                }
              }
            } catch {
              setError("Couldn’t reach the vault.");
            } finally {
              setBusy(false);
            }
          }}
            {...(accounts
              ? {
                  onStartEmailSignIn: async (email: string) => {
                    // Opening verification dismisses Safari's popup, so the account tab owns the request.
                    if (import.meta.env.BROWSER === "safari") {
                      const id = crypto.randomUUID();
                      const key = `passluma.signIn.${id}`;
                      await browser.storage.session.set({
                        [key]: { email, expiresAt: Date.now() + 60_000 },
                      });
                      try {
                        await browser.tabs.create({
                          url: browser.runtime.getURL("/account.html") + "?request=" + id + "#sign-in",
                        });
                      } catch {
                        await browser.storage.session.remove(key);
                        throw new EmailAuthError("SignInTabUnavailable", "Could not open the sign-in tab.");
                      }
                      return;
                    }
                    const response = (await browser.runtime.sendMessage({
                      popupAuth: { action: "start-inline-sign-in", email },
                    })) as PopupAuthStartResponse | undefined;
                    if (!response) {
                      throw new Error("Email sign-in is unavailable");
                    }
                    if (!response.ok) {
                      throw new EmailAuthError(
                        response.errorName ?? "Error",
                        response.errorMessage,
                      );
                    }
                    return response.result;
                  },
                onVerifyEmailCode: async (challenge, code) => {
                  verifyingInlineRef.current = true;
                  try {
                    const session = await accounts.completeInlineSignIn(
                      challenge,
                      code,
                    );
                    checkedVaultSessionRef.current = session.sessionId;
                    setEmptyVaultStatus("checking");
                    setAccountEmail(session.email);
                    setUseEmailVerification(false);
                    const nextState = await loadVault();
                    if (nextState === "empty") {
                      await resolveEmptyAccountVault(session.sessionId, true);
                    } else {
                      setEmptyVaultStatus("unlock");
                    }
                  } finally {
                    verifyingInlineRef.current = false;
                  }
                },
                onSignOut: handleSignOut,
              }
            : {})}
        />
        <SignOutDialog
          prompt={signOutPrompt}
          busy={busy}
          onChoose={(mode) => void handleConfirmSignOut(mode)}
          onCancel={() => {
            setSignOutPrompt(null);
          }}
        />
      </>
    );
  }

  return (
    <RichIconsProvider value={prefs.showRichIcons}>
      <div className="popup-shell pl-autofill-theme" data-theme={theme}>
      {selectedItem ? (
        <PopupCredentialDetail
          item={selectedItem}
          copiedId={copiedId}
          onBack={() => setSelectedItemId(null)}
          onCopy={handleCopy}
        />
      ) : selectedVaultItem ? (
        <PopupVaultItemDetail
          item={selectedVaultItem}
          copiedId={copiedId}
          backLabel={activeVaultSubTab.label.toLowerCase()}
          onBack={() => setSelectedVaultItemId(null)}
          onCopy={handleCopy}
        />
      ) : (
        <>
          <div
            role="tablist"
            aria-label="Popup sections"
            className="popup-tabs"
            onKeyDown={(event) => {
              if (event.key !== "ArrowLeft" && event.key !== "ArrowRight")
                return;
              event.preventDefault();
              const offset = event.key === "ArrowRight" ? 1 : -1;
              const index = popupTabs.findIndex(({ id }) => id === tab);
              const next =
                popupTabs[
                  (index + offset + popupTabs.length) % popupTabs.length
                ]!;
              setTab(next.id);
              event.currentTarget
                .querySelector<HTMLElement>(`#popup-tab-${next.id}`)
                ?.focus();
            }}
          >
            {popupTabs.map(({ id, label, icon: Icon }) => (
              <button
                key={id}
                id={`popup-tab-${id}`}
                type="button"
                role="tab"
                aria-selected={tab === id}
                aria-controls="popup-panel"
                tabIndex={tab === id ? 0 : -1}
                onClick={() => setTab(id)}
                className="popup-tab"
              >
                <Icon
                  className="popup-tab-icon"
                  strokeWidth={1.85}
                  aria-hidden="true"
                />
                <span>{label}</span>
              </button>
            ))}
          </div>

          <main className="flex-1 overflow-y-auto px-3.5 py-2.5 min-h-0">
            <section
              id="popup-panel"
              role="tabpanel"
              aria-labelledby={`popup-tab-${tab}`}
            >
              {tab === "vault" ? (
                <div className="space-y-3">
                  <search className="relative">
                    <Search
                      className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-accent-text"
                      aria-hidden="true"
                    />
                    <Input
                      type="search"
                      aria-label="Search credentials"
                      placeholder="Search"
                      value={query}
                      onChange={(event) => setQuery(event.target.value)}
                      className="h-9 pl-9 rounded-lg border-accent-text/45 focus-visible:border-accent-text"
                    />
                  </search>

                  <nav aria-label="Vault categories" className="popup-subtabs">
                    {vaultSubTabs.map((sub) => (
                      <button
                        key={sub.id}
                        type="button"
                        onClick={() => {
                          setVaultSubTab(sub.id);
                          setSelectedItemId(null);
                          setSelectedVaultItemId(null);
                          setPendingUnlockItem(null);
                          setUnlockMasterPassword("");
                          setUnlockMasterError("");
                        }}
                        className="popup-subtab cursor-pointer"
                        data-active={vaultSubTab === sub.id ? "true" : undefined}
                        aria-current={vaultSubTab === sub.id ? "page" : undefined}
                      >
                        {sub.label}
                      </button>
                    ))}
                  </nav>

                  {vaultSubTab === "logins" ? (
                    <>

                  <SafariPermissionBanner />

                  <SiteLoginPanel
                    site={siteLogin}
                    showSetup={false}
                    onRefresh={refreshSiteStatus}
                    onSaved={() => void loadVault(true)}
                  />

                  {!query && activeOrigin && suggestedPasskeys.length > 0 && (
                    <section
                      aria-label="Passkeys for this site"
                      className="pl-autofill-surface overflow-hidden"
                    >
                      <div className="px-3.5 pt-2.5 pb-1">
                        <span className="pl-section-label">Passkeys</span>
                      </div>
                      <ul className="m-0 list-none p-0 pb-1">
                        {suggestedPasskeys.map((pk) => (
                          <li
                            key={`pk:${pk.itemId}`}
                            className="flex items-center gap-1 px-3 py-1.5 hover:bg-hover"
                          >
                            <a
                              href={`vault.html#passkey=${encodeURIComponent(pk.itemId)}`}
                              target="_blank"
                              rel="noreferrer"
                              className="flex min-w-0 flex-1 items-center gap-2.5 rounded-md py-0.5 text-left no-underline text-fg"
                            >
                              <VaultItemIcon type="PASSKEY" size="sm" />
                              <span className="min-w-0 flex-1">
                                <span className="block truncate text-[13.5px] font-medium text-fg">
                                  {pk.title || pk.rpName || pk.rpId}
                                </span>
                                <span className="block truncate text-[12px] text-muted">
                                  {pk.userName || pk.userDisplayName || pk.rpId}
                                </span>
                              </span>
                              <ExternalLink
                                className="h-3.5 w-3.5 shrink-0 text-accent-text"
                                aria-hidden="true"
                              />
                            </a>
                          </li>
                        ))}
                      </ul>
                    </section>
                  )}

                  {!query && activeOrigin && suggestedMatches.length > 0 && (
                    <section
                      aria-label="Suggested for this site"
                      className="pl-autofill-surface overflow-hidden"
                    >
                      <div className="px-3.5 pt-2.5 pb-1">
                        <span className="pl-section-label">Suggested</span>
                      </div>
                      {activeOrigin.startsWith("http://") &&
                        suggestedMatches.some(
                          (item) => item.plaintext.password,
                        ) && (
                          <p className="m-0 px-3.5 pb-1 text-xs text-muted">
                            This site sends form data over unencrypted HTTP.
                          </p>
                        )}
                      <ul className="m-0 list-none p-0 pb-1">
                        {suggestedMatches.map((item) => (
                          <PopupCredentialRow
                            key={`site:${item.itemId}`}
                            item={item}
                            copyPrefix="site-"
                            copiedId={copiedId}
                            onCopy={handleCopy}
                            onSelect={() => setSelectedItemId(item.itemId)}
                          />
                        ))}
                      </ul>
                    </section>
                  )}

                  {filteredItems.length === 0 ? (
                    <EmptyState
                      icon={VaultLockIcon}
                      title={
                        items.length === 0
                          ? "No saved logins"
                          : "No matching logins"
                      }
                      description={
                        items.length === 0
                          ? "Add a login to start using your vault."
                          : "Try another search or add a new login."
                      }
                    />
                  ) : (
                    <>
                      <section
                        aria-label="All logins"
                        className="pl-autofill-surface overflow-hidden"
                      >
                        <div className="flex items-center justify-between px-3.5 pt-2.5 pb-1">
                          <span className="pl-section-label">All logins</span>
                          <span className="text-[11px] text-muted tabular-nums">
                            {filteredItems.length}
                          </span>
                        </div>
                        <ul className="m-0 list-none p-0 pb-1">
                          {filteredItems.slice(0, 40).map((item) => (
                            <PopupCredentialRow
                              key={item.itemId}
                              item={item}
                              copyPrefix=""
                              copiedId={copiedId}
                              onCopy={handleCopy}
                              onSelect={() => setSelectedItemId(item.itemId)}
                            />
                          ))}
                        </ul>
                      </section>
                      {filteredItems.length > 40 && (
                        <p className="m-0 px-1 pt-1 text-xs text-muted text-center">
                          Showing first 40 of {filteredItems.length} logins —
                          search to narrow.
                        </p>
                      )}
                    </>
                  )}
                    </>
                  ) : activeVaultCategoryItems.length === 0 ? (
                    <EmptyState
                      icon={activeVaultSubTab.icon}
                      title={
                        query.trim()
                          ? `No matching ${activeVaultSubTab.label.toLowerCase()}`
                          : activeVaultSubTab.emptyTitle
                      }
                      description={
                        query.trim()
                          ? "Try another search."
                          : activeVaultSubTab.emptyDescription
                      }
                    />
                  ) : (
                    <div className="space-y-3">
                      {activeVaultCategoryGroups.map((group) => (
                        <section
                          key={group.key}
                          aria-label={group.label}
                          className="pl-autofill-surface overflow-hidden"
                        >
                          <div className="flex items-center justify-between px-3.5 pt-2.5 pb-1">
                            {vaultSubTab === "notes" ? (
                              <button
                                type="button"
                                onClick={() =>
                                  setNoteSortAsc((prev) => !prev)
                                }
                                className="inline-flex items-center gap-1 text-[12px] font-medium text-fg cursor-pointer hover:text-accent-text focus-visible:outline-2 focus-visible:outline-accent-text rounded"
                              >
                                <span>{group.label}</span>
                                {noteSortAsc ? (
                                  <ChevronDown
                                    className="h-3.5 w-3.5 text-muted"
                                    aria-hidden="true"
                                  />
                                ) : (
                                  <ChevronUp
                                    className="h-3.5 w-3.5 text-muted"
                                    aria-hidden="true"
                                  />
                                )}
                              </button>
                            ) : (
                              <span className="pl-section-label">
                                {group.label}
                              </span>
                            )}
                            <span className="text-[11px] text-muted tabular-nums">
                              {group.items.length}{" "}
                              {group.items.length === 1 ? "item" : "items"}
                            </span>
                          </div>
                          <ul className="m-0 list-none p-0 pb-1">
                            {group.items.slice(0, 40).map((item) => (
                              <PopupVaultItemRow
                                key={item.itemId}
                                item={item}
                                copiedId={copiedId}
                                onCopy={handleCopy}
                                onSelect={() => {
                                  if (
                                    item.plaintext.schema === 2 &&
                                    item.plaintext.type === "SECURE_NOTE" &&
                                    item.plaintext.requireMasterPassword &&
                                    Date.now() >= protectedUnlockedUntil
                                  ) {
                                    setPendingUnlockItem(item);
                                    setUnlockMasterPassword("");
                                    setUnlockMasterError("");
                                    return;
                                  }
                                  setSelectedVaultItemId(item.itemId);
                                }}
                              />
                            ))}
                          </ul>
                        </section>
                      ))}
                      {activeVaultCategoryItems.length > 40 && (
                        <p className="m-0 px-1 pt-1 text-xs text-muted text-center">
                          Showing first 40 items — search to narrow.
                        </p>
                      )}
                    </div>
                  )}
                </div>
              ) : tab === "autofill" ? (
                <AutofillPanel activeOrigin={activeOrigin} />
              ) : tab === "generator" ? (
                <VaultPasswordGenerator
                  className="pl-autofill-surface p-3"
                  compact
                  onCopyPassword={(pw) => handleCopy("gen-tab", pw, true)}
                />
              ) : (
                <div className="space-y-4">
                  <div className="pl-autofill-surface overflow-hidden py-1.5">
                    <a
                      href="vault.html"
                      target="_blank"
                      rel="noreferrer"
                      className="flex items-start gap-3.5 px-4 py-3.5 no-underline hover:bg-hover transition-colors"
                    >
                      <span className="mt-0.5 flex h-9 w-9 shrink-0 items-center justify-center rounded-full bg-hover text-muted">
                        <Laptop className="h-4 w-4" aria-hidden="true" />
                      </span>
                      <span className="min-w-0">
                        <span className="block text-[14px] font-medium text-fg">
                          Open Vault
                        </span>
                        <span className="mt-0.5 block text-[12px] leading-snug text-muted">
                          Use the web app to manage your logins, Secure Notes,
                          and payments.
                        </span>
                      </span>
                    </a>
                    <a
                      href={SUPPORT_CENTER_URL}
                      target="_blank"
                      rel="noreferrer"
                      className="flex items-start gap-3.5 px-4 py-3.5 no-underline hover:bg-hover transition-colors"
                    >
                      <span className="mt-0.5 flex h-9 w-9 shrink-0 items-center justify-center rounded-full bg-hover text-muted">
                        <HelpCircle className="h-4 w-4" aria-hidden="true" />
                      </span>
                      <span className="min-w-0">
                        <span className="block text-[14px] font-medium text-fg">
                          Support Center
                        </span>
                        <span className="mt-0.5 block text-[12px] leading-snug text-muted">
                          Find the support you need.
                        </span>
                      </span>
                    </a>
                  </div>
                  <div className="space-y-1 pt-1 text-center text-xs text-muted">
                    {accountEmail && (
                      <p className="m-0 truncate px-2">
                        Logged in as {accountEmail}
                      </p>
                    )}
                    <p className="m-0">
                      PassLuma — Version {extensionVersion}
                    </p>
                  </div>
                </div>
              )}
            </section>
          </main>
        </>
      )}

      {tab === "more" && !selectedItem && !selectedVaultItem ? (
        <footer className="popup-footer justify-end!">
          <Button
            variant="neutral"
            size="sm"
            className="gap-2"
            onClick={handleLock}
          >
            <LogOut className="h-4 w-4" aria-hidden="true" />
            Log out
          </Button>
        </footer>
      ) : (
        <footer className="popup-footer">
          <a
            className="inline-flex items-center gap-2 rounded-md px-1.5 py-1 text-[13px] font-medium text-fg no-underline hover:bg-hover"
            href="vault.html"
            target="_blank"
            rel="noreferrer"
          >
            <PassLumaMark size={18} /> Open the web app
          </a>
          <div className="flex items-center gap-0.5">
            <a
              className={buttonVariants({ variant: "ghost", size: "icon" })}
              href="vault.html#new"
              target="_blank"
              rel="noreferrer"
              aria-label="Add a new login"
              title="Add a new login"
            >
              <Plus className="h-4 w-4" aria-hidden="true" />
            </a>
            <a
              className={buttonVariants({ variant: "ghost", size: "icon" })}
              href="vault.html#health"
              target="_blank"
              rel="noreferrer"
              aria-label="Password health"
              title="Password health"
            >
              <VaultHealthPulseIcon className="h-4 w-4" aria-hidden="true" />
            </a>
            <Button
              size="icon"
              variant="ghost"
              aria-label="Lock vault"
              title="Lock vault"
              onClick={handleLock}
            >
              <Lock className="h-4 w-4" aria-hidden="true" />
            </Button>
          </div>
        </footer>
      )}

      {pendingUnlockItem && (
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="popup-unlock-note-title"
          className="fixed inset-0 z-50 flex items-start justify-center bg-black/55 px-3.5 pt-[118px]"
          onClick={(event) => {
            if (event.target === event.currentTarget && !unlockMasterBusy) {
              setPendingUnlockItem(null);
              setUnlockMasterPassword("");
              setUnlockMasterError("");
            }
          }}
          onKeyDown={(event) => {
            if (event.key === "Escape" && !unlockMasterBusy) {
              event.preventDefault();
              setPendingUnlockItem(null);
              setUnlockMasterPassword("");
              setUnlockMasterError("");
            }
          }}
        >
          <form
            className="w-full rounded-xl border border-border bg-surface p-5 shadow-xl space-y-4"
            onSubmit={async (event) => {
              event.preventDefault();
              if (!unlockMasterPassword || unlockMasterBusy) return;
              setUnlockMasterBusy(true);
              setUnlockMasterError("");
              const candidate = unlockMasterPassword;
              try {
                const reply = await requestVault({
                  action: "verify-master-password",
                  password: candidate,
                });
                if ("masterPasswordConfirmed" in reply) {
                  const until = Date.now() + PROTECT_UNLOCK_DURATION_MS;
                  setProtectedUnlockedUntil(until);
                  void writeProtectedUnlockedUntil(
                    until,
                    accountEmail ?? "local",
                  );
                  const targetId = pendingUnlockItem.itemId;
                  setPendingUnlockItem(null);
                  setUnlockMasterPassword("");
                  setUnlockMasterError("");
                  setSelectedVaultItemId(targetId);
                } else {
                  setUnlockMasterError(
                    "error" in reply
                      ? reply.error
                      : "Master password didn’t match.",
                  );
                }
              } catch {
                setUnlockMasterError(
                  "Couldn’t verify master password. Try again.",
                );
              } finally {
                setUnlockMasterBusy(false);
              }
            }}
          >
            <h2
              id="popup-unlock-note-title"
              className="m-0 text-lg font-medium leading-snug text-heading"
            >
              Unlock secure items for 5 minutes
            </h2>
            <PasswordInput
              aria-label="Master Password"
              toggleLabel="master password"
              placeholder="Enter Master Password..."
              autoComplete="current-password"
              autoFocus
              disabled={unlockMasterBusy}
              value={unlockMasterPassword}
              onChange={(e) => {
                setUnlockMasterPassword(e.target.value);
                if (unlockMasterError) setUnlockMasterError("");
              }}
            />
            {unlockMasterError && (
              <p role="alert" className="m-0 text-xs text-danger-text">
                {unlockMasterError}
              </p>
            )}
            <div className="flex items-center justify-center gap-2.5 pt-1">
              <Button
                type="button"
                variant="neutral"
                size="sm"
                disabled={unlockMasterBusy}
                onClick={() => {
                  setPendingUnlockItem(null);
                  setUnlockMasterPassword("");
                  setUnlockMasterError("");
                }}
              >
                Cancel
              </Button>
              <Button
                type="submit"
                variant="primary"
                size="sm"
                disabled={unlockMasterBusy || !unlockMasterPassword}
              >
                {unlockMasterBusy ? "Verifying…" : "Show Secure Note"}
              </Button>
            </div>
          </form>
        </div>
      )}
      </div>
    </RichIconsProvider>
  );
}

function PopupCredentialRow({
  item,
  copyPrefix,
  copiedId,
  onCopy,
  onSelect,
}: {
  item: DecryptedVaultItem;
  copyPrefix: string;
  copiedId: string;
  onCopy: (key: string, value: string, isSecret: boolean) => Promise<void>;
  onSelect: () => void;
}) {
  const urlInfo = parseUrlInfo(item.plaintext.url);
  const loginIdentifier = credentialLoginIdentifier(item.plaintext);
  const pwKey = `${item.itemId}:${copyPrefix}pw`;
  const userKey = `${item.itemId}:${copyPrefix}user`;
  const codeKey = `${item.itemId}:${copyPrefix}totp`;
  const verification = useLiveTotp(item.plaintext.totp);
  return (
    <li className="flex items-center gap-1 px-3 py-1.5 hover:bg-hover">
      <button
        type="button"
        onClick={onSelect}
        className="flex min-w-0 flex-1 items-center gap-2.5 rounded-md py-0.5 text-left cursor-pointer focus-visible:outline-2 focus-visible:outline-accent-text"
      >
        <SiteAvatar
          title={item.plaintext.title}
          url={item.plaintext.url}
          size="sm"
        />
        <span className="min-w-0 flex-1">
          <span className="block truncate text-[13.5px] font-medium text-fg">
            {item.plaintext.title}
          </span>
          <span className="block truncate text-[12px] text-muted">
            {loginIdentifier || urlInfo.displayLabel || "No username"}
          </span>
        </span>
      </button>
      <div className="flex shrink-0 items-center gap-0.5">
        {verification && (
          <Button
            variant="ghost"
            size="sm"
            className="font-mono tabular-nums text-accent-text"
            aria-label={`Copy verification code for ${item.plaintext.title}`}
            onClick={() => {
              if (verification.expiresAt > Date.now())
                void onCopy(codeKey, verification.code, true);
            }}
          >
            {copiedId === codeKey ? "Copied" : verification.code}
          </Button>
        )}
        <CopyCredentialMenu
          title={item.plaintext.title}
          username={loginIdentifier}
          password={item.plaintext.password}
          copied={copiedId === pwKey || copiedId === userKey}
          onCopyPassword={() =>
            void onCopy(pwKey, item.plaintext.password, true)
          }
          onCopyUsername={() => void onCopy(userKey, loginIdentifier, false)}
        />
        <a
          href={`vault.html#item=${encodeURIComponent(item.itemId)}`}
          target="_blank"
          rel="noreferrer"
          aria-label={`Open ${item.plaintext.title} in vault`}
          className={cn(
            buttonVariants({
              variant: "ghost",
              size: "icon",
            }),
            "text-accent-text hover:text-accent-text",
          )}
        >
          <ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />
        </a>
      </div>
    </li>
  );
}

function PopupVaultItemRow({
  item,
  copiedId,
  onCopy,
  onSelect,
}: {
  item: DecryptedUniversalItem;
  copiedId: string;
  onCopy: (
    key: string,
    value: string,
    isSecret: boolean,
    toastMessage?: string,
  ) => Promise<void>;
  onSelect: () => void;
}) {
  const { title, subtitle, expiredBadge, quickCopy } =
    getPopupRowDisplay(item);
  const copyKey = `${item.itemId}:quick`;

  return (
    <li className="flex items-center gap-1 px-3 py-1.5 hover:bg-hover">
      <button
        type="button"
        onClick={onSelect}
        className="flex min-w-0 flex-1 items-center gap-2.5 rounded-md py-0.5 text-left cursor-pointer focus-visible:outline-2 focus-visible:outline-accent-text"
      >
        <PopupItemBadge plaintext={item.plaintext} size="sm" />
        <span className="min-w-0 flex-1">
          <span className="block truncate text-[13.5px] font-medium text-fg">
            {title}
          </span>
          {(expiredBadge || subtitle) && (
            <span className="block truncate text-[12px] text-muted">
              {expiredBadge && (
                <span className="text-danger-text font-medium">Expired · </span>
              )}
              {subtitle}
            </span>
          )}
        </span>
      </button>
      {quickCopy && (
        <Button
          size="icon"
          variant="ghost"
          aria-label={`Copy ${quickCopy.label} for ${title}`}
          onClick={() =>
            void onCopy(
              copyKey,
              quickCopy.value,
              quickCopy.secret,
              quickCopy.toast,
            )
          }
        >
          {copiedId === copyKey ? (
            <Check
              className="h-3.5 w-3.5 text-success-text"
              aria-hidden="true"
            />
          ) : (
            <Copy
              className="h-3.5 w-3.5 text-accent-text"
              aria-hidden="true"
            />
          )}
        </Button>
      )}
    </li>
  );
}

createRoot(document.getElementById("root")!).render(
  <ExtensionErrorBoundary compact>
    <ActionToastViewport>
      <Popup />
    </ActionToastViewport>
  </ExtensionErrorBoundary>,
);
