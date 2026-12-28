import { browser } from "wxt/browser";
import { isRelatedSaveRedirectOrigin } from "@passluma/vault-core";

const DISABLED_ORIGINS_KEY = "passluma.disabledSavePromptOrigins.v1";
const MAX_DISABLED_ORIGINS = 500;
const PROPOSAL_TTL_MS = 120_000;

export type SubmittedCustomField = {
  label: string;
  value: string;
  hidden?: boolean | undefined;
};

export type SubmittedLogin = {
  username: string;
  password: string;
  customFields?: SubmittedCustomField[] | undefined;
};

function normalizeCustomLabel(label: string): string {
  return label.trim().toLowerCase().replace(/\s+/g, " ");
}

export function mergeSubmittedCustomFields(
  existing: readonly SubmittedCustomField[],
  incoming?: readonly SubmittedCustomField[],
): Array<{ label: string; value: string; hidden?: boolean }> {
  const normalizedExisting = existing.map((field) => ({
    label: field.label,
    value: field.value,
    ...(field.hidden !== undefined ? { hidden: field.hidden } : {}),
  }));
  if (!incoming?.length) return normalizedExisting;
  const merged = normalizedExisting;
  for (const field of incoming) {
    const label = field.label.trim();
    const value = field.value.trim();
    if (!label || !value || label.startsWith("_")) continue;
    const norm = normalizeCustomLabel(label);
    const matchIndex = merged.findIndex(
      (entry) =>
        !entry.label.startsWith("_") &&
        normalizeCustomLabel(entry.label) === norm,
    );
    if (matchIndex >= 0) {
      merged[matchIndex] = { ...merged[matchIndex]!, value };
    } else if (merged.length < 20) {
      merged.push({ label, value, hidden: Boolean(field.hidden) });
    }
  }
  return merged;
}

type Proposal = SubmittedLogin & {
  id: string;
  origin: string;
  expiresAt: number;
  timer: ReturnType<typeof setTimeout>;
};

type StepUsername = {
  origin: string;
  username: string;
  expiresAt: number;
  timer: ReturnType<typeof setTimeout>;
};

export function promptSite(origin: string) {
  const url = parsePageUrl(origin);
  if (!url || url.protocol !== "https:" || url.origin !== origin) return null;
  return { pattern: `${url.protocol}//${url.hostname}/*` };
}

export function parsePageUrl(raw: string) {
  try {
    return new URL(raw);
  } catch {
    return null;
  }
}

export function createSiteLoginPrompts() {
  const proposals = new Map<number, Proposal>();
  const stepUsernames = new Map<number, StepUsername>();
  const disabled = new Set<string>();
  let grantVersion = 0;

  const ready = browser.storage.local
    .get(DISABLED_ORIGINS_KEY)
    .then((stored) => {
      const saved = stored?.[DISABLED_ORIGINS_KEY];
      if (!Array.isArray(saved)) return;
      for (const entry of saved) {
        if (typeof entry === "string" && promptSite(entry)) {
          disabled.add(entry);
        }
        if (disabled.size >= MAX_DISABLED_ORIGINS) break;
      }
    })
    .catch(() => {});

  async function persistDisabled() {
    try {
      await browser.storage.local.set({
        [DISABLED_ORIGINS_KEY]: [...disabled].slice(-MAX_DISABLED_ORIGINS),
      });
    } catch {
      // Ignore storage failures so runtime opt-outs still hold for the session.
    }
  }

  function setBadge(tabId: number, text: string) {
    void browser.action.setBadgeText({ tabId, text }).catch(() => {});
  }

  function clearStepUsername(tabId: number) {
    const entry = stepUsernames.get(tabId);
    if (entry) clearTimeout(entry.timer);
    stepUsernames.delete(tabId);
  }

  function discard(tabId: number) {
    const proposal = proposals.get(tabId);
    if (proposal) clearTimeout(proposal.timer);
    proposals.delete(tabId);
    clearStepUsername(tabId);
    setBadge(tabId, "");
  }

  function clear() {
    for (const tabId of new Set([
      ...proposals.keys(),
      ...stepUsernames.keys(),
    ])) {
      discard(tabId);
    }
  }

  function get(tabId: number) {
    const proposal = proposals.get(tabId);
    if (!proposal || proposal.expiresAt <= Date.now()) {
      if (proposal) {
        clearTimeout(proposal.timer);
        proposals.delete(tabId);
        setBadge(tabId, "");
      }
      return null;
    }
    return proposal;
  }

  function offer(tabId: number, origin: string, login: SubmittedLogin) {
    discard(tabId);
    if (proposals.size >= 32) return;
    proposals.set(tabId, {
      ...login,
      id: crypto.randomUUID(),
      origin,
      expiresAt: Date.now() + PROPOSAL_TTL_MS,
      timer: setTimeout(() => discard(tabId), PROPOSAL_TTL_MS),
    });
  }

  function rememberStepUsername(
    tabId: number,
    origin: string,
    username: string,
  ) {
    clearStepUsername(tabId);
    if (stepUsernames.size >= 32) return;
    stepUsernames.set(tabId, {
      origin,
      username,
      expiresAt: Date.now() + PROPOSAL_TTL_MS,
      timer: setTimeout(() => clearStepUsername(tabId), PROPOSAL_TTL_MS),
    });
  }

  function takeStepUsername(tabId: number, origin: string): string | null {
    const entry = stepUsernames.get(tabId);
    clearStepUsername(tabId);
    if (
      !entry ||
      entry.expiresAt <= Date.now() ||
      !isRelatedSaveRedirectOrigin(entry.origin, origin)
    ) {
      return null;
    }
    return entry.username;
  }

  async function enabled(origin: string) {
    await ready;
    const site = promptSite(origin);
    const version = grantVersion;
    if (!site || disabled.has(origin)) return false;
    const hasAccess = await browser.permissions
      .contains({ origins: [site.pattern] })
      .catch(() => false);
    return version === grantVersion && hasAccess;
  }

  async function enable(origin: string) {
    await ready;
    const site = promptSite(origin);
    if (!site) return false;
    const hasAccess = await browser.permissions
      .contains({ origins: [site.pattern] })
      .catch(() => false);
    if (!hasAccess) return false;
    disabled.delete(origin);
    await persistDisabled();
    return true;
  }

  async function disable(origin: string) {
    await ready;
    const site = promptSite(origin);
    if (!site) return;
    disabled.add(origin);
    grantVersion++;
    for (const [tabId, proposal] of proposals) {
      if (proposal.origin === origin) discard(tabId);
    }
    for (const [tabId, step] of stepUsernames) {
      if (step.origin === origin) clearStepUsername(tabId);
    }
    await persistDisabled();
  }

  browser.permissions.onRemoved.addListener(() => {
    grantVersion++;
    const tabs = new Set([...proposals.keys(), ...stepUsernames.keys()]);
    for (const tabId of tabs) {
      const entry = proposals.get(tabId) ?? stepUsernames.get(tabId);
      if (!entry) continue;
      void enabled(entry.origin).then((stillEnabled) => {
        if (stillEnabled) return;
        if (proposals.get(tabId) === entry) discard(tabId);
        if (stepUsernames.get(tabId) === entry) clearStepUsername(tabId);
      });
    }
  });

  browser.tabs.onUpdated.addListener((tabId, change, tab) => {
    const proposal = proposals.get(tabId);
    const step = stepUsernames.get(tabId);
    if ((!proposal && !step) || (!change.url && !change.status)) return;
    const currentOrigin = parsePageUrl(change.url ?? tab.url ?? "")?.origin;
    if (
      step &&
      (step.expiresAt <= Date.now() ||
        !currentOrigin ||
        !isRelatedSaveRedirectOrigin(step.origin, currentOrigin))
    ) {
      clearStepUsername(tabId);
    }
    if (proposal) {
      if (proposal.expiresAt <= Date.now()) {
        discard(tabId);
      }
    }
  });
  browser.tabs.onRemoved.addListener(discard);

  void browser.tabs
    .query({})
    .then((tabs) => {
      for (const tab of tabs) {
        if (tab.id !== undefined && !proposals.has(tab.id)) {
          setBadge(tab.id, "");
        }
      }
    })
    .catch(() => {});

  return {
    clear,
    discard,
    get,
    offer,
    rememberStepUsername,
    takeStepUsername,
    enabled,
    enable,
    disable,
  };
}
