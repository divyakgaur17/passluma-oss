import type { SearchableVaultRecord } from "./credential-search.js";
import { credentialLoginIdentifier, parseUrlInfo } from "./origin-match.js";
import {
  inspectPasswordPatterns,
  type PasswordStrengthResult,
} from "./password-strength.js";

export type PasswordHealthIssueKind =
  | "compromised"
  | "empty"
  | "weak"
  | "reused"
  | "common"
  | "predictable"
  | "sequential"
  | "old"
  | "duplicate";

export type WeakPasswordFinding = {
  itemId: string;
  strength: PasswordStrengthResult;
  reasons: PasswordHealthIssueKind[];
};

export type ReusedPasswordGroup = {
  groupId: string;
  itemIds: string[];
};

export type DuplicateCredentialGroup = {
  groupId: string;
  itemIds: string[];
};

export type AnalyzePasswordHealthOptions = {
  now?: Date;
  maxPasswordAgeDays?: number;
  compromisedBreachCounts?: Readonly<Record<string, number>>;
};

export const DEFAULT_MAX_PASSWORD_AGE_DAYS = 0;

export const PASSWORD_HEALTH_SCORING_RULES = [
  "Password strength, reuse, and patterns are evaluated 100% locally with zxcvbn.",
  "Optional compromised-password checks use Have I Been Pwned k-anonymity (only a 5-character SHA-1 prefix is sent with padding; plaintext passwords never leave your device).",
  "Base score per login: Very strong = 100, Strong = 90, Fair = 65, Weak = 30, Very weak = 10, Empty = 0.",
  "Compromised passwords found in known data breaches score 0 points until changed.",
  "Reused passwords are capped at 40 points (or -35 points, whichever is lower).",
  "Additional deductions: -15 for old passwords beyond your age threshold, -10 for common/predictable/sequential patterns, and -10 for duplicate credentials.",
] as const;

export type PasswordHealthReport = {
  totalCredentials: number;
  analyzedCount: number;
  score: number;
  strongCount: number;
  fairCount: number;
  compromisedItemIds: string[];
  compromisedBreachCounts: Record<string, number>;
  weakItems: WeakPasswordFinding[];
  missingPasswordIds: string[];
  emptyPasswordIds: string[];
  reusedGroups: ReusedPasswordGroup[];
  reusedItemIds: string[];
  commonPasswordIds: string[];
  predictablePasswordIds: string[];
  sequentialPasswordIds: string[];
  oldPasswordIds: string[];
  duplicateCredentialGroups: DuplicateCredentialGroup[];
  duplicateCredentialIds: string[];
  insecureWebsiteIds: string[];
  missingTotpIds: string[];
  attentionItemIds: string[];
  itemReasons: Record<string, PasswordHealthIssueKind[]>;
  issueCount: number;
};

function extractUserInputs(item: SearchableVaultRecord): string[] {
  const inputs: string[] = [];
  const { title, username, email, alternateUsername, url } = item.plaintext;
  if (title) inputs.push(title);
  if (username) {
    inputs.push(username);
    const local = username.split("@")[0];
    if (local && local !== username) inputs.push(local);
  }
  if (email) {
    inputs.push(email);
    const local = email.split("@")[0];
    if (local && local !== email) inputs.push(local);
  }
  if (alternateUsername) inputs.push(alternateUsername);
  const host = parseUrlInfo(url).hostname;
  if (host) {
    inputs.push(host);
    const label = host.split(".")[0];
    if (label && label.length >= 3) inputs.push(label);
  }
  return inputs;
}

/**
 * Evaluates password strength, patterns, age, reuse, duplicate credentials,
 * and optional k-anonymity breach findings strictly in client memory. Never
 * claims a password is compromised based solely on weakness or reuse.
 */
export function analyzePasswordHealth(
  items: readonly SearchableVaultRecord[],
  options: AnalyzePasswordHealthOptions = {},
): PasswordHealthReport {
  const nowMs = (options.now ?? new Date()).getTime();
  const maxAgeDays =
    options.maxPasswordAgeDays ?? DEFAULT_MAX_PASSWORD_AGE_DAYS;
  const maxAgeMs = maxAgeDays > 0 ? maxAgeDays * 86_400_000 : 0;
  const inputCompromised = options.compromisedBreachCounts ?? {};

  const passwordBuckets = new Map<string, string[]>();
  const duplicateBuckets = new Map<string, string[]>();
  const compromisedItemIds: string[] = [];
  const compromisedBreachCounts: Record<string, number> = {};
  const missingPasswordIds: string[] = [];
  const weakItems: WeakPasswordFinding[] = [];
  const commonPasswordIds: string[] = [];
  const predictablePasswordIds: string[] = [];
  const sequentialPasswordIds: string[] = [];
  const oldPasswordIds: string[] = [];
  const insecureWebsiteIds: string[] = [];
  const missingTotpIds: string[] = [];
  const itemScores = new Map<string, PasswordStrengthResult>();
  const reasonsByItem = new Map<string, Set<PasswordHealthIssueKind>>();

  const addReason = (itemId: string, reason: PasswordHealthIssueKind) => {
    let set = reasonsByItem.get(itemId);
    if (!set) {
      set = new Set();
      reasonsByItem.set(itemId, set);
    }
    set.add(reason);
  };

  for (const item of items) {
    const { url, additionalUrls, totp } = item.plaintext;
    if (
      [url, ...(additionalUrls ?? [])].some((website) =>
        parseUrlInfo(website).origin?.startsWith("http://"),
      )
    ) {
      insecureWebsiteIds.push(item.itemId);
    }
    if (!totp) missingTotpIds.push(item.itemId);

    const pw = item.plaintext.password;
    if (!pw) {
      missingPasswordIds.push(item.itemId);
      addReason(item.itemId, "empty");
      continue;
    }

    const breachCount = inputCompromised[item.itemId];
    if (typeof breachCount === "number" && breachCount > 0) {
      compromisedItemIds.push(item.itemId);
      compromisedBreachCounts[item.itemId] = breachCount;
      addReason(item.itemId, "compromised");
    }

    const analysis = inspectPasswordPatterns(
      pw,
      extractUserInputs(item),
      "credential",
    );
    itemScores.set(item.itemId, analysis.strength);

    if (analysis.isCommon) {
      commonPasswordIds.push(item.itemId);
      addReason(item.itemId, "common");
    }
    if (analysis.isPredictable) {
      predictablePasswordIds.push(item.itemId);
      addReason(item.itemId, "predictable");
    }
    if (analysis.isSequential) {
      sequentialPasswordIds.push(item.itemId);
      addReason(item.itemId, "sequential");
    }
    if (analysis.strength.score <= 1) {
      addReason(item.itemId, "weak");
    }

    if (maxAgeMs > 0) {
      const effectiveChangedAt =
        item.plaintext.passwordChangedAt ?? item.plaintext.updatedAt;
      const changedMs = Date.parse(effectiveChangedAt);
      if (Number.isFinite(changedMs) && nowMs - changedMs >= maxAgeMs) {
        oldPasswordIds.push(item.itemId);
        addReason(item.itemId, "old");
      }
    }

    const bucket = passwordBuckets.get(pw);
    if (bucket) {
      bucket.push(item.itemId);
    } else {
      passwordBuckets.set(pw, [item.itemId]);
    }

    const siteKey =
      parseUrlInfo(url).origin?.toLowerCase() ??
      item.plaintext.title.trim().toLowerCase();
    const loginKey = credentialLoginIdentifier(item.plaintext)
      .trim()
      .toLowerCase();
    const dupKey = JSON.stringify([siteKey, loginKey, pw]);
    const dupBucket = duplicateBuckets.get(dupKey);
    if (dupBucket) {
      dupBucket.push(item.itemId);
    } else {
      duplicateBuckets.set(dupKey, [item.itemId]);
    }
  }

  const reusedGroups: ReusedPasswordGroup[] = [];
  const reusedSet = new Set<string>();
  let groupIndex = 0;

  for (const itemIds of passwordBuckets.values()) {
    if (itemIds.length < 2) continue;
    groupIndex += 1;
    reusedGroups.push({
      groupId: `reused-${groupIndex}`,
      itemIds: [...itemIds],
    });
    for (const id of itemIds) {
      reusedSet.add(id);
      addReason(id, "reused");
    }
  }
  passwordBuckets.clear();

  const duplicateCredentialGroups: DuplicateCredentialGroup[] = [];
  const duplicateSet = new Set<string>();
  let dupIndex = 0;

  for (const itemIds of duplicateBuckets.values()) {
    if (itemIds.length < 2) continue;
    dupIndex += 1;
    duplicateCredentialGroups.push({
      groupId: `duplicate-${dupIndex}`,
      itemIds: [...itemIds],
    });
    for (const id of itemIds) {
      duplicateSet.add(id);
      addReason(id, "duplicate");
    }
  }
  duplicateBuckets.clear();

  for (const [itemId, strength] of itemScores) {
    if (strength.score <= 1) {
      weakItems.push({
        itemId,
        strength,
        reasons: [...(reasonsByItem.get(itemId) ?? ["weak"])],
      });
    }
  }

  const compromisedSet = new Set(compromisedItemIds);
  const commonSet = new Set(commonPasswordIds);
  const predictableSet = new Set(predictablePasswordIds);
  const sequentialSet = new Set(sequentialPasswordIds);
  const oldSet = new Set(oldPasswordIds);

  let strongCount = 0;
  let fairCount = 0;
  for (const [itemId, strength] of itemScores) {
    const hasPatternFlag =
      commonSet.has(itemId) ||
      predictableSet.has(itemId) ||
      sequentialSet.has(itemId);
    if (
      compromisedSet.has(itemId) ||
      reusedSet.has(itemId) ||
      duplicateSet.has(itemId) ||
      oldSet.has(itemId) ||
      hasPatternFlag ||
      strength.score <= 1
    ) {
      continue;
    }
    if (strength.score >= 3) strongCount += 1;
    else fairCount += 1;
  }

  const attentionSet = new Set<string>();
  for (const [itemId, reasons] of reasonsByItem) {
    if (reasons.size > 0) attentionSet.add(itemId);
  }

  let score = 100;
  if (items.length > 0) {
    let earned = 0;
    for (const item of items) {
      const strength = itemScores.get(item.itemId);
      if (!strength) continue;
      if (compromisedSet.has(item.itemId)) {
        continue;
      }
      let points =
        strength.score === 4
          ? 100
          : strength.score === 3
            ? 90
            : strength.score === 2
              ? 65
              : strength.score === 1
                ? 30
                : 10;
      if (reusedSet.has(item.itemId)) {
        points = Math.min(points, 40, Math.max(0, points - 35));
      }
      if (
        (commonSet.has(item.itemId) ||
          predictableSet.has(item.itemId) ||
          sequentialSet.has(item.itemId)) &&
        strength.score > 0
      ) {
        points -= 10;
      }
      if (oldSet.has(item.itemId)) {
        points -= 15;
      }
      if (duplicateSet.has(item.itemId)) {
        points -= 10;
      }
      earned += Math.max(0, Math.min(100, points));
    }
    score = Math.round(earned / items.length);
  }

  const itemReasons: Record<string, PasswordHealthIssueKind[]> = {};
  for (const [itemId, reasons] of reasonsByItem) {
    itemReasons[itemId] = [...reasons];
  }

  return {
    totalCredentials: items.length,
    analyzedCount: itemScores.size,
    score,
    strongCount,
    fairCount,
    compromisedItemIds,
    compromisedBreachCounts,
    weakItems,
    missingPasswordIds,
    emptyPasswordIds: [...missingPasswordIds],
    reusedGroups,
    reusedItemIds: [...reusedSet],
    commonPasswordIds,
    predictablePasswordIds,
    sequentialPasswordIds,
    oldPasswordIds,
    duplicateCredentialGroups,
    duplicateCredentialIds: [...duplicateSet],
    insecureWebsiteIds,
    missingTotpIds,
    attentionItemIds: [...attentionSet],
    itemReasons,
    issueCount: attentionSet.size,
  };
}
