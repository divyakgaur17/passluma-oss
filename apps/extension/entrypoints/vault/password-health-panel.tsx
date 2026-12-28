import { useEffect, useMemo, useRef, useState, type CSSProperties } from "react";
import { MoreHorizontal, Plus, ShieldCheck } from "lucide-react";
import type { PasswordHealthReport } from "@passluma/vault-core";
import {
  Button,
  EmptyState,
  SiteAvatar,
  StatusBanner,
} from "@passluma/ui";
import type { DecryptedVaultItem } from "../../lib/vault-messages";

export type HealthCategoryFilter =
  | "all"
  | "compromised"
  | "weak"
  | "reused"
  | "common"
  | "sequential"
  | "old"
  | "duplicate"
  | "http"
  | "missing";

const PREVIEW_ROW_LIMIT = 5;

function scoreTone(score: number): "success" | "warning" | "danger" {
  if (score >= 80) return "success";
  if (score >= 50) return "warning";
  return "danger";
}

function scoreColorClass(tone: "success" | "warning" | "danger") {
  if (tone === "success") return "text-success-text";
  if (tone === "warning") return "text-warning-text";
  return "text-danger-text";
}

export function PasswordHealthPanel({
  items,
  report,
  busy,
  breachChecksEnabled,
  breachesCheckedAt,
  initialFilter = "all",
  onEditItem,
  onCreateFirst,
}: {
  items: readonly DecryptedVaultItem[];
  report: PasswordHealthReport;
  busy: boolean;
  breachChecksEnabled: boolean;
  breachesCheckedAt: string | null;
  initialFilter?: HealthCategoryFilter;
  onEditItem: (itemId: string) => void;
  onCreateFirst: () => void;
}) {
  const [activeFilter, setActiveFilter] =
    useState<HealthCategoryFilter>(initialFilter);
  const [expandedSections, setExpandedSections] = useState<
    Record<string, boolean>
  >({});
  const progressRef = useRef<HTMLProgressElement>(null);

  useEffect(() => {
    setActiveFilter(initialFilter);
  }, [initialFilter]);

  useEffect(() => {
    const el = progressRef.current;
    if (!el) return;
    if (!CSS.supports("width: attr(value type(<number>))")) {
      el.style.setProperty("--value", String(report.score));
    }
  }, [report.score]);

  const itemsById = useMemo(
    () => new Map(items.map((item) => [item.itemId, item])),
    [items],
  );

  const tone = scoreTone(report.score);
  const weakItemIds = useMemo(
    () => report.weakItems.map((entry) => entry.itemId),
    [report.weakItems],
  );

  const primarySections: Array<{
    id: Exclude<HealthCategoryFilter, "all">;
    title: string;
    itemIds: readonly string[];
    actionLabel: string;
  }> = [
    {
      id: "compromised",
      title: "Compromised",
      itemIds: report.compromisedItemIds,
      actionLabel: "Change compromised password",
    },
    {
      id: "reused",
      title: "Reused",
      itemIds: report.reusedItemIds,
      actionLabel: "Update password",
    },
    {
      id: "weak",
      title: "Weak",
      itemIds: weakItemIds,
      actionLabel: "Update password",
    },
  ];

  const secondarySections: Array<{
    id: Exclude<HealthCategoryFilter, "all">;
    title: string;
    itemIds: readonly string[];
    actionLabel: string;
  }> = [
    {
      id: "missing",
      title: "Missing password",
      itemIds: report.missingPasswordIds,
      actionLabel: "Add password",
    },
    {
      id: "common",
      title: "Common passwords",
      itemIds: report.commonPasswordIds,
      actionLabel: "Update password",
    },
    {
      id: "sequential",
      title: "Sequential passwords",
      itemIds: report.sequentialPasswordIds,
      actionLabel: "Update password",
    },
    {
      id: "old",
      title: "Old passwords",
      itemIds: report.oldPasswordIds,
      actionLabel: "Update password",
    },
    {
      id: "duplicate",
      title: "Duplicate credentials",
      itemIds: report.duplicateCredentialIds,
      actionLabel: "Edit login",
    },
    {
      id: "http",
      title: "HTTP websites",
      itemIds: report.insecureWebsiteIds,
      actionLabel: "Edit login",
    },
  ];

  const allSections = [...primarySections, ...secondarySections].filter(
    (section) =>
      section.itemIds.length > 0 &&
      (activeFilter === "all" || activeFilter === section.id),
  );

  function toggleFilter(target: Exclude<HealthCategoryFilter, "all">) {
    setActiveFilter((current) => (current === target ? "all" : target));
  }

  function renderSection(section: {
    id: string;
    title: string;
    itemIds: readonly string[];
    actionLabel: string;
  }) {
    const resolvedItems = section.itemIds
      .map((id) => itemsById.get(id))
      .filter((item): item is DecryptedVaultItem => Boolean(item));
    if (resolvedItems.length === 0) return null;

    const showAll =
      activeFilter === section.id ||
      Boolean(expandedSections[section.id]) ||
      resolvedItems.length <= PREVIEW_ROW_LIMIT;
    const rows = showAll
      ? resolvedItems
      : resolvedItems.slice(0, PREVIEW_ROW_LIMIT);

    return (
      <section
        key={section.id}
        aria-labelledby={`health-section-${section.id}`}
        className="space-y-2.5"
      >
        <div className="flex items-center justify-between gap-2">
          <h3
            id={`health-section-${section.id}`}
            className="m-0 text-sm font-semibold text-heading"
          >
            {section.title}
          </h3>
          {resolvedItems.length > PREVIEW_ROW_LIMIT &&
            activeFilter !== section.id && (
              <button
                type="button"
                className="border-0 bg-transparent p-0 text-xs font-medium text-accent-text hover:underline cursor-pointer"
                onClick={() =>
                  setExpandedSections((prev) => ({
                    ...prev,
                    [section.id]: !prev[section.id],
                  }))
                }
              >
                {expandedSections[section.id]
                  ? "Show fewer"
                  : `See all (${resolvedItems.length})`}
              </button>
            )}
        </div>

        <ul className="m-0 list-none overflow-hidden rounded-xl border border-border bg-surface divide-y divide-border-subtle p-0">
          {rows.map((item) => {
            const baseSubtitle =
              item.plaintext.username ||
              item.plaintext.url ||
              "No username saved";
            const breachCount =
              section.id === "compromised"
                ? report.compromisedBreachCounts[item.itemId]
                : undefined;
            const subtitle =
              breachCount && breachCount > 0
                ? `Seen in ${breachCount.toLocaleString()} ${breachCount === 1 ? "breach" : "breaches"} · ${baseSubtitle}`
                : baseSubtitle;
            return (
              <li key={item.itemId}>
                <button
                  type="button"
                  disabled={busy}
                  aria-label={`${section.actionLabel} for ${item.plaintext.title}`}
                  className="vault-health-list-row"
                  onClick={() => onEditItem(item.itemId)}
                >
                  <span className="flex min-w-0 items-center gap-3">
                    <SiteAvatar
                      title={item.plaintext.title}
                      url={item.plaintext.url}
                      size="sm"
                    />
                    <span className="min-w-0">
                      <span className="block truncate text-sm font-medium text-heading">
                        {item.plaintext.title}
                      </span>
                      <span className="block truncate text-xs text-muted">
                        {subtitle}
                      </span>
                    </span>
                  </span>
                  <MoreHorizontal
                    className="h-4 w-4 shrink-0 text-accent-text"
                    aria-hidden="true"
                  />
                </button>
              </li>
            );
          })}
        </ul>
      </section>
    );
  }

  return (
    <section
      aria-labelledby="password-health-title"
      className="vault-health space-y-6"
    >
      <header className="flex flex-col items-center gap-4 text-center">
        <h2
          id="password-health-title"
          className="m-0 text-sm font-medium text-heading"
        >
          Password Health
        </h2>

        {items.length > 0 && (
          <div className="vault-health-ring-wrapper">
            <progress
              ref={progressRef}
              max={100}
              value={report.score}
              data-tone={tone}
              aria-label="Password health score"
              aria-valuetext={`${report.score} out of 100`}
              className="vault-health-ring"
              style={{ "--value": report.score } as CSSProperties}
            />
            <div className="vault-health-ring-content" aria-hidden="true">
              <span
                className={`vault-health-score-num ${scoreColorClass(tone)}`}
              >
                {report.score}
              </span>
              <span className="vault-health-score-label">OUT OF 100</span>
            </div>
          </div>
        )}
      </header>

      {items.length === 0 ? (
        <EmptyState
          icon={ShieldCheck}
          title="No logins to analyze yet"
          description="Add a login to check password strength, reuse, and breaches."
        >
          <Button variant="primary" onClick={onCreateFirst} disabled={busy}>
            <Plus aria-hidden="true" /> Add login
          </Button>
        </EmptyState>
      ) : (
        <div className="space-y-6">
          <div
            className="vault-health-stats"
            role="group"
            aria-label="Password health summary"
          >
            <button
              type="button"
              aria-pressed={activeFilter === "compromised"}
              className="vault-health-stat-card"
              onClick={() => toggleFilter("compromised")}
            >
              <span
                className={`text-xl font-medium tabular-nums ${
                  report.compromisedItemIds.length > 0
                    ? "text-danger-text"
                    : breachesCheckedAt
                      ? "text-success-text"
                      : "text-muted"
                }`}
              >
                {!breachChecksEnabled
                  ? "Off"
                  : report.compromisedItemIds.length}
              </span>
              <span className="text-xs text-muted">Compromised</span>
            </button>

            <button
              type="button"
              aria-pressed={activeFilter === "reused"}
              className="vault-health-stat-card"
              onClick={() => toggleFilter("reused")}
            >
              <span className="text-xl font-medium text-warning-text tabular-nums">
                {report.reusedItemIds.length}
              </span>
              <span className="text-xs text-muted">Reused</span>
            </button>

            <button
              type="button"
              aria-pressed={activeFilter === "weak"}
              className="vault-health-stat-card"
              onClick={() => toggleFilter("weak")}
            >
              <span className="text-xl font-medium text-warning-text tabular-nums">
                {report.weakItems.length}
              </span>
              <span className="text-xs text-muted">Weak</span>
            </button>

            <button
              type="button"
              className="vault-health-stat-card"
              onClick={() => setActiveFilter("all")}
            >
              <span className="text-xl font-medium text-accent-text tabular-nums">
                {report.analyzedCount}
              </span>
              <span className="text-xs text-muted">Total passwords</span>
            </button>
          </div>

          {report.issueCount === 0 && report.fairCount === 0 && (
            <StatusBanner tone="success">
              Every saved credential has a unique, strong password.
            </StatusBanner>
          )}

          <div className="space-y-6">
            {allSections.map((section) => renderSection(section))}
          </div>
        </div>
      )}
    </section>
  );
}
