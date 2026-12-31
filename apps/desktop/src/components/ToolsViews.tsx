import { useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  Check,
  ChevronRight,
  Clock,
  Copy,
  KeyRound,
  RefreshCw,
  Share2,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  X,
} from "lucide-react";
import {
  DEFAULT_PASSWORD_OPTIONS,
  evaluatePasswordStrength,
  findCompatibleSiteForLogin,
  generatePassword,
  generateTotp,
  type PasswordGeneratorOptions,
  type PasswordHealthReport,
} from "@passluma/vault-core";
import { SiteAvatar } from "@passluma/ui";
import {
  isCurrentShare,
  type DesktopOutgoingShare,
  type DesktopShareRecord,
} from "../lib/api-client";
import {
  entrySubtitle,
  entryTitle,
  formatRelativeTime,
} from "../lib/desktop-helpers";
import type {
  DesktopVaultCollection,
  DesktopVaultEntry,
} from "../lib/vault-service";

type GeneratedHistoryEntry = {
  value: string;
  createdAt: number;
};

function renderColorCodedPassword(password: string) {
  return Array.from(password).map((ch, idx) => {
    let color = "var(--text-heading)";
    if (ch >= "0" && ch <= "9") color = "var(--gen-digit)";
    else if (!((ch >= "A" && ch <= "Z") || (ch >= "a" && ch <= "z"))) {
      color = "var(--gen-symbol)";
    }
    return (
      <span key={idx} style={{ color }}>
        {ch}
      </span>
    );
  });
}

/**
 * Exact Screenshot 12: macOS Password Generator
 */
export function PasswordGeneratorView({
  onCopy,
}: {
  onCopy: (value: string, label: string, isSecret: boolean) => void;
}) {
  const [opts, setOpts] = useState<PasswordGeneratorOptions>({
    ...DEFAULT_PASSWORD_OPTIONS,
    length: 16,
    excludeAmbiguous: true,
  });
  const [value, setValue] = useState(() =>
    generatePassword({
      ...DEFAULT_PASSWORD_OPTIONS,
      length: 16,
      excludeAmbiguous: true,
    }),
  );
  const [history, setHistory] = useState<GeneratedHistoryEntry[]>([]);
  const [showHistory, setShowHistory] = useState(false);

  const strength = useMemo(() => evaluatePasswordStrength(value), [value]);

  const strengthMeta = useMemo(() => {
    switch (strength.score) {
      case 4:
        return { label: "Very strong password", color: "#2BB673", pct: 100 };
      case 3:
        return { label: "Strong password", color: "#4ADE80", pct: 78 };
      case 2:
        return { label: "Fair password", color: "#E8A252", pct: 55 };
      case 1:
        return { label: "Weak password", color: "#F06A6A", pct: 32 };
      default:
        return { label: "Very weak password", color: "#F06A6A", pct: 16 };
    }
  }, [strength.score]);

  function regenerate(next: PasswordGeneratorOptions, recordPrev = true) {
    if (recordPrev && value) {
      setHistory((prev) =>
        [
          { value, createdAt: Date.now() },
          ...prev.filter((h) => h.value !== value),
        ].slice(0, 20),
      );
    }
    setOpts(next);
    setValue(generatePassword(next));
  }

  const sliderPct = ((opts.length - 4) / (40 - 4)) * 100;
  const lettersOn = opts.uppercase || opts.lowercase;
  const similarOn = !opts.excludeAmbiguous;

  return (
    <div className="flex h-full flex-col bg-[var(--background)]">
      {/* Top Bar: centered Generator + top-right history circle button */}
      <div className="pl-desktop-drag relative flex h-[72px] shrink-0 items-center justify-center px-6 pb-2 pt-8">
        <h1 className="text-[15px] font-semibold text-[var(--text-heading)]">
          Generator
        </h1>
        <button
          type="button"
          aria-label="Password history"
          title="Generated password history"
          onClick={() => setShowHistory(true)}
          className="pl-mac-circle-btn pl-desktop-no-drag absolute right-5 top-8"
        >
          <Clock size={15} />
        </button>
      </div>

      {/* Centered Body matching Screenshot 12 */}
      <div className="pl-desktop-scroll flex-1 px-6 pb-12 pt-8">
        <div className="mx-auto w-full max-w-[440px] space-y-5">
          {/* Generated Password Card */}
          <div className="pl-mac-card p-5">
            <div className="flex items-center justify-between gap-3">
              <div className="min-w-0 break-all font-mono text-[19px] font-medium tracking-[0.02em] select-all">
                {renderColorCodedPassword(value)}
              </div>
              <button
                type="button"
                aria-label="Regenerate password"
                onClick={() => regenerate(opts, true)}
                className="shrink-0 rounded-full p-2 text-[var(--accent-text)] transition hover:bg-[var(--surface-hover)] active:rotate-90"
              >
                <RefreshCw size={18} />
              </button>
            </div>

            {/* Thin full-width strength line */}
            <div className="mt-5 h-[2px] w-full overflow-hidden rounded-full bg-[var(--border)]">
              <div
                className="h-full transition-all duration-200"
                style={{
                  width: `${strengthMeta.pct}%`,
                  backgroundColor: strengthMeta.color,
                }}
              />
            </div>

            <div
              className="mt-2 text-[11.5px] font-medium"
              style={{ color: strengthMeta.color }}
            >
              {strengthMeta.label}
            </div>

            <button
              type="button"
              onClick={() => {
                setHistory((prev) =>
                  [
                    { value, createdAt: Date.now() },
                    ...prev.filter((h) => h.value !== value),
                  ].slice(0, 20),
                );
                onCopy(value, "Generated password", true);
              }}
              className="pl-mac-pill-btn mt-4 w-full"
            >
              Copy this password
            </button>
          </div>

          {/* Length Slider Card */}
          <div>
            <div className="mb-1.5 px-1 text-[12px] font-medium text-[var(--text-secondary)]">
              Length: {opts.length}
            </div>
            <div className="pl-mac-card flex items-center gap-3.5 px-4 py-3.5">
              <span className="w-5 text-[13px] font-medium text-[var(--text-secondary)]">
                4
              </span>
              <input
                type="range"
                aria-label="Password length"
                min={4}
                max={40}
                value={opts.length}
                onChange={(e) =>
                  regenerate({ ...opts, length: Number(e.target.value) }, false)
                }
                className="pl-mac-slider flex-1"
                style={{
                  background: `linear-gradient(to right, var(--accent) 0%, var(--accent) ${sliderPct}%, var(--border-interactive) ${sliderPct}%, var(--border-interactive) 100%)`,
                }}
              />
              <span className="w-6 text-right text-[13px] font-medium text-[var(--text-secondary)]">
                40
              </span>
            </div>
          </div>

          {/* Options Grouped Card with 4 Teal Switches */}
          <div>
            <div className="mb-1.5 px-1 text-[12px] font-medium text-[var(--text-secondary)]">
              Options
            </div>
            <div className="pl-mac-card">
              <div className="flex items-center justify-between px-4 py-3">
                <span className="text-[14px] text-[var(--text-heading)]">
                  Digits (e.g.{" "}
                  <span style={{ color: "var(--gen-digit)" }}>345</span>)
                </span>
                <button
                  type="button"
                  role="switch"
                  aria-checked={opts.numbers}
                  onClick={() => {
                    if (opts.numbers && !lettersOn && !opts.symbols) return;
                    regenerate({ ...opts, numbers: !opts.numbers }, true);
                  }}
                  className="pl-mac-switch"
                >
                  <span className="pl-mac-switch-thumb" />
                </button>
              </div>
              <div className="pl-mac-card-divider" />

              <div className="flex items-center justify-between px-4 py-3">
                <span className="text-[14px] text-[var(--text-heading)]">
                  Letters (e.g. Aa)
                </span>
                <button
                  type="button"
                  role="switch"
                  aria-checked={lettersOn}
                  onClick={() => {
                    if (lettersOn && !opts.numbers && !opts.symbols) return;
                    regenerate(
                      { ...opts, uppercase: !lettersOn, lowercase: !lettersOn },
                      true,
                    );
                  }}
                  className="pl-mac-switch"
                >
                  <span className="pl-mac-switch-thumb" />
                </button>
              </div>
              <div className="pl-mac-card-divider" />

              <div className="flex items-center justify-between px-4 py-3">
                <span className="text-[14px] text-[var(--text-heading)]">
                  Symbols (e.g.{" "}
                  <span style={{ color: "var(--gen-symbol)" }}>@$#</span>)
                </span>
                <button
                  type="button"
                  role="switch"
                  aria-checked={opts.symbols}
                  onClick={() => {
                    if (opts.symbols && !lettersOn && !opts.numbers) return;
                    regenerate({ ...opts, symbols: !opts.symbols }, true);
                  }}
                  className="pl-mac-switch"
                >
                  <span className="pl-mac-switch-thumb" />
                </button>
              </div>
              <div className="pl-mac-card-divider" />

              <div className="flex items-center justify-between px-4 py-3">
                <span className="text-[14px] text-[var(--text-heading)]">
                  Similar characters (e.g.{" "}
                  <span style={{ color: "var(--gen-digit)" }}>1</span>l
                  <span style={{ color: "var(--gen-symbol)" }}>|</span> O
                  <span style={{ color: "var(--gen-digit)" }}>0</span> Z
                  <span style={{ color: "var(--gen-digit)" }}>2</span>)
                </span>
                <button
                  type="button"
                  role="switch"
                  aria-checked={similarOn}
                  onClick={() =>
                    regenerate(
                      { ...opts, excludeAmbiguous: !opts.excludeAmbiguous },
                      true,
                    )
                  }
                  className="pl-mac-switch"
                >
                  <span className="pl-mac-switch-thumb" />
                </button>
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* History Modal */}
      {showHistory && (
        <div
          className="pl-mac-modal-backdrop"
          onClick={() => setShowHistory(false)}
        >
          <div
            role="dialog"
            aria-modal="true"
            aria-label="Password history"
            onClick={(e) => e.stopPropagation()}
            className="pl-mac-modal"
          >
            <div className="relative flex items-center justify-center px-4 pb-3 pt-4">
              <button
                type="button"
                aria-label="Close history"
                onClick={() => setShowHistory(false)}
                className="pl-mac-circle-btn absolute left-4 top-3.5"
              >
                <X size={16} />
              </button>
              <h2 className="text-[15px] font-semibold text-[var(--text-heading)]">
                Password history
              </h2>
            </div>

            <div className="pl-desktop-scroll flex-1 space-y-2 px-4 pb-5 pt-1">
              {history.length === 0 ? (
                <div className="py-12 text-center text-[13.5px] text-[var(--text-secondary)]">
                  Passwords you generate in this session appear here.
                </div>
              ) : (
                <div className="pl-mac-card">
                  {history.map((h, idx) => (
                    <div key={`${h.value}-${h.createdAt}`}>
                      {idx > 0 && <div className="pl-mac-card-divider" />}
                      <div className="flex items-center justify-between gap-3 px-4 py-3">
                        <div className="min-w-0">
                          <div className="truncate font-mono text-[13.5px]">
                            {renderColorCodedPassword(h.value)}
                          </div>
                          <div className="text-[11px] text-[var(--text-muted)]">
                            {formatRelativeTime(h.createdAt)}
                          </div>
                        </div>
                        <button
                          type="button"
                          onClick={() => onCopy(h.value, "Password", true)}
                          className="rounded-lg p-2 text-[var(--accent-text)] hover:bg-[var(--surface-hover)]"
                        >
                          <Copy size={15} />
                        </button>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

/**
 * Mobile Password Health View with 270° Arc Gauge + 2x2 Metric Cards
 */
export function PasswordHealthView({
  report,
  entries,
  breachBusy,
  onRunBreachCheck,
  onOpenEntry,
}: {
  report: PasswordHealthReport;
  entries: DesktopVaultEntry[];
  breachBusy: boolean;
  onRunBreachCheck: () => void;
  onOpenEntry: (entry: DesktopVaultEntry) => void;
}) {
  const [filter, setFilter] = useState<
    "all" | "compromised" | "reused" | "weak"
  >("all");
  const entryMap = useMemo(
    () => new Map(entries.map((e) => [e.id, e])),
    [entries],
  );

  const hasLogins = report.totalCredentials > 0;
  const gaugeColor =
    report.score >= 80 ? "#2BB673" : report.score >= 50 ? "#E58E35" : "#F06A6A";

  const radius = 84;
  const circumference = 2 * Math.PI * radius;
  const arcLength = circumference * 0.75; // 270 degrees
  const activeLength = hasLogins ? (arcLength * report.score) / 100 : 0;

  const compromisedList = report.compromisedItemIds
    .map((id) => entryMap.get(id))
    .filter((e): e is DesktopVaultEntry => Boolean(e));
  const reusedList = report.reusedItemIds
    .map((id) => entryMap.get(id))
    .filter((e): e is DesktopVaultEntry => Boolean(e));
  const weakList = report.weakItems
    .map((w) => entryMap.get(w.itemId))
    .filter((e): e is DesktopVaultEntry => Boolean(e));

  const visibleSections =
    filter === "compromised"
      ? [{ label: "Compromised", items: compromisedList }]
      : filter === "reused"
        ? [{ label: "Reused", items: reusedList }]
        : filter === "weak"
          ? [{ label: "Weak", items: weakList }]
          : [
              { label: "Compromised", items: compromisedList },
              { label: "Reused", items: reusedList },
              { label: "Weak", items: weakList },
            ].filter((s) => s.items.length > 0);

  return (
    <div className="flex h-full flex-col bg-[var(--background)]">
      <div className="pl-desktop-drag flex h-[72px] shrink-0 items-center justify-center px-6 pb-2 pt-8">
        <h1 className="text-[15px] font-semibold text-[var(--text-heading)]">
          Password Health
        </h1>
      </div>

      <div className="pl-desktop-scroll flex-1 px-6 pb-12 pt-4">
        <div className="mx-auto max-w-[540px] space-y-6">
          {/* 270° Arc Gauge */}
          <div className="flex flex-col items-center">
            <div className="relative h-[212px] w-[212px]">
              <svg viewBox="0 0 212 212" className="h-full w-full">
                <g transform="rotate(135 106 106)">
                  <circle
                    cx="106"
                    cy="106"
                    r={radius}
                    fill="none"
                    stroke="var(--border)"
                    strokeWidth="16"
                    strokeLinecap="round"
                    strokeDasharray={`${arcLength} ${circumference}`}
                  />
                  {activeLength > 0 && (
                    <circle
                      cx="106"
                      cy="106"
                      r={radius}
                      fill="none"
                      stroke={gaugeColor}
                      strokeWidth="16"
                      strokeLinecap="round"
                      strokeDasharray={`${activeLength} ${circumference}`}
                    />
                  )}
                </g>
              </svg>
              <div className="absolute inset-0 flex flex-col items-center justify-center pt-2">
                <span
                  className="text-[48px] font-bold leading-none tracking-[-0.03em]"
                  style={{
                    color: hasLogins ? gaugeColor : "var(--text-muted)",
                  }}
                >
                  {hasLogins ? report.score : "—"}
                </span>
                <span className="mt-1.5 text-[11px] font-semibold tracking-[0.08em] text-[var(--text-muted)]">
                  OUT OF 100
                </span>
              </div>
            </div>

            <button
              type="button"
              disabled={breachBusy}
              onClick={onRunBreachCheck}
              className="pl-mac-pill-btn mt-1 h-9 px-5 text-[13px]"
            >
              <ShieldAlert size={15} />
              {breachBusy
                ? "Checking passwords…"
                : "Check compromised passwords"}
            </button>
          </div>

          {/* 2x2 Metric Cards */}
          <div className="grid grid-cols-2 gap-3">
            {(
              [
                [
                  "all",
                  report.totalCredentials,
                  "Total passwords",
                  "var(--accent-text)",
                ],
                [
                  "compromised",
                  report.compromisedItemIds.length,
                  "Compromised",
                  "#F06A6A",
                ],
                ["reused", report.reusedItemIds.length, "Reused", "#E58E35"],
                ["weak", report.weakItems.length, "Weak", "#E58E35"],
              ] as const
            ).map(([key, count, label, color]) => (
              <button
                key={key}
                type="button"
                onClick={() => setFilter(key)}
                className={`pl-mac-card p-4 text-left transition hover:bg-[var(--surface-hover)] ${
                  filter === key ? "ring-1 ring-[var(--accent)]" : ""
                }`}
              >
                <div
                  className="text-[28px] font-bold leading-none"
                  style={{ color }}
                >
                  {count}
                </div>
                <div className="mt-1.5 text-[13px] text-[var(--text-secondary)]">
                  {label}
                </div>
              </button>
            ))}
          </div>

          {/* Findings List */}
          {visibleSections.length === 0 ? (
            <div className="pl-mac-card flex flex-col items-center p-8 text-center">
              <ShieldCheck size={34} className="text-[#2BB673]" />
              <div className="mt-3 text-[15px] font-semibold text-[var(--text-heading)]">
                {hasLogins
                  ? "Your passwords look great"
                  : "Add logins to check Password Health"}
              </div>
              <p className="mt-1 text-[13px] text-[var(--text-secondary)]">
                {hasLogins
                  ? `No compromised, reused, or weak passwords found across ${report.totalCredentials} logins.`
                  : "Your Password Health score calculates locally inside this Mac."}
              </p>
            </div>
          ) : (
            visibleSections.map((sec) => (
              <div key={sec.label}>
                <div className="mb-1.5 flex items-center justify-between px-1">
                  <span className="text-[13px] font-semibold text-[var(--text-heading)]">
                    {sec.label}
                  </span>
                  <span className="text-[12px] text-[var(--text-muted)]">
                    {sec.items.length}
                  </span>
                </div>
                <div className="pl-mac-card">
                  {sec.items.map((entry, idx) => (
                    <div key={entry.id}>
                      {idx > 0 && <div className="pl-mac-card-divider" />}
                      <button
                        type="button"
                        onClick={() => onOpenEntry(entry)}
                        className="flex w-full items-center gap-3 px-4 py-3 text-left transition hover:bg-[var(--surface-hover)]"
                      >
                        <SiteAvatar
                          title={entry.item.title}
                          url={entry.item.schema === 1 ? entry.item.url : ""}
                          size="sm"
                        />
                        <div className="min-w-0 flex-1">
                          <div className="truncate text-[14px] font-medium text-[var(--text-heading)]">
                            {entryTitle(entry.item)}
                          </div>
                          <div className="truncate text-[12px] text-[var(--text-secondary)]">
                            {entrySubtitle(entry.item)}
                          </div>
                        </div>
                        <ChevronRight
                          size={15}
                          className="text-[var(--text-muted)]"
                        />
                      </button>
                    </div>
                  ))}
                </div>
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  );
}

/**
 * Mobile "For you" Home Hub
 */
export function ForYouView({
  entries,
  collections,
  incomingShares,
  biometricsEnrolled,
  healthReport,
  onOpenNewItem,
  onOpenHealth,
  onOpenSharing,
  onOpenSettings,
  onCreateCollection,
}: {
  entries: DesktopVaultEntry[];
  collections: DesktopVaultCollection[];
  incomingShares: DesktopShareRecord[];
  biometricsEnrolled: boolean;
  healthReport: PasswordHealthReport;
  onOpenNewItem: () => void;
  onOpenHealth: () => void;
  onOpenSharing: () => void;
  onOpenSettings: () => void;
  onCreateCollection: () => void;
}) {
  const loginCount = entries.filter((e) => e.item.schema === 1).length;
  const pendingShares = incomingShares.filter(
    (s) => s.status === "pending" && !s.expired,
  );

  const steps = [
    {
      id: "vault",
      title: "Create your PassLuma account",
      subtitle: "Your vault is active and synced.",
      done: true,
      onClick: onOpenSettings,
    },
    {
      id: "logins",
      title: "Add your logins",
      subtitle: "Save or import your accounts in one secure place.",
      done: loginCount > 0,
      onClick: onOpenNewItem,
    },
    {
      id: "touchid",
      title: "Enable Touch ID unlock",
      subtitle: "Unlock PassLuma and protected items with one touch.",
      done: biometricsEnrolled,
      onClick: onOpenSettings,
    },
    {
      id: "collections",
      title: "Organize with Collections",
      subtitle: "Group logins and notes for work, finance, or travel.",
      done: collections.length > 0,
      onClick: onCreateCollection,
    },
  ];
  const doneCount = steps.filter((s) => s.done).length;

  return (
    <div className="flex h-full flex-col bg-[var(--background)]">
      <div className="pl-desktop-drag flex h-[72px] shrink-0 items-center justify-center px-6 pb-2 pt-8">
        <h1 className="text-[15px] font-semibold text-[var(--text-heading)]">
          For you
        </h1>
      </div>

      <div className="pl-desktop-scroll flex-1 px-6 pb-12 pt-3">
        <div className="mx-auto max-w-[680px] space-y-6">
          {/* Pending Shares Alert */}
          {pendingShares.length > 0 && (
            <div className="pl-mac-card">
              {pendingShares.map((share, idx) => (
                <div key={share.shareId}>
                  {idx > 0 && <div className="pl-mac-card-divider" />}
                  <button
                    type="button"
                    onClick={onOpenSharing}
                    className="flex w-full items-center gap-3.5 px-4 py-3.5 text-left transition hover:bg-[var(--surface-hover)]"
                  >
                    <span className="flex h-10 w-10 shrink-0 items-center justify-center rounded-[12px] bg-[var(--accent-surface)] text-[var(--accent-text)]">
                      <Share2 size={18} />
                    </span>
                    <div className="min-w-0 flex-1">
                      <div className="text-[14px] font-semibold text-[var(--text-heading)]">
                        New item shared with you
                      </div>
                      <div className="truncate text-[12.5px] text-[var(--text-secondary)]">
                        From {share.ownerEmail} ·{" "}
                        {share.itemLabel ?? "Shared item"}
                      </div>
                    </div>
                    <span className="h-2.5 w-2.5 rounded-full bg-[#FF453A]" />
                  </button>
                </div>
              ))}
            </div>
          )}

          {doneCount < steps.length && (
            <div className="pl-mac-card p-5">
              <div className="text-[17px] font-bold text-[var(--text-heading)]">
                Get started with PassLuma
              </div>
              <p className="mt-1 text-[13px] text-[var(--text-secondary)]">
                Complete these quick steps to secure your digital life on Mac.
              </p>

              <div className="mt-4 grid grid-cols-4 gap-1.5">
                {steps.map((s, idx) => (
                  <div
                    key={s.id}
                    className="h-1.5 rounded-full"
                    style={{
                      backgroundColor:
                        idx < doneCount ? "#129470" : "var(--border)",
                    }}
                  />
                ))}
              </div>
              <div className="mt-2 text-[12px] text-[var(--text-muted)]">
                {doneCount === steps.length
                  ? "All 4 steps completed! You're all set."
                  : `${doneCount} of ${steps.length} steps completed.`}
              </div>

              <div className="mt-3.5 space-y-2">
                {steps
                  .filter((step) => !step.done)
                  .map((step) => (
                    <button
                      key={step.id}
                      type="button"
                      onClick={step.onClick}
                      className="flex w-full items-center justify-between gap-3 rounded-[12px] bg-[var(--surface-hover)]/65 px-3.5 py-3 text-left transition hover:bg-[var(--surface-hover)]"
                    >
                      <div>
                        <div
                          className={`text-[14px] font-medium ${
                            step.done
                              ? "text-[var(--text-secondary)]"
                              : "text-[var(--text-heading)]"
                          }`}
                        >
                          {step.title}
                        </div>
                        {!step.done && (
                          <div className="mt-0.5 text-[12px] text-[var(--text-secondary)]">
                            {step.subtitle}
                          </div>
                        )}
                      </div>
                      {step.done ? (
                        <Check size={17} className="shrink-0 text-[#22C58B]" />
                      ) : (
                        <ChevronRight
                          size={16}
                          className="shrink-0 text-[var(--text-muted)]"
                        />
                      )}
                    </button>
                  ))}
              </div>
            </div>
          )}
          {/* Security Alerts Summary */}
          <div>
            <div className="mb-2 px-1 text-[14px] font-semibold text-[var(--text-heading)]">
              Security notifications
            </div>
            <div className="pl-mac-card">
              {healthReport.weakItems.length +
                healthReport.reusedItemIds.length +
                healthReport.compromisedItemIds.length >
              0 ? (
                <button
                  type="button"
                  onClick={onOpenHealth}
                  className="flex w-full items-center gap-3.5 px-4 py-3.5 text-left transition hover:bg-[var(--surface-hover)]"
                >
                  <span className="flex h-10 w-10 shrink-0 items-center justify-center rounded-[12px] bg-[var(--status-warning-surface)] text-[var(--warning)]">
                    <AlertTriangle size={18} />
                  </span>
                  <div className="min-w-0 flex-1">
                    <div className="text-[14px] font-semibold text-[var(--text-heading)]">
                      Password Health needs attention ({healthReport.score}/100)
                    </div>
                    <div className="text-[12.5px] text-[var(--text-secondary)]">
                      {healthReport.compromisedItemIds.length} compromised ·{" "}
                      {healthReport.reusedItemIds.length} reused ·{" "}
                      {healthReport.weakItems.length} weak
                    </div>
                  </div>
                  <ChevronRight
                    size={16}
                    className="text-[var(--text-muted)]"
                  />
                </button>
              ) : (
                <div className="flex items-center gap-3.5 px-4 py-4">
                  <span className="flex h-10 w-10 shrink-0 items-center justify-center rounded-[12px] bg-[var(--accent-surface)] text-[var(--accent-text)]">
                    <Sparkles size={18} />
                  </span>
                  <div>
                    <div className="text-[14px] font-semibold text-[var(--text-heading)]">
                      You&apos;re all caught up
                    </div>
                    <div className="text-[12.5px] text-[var(--text-secondary)]">
                      Security alerts and shared items will appear here.
                    </div>
                  </div>
                </div>
              )}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

/**
 * Mobile Sharing Center
 */
export function SharingCenterView({
  mode,
  incoming,
  outgoing,
  onAccept,
  onDecline,
  onShowAll,
  onRead,
  onRevoke,
  entries,
  initialItemId,
  onSaveAccess,
}: {
  mode: "local" | "cloud";
  incoming: DesktopShareRecord[];
  outgoing: DesktopOutgoingShare[];
  entries: DesktopVaultEntry[];
  initialItemId: string;
  onSaveAccess: (
    target: DesktopVaultEntry | DesktopOutgoingShare,
    email: string,
    permission: DesktopShareRecord["permission"],
    resend: boolean,
  ) => Promise<void>;
  onShowAll: () => void;
  onRead: (share: DesktopShareRecord) => Promise<DesktopVaultEntry["item"]>;
  onAccept: (shareId: string) => Promise<void>;
  onDecline: (shareId: string) => Promise<void> | undefined;
  onRevoke: (shareId: string) => Promise<void> | undefined;
}) {
  const [opened, setOpened] = useState<{
    id: string;
    revision: number;
    content: string;
  }>();
  async function shareAction(task: () => Promise<void> | undefined) {
    if (busy) return;
    setBusy(true);
    setError("");
    try {
      await task();
    } catch {
      setError(
        "Couldn’t complete this action. Refresh Sharing and check your connection.",
      );
    } finally {
      setBusy(false);
    }
  }
  const [itemId, setItemId] = useState(initialItemId);
  const [compose, setCompose] = useState(
    Boolean(
      initialItemId &&
      !outgoing.some(
        (s) => s.sourceItemId === initialItemId && isCurrentShare(s),
      ),
    ),
  );
  const [email, setEmail] = useState("");
  const [permission, setPermission] =
    useState<DesktopShareRecord["permission"]>("read");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  if (initialItemId) {
    incoming = [];
    outgoing = outgoing.filter((share) => share.sourceItemId === initialItemId);
  }
  const history = [...incoming, ...outgoing].filter((s) => !isCurrentShare(s));
  incoming = incoming.filter(isCurrentShare);
  outgoing = outgoing
    .filter(isCurrentShare)
    .sort((a, b) =>
      (a.recipientEmail ?? a.recipientSubject).localeCompare(
        b.recipientEmail ?? b.recipientSubject,
      ),
    );
  const choices = entries.filter(
    (e) =>
      !e.item.trashedAt &&
      (e.item.schema === 1 || e.item.type === "SECURE_NOTE"),
  );
  const selected = choices.find((e) => e.id === itemId);
  async function submit(
    target: DesktopVaultEntry | DesktopOutgoingShare,
    recipient: string,
    access: DesktopShareRecord["permission"],
    resend = false,
  ) {
    if (busy) return;
    if (
      !("shareId" in target) &&
      target.item.schema !== 1 &&
      access === "autofill"
    ) {
      setError("Autofill only is available for logins.");
      return;
    }
    setBusy(true);
    setError("");
    try {
      await onSaveAccess(
        target,
        recipient.trim().toLowerCase(),
        access,
        resend,
      );
      setEmail("");
      setCompose(false);
      setPermission("read");
    } catch {
      setError(
        "Couldn’t update sharing. Check the recipient and your connection, then try again.",
      );
    } finally {
      setBusy(false);
    }
  }
  const permissions = (
    <>
      <option value="read">Read</option>
      <option value="edit">Edit</option>
      <option value="full">Full access</option>
      <option value="autofill">Autofill only</option>
    </>
  );

  return (
    <div className="flex h-full flex-col bg-[var(--background)]">
      <div className="pl-desktop-drag flex h-[72px] shrink-0 items-center justify-center px-6 pb-2 pt-8">
        <h1 className="text-[15px] font-semibold text-[var(--text-heading)]">
          Sharing
        </h1>
      </div>

      <div className="pl-desktop-scroll flex-1 px-6 pb-12 pt-3">
        <div className="mx-auto max-w-[680px] space-y-6">
          {mode === "local" ? (
            <div className="pl-mac-card flex flex-col items-center p-10 text-center">
              <Share2 size={32} className="text-[var(--accent-text)]" />
              <div className="mt-3 text-[15px] font-semibold text-[var(--text-heading)]">
                End-to-end encrypted sharing
              </div>
              <p className="mt-1 max-w-[360px] text-[13px] text-[var(--text-secondary)]">
                Share logins and notes securely with people you trust.
              </p>
            </div>
          ) : (
            <>
              <button
                type="button"
                className="pl-mac-pill-secondary px-4 py-2"
                disabled={busy}
                onClick={() => {
                  setCompose(!compose);
                  setError("");
                }}
              >
                {compose ? "Cancel" : "New share"}
              </button>
              {initialItemId && (
                <button
                  className="ml-4 text-sm text-[var(--accent-text)]"
                  onClick={() => {
                    onShowAll();
                    setItemId("");
                    setCompose(false);
                  }}
                >
                  Show all shares
                </button>
              )}
              {compose && (
                <form
                  className="pl-mac-card grid gap-3 p-4"
                  onSubmit={(e) => {
                    e.preventDefault();
                    if (selected) void submit(selected, email, permission);
                  }}
                >
                  <label>
                    Item
                    <select
                      className="pl-mac-inline-input"
                      required
                      value={itemId}
                      onChange={(e) => setItemId(e.target.value)}
                    >
                      <option value="">Choose a login or secure note</option>
                      {choices.map((e) => (
                        <option key={e.id} value={e.id}>
                          {entryTitle(e.item)} · {entrySubtitle(e.item)}
                        </option>
                      ))}
                    </select>
                  </label>
                  <label>
                    Recipient email
                    <input
                      required
                      type="email"
                      className="pl-mac-inline-input"
                      value={email}
                      onChange={(e) => setEmail(e.target.value)}
                    />
                  </label>
                  <label>
                    Permission
                    <select
                      className="pl-mac-inline-input"
                      value={permission}
                      onChange={(e) =>
                        setPermission(
                          e.target.value as DesktopShareRecord["permission"],
                        )
                      }
                    >
                      {permissions}
                    </select>
                  </label>
                  <button
                    disabled={busy || !selected}
                    className="pl-mac-pill-btn"
                  >
                    Share item
                  </button>
                </form>
              )}
              {error && (
                <p role="alert" className="text-[var(--danger)]">
                  {error}
                </p>
              )}
              <div>
                <div className="mb-1.5 px-1 text-[12px] font-medium text-[var(--text-secondary)]">
                  Shared with me ({incoming.length})
                </div>
                <div className="pl-mac-card">
                  {incoming.length === 0 ? (
                    <div className="px-4 py-6 text-center text-[13px] text-[var(--text-secondary)]">
                      No incoming shared items.
                    </div>
                  ) : (
                    incoming.map((share, idx) => (
                      <div key={share.shareId}>
                        {idx > 0 && <div className="pl-mac-card-divider" />}
                        <div className="flex items-center justify-between gap-3 px-4 py-3.5">
                          <div className="min-w-0">
                            <div className="truncate text-[14px] font-medium text-[var(--text-heading)]">
                              {share.itemLabel ?? "Shared item"}
                            </div>
                            <div className="truncate text-[12px] text-[var(--text-secondary)]">
                              From {share.ownerEmail} · {share.permission} ·{" "}
                              {share.status}
                            </div>
                          </div>
                          {share.status === "accepted" &&
                            share.permission !== "autofill" && (
                              <button
                                disabled={busy}
                                className="text-[var(--accent-text)]"
                                onClick={() =>
                                  void shareAction(async () => {
                                    if (opened?.id === share.shareId) {
                                      setOpened(undefined);
                                      return;
                                    }
                                    const item = await onRead(share);
                                    setOpened({
                                      id: share.shareId,
                                      revision: share.itemRevision,
                                      content:
                                        item.schema === 1
                                          ? [
                                              item.title,
                                              item.username,
                                              item.password,
                                              item.notes,
                                            ].join("\n")
                                          : item.type === "SECURE_NOTE"
                                            ? item.notes
                                            : "",
                                    });
                                  })
                                }
                              >
                                {opened?.id === share.shareId ? "Hide" : "View"}
                              </button>
                            )}
                          {share.status === "pending" && (
                            <div className="flex shrink-0 gap-2">
                              <button
                                type="button"
                                disabled={busy}
                                onClick={() =>
                                  void shareAction(() =>
                                    onAccept(share.shareId),
                                  )
                                }
                                className="pl-mac-pill-btn h-8 px-3.5 text-[12.5px]"
                              >
                                Accept
                              </button>
                              <button
                                type="button"
                                disabled={busy}
                                onClick={() =>
                                  void shareAction(() =>
                                    onDecline(share.shareId),
                                  )
                                }
                                className="pl-mac-pill-secondary h-8 px-3 text-[12.5px]"
                              >
                                Decline
                              </button>
                            </div>
                          )}
                        </div>
                        {opened?.id === share.shareId &&
                          opened.revision === share.itemRevision &&
                          share.status === "accepted" &&
                          share.permission !== "autofill" && (
                            <pre className="select-text whitespace-pre-wrap break-all px-4 pb-4 text-sm">
                              {opened.content}
                            </pre>
                          )}
                      </div>
                    ))
                  )}
                </div>
              </div>

              <div>
                <div className="mb-1.5 px-1 text-[12px] font-medium text-[var(--text-secondary)]">
                  Shared by me ({outgoing.length})
                </div>
                <div className="pl-mac-card">
                  {outgoing.length === 0 ? (
                    <div className="px-4 py-6 text-center text-[13px] text-[var(--text-secondary)]">
                      You haven&apos;t shared any items yet.
                    </div>
                  ) : (
                    outgoing.map((share, idx) => (
                      <div key={share.shareId}>
                        {idx > 0 && <div className="pl-mac-card-divider" />}
                        {(idx === 0 ||
                          outgoing[idx - 1]?.recipientSubject !==
                            share.recipientSubject) && (
                          <h3 className="px-4 pt-4 font-medium text-[var(--text-heading)]">
                            {share.recipientEmail || share.recipientSubject}
                          </h3>
                        )}
                        <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-3.5">
                          <div className="min-w-0">
                            <div className="truncate text-[14px] font-medium text-[var(--text-heading)]">
                              {share.itemLabel ??
                                (entries.find(
                                  (entry) => entry.id === share.sourceItemId,
                                )?.item.title ||
                                  "Shared item")}
                            </div>
                            <div className="truncate text-[12px] text-[var(--text-secondary)]">
                              {share.permission} · {share.status}
                            </div>
                          </div>
                          {isCurrentShare(share) && (
                            <>
                              <select
                                aria-label="Update permission"
                                disabled={busy}
                                value={share.permission}
                                onChange={(e) => {
                                  const next = e.target
                                    .value as DesktopShareRecord["permission"];
                                  if (
                                    window.confirm(
                                      "Change access for " +
                                        share.recipientEmail +
                                        " to " +
                                        next +
                                        "?",
                                    )
                                  )
                                    void submit(
                                      share,
                                      share.recipientEmail,
                                      next,
                                    );
                                }}
                              >
                                {permissions}
                              </select>
                              {share.status === "pending" && (
                                <button
                                  disabled={busy}
                                  className="text-[var(--accent-text)]"
                                  onClick={() =>
                                    void submit(
                                      share,
                                      share.recipientEmail,
                                      share.permission,
                                      true,
                                    )
                                  }
                                >
                                  Resend invite
                                </button>
                              )}
                              <button
                                type="button"
                                disabled={busy}
                                onClick={() => {
                                  if (
                                    window.confirm(
                                      "Revoke access for " +
                                        share.recipientEmail +
                                        "?",
                                    )
                                  )
                                    void shareAction(() =>
                                      onRevoke(share.shareId),
                                    );
                                }}
                                className="rounded-full bg-[var(--status-danger-surface)] px-3 py-1.5 text-[12px] font-medium text-[var(--danger)]"
                              >
                                Revoke
                              </button>
                            </>
                          )}
                        </div>
                      </div>
                    ))
                  )}
                </div>
              </div>
              {history.length > 0 && (
                <details className="pl-mac-card p-4">
                  <summary>History ({history.length})</summary>
                  {history.map((s) => (
                    <div className="py-2 text-sm" key={s.shareId}>
                      {s.itemLabel ?? "Shared item"} ·{" "}
                      {"ownerEmail" in s ? s.ownerEmail : s.recipientEmail} ·{" "}
                      {s.expired ? "Expired" : s.status}
                    </div>
                  ))}
                </details>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  );
}

/**
 * Authenticator (Live 2FA / TOTP Codes)
 */
export function AuthenticatorView({
  entries,
  onSetup,
  onCopy,
  onOpenEntry,
}: {
  entries: DesktopVaultEntry[];
  onSetup: (entry: DesktopVaultEntry | null) => void;
  onCopy: (value: string, label: string, isSecret: boolean) => void;
  onOpenEntry: (entry: DesktopVaultEntry) => void;
}) {
  const [tab, setTab] = useState("Active");
  const [query, setQuery] = useState("");
  const available = useMemo(
    () =>
      entries.filter(
        (e) =>
          e.item.schema === 1 &&
          !e.item.trashedAt &&
          !e.item.totp &&
          (tab === "Add" || findCompatibleSiteForLogin(e)) &&
          (entryTitle(e.item) + " " + entrySubtitle(e.item))
            .toLowerCase()
            .includes(query.trim().toLowerCase()),
      ),
    [entries, query, tab],
  );
  const totpEntries = useMemo(
    () =>
      entries.filter(
        (e) => e.item.schema === 1 && Boolean(e.item.totp?.trim()),
      ),
    [entries],
  );
  const [codes, setCodes] = useState<
    Record<string, { code: string; remaining: number }>
  >({});

  useEffect(() => {
    if (totpEntries.length === 0) return;
    let mounted = true;
    const tick = async () => {
      const next: Record<string, { code: string; remaining: number }> = {};
      await Promise.all(
        totpEntries.map(async (e) => {
          if (e.item.schema !== 1 || !e.item.totp) return;
          try {
            const res = await generateTotp(e.item.totp);
            if (res) {
              next[e.id] = {
                code: res.code,
                remaining: Math.max(
                  1,
                  Math.ceil((res.expiresAt - Date.now()) / 1000),
                ),
              };
            }
          } catch {
            // Skip invalid secret
          }
        }),
      );
      if (mounted) setCodes(next);
    };
    void tick();
    const timer = setInterval(() => void tick(), 1000);
    return () => {
      mounted = false;
      clearInterval(timer);
    };
  }, [totpEntries]);

  return (
    <div className="flex h-full flex-col bg-[var(--background)]">
      <div className="pl-desktop-drag flex h-[72px] shrink-0 items-center justify-center px-6 pb-2 pt-8">
        <h1 className="text-[15px] font-semibold text-[var(--text-heading)]">
          Authenticator
        </h1>
      </div>

      <div className="pl-desktop-scroll flex-1 px-6 pb-12 pt-3">
        <div className="mx-auto max-w-[680px]">
          <div className="mb-4 flex items-center justify-center gap-2">
            {["Active", "Compatible", "Add"].map((t) => (
              <button
                key={t}
                aria-pressed={tab === t}
                className={
                  tab === t ? "pl-mac-pill-btn" : "pl-mac-pill-secondary"
                }
                onClick={() => {
                  setTab(t);
                  setQuery("");
                }}
              >
                {t === "Add" ? "Add 2FA token" : t}
              </button>
            ))}
          </div>
          {tab !== "Active" ? (
            <div className="pl-mac-card divide-y divide-[var(--border-subtle)]">
              <input
                aria-label="Search logins"
                placeholder="Search logins"
                className="pl-mac-inline-input p-4"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
              />
              {tab === "Add" && (
                <button
                  className="block w-full p-4 text-left text-[var(--accent-text)]"
                  onClick={() => onSetup(null)}
                >
                  Add a new login
                </button>
              )}
              {available.length === 0 && (
                <p className="p-4">No matching logins without a token.</p>
              )}
              {available.map((entry) => (
                <button
                  key={entry.id}
                  className="flex w-full justify-between p-4 text-left hover:bg-[var(--surface-hover)]"
                  onClick={() => onSetup(entry)}
                >
                  <span>
                    {entryTitle(entry.item)}
                    <small className="block text-[var(--text-secondary)]">
                      {entrySubtitle(entry.item)}
                    </small>
                  </span>
                  <ChevronRight size={16} />
                </button>
              ))}
            </div>
          ) : totpEntries.length === 0 ? (
            <div className="pl-mac-card flex flex-col items-center p-10 text-center">
              <KeyRound size={32} className="text-[var(--accent-text)]" />
              <div className="mt-3 text-[15px] font-semibold text-[var(--text-heading)]">
                No 2FA tokens yet
              </div>
              <p className="mt-1 max-w-[360px] text-[13px] text-[var(--text-secondary)]">
                Add a 2FA / TOTP secret to any login item to view live 6-digit
                verification codes right here.
              </p>
            </div>
          ) : (
            <div className="pl-mac-card">
              {totpEntries.map((entry, idx) => {
                const live = codes[entry.id];
                const url = entry.item.schema === 1 ? entry.item.url : "";
                return (
                  <div key={entry.id}>
                    {idx > 0 && <div className="pl-mac-card-divider" />}
                    <div className="flex items-center justify-between gap-4 px-4 py-3.5 transition hover:bg-[var(--surface-hover)]">
                      <button
                        type="button"
                        onClick={() => onOpenEntry(entry)}
                        className="flex min-w-0 flex-1 items-center gap-3 text-left"
                      >
                        <SiteAvatar
                          title={entry.item.title}
                          url={url}
                          size="sm"
                        />
                        <div className="min-w-0">
                          <div className="truncate text-[14px] font-medium text-[var(--text-heading)]">
                            {entryTitle(entry.item)}
                          </div>
                          <div className="truncate text-[12px] text-[var(--text-secondary)]">
                            {entrySubtitle(entry.item)}
                          </div>
                        </div>
                      </button>

                      {live && (
                        <div className="flex shrink-0 items-center gap-3">
                          <div className="text-right">
                            <div className="font-mono text-[17px] font-semibold tracking-[0.14em] text-[var(--accent-text)]">
                              {live.code.slice(0, 3)} {live.code.slice(3)}
                            </div>
                            <div className="text-[11px] text-[var(--text-muted)]">
                              {live.remaining}s
                            </div>
                          </div>
                          <button
                            type="button"
                            onClick={() =>
                              onCopy(
                                live.code,
                                `${entryTitle(entry.item)} 2FA code`,
                                true,
                              )
                            }
                            aria-label="Copy 2FA code"
                            className="rounded-lg p-2 text-[var(--accent-text)] hover:bg-[var(--surface-active)]"
                          >
                            <Copy size={15} />
                          </button>
                        </div>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
