import { useEffect, useMemo, useState } from "react";
import {
  ArrowLeft,
  Copy,
  Eye,
  EyeOff,
  Globe,
  History,
  RotateCcw,
  Search,
} from "lucide-react";
import { Button, EmptyState, PageHeader, SiteAvatar, cn } from "@passluma/ui";
import { requestVault } from "../../lib/vault-messages";

type PasswordHistoryEntry = {
  kind: "modified" | "unsaved";
  password: string;
  itemId?: string;
  title: string;
  subtitle: string;
  url?: string;
  modifiedAt?: string;
};

type HistoryFilter = "all" | "modified" | "unsaved";

function formatRelativeModified(iso?: string): string {
  if (!iso) return "This session";
  const ts = Date.parse(iso);
  if (!Number.isFinite(ts)) return "Recently";
  const diffSec = Math.max(0, Math.floor((Date.now() - ts) / 1000));
  if (diffSec < 60) return "Just now";
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return `${diffMin} ${diffMin === 1 ? "minute" : "minutes"} ago`;
  const diffHr = Math.floor(diffMin / 60);
  if (diffHr < 24) return `${diffHr} ${diffHr === 1 ? "hour" : "hours"} ago`;
  const diffDay = Math.floor(diffHr / 24);
  if (diffDay < 30) return `${diffDay} ${diffDay === 1 ? "day" : "days"} ago`;
  const diffMonth = Math.floor(diffDay / 30);
  if (diffMonth < 12)
    return `${diffMonth} ${diffMonth === 1 ? "month" : "months"} ago`;
  const diffYear = Math.floor(diffMonth / 12);
  return `${diffYear} ${diffYear === 1 ? "year" : "years"} ago`;
}

export function PasswordHistoryView({
  onBack,
  onOpenItem,
  onCopyPassword,
}: {
  onBack: () => void;
  onOpenItem: (itemId: string) => void;
  onCopyPassword: (password: string) => Promise<void>;
}) {
  const [entries, setEntries] = useState<PasswordHistoryEntry[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [filter, setFilter] = useState<HistoryFilter>("all");
  const [query, setQuery] = useState("");
  const [revealed, setRevealed] = useState<Record<number, boolean>>({});

  useEffect(() => {
    let active = true;
    void requestVault({ action: "list-all-password-history" })
      .then((res) => {
        if (!active) return;
        if ("allPasswordHistory" in res) {
          setEntries(res.allPasswordHistory);
        } else if ("error" in res) {
          setError(res.error);
        }
      })
      .catch(() => {
        if (active) setError("Couldn’t load password history.");
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, []);

  const filtered = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return entries.filter((entry) => {
      if (filter !== "all" && entry.kind !== filter) return false;
      if (!needle) return true;
      return `${entry.title} ${entry.subtitle} ${entry.url ?? ""}`
        .toLowerCase()
        .includes(needle);
    });
  }, [entries, filter, query]);

  return (
    <div className="vault-workspace">
      <div className="vault-toolbar">
        <PageHeader title="Password history">
          <Button variant="neutral" onClick={onBack}>
            <ArrowLeft aria-hidden="true" /> Back to logins
          </Button>
        </PageHeader>
      </div>

      <div className="vault-workspace-body">
        <section
          aria-label="Password history"
          className="vault-login-list overflow-hidden"
        >
          <div className="flex flex-wrap items-center justify-between gap-3 px-4 pt-4 pb-2">
            <div className="relative">
              <Search
                className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-muted"
                aria-hidden="true"
              />
              <input
                type="search"
                aria-label="Search password history"
                placeholder="Search"
                value={query}
                onChange={(event) => setQuery(event.target.value)}
                className="h-9 w-56 rounded-lg border border-border-subtle bg-surface pl-9 pr-3 text-[13px] text-fg placeholder:text-muted focus:border-[var(--field-focus-border)] focus:outline-none"
              />
            </div>
            <div
              role="group"
              aria-label="Filter password history"
              className="inline-flex items-center rounded-lg border border-border-subtle bg-surface p-0.5"
            >
              {(
                [
                  ["all", "All"],
                  ["modified", "Modified"],
                  ["unsaved", "Unsaved"],
                ] as const
              ).map(([value, label]) => (
                <button
                  key={value}
                  type="button"
                  aria-pressed={filter === value}
                  onClick={() => setFilter(value)}
                  className={cn(
                    "rounded-md px-3.5 py-1.5 text-[13px] font-medium cursor-pointer border-0 transition-colors",
                    filter === value
                      ? "bg-hover text-accent-text"
                      : "bg-transparent text-fg hover:bg-hover/60",
                  )}
                >
                  {label}
                </button>
              ))}
            </div>
          </div>

          {loading ? (
            <div className="p-6 text-sm text-muted">Loading history…</div>
          ) : error ? (
            <div className="p-6 text-sm text-danger-text">{error}</div>
          ) : filtered.length === 0 ? (
            <div className="py-10">
              <EmptyState
                icon={History}
                title="No password history yet"
                description={
                  filter === "unsaved"
                    ? "Passwords you generate without saving appear here for this session."
                    : "Previous passwords from updated or generated logins appear here."
                }
              />
            </div>
          ) : (
            <div className="overflow-x-auto">
              <div className="grid grid-cols-[minmax(200px,1.6fr)_minmax(180px,1.2fr)_minmax(120px,0.8fr)_72px] items-center gap-3 px-4 py-2.5 text-[11px] font-semibold uppercase tracking-wider text-muted border-b border-border-subtle">
                <span>Item name</span>
                <span>Password</span>
                <span>Last modified</span>
                <span className="sr-only">Actions</span>
              </div>
              <ul className="m-0 list-none divide-y divide-border-subtle/60 p-0">
                {filtered.map((entry, index) => {
                  const isShown = Boolean(revealed[index]);
                  return (
                    <li
                      key={`${entry.kind}:${entry.itemId ?? "gen"}:${index}`}
                      className="grid grid-cols-[minmax(200px,1.6fr)_minmax(180px,1.2fr)_minmax(120px,0.8fr)_72px] items-center gap-3 px-4 py-3 hover:bg-hover/50 transition-colors"
                    >
                      <div className="flex min-w-0 items-center gap-3">
                        {entry.kind === "modified" ? (
                          <SiteAvatar
                            title={entry.title}
                            url={entry.url ?? ""}
                            size="sm"
                          />
                        ) : (
                          <span className="inline-flex size-8 shrink-0 items-center justify-center rounded-lg border border-border-subtle bg-hover text-muted">
                            <Globe className="size-4" aria-hidden="true" />
                          </span>
                        )}
                        <div className="min-w-0">
                          <p className="m-0 truncate text-[13.5px] font-medium text-fg">
                            {entry.title}
                          </p>
                          <p className="m-0 truncate text-xs text-muted">
                            {entry.subtitle}
                          </p>
                        </div>
                      </div>

                      <div className="flex min-w-0 items-center justify-between gap-2">
                        <span
                          className={cn(
                            "truncate text-xs text-fg",
                            isShown
                              ? "font-mono"
                              : "tracking-[0.18em] text-muted",
                          )}
                        >
                          {isShown
                            ? entry.password
                            : "•".repeat(
                                Math.min(20, Math.max(10, entry.password.length)),
                              )}
                        </span>
                        <button
                          type="button"
                          aria-label={
                            isShown ? "Hide password" : "Show password"
                          }
                          title={isShown ? "Hide password" : "Show password"}
                          onClick={() =>
                            setRevealed((prev) => ({
                              ...prev,
                              [index]: !prev[index],
                            }))
                          }
                          className="inline-flex size-7 shrink-0 items-center justify-center rounded-md text-accent-text hover:bg-hover cursor-pointer border-0 bg-transparent"
                        >
                          {isShown ? (
                            <EyeOff className="size-4" aria-hidden="true" />
                          ) : (
                            <Eye className="size-4" aria-hidden="true" />
                          )}
                        </button>
                      </div>

                      <span className="truncate text-xs text-muted">
                        {formatRelativeModified(entry.modifiedAt)}
                      </span>

                      <div className="flex items-center justify-end gap-1">
                        {entry.kind === "modified" && entry.itemId && (
                          <button
                            type="button"
                            aria-label={`Open ${entry.title}`}
                            title="Open login"
                            onClick={() => onOpenItem(entry.itemId!)}
                            className="inline-flex size-7 items-center justify-center rounded-md text-accent-text hover:bg-hover cursor-pointer border-0 bg-transparent"
                          >
                            <RotateCcw className="size-3.5" aria-hidden="true" />
                          </button>
                        )}
                        <button
                          type="button"
                          aria-label="Copy password"
                          title="Copy password"
                          onClick={() => void onCopyPassword(entry.password)}
                          className="inline-flex size-7 items-center justify-center rounded-md text-accent-text hover:bg-hover cursor-pointer border-0 bg-transparent"
                        >
                          <Copy className="size-3.5" aria-hidden="true" />
                        </button>
                      </div>
                    </li>
                  );
                })}
              </ul>
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
