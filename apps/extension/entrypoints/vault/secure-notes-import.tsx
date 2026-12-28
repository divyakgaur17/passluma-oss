import { useMemo, useRef, useState, type ChangeEvent, type DragEvent } from "react";
import {
  ArrowRight,
  Compass,
  FileSpreadsheet,
  Globe,
  KeyRound,
  Lock,
  Search,
  Shield,
  X,
} from "lucide-react";
import {
  MAX_CSV_IMPORT_BYTES,
  parseSecureNotesCsv,
  type SecureNoteCsvEntry,
  type SecureNotesCsvPreview,
} from "@passluma/vault-core";
import {
  Button,
  Checkbox,
  PageHeader,
  StatusBanner,
  cn,
} from "@passluma/ui";
import { useActionToast } from "../../components/action-toast";
import { requestVault, type VaultRequest, type VaultResult } from "../../lib/vault-messages";

type ImportStep = "source" | "select" | "preview";

const IMPORT_SOURCES = [
  { id: "bitwarden", label: "Bitwarden", icon: Shield, bg: "#175ddc" },
  { id: "dashlane", label: "Dashlane", icon: Lock, bg: "#1f2b30" },
  { id: "lastpass", label: "LastPass", icon: KeyRound, bg: "#d32d27" },
  { id: "chrome", label: "Google Chrome", icon: Globe, bg: "#1a73e8" },
  { id: "edge", label: "Microsoft Edge", icon: Globe, bg: "#0c59a4" },
  { id: "firefox", label: "Firefox", icon: Globe, bg: "#e66000" },
  { id: "keepass", label: "KeePass", icon: KeyRound, bg: "#3b5998" },
  { id: "keeper", label: "Keeper", icon: Shield, bg: "#262626" },
  { id: "1password", label: "1Password", icon: Lock, bg: "#1a8cff" },
  { id: "other", label: "Other CSV", icon: FileSpreadsheet, bg: "#334148" },
  { id: "safari", label: "Safari", icon: Compass, bg: "#2b3940" },
] as const;

async function requestVaultWithBusyRetry(
  payload: VaultRequest,
): Promise<VaultResult> {
  let res = await requestVault(payload);
  for (const delay of [50, 100, 200, 400, 800]) {
    if (!("busy" in res) || !res.busy) break;
    await new Promise((resolve) => setTimeout(resolve, delay));
    res = await requestVault(payload);
  }
  return res;
}

export function CsvSourceStep({
  onSelectSource,
}: {
  onSelectSource: (sourceId: string) => void;
}) {
  return (
    <div className="rounded-lg border border-border-subtle bg-surface p-6 space-y-4">
      <h2 className="m-0 text-lg font-medium text-heading">
        Where are you importing data from?
      </h2>
      <ul className="m-0 list-none divide-y divide-border-subtle p-0">
        {IMPORT_SOURCES.map((source) => {
          const Icon = source.icon;
          return (
            <li key={source.id}>
              <button
                type="button"
                className="flex w-full items-center gap-3.5 px-2 py-3 text-start bg-transparent border-0 cursor-pointer rounded-md hover:bg-hover transition-colors"
                onClick={() => onSelectSource(source.id)}
              >
                <span
                  className="inline-flex size-8 shrink-0 items-center justify-center rounded-lg text-white"
                  style={{ backgroundColor: source.bg }}
                  aria-hidden="true"
                >
                  <Icon className="size-4" />
                </span>
                <span className="flex-1 text-sm font-medium text-fg">
                  {source.label}
                </span>
                <ArrowRight
                  className="size-4 shrink-0 text-muted"
                  aria-hidden="true"
                />
              </button>
            </li>
          );
        })}
      </ul>
    </div>
  );
}

export function CsvSelectStep({
  fileName,
  canProceed,
  parseError,
  dragActive,
  fileInputRef,
  onDragActiveChange,
  onDrop,
  onFileChange,
  onClearFile,
  onBack,
  onNext,
}: {
  fileName: string;
  canProceed: boolean;
  parseError: string;
  dragActive: boolean;
  fileInputRef: React.RefObject<HTMLInputElement | null>;
  onDragActiveChange: (active: boolean) => void;
  onDrop: (event: DragEvent<HTMLDivElement>) => void;
  onFileChange: (event: ChangeEvent<HTMLInputElement>) => void;
  onClearFile: () => void;
  onBack: () => void;
  onNext: () => void;
}) {
  return (
    <div className="rounded-lg border border-border-subtle bg-surface p-6 space-y-5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="space-y-2">
          <h2 className="m-0 text-lg font-medium text-heading">
            Choose the CSV file you want to import
          </h2>
          <ol className="m-0 list-decimal pl-5 space-y-1 text-sm text-muted">
            <li>Select your CSV file</li>
            <li>Preview the items you&apos;re importing</li>
          </ol>
        </div>
        <div className="flex items-center gap-2">
          <Button type="button" variant="neutral" onClick={onBack}>
            Back
          </Button>
          <Button
            type="button"
            variant="primary"
            disabled={!canProceed}
            onClick={onNext}
          >
            Next
          </Button>
        </div>
      </div>

      <input
        ref={fileInputRef}
        type="file"
        accept=".csv,text/csv"
        className="sr-only"
        aria-label="Choose CSV file"
        onChange={onFileChange}
      />

      <div
        onDragOver={(e) => {
          e.preventDefault();
          onDragActiveChange(true);
        }}
        onDragLeave={() => onDragActiveChange(false)}
        onDrop={onDrop}
        className={cn(
          "flex min-h-[220px] flex-col items-center justify-center rounded-lg border-2 border-dashed p-8 text-center transition-colors",
          dragActive ? "border-accent bg-elevated" : "border-border bg-elevated/50",
        )}
      >
        {fileName && canProceed ? (
          <div className="space-y-1.5">
            <p className="m-0 text-sm text-muted">CSV file ready for preview</p>
            <div className="inline-flex items-center gap-1.5 text-sm font-medium text-accent-text">
              <span>{fileName}</span>
              <button
                type="button"
                className="inline-flex size-5 items-center justify-center rounded bg-transparent border-0 text-accent-text hover:bg-hover cursor-pointer"
                aria-label="Remove CSV file"
                title="Remove CSV file"
                onClick={onClearFile}
              >
                <X className="size-3.5" aria-hidden="true" />
              </button>
            </div>
          </div>
        ) : (
          <div className="space-y-1 text-sm text-muted">
            <p className="m-0">Drag and drop your CSV file here, or</p>
            <button
              type="button"
              className="bg-transparent border-0 p-0 text-sm font-medium text-accent-text underline cursor-pointer"
              onClick={() => fileInputRef.current?.click()}
            >
              browse your computer files.
            </button>
          </div>
        )}
      </div>

      {parseError && <StatusBanner tone="danger">{parseError}</StatusBanner>}
    </div>
  );
}

export function SecureNotesImportView({
  onCancel,
  onImported,
}: {
  onCancel: () => void;
  onImported: () => Promise<void>;
}) {
  const [step, setStep] = useState<ImportStep>("source");
  const [fileName, setFileName] = useState("");
  const [preview, setPreview] = useState<SecureNotesCsvPreview | null>(null);
  const [parseError, setParseError] = useState("");
  const [dragActive, setDragActive] = useState(false);
  const [excludedRows, setExcludedRows] = useState<ReadonlySet<number>>(
    new Set(),
  );
  const [searchQuery, setSearchQuery] = useState("");
  const [importing, setImporting] = useState(false);
  const [importProgress, setImportProgress] = useState<{
    done: number;
    total: number;
  } | null>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);
  const showError = useActionToast("error");
  const showNotice = useActionToast();

  function clearFile() {
    setFileName("");
    setPreview(null);
    setParseError("");
    setExcludedRows(new Set());
    if (fileInputRef.current) fileInputRef.current.value = "";
  }

  async function loadCsvFile(file: File | undefined) {
    if (!file) return;
    setParseError("");
    if (file.size > MAX_CSV_IMPORT_BYTES) {
      setFileName("");
      setPreview(null);
      setParseError("CSV file exceeds the 5 MiB limit.");
      return;
    }
    try {
      const text = await file.text();
      const parsed = parseSecureNotesCsv(text);
      if (parsed.entries.length === 0) {
        setFileName("");
        setPreview(null);
        setParseError("No secure notes were found in this CSV file.");
        return;
      }
      setFileName(file.name);
      setPreview(parsed);
      setExcludedRows(new Set());
    } catch (err) {
      setFileName("");
      setPreview(null);
      setParseError(
        err instanceof Error ? err.message : "Could not read this CSV file.",
      );
    }
  }

  function handleFileChange(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    event.target.value = "";
    void loadCsvFile(file);
  }

  function handleDrop(event: DragEvent<HTMLDivElement>) {
    event.preventDefault();
    setDragActive(false);
    const file = event.dataTransfer.files?.[0];
    void loadCsvFile(file);
  }

  const filteredEntries = useMemo<SecureNoteCsvEntry[]>(() => {
    if (!preview) return [];
    const q = searchQuery.trim().toLowerCase();
    if (!q) return preview.entries;
    return preview.entries.filter(
      (entry) =>
        entry.title.toLowerCase().includes(q) ||
        entry.body.toLowerCase().includes(q) ||
        entry.extraPreview.toLowerCase().includes(q),
    );
  }, [preview, searchQuery]);

  const selectedEntries = useMemo(
    () =>
      preview
        ? preview.entries.filter((entry) => !excludedRows.has(entry.row))
        : [],
    [preview, excludedRows],
  );

  const allVisibleSelected =
    filteredEntries.length > 0 &&
    filteredEntries.every((entry) => !excludedRows.has(entry.row));

  function toggleAllVisible() {
    setExcludedRows((prev) => {
      const next = new Set(prev);
      if (allVisibleSelected) {
        for (const entry of filteredEntries) next.add(entry.row);
      } else {
        for (const entry of filteredEntries) next.delete(entry.row);
      }
      return next;
    });
  }

  function toggleRow(row: number) {
    setExcludedRows((prev) => {
      const next = new Set(prev);
      if (next.has(row)) next.delete(row);
      else next.add(row);
      return next;
    });
  }

  async function handleImport() {
    if (importing || selectedEntries.length === 0) return;
    setImporting(true);
    setImportProgress({ done: 0, total: selectedEntries.length });
    let importedCount = 0;
    let failedCount = 0;
    try {
      for (const entry of selectedEntries) {
        try {
          const res = await requestVaultWithBusyRetry({
            action: "save-vault-item",
            plaintext: {
              type: "SECURE_NOTE",
              title: entry.title,
              notes: entry.body,
              color: entry.color,
              favorite: false,
              requireMasterPassword: false,
              custom: [],
            },
          });
          if ("itemChanged" in res) {
            importedCount += 1;
          } else {
            failedCount += 1;
          }
        } catch {
          failedCount += 1;
        }
        setImportProgress({
          done: importedCount + failedCount,
          total: selectedEntries.length,
        });
      }

      if (importedCount > 0) {
        void requestVault({ action: "sync-now" }).catch(() => {});
        showNotice(
          failedCount > 0
            ? `Imported ${importedCount} secure ${importedCount === 1 ? "note" : "notes"} (${failedCount} failed).`
            : `Imported ${importedCount} secure ${importedCount === 1 ? "note" : "notes"}.`,
        );
        await onImported();
      } else {
        showError("Couldn’t import the selected secure notes. Try again.");
      }
    } finally {
      setImporting(false);
      setImportProgress(null);
    }
  }

  return (
    <section
      aria-labelledby="import-notes-heading"
      className="vault-page"
    >
      <PageHeader
        title="Import your data into PassLuma"
        headingId="import-notes-heading"
      >
        <Button
          type="button"
          variant="neutral"
          disabled={importing}
          onClick={onCancel}
        >
          Back to Secure Notes
        </Button>
      </PageHeader>

      {step === "source" && (
        <CsvSourceStep onSelectSource={() => setStep("select")} />
      )}

      {step === "select" && (
        <CsvSelectStep
          fileName={fileName}
          canProceed={Boolean(preview)}
          parseError={parseError}
          dragActive={dragActive}
          fileInputRef={fileInputRef}
          onDragActiveChange={setDragActive}
          onDrop={handleDrop}
          onFileChange={handleFileChange}
          onClearFile={clearFile}
          onBack={() => setStep("source")}
          onNext={() => setStep("preview")}
        />
      )}

      {step === "preview" && preview && (
        <div className="rounded-lg border border-border-subtle bg-surface p-6 space-y-5">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div className="space-y-1">
              <h2 className="m-0 text-lg font-medium text-heading">
                Preview the data you&apos;re importing
              </h2>
              <p className="m-0 text-sm text-muted">
                We&apos;ve labeled your data based on your file&apos;s original
                headers.
              </p>
              <p className="m-0 text-xs text-muted">
                Data we can&apos;t read or don&apos;t currently support is
                labeled Other, and we&apos;ll include it in your item&apos;s
                notes.
              </p>
            </div>
            <div className="flex items-center gap-2">
              <Button
                type="button"
                variant="neutral"
                disabled={importing}
                onClick={() => setStep("select")}
              >
                Back
              </Button>
              <Button
                type="button"
                variant="primary"
                disabled={importing || selectedEntries.length === 0}
                onClick={() => void handleImport()}
              >
                {importProgress
                  ? `Importing (${importProgress.done}/${importProgress.total})…`
                  : `Import items (${selectedEntries.length})`}
              </Button>
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3">
            <p className="m-0 text-sm font-medium text-fg">
              {selectedEntries.length}{" "}
              {selectedEntries.length === 1 ? "item" : "items"} ready to import
            </p>
            <div className="relative w-full sm:w-64">
              <Search
                className="pointer-events-none absolute left-3 top-1/2 size-4 -translate-y-1/2 text-muted"
                aria-hidden="true"
              />
              <input
                type="search"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search items to import"
                aria-label="Search items to import"
                disabled={importing}
                className="w-full rounded-md border border-border bg-bg py-1.5 pl-9 pr-3 text-sm text-fg placeholder:text-muted focus:border-[var(--field-focus-border)] focus:outline-none"
              />
            </div>
          </div>

          <div className="overflow-x-auto rounded-md border border-border-subtle">
            <table className="w-full border-collapse text-left text-sm">
              <thead>
                <tr className="border-b border-border-subtle bg-elevated/50 text-xs uppercase tracking-wide text-muted">
                  <th className="w-10 px-3 py-2.5">
                    <Checkbox
                      aria-label="Select all visible items"
                      checked={allVisibleSelected}
                      disabled={importing || filteredEntries.length === 0}
                      onChange={toggleAllVisible}
                    />
                  </th>
                  <th className="px-3 py-2.5 font-medium whitespace-nowrap">
                    Item type
                  </th>
                  <th className="px-3 py-2.5 font-medium whitespace-nowrap">
                    Item name
                  </th>
                  <th className="px-3 py-2.5 font-medium whitespace-nowrap">
                    Other
                  </th>
                  <th className="px-3 py-2.5 font-medium whitespace-nowrap">
                    Other
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border-subtle">
                {filteredEntries.map((entry) => {
                  const checked = !excludedRows.has(entry.row);
                  const singleLineBody = entry.body
                    .replace(/\s+/g, " ")
                    .trim();
                  return (
                    <tr
                      key={entry.row}
                      className="hover:bg-hover/50 transition-colors"
                    >
                      <td className="px-3 py-2.5">
                        <Checkbox
                          aria-label={`Select ${entry.title}`}
                          checked={checked}
                          disabled={importing}
                          onChange={() => toggleRow(entry.row)}
                        />
                      </td>
                      <td className="px-3 py-2.5 text-fg whitespace-nowrap">
                        Secure Note
                      </td>
                      <td className="px-3 py-2.5 text-fg max-w-[240px] truncate">
                        {entry.title}
                      </td>
                      <td className="px-3 py-2.5 text-muted max-w-[320px] truncate">
                        {singleLineBody || "--"}
                      </td>
                      <td className="px-3 py-2.5 text-muted max-w-[160px] truncate">
                        {entry.extraPreview || "--"}
                      </td>
                    </tr>
                  );
                })}
                {filteredEntries.length === 0 && (
                  <tr>
                    <td
                      colSpan={5}
                      className="px-3 py-6 text-center text-sm text-muted"
                    >
                      No matching items found.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </section>
  );
}
