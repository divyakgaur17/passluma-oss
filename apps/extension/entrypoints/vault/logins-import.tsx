import { useMemo, useRef, useState, type ChangeEvent, type DragEvent } from "react";
import { Eye, EyeOff, Search } from "lucide-react";
import {
  MAX_CSV_IMPORT_BYTES,
  parseCredentialCsv,
  type CsvImportEntry,
  type CsvImportPreview,
} from "@passluma/vault-core";
import { Button, Checkbox, PageHeader } from "@passluma/ui";
import { useActionToast } from "../../components/action-toast";
import { requestVault } from "../../lib/vault-messages";
import { CsvSelectStep, CsvSourceStep } from "./secure-notes-import";

type ImportStep = "source" | "select" | "preview";

type PreviewRow = {
  row: number;
  entry: CsvImportEntry;
};

export function LoginsImportView({
  onCancel,
  onImported,
}: {
  onCancel: () => void;
  onImported: () => Promise<void>;
}) {
  const [step, setStep] = useState<ImportStep>("source");
  const [fileName, setFileName] = useState("");
  const [preview, setPreview] = useState<CsvImportPreview | null>(null);
  const [parseError, setParseError] = useState("");
  const [dragActive, setDragActive] = useState(false);
  const [excludedRows, setExcludedRows] = useState<ReadonlySet<number>>(
    new Set(),
  );
  const [revealedRows, setRevealedRows] = useState<ReadonlySet<number>>(
    new Set(),
  );
  const [searchQuery, setSearchQuery] = useState("");
  const [importing, setImporting] = useState(false);
  const fileInputRef = useRef<HTMLInputElement>(null);
  const showError = useActionToast("error");
  const showNotice = useActionToast();

  function clearFile() {
    setFileName("");
    setPreview(null);
    setParseError("");
    setExcludedRows(new Set());
    setRevealedRows(new Set());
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
      const parsed = parseCredentialCsv(text);
      if (parsed.mappingError) {
        setFileName("");
        setPreview(null);
        setParseError(parsed.mappingError);
        return;
      }
      if (parsed.entries.length === 0) {
        setFileName("");
        setPreview(null);
        setParseError("No logins were found in this CSV file.");
        return;
      }
      setFileName(file.name);
      setPreview(parsed);
      setExcludedRows(new Set());
      setRevealedRows(new Set());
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

  const allRows = useMemo<PreviewRow[]>(() => {
    if (!preview) return [];
    return preview.entries.map((entry, idx) => ({
      row: preview.entryRows[idx] ?? idx + 1,
      entry,
    }));
  }, [preview]);

  const filteredRows = useMemo<PreviewRow[]>(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return allRows;
    return allRows.filter(
      ({ entry }) =>
        entry.title.toLowerCase().includes(q) ||
        entry.username.toLowerCase().includes(q) ||
        (entry.email ?? "").toLowerCase().includes(q) ||
        entry.url.toLowerCase().includes(q) ||
        entry.notes.toLowerCase().includes(q),
    );
  }, [allRows, searchQuery]);

  const selectedEntries = useMemo(
    () =>
      allRows
        .filter(({ row }) => !excludedRows.has(row))
        .map(({ entry }) => entry),
    [allRows, excludedRows],
  );

  const allVisibleSelected =
    filteredRows.length > 0 &&
    filteredRows.every(({ row }) => !excludedRows.has(row));

  function toggleAllVisible() {
    setExcludedRows((prev) => {
      const next = new Set(prev);
      if (allVisibleSelected) {
        for (const { row } of filteredRows) next.add(row);
      } else {
        for (const { row } of filteredRows) next.delete(row);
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

  function toggleReveal(row: number) {
    setRevealedRows((prev) => {
      const next = new Set(prev);
      if (next.has(row)) next.delete(row);
      else next.add(row);
      return next;
    });
  }

  async function handleImport() {
    if (importing || selectedEntries.length === 0) return;
    setImporting(true);
    try {
      const res = await requestVault({
        action: "import-credentials",
        skipDuplicates: true,
        duplicateMode: "skip",
        createCollections: true,
        entries: selectedEntries.map((entry) => ({
          ...entry,
          custom: entry.custom.map((field) => ({
            label: field.label,
            value: field.value,
            ...(field.hidden !== undefined ? { hidden: field.hidden } : {}),
          })),
        })),
      });
      if ("error" in res) {
        showError(res.error);
        return;
      }
      if ("importedCount" in res) {
        const count = res.importedCount;
        const skipped = res.skippedCount ?? 0;
        showNotice(
          skipped > 0
            ? `Imported ${count} ${count === 1 ? "login" : "logins"} (${skipped} duplicates skipped).`
            : `Imported ${count} ${count === 1 ? "login" : "logins"}.`,
        );
        await onImported();
      } else {
        showError("Couldn’t import the selected logins. Try again.");
      }
    } catch {
      showError("Couldn’t import the selected logins. Try again.");
    } finally {
      setImporting(false);
    }
  }

  return (
    <section
      aria-labelledby="import-logins-heading"
      className="vault-page"
    >
      <PageHeader
        title="Import your data into PassLuma"
        headingId="import-logins-heading"
      >
        <Button
          type="button"
          variant="neutral"
          disabled={importing}
          onClick={onCancel}
        >
          Back to Logins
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
                {importing
                  ? "Importing…"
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
                      disabled={importing || filteredRows.length === 0}
                      onChange={toggleAllVisible}
                    />
                  </th>
                  <th className="px-3 py-2.5 font-medium whitespace-nowrap">
                    Item type
                  </th>
                  <th className="px-3 py-2.5 font-medium whitespace-nowrap">
                    Username
                  </th>
                  <th className="px-3 py-2.5 font-medium whitespace-nowrap">
                    Item name
                  </th>
                  <th className="px-3 py-2.5 font-medium whitespace-nowrap">
                    Password
                  </th>
                  <th className="px-3 py-2.5 font-medium whitespace-nowrap">
                    Notes
                  </th>
                  <th className="px-3 py-2.5 font-medium whitespace-nowrap">
                    Web address
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border-subtle">
                {filteredRows.map(({ row, entry }) => {
                  const checked = !excludedRows.has(row);
                  const revealed = revealedRows.has(row);
                  const accountLabel = entry.username || entry.email || "--";
                  const singleLineNotes = entry.notes
                    .replace(/\s+/g, " ")
                    .trim();
                  return (
                    <tr
                      key={row}
                      className="hover:bg-hover/50 transition-colors"
                    >
                      <td className="px-3 py-2.5">
                        <Checkbox
                          aria-label={`Select ${entry.title || accountLabel}`}
                          checked={checked}
                          disabled={importing}
                          onChange={() => toggleRow(row)}
                        />
                      </td>
                      <td className="px-3 py-2.5 text-fg whitespace-nowrap">
                        Login
                      </td>
                      <td className="px-3 py-2.5 text-muted max-w-[180px] truncate">
                        {accountLabel}
                      </td>
                      <td className="px-3 py-2.5 text-fg max-w-[200px] truncate">
                        {entry.title || "--"}
                      </td>
                      <td className="px-3 py-2.5 text-muted whitespace-nowrap">
                        {entry.password ? (
                          <span className="inline-flex items-center gap-1.5">
                            <span className="font-mono text-xs">
                              {revealed ? entry.password : "••••••••"}
                            </span>
                            <button
                              type="button"
                              className="inline-flex size-6 items-center justify-center rounded bg-transparent border-0 text-accent-text hover:bg-hover cursor-pointer"
                              aria-label={
                                revealed ? "Hide password" : "Show password"
                              }
                              onClick={() => toggleReveal(row)}
                            >
                              {revealed ? (
                                <EyeOff className="size-3.5" aria-hidden="true" />
                              ) : (
                                <Eye className="size-3.5" aria-hidden="true" />
                              )}
                            </button>
                          </span>
                        ) : (
                          "--"
                        )}
                      </td>
                      <td className="px-3 py-2.5 text-muted max-w-[180px] truncate">
                        {singleLineNotes || "--"}
                      </td>
                      <td className="px-3 py-2.5 text-muted max-w-[220px] truncate">
                        {entry.url || "--"}
                      </td>
                    </tr>
                  );
                })}
                {filteredRows.length === 0 && (
                  <tr>
                    <td
                      colSpan={7}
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
