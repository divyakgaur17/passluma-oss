import { useActionToast } from "../../components/action-toast";
import {
  useCallback,
  useId,
  useMemo,
  useRef,
  useState,
  type KeyboardEvent,
  type MouseEvent,
  type ReactNode,
} from "react";
import {
  AlertTriangle,
  Building2,
  Check,
  ChevronDown,
  ChevronUp,
  Copy,
  Eye,
  EyeOff,
  Plus,
  UserRound,
  X,
} from "lucide-react";
import type {
  CredentialCustomField,
  VaultItemType,
} from "@passluma/crypto";
import type { ExpiryStatus } from "@passluma/vault-core";
import {
  Badge,
  Button,
  Checkbox,
  FloatingLabelInput,
  VaultItemIcon as BaseVaultItemIcon,
  cn,
  type VaultItemIconSize,
} from "@passluma/ui";
import { copyWithAutoClear } from "../../lib/preferences";
import {
  requestVault,
  type DecryptedCollection,
  type VaultResult,
} from "../../lib/vault-messages";

export function onRowBackgroundClick(
  event: MouseEvent,
  onOpen: () => void,
) {
  const target = event.target as HTMLElement | null;
  if (target?.closest("button, a, input, label, [role='dialog']")) return;
  onOpen();
}

export function VaultItemIcon({
  type,
  title,
  url,
  faviconSrc,
  innerBackground,
  icon,
  size = "md",
  className,
}: {
  type: VaultItemType | "COLLECTION";
  title?: string | undefined;
  url?: string | undefined;
  faviconSrc?: string | undefined;
  innerBackground?: string | undefined;
  icon?: ReactNode | undefined;
  size?: VaultItemIconSize | undefined;
  className?: string | undefined;
}) {
  return (
    <BaseVaultItemIcon
      type={type}
      title={title}
      url={url}
      faviconSrc={faviconSrc}
      innerBackground={innerBackground}
      icon={icon}
      size={size}
      className={className}
    />
  );
}

export function ExpiryBadge({ expiry }: { expiry: ExpiryStatus }) {
  if (expiry.status === "none" || !expiry.label) return null;
  if (expiry.status === "expired") {
    return (
      <Badge variant="danger" className="gap-1">
        <AlertTriangle className="size-3" aria-hidden="true" />
        <span>{expiry.label}</span>
      </Badge>
    );
  }
  if (expiry.status === "expiring_soon") {
    return (
      <Badge variant="warning" className="gap-1">
        <AlertTriangle className="size-3" aria-hidden="true" />
        <span>{expiry.label}</span>
      </Badge>
    );
  }
  return <span className="text-xs text-muted">{expiry.label}</span>;
}

export function CopyRevealField({
  label,
  value,
  maskedDisplay,
  sensitive = false,
  multiline = false,
  clipboardClearSeconds,
}: {
  label: string;
  value: string;
  maskedDisplay?: string;
  sensitive?: boolean;
  multiline?: boolean;
  clipboardClearSeconds: number;
}) {
  const [revealed, setRevealed] = useState(false);
  const [copied, setCopied] = useState(false);
  const showToast = useActionToast();

  if (!value) return null;

  const shownValue =
    sensitive && !revealed
      ? (maskedDisplay ?? "•".repeat(Math.min(16, Math.max(8, value.length))))
      : value;

  async function handleCopy() {
    try {
      await copyWithAutoClear(value, clipboardClearSeconds, sensitive);
      setCopied(true);
      showToast(`${label} copied.`);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      showToast(`Couldn’t copy ${label.toLowerCase()}.`, "error");
    }
  }

  return (
    <div className="rounded-md border border-border-subtle bg-surface px-3.5 py-2.5">
      <div className="flex items-start justify-between gap-2">
        <div className="min-w-0 flex-1">
          <p className="m-0 text-xs text-muted">{label}</p>
          {multiline ? (
            <pre className="mt-1 mb-0 max-h-40 overflow-auto whitespace-pre-wrap break-all font-mono text-xs text-fg">
              {shownValue}
            </pre>
          ) : (
            <p
              className={cn(
                "mt-0.5 mb-0 break-all text-sm text-fg",
                sensitive && "font-mono",
              )}
            >
              {shownValue}
            </p>
          )}
        </div>
        <div className="flex shrink-0 items-center gap-1">
          {sensitive && (
            <Button
              type="button"
              size="icon"
              variant="ghost"
              aria-label={revealed ? `Hide ${label}` : `Reveal ${label}`}
              aria-pressed={revealed}
              onClick={() => setRevealed((prev) => !prev)}
            >
              {revealed ? (
                <EyeOff className="size-4" aria-hidden="true" />
              ) : (
                <Eye className="size-4" aria-hidden="true" />
              )}
            </Button>
          )}
          <Button
            type="button"
            size="icon"
            variant="ghost"
            aria-label={`Copy ${label}`}
            onClick={() => void handleCopy()}
          >
            {copied ? (
              <Check className="size-4 text-success-text" aria-hidden="true" />
            ) : (
              <Copy className="size-4" aria-hidden="true" />
            )}
          </Button>
        </div>
      </div>
    </div>
  );
}

export function CollectionPicker({
  collections,
  legacyCollectionNames = [],
  selectedIds,
  selectedLegacyNames = [],
  disabled,
  onChange,
  onChangeLegacyNames,
  onCollectionCreated,
}: {
  collections: readonly DecryptedCollection[];
  legacyCollectionNames?: readonly string[];
  selectedIds: readonly string[];
  selectedLegacyNames?: readonly string[];
  disabled?: boolean;
  onChange: (nextIds: string[]) => void;
  onChangeLegacyNames?: (nextNames: string[]) => void;
  onCollectionCreated?: (() => Promise<void> | void) | undefined;
}) {
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState("");
  const [creating, setCreating] = useState(false);
  const [activeIndex, setActiveIndex] = useState(-1);
  const [createdCollections, setCreatedCollections] = useState<
    ReadonlyMap<string, string>
  >(new Map());
  const inputRef = useRef<HTMLInputElement>(null);
  const triggerRef = useRef<HTMLButtonElement>(null);
  const inputId = useId();
  const listboxId = useId();
  const showToast = useActionToast();

  const collator = useMemo(
    () => new Intl.Collator(undefined, { numeric: true, sensitivity: "base" }),
    [],
  );

  const titleById = useMemo(() => {
    const map = new Map<string, string>();
    for (const [id, title] of createdCollections) {
      map.set(id, title);
    }
    for (const col of collections) {
      map.set(col.itemId, col.plaintext.title);
    }
    return map;
  }, [collections, createdCollections]);

  const chips = useMemo(() => {
    const list: Array<
      | { kind: "id"; key: string; id: string; title: string }
      | { kind: "legacy"; key: string; title: string }
    > = [];
    const seenLower = new Set<string>();
    for (const id of selectedIds) {
      const title = titleById.get(id);
      if (!title) continue;
      seenLower.add(title.trim().toLowerCase());
      list.push({ kind: "id", key: `id:${id}`, id, title });
    }
    for (const rawName of selectedLegacyNames) {
      const title = rawName.trim();
      if (!title) continue;
      const lower = title.toLowerCase();
      if (seenLower.has(lower)) continue;
      seenLower.add(lower);
      list.push({ kind: "legacy", key: `legacy:${lower}`, title });
    }
    return list;
  }, [selectedIds, selectedLegacyNames, titleById]);

  const { filteredOptions, canCreate, trimmedQuery } = useMemo(() => {
    const selectedLower = new Set(
      chips.map((chip) => chip.title.trim().toLowerCase()),
    );
    const selectedIdSet = new Set(selectedIds);
    const allKnownLower = new Set<string>(selectedLower);

    const unselected: Array<
      { kind: "id"; id: string; title: string } | { kind: "legacy"; title: string }
    > = [];

    for (const [id, title] of titleById) {
      const lower = title.trim().toLowerCase();
      if (!lower) continue;
      allKnownLower.add(lower);
      if (!selectedIdSet.has(id) && !selectedLower.has(lower)) {
        unselected.push({ kind: "id", id, title });
      }
    }

    for (const rawName of legacyCollectionNames) {
      const title = rawName.trim();
      const lower = title.toLowerCase();
      if (!lower || allKnownLower.has(lower)) continue;
      allKnownLower.add(lower);
      unselected.push({ kind: "legacy", title });
    }

    unselected.sort((a, b) => collator.compare(a.title, b.title));

    const trimmed = query.trim();
    const lowerQuery = trimmed.toLowerCase();
    const filtered = lowerQuery
      ? unselected.filter((opt) => opt.title.toLowerCase().includes(lowerQuery))
      : unselected;

    const allowCreate =
      trimmed.length > 0 &&
      trimmed.length <= 128 &&
      !allKnownLower.has(lowerQuery);

    return {
      filteredOptions: filtered,
      canCreate: allowCreate,
      trimmedQuery: trimmed,
    };
  }, [chips, collator, legacyCollectionNames, query, selectedIds, titleById]);

  const showDropdown = open && (filteredOptions.length > 0 || canCreate);
  const totalMenuCount = filteredOptions.length + (canCreate ? 1 : 0);

  function closePicker(restoreFocus = false) {
    setOpen(false);
    setQuery("");
    setActiveIndex(-1);
    if (restoreFocus) {
      requestAnimationFrame(() => triggerRef.current?.focus());
    }
  }

  function selectExistingId(id: string, title: string) {
    if (disabled || creating || chips.length >= 20) return;
    const nextIds = [...new Set([...selectedIds, id])].slice(0, 20);
    onChange(nextIds);
    if (onChangeLegacyNames) {
      const lower = title.trim().toLowerCase();
      if (selectedLegacyNames.some((n) => n.trim().toLowerCase() === lower)) {
        onChangeLegacyNames(
          selectedLegacyNames.filter((n) => n.trim().toLowerCase() !== lower),
        );
      }
    }
    setQuery("");
    setActiveIndex(-1);
    if (nextIds.length >= 20) {
      setOpen(false);
    } else {
      requestAnimationFrame(() => inputRef.current?.focus());
    }
  }

  async function createAndSelect(rawTitle: string) {
    const title = rawTitle.trim();
    if (!title || disabled || creating || chips.length >= 20) return;
    setCreating(true);
    try {
      const res = await requestVault({ action: "save-collection", title });
      if ("error" in res) {
        showToast(res.error, "error");
        return;
      }
      if ("itemId" in res && res.itemId) {
        const newId = res.itemId;
        setCreatedCollections((prev) => new Map(prev).set(newId, title));
        const nextIds = [...new Set([...selectedIds, newId])].slice(0, 20);
        onChange(nextIds);
        if (onChangeLegacyNames) {
          const lower = title.toLowerCase();
          onChangeLegacyNames(
            selectedLegacyNames.filter((n) => n.trim().toLowerCase() !== lower),
          );
        }
        setQuery("");
        setActiveIndex(-1);
        void onCollectionCreated?.();
        if (nextIds.length >= 20) {
          setOpen(false);
        } else {
          requestAnimationFrame(() => inputRef.current?.focus());
        }
      }
    } catch {
      showToast("Couldn’t create collection. Try again.", "error");
    } finally {
      setCreating(false);
    }
  }

  function activateOption(
    option:
      | { kind: "id"; id: string; title: string }
      | { kind: "legacy"; title: string },
  ) {
    if (option.kind === "id") {
      selectExistingId(option.id, option.title);
    } else {
      void createAndSelect(option.title);
    }
  }

  function handleInputKeyDown(event: KeyboardEvent<HTMLInputElement>) {
    if (event.nativeEvent.isComposing) return;
    if (event.key === "Escape") {
      event.preventDefault();
      event.stopPropagation();
      closePicker(true);
      return;
    }
    if (event.key === "ArrowDown") {
      event.preventDefault();
      if (totalMenuCount > 0) {
        setActiveIndex((prev) => (prev + 1) % totalMenuCount);
      }
      return;
    }
    if (event.key === "ArrowUp") {
      event.preventDefault();
      if (totalMenuCount > 0) {
        setActiveIndex((prev) =>
          prev <= 0 ? totalMenuCount - 1 : prev - 1,
        );
      }
      return;
    }
    if (event.key === "Enter") {
      event.preventDefault();
      if (activeIndex >= 0 && activeIndex < filteredOptions.length) {
        activateOption(filteredOptions[activeIndex]!);
      } else if (
        canCreate &&
        (activeIndex === filteredOptions.length || filteredOptions.length === 0)
      ) {
        void createAndSelect(trimmedQuery);
      } else if (filteredOptions.length === 1) {
        activateOption(filteredOptions[0]!);
      }
    }
  }

  return (
    <div className="min-w-0 space-y-2.5 pt-0.5">
      {chips.length > 0 && (
        <div className="flex flex-wrap items-center gap-2">
          {chips.map((chip) => (
            <span
              key={chip.key}
              className="inline-flex max-w-full items-center gap-1.5 rounded-full border border-border bg-surface py-1 pl-3 pr-2 text-sm text-fg"
            >
              <span className="max-w-48 truncate" title={chip.title}>
                {chip.title}
              </span>
              <button
                type="button"
                disabled={disabled || creating}
                aria-label={`Remove ${chip.title}`}
                onClick={() => {
                  if (chip.kind === "id") {
                    onChange(selectedIds.filter((id) => id !== chip.id));
                    if (onChangeLegacyNames) {
                      const lower = chip.title.trim().toLowerCase();
                      onChangeLegacyNames(
                        selectedLegacyNames.filter(
                          (n) => n.trim().toLowerCase() !== lower,
                        ),
                      );
                    }
                  } else {
                    onChangeLegacyNames?.(
                      selectedLegacyNames.filter(
                        (n) =>
                          n.trim().toLowerCase() !==
                          chip.title.trim().toLowerCase(),
                      ),
                    );
                  }
                }}
                className="inline-grid size-5 shrink-0 place-items-center rounded-full text-icon-secondary transition-colors hover:bg-hover hover:text-fg disabled:opacity-50 disabled:cursor-not-allowed cursor-pointer"
              >
                <X className="size-3.5" aria-hidden="true" />
              </button>
            </span>
          ))}
        </div>
      )}

      {chips.length < 20 &&
        (open ? (
          <div
            className="relative w-full max-w-[16.5rem]"
            onBlur={(event) => {
              if (
                !creating &&
                !event.currentTarget.contains(
                  event.relatedTarget as Node | null,
                )
              ) {
                closePicker(false);
              }
            }}
          >
            <label htmlFor={inputId} className="sr-only">
              Add a collection
            </label>
            <input
              ref={inputRef}
              id={inputId}
              type="text"
              role="combobox"
              aria-expanded={showDropdown}
              aria-controls={showDropdown ? listboxId : undefined}
              aria-activedescendant={
                showDropdown && activeIndex >= 0
                  ? `${listboxId}-opt-${activeIndex}`
                  : undefined
              }
              aria-autocomplete="list"
              placeholder="Add a collection"
              maxLength={128}
              autoComplete="off"
              autoCorrect="off"
              spellCheck={false}
              disabled={disabled || creating}
              value={query}
              onChange={(event) => {
                setQuery(event.target.value);
                setActiveIndex(-1);
              }}
              onKeyDown={handleInputKeyDown}
              className="pl-field h-11 w-full rounded-md border border-border bg-surface px-3.5 text-sm text-fg placeholder:text-muted disabled:opacity-55 disabled:cursor-not-allowed"
            />

            {showDropdown && (
              <div
                id={listboxId}
                role="listbox"
                aria-label="Collections"
                className="absolute inset-x-0 top-[calc(100%+4px)] z-20 max-h-52 overflow-y-auto rounded-md border border-border bg-elevated py-1.5 shadow-lg"
              >
                {filteredOptions.map((option, idx) => (
                  <button
                    key={
                      option.kind === "id"
                        ? `opt-id:${option.id}`
                        : `opt-legacy:${option.title}`
                    }
                    id={`${listboxId}-opt-${idx}`}
                    type="button"
                    tabIndex={-1}
                    role="option"
                    aria-selected={activeIndex === idx}
                    disabled={disabled || creating}
                    onMouseDown={(event) => event.preventDefault()}
                    onClick={() => activateOption(option)}
                    className={cn(
                      "flex w-full items-center px-3.5 py-2 text-start text-sm text-fg transition-colors hover:bg-hover cursor-pointer",
                      activeIndex === idx && "bg-hover",
                    )}
                  >
                    <span className="truncate">{option.title}</span>
                  </button>
                ))}

                {canCreate && (
                  <button
                    id={`${listboxId}-opt-${filteredOptions.length}`}
                    type="button"
                    tabIndex={-1}
                    role="option"
                    aria-selected={activeIndex === filteredOptions.length}
                    disabled={disabled || creating}
                    onMouseDown={(event) => event.preventDefault()}
                    onClick={() => void createAndSelect(trimmedQuery)}
                    className={cn(
                      "flex w-full items-center gap-2 px-3.5 py-2 text-start text-sm transition-colors hover:bg-hover cursor-pointer",
                      activeIndex === filteredOptions.length && "bg-hover",
                    )}
                  >
                    <span className="shrink-0 text-xs font-medium text-accent-text">
                      Create
                    </span>
                    <span className="truncate rounded-[var(--radius-nav)] bg-selected px-2 py-0.5 text-sm text-fg">
                      {trimmedQuery}
                    </span>
                  </button>
                )}
              </div>
            )}
          </div>
        ) : (
          <button
            ref={triggerRef}
            type="button"
            disabled={disabled}
            onClick={() => {
              setOpen(true);
              setQuery("");
              setActiveIndex(-1);
              requestAnimationFrame(() => inputRef.current?.focus());
            }}
            className="inline-flex items-center gap-2 rounded-[var(--radius-button)] px-2.5 py-1.5 text-sm font-medium text-fg transition-colors hover:bg-hover disabled:opacity-50 disabled:cursor-not-allowed cursor-pointer"
          >
            <Plus className="size-4 text-icon-secondary" aria-hidden="true" />
            <span>Add a collection</span>
          </button>
        ))}
    </div>
  );
}

export function CustomFieldsEditor({
  fields,
  editing,
  busy,
  clipboardClearSeconds,
  defaultHidden = true,
  maxFields = 20,
  onChange,
}: {
  fields: readonly CredentialCustomField[];
  editing: boolean;
  busy: boolean;
  clipboardClearSeconds: number;
  defaultHidden?: boolean;
  maxFields?: number;
  onChange: (next: CredentialCustomField[]) => void;
}) {
  const [revealed, setRevealed] = useState<number[]>([]);
  const showToast = useActionToast();

  function updateField(index: number, patch: Partial<CredentialCustomField>) {
    onChange(
      fields.map((field, row) =>
        row === index ? { ...field, ...patch } : field,
      ),
    );
  }

  return (
    <div className="space-y-3">
      {fields.map((field, index) => (
        <fieldset
          key={index}
          className="min-w-0 space-y-2 rounded-md border border-border-subtle p-3.5"
        >
          <legend className="px-1 text-xs font-medium text-muted">
            {editing ? `Custom field ${index + 1}` : field.label}
          </legend>
          {editing && (
            <FloatingLabelInput
              label={`Field ${index + 1} label`}
              spellCheck={false}
              required
              maxLength={128}
              disabled={busy}
              value={field.label}
              onChange={(event) =>
                updateField(index, { label: event.target.value })
              }
            />
          )}
          <div className="flex flex-wrap items-center gap-2">
            <div className="min-w-0 flex-1">
              <FloatingLabelInput
                label={editing ? `Field ${index + 1} value` : field.label}
                maxLength={2048}
                spellCheck={false}
                readOnly={!editing}
                disabled={busy}
                type={
                  field.hidden && !revealed.includes(index) ? "password" : "text"
                }
                value={field.value}
                onChange={(event) =>
                  updateField(index, { value: event.target.value })
                }
              />
            </div>
            {field.hidden && (
              <Button
                type="button"
                variant="ghost"
                aria-pressed={revealed.includes(index)}
                onClick={() =>
                  setRevealed((current) =>
                    current.includes(index)
                      ? current.filter((row) => row !== index)
                      : [...current, index],
                  )
                }
              >
                {revealed.includes(index) ? "Hide" : "Reveal"}
              </Button>
            )}
            <Button
              type="button"
              variant="ghost"
              size="icon"
              aria-label={`Copy field ${index + 1}`}
              disabled={!field.value}
              onClick={() => {
                void copyWithAutoClear(
                  field.value,
                  clipboardClearSeconds,
                  Boolean(field.hidden),
                )
                  .then(() => showToast("Field copied."))
                  .catch(() => showToast("Couldn’t copy this field.", "error"));
              }}
            >
              <Copy className="size-4" aria-hidden="true" />
            </Button>
          </div>
          {editing && (
            <div className="flex items-center justify-between gap-2 pt-1">
              <label className="flex items-center gap-2 text-sm text-muted">
                <Checkbox
                  checked={Boolean(field.hidden)}
                  disabled={busy}
                  onChange={(event) => {
                    setRevealed((current) =>
                      current.filter((row) => row !== index),
                    );
                    updateField(index, { hidden: event.target.checked });
                  }}
                />
                <span>Mask value</span>
              </label>
              <Button
                type="button"
                variant="ghost"
                size="sm"
                disabled={busy}
                onClick={() => {
                  setRevealed([]);
                  onChange(fields.filter((_, row) => row !== index));
                }}
              >
                Remove field
              </Button>
            </div>
          )}
        </fieldset>
      ))}
      {editing && (
        <Button
          type="button"
          variant="secondary"
          size="sm"
          disabled={busy || fields.length >= maxFields}
          onClick={() =>
            onChange([
              ...fields,
              { label: "", value: "", hidden: defaultHidden },
            ])
          }
        >
          Add field
        </Button>
      )}
    </div>
  );
}

/**
 * Safely renders a small subset of Markdown into pure React elements.
 * Never uses dangerouslySetInnerHTML and never executes or parses raw HTML.
 */
function renderInlineMarkdown(line: string): ReactNode[] {
  const tokens: ReactNode[] = [];
  const pattern =
    /(`[^`]+`|\*\*[^*]+\*\*|\*[^*]+\*|\[([^\]]+)\]\((https:\/\/[^\s)]+)\))/g;
  let lastIndex = 0;
  let match: RegExpExecArray | null;
  let key = 0;
  while ((match = pattern.exec(line)) !== null) {
    if (match.index > lastIndex) {
      tokens.push(line.slice(lastIndex, match.index));
    }
    const token = match[0];
    if (token.startsWith("`")) {
      tokens.push(
        <code
          key={key++}
          className="rounded bg-elevated px-1 py-0.5 font-mono text-xs text-accent-text"
        >
          {token.slice(1, -1)}
        </code>,
      );
    } else if (token.startsWith("**")) {
      tokens.push(<strong key={key++}>{token.slice(2, -2)}</strong>);
    } else if (token.startsWith("*")) {
      tokens.push(<em key={key++}>{token.slice(1, -1)}</em>);
    } else if (match[2] && match[3]) {
      tokens.push(
        <a
          key={key++}
          href={match[3]}
          target="_blank"
          rel="noopener noreferrer"
          className="text-accent-text underline"
        >
          {match[2]}
        </a>,
      );
    }
    lastIndex = pattern.lastIndex;
  }
  if (lastIndex < line.length) {
    tokens.push(line.slice(lastIndex));
  }
  return tokens;
}

export function SafeMarkdownView({ content }: { content: string }) {
  if (!content.trim()) {
    return <p className="m-0 text-sm text-muted">No note body.</p>;
  }
  const lines = content.split(/\r?\n/);
  const blocks: ReactNode[] = [];
  let i = 0;
  while (i < lines.length) {
    const line = lines[i]!;
    if (line.trim().startsWith("```")) {
      const codeLines: string[] = [];
      i++;
      while (i < lines.length && !lines[i]!.trim().startsWith("```")) {
        codeLines.push(lines[i]!);
        i++;
      }
      i++;
      blocks.push(
        <pre
          key={blocks.length}
          className="my-2 overflow-x-auto rounded-md border border-border-subtle bg-elevated p-3 font-mono text-xs text-fg"
        >
          <code>{codeLines.join("\n")}</code>
        </pre>,
      );
      continue;
    }
    if (/^###\s+/.test(line)) {
      blocks.push(
        <h4 key={blocks.length} className="mt-3 mb-1 text-sm font-semibold text-heading">
          {renderInlineMarkdown(line.replace(/^###\s+/, ""))}
        </h4>,
      );
      i++;
      continue;
    }
    if (/^##\s+/.test(line)) {
      blocks.push(
        <h3 key={blocks.length} className="mt-3 mb-1 text-base font-semibold text-heading">
          {renderInlineMarkdown(line.replace(/^##\s+/, ""))}
        </h3>,
      );
      i++;
      continue;
    }
    if (/^#\s+/.test(line)) {
      blocks.push(
        <h2 key={blocks.length} className="mt-3 mb-1 text-lg font-semibold text-heading">
          {renderInlineMarkdown(line.replace(/^#\s+/, ""))}
        </h2>,
      );
      i++;
      continue;
    }
    if (/^\s*[-*]\s+/.test(line)) {
      const listItems: ReactNode[] = [];
      while (i < lines.length && /^\s*[-*]\s+/.test(lines[i]!)) {
        listItems.push(
          <li key={listItems.length}>
            {renderInlineMarkdown(lines[i]!.replace(/^\s*[-*]\s+/, ""))}
          </li>,
        );
        i++;
      }
      blocks.push(
        <ul key={blocks.length} className="my-1.5 list-disc space-y-1 ps-5 text-sm text-fg">
          {listItems}
        </ul>,
      );
      continue;
    }
    if (!line.trim()) {
      i++;
      continue;
    }
    blocks.push(
      <p key={blocks.length} className="my-1.5 whitespace-pre-wrap text-sm text-fg">
        {renderInlineMarkdown(line)}
      </p>,
    );
    i++;
  }
  return <div className="rounded-md border border-border-subtle bg-surface p-4">{blocks}</div>;
}

export function ProfileTypeIcon({ profileType }: { profileType: "personal" | "business" }) {
  return profileType === "business" ? (
    <Building2 className="size-4 text-icon-secondary" aria-hidden="true" />
  ) : (
    <UserRound className="size-4 text-icon-secondary" aria-hidden="true" />
  );
}

/** Trigger an in-browser file download and revoke its object URL shortly afterward. */
export function downloadBlobFile(blob: Blob, fileName: string): void {
  const url = URL.createObjectURL(blob);
  try {
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = fileName;
    anchor.rel = "noopener noreferrer";
    anchor.style.display = "none";
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
  } finally {
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
}

/** Shared serialized vault-action runner used across item workspaces. */
export function useVaultAction(opts: {
  onRefresh: () => Promise<void>;
  onError: (msg: string) => void;
  onNotice: (msg: string) => void;
  fallbackError: string;
  onLocked?: () => void;
  onSuccess?: () => void;
  refreshFirst?: boolean;
}) {
  const [busy, setBusy] = useState(false);
  const inProgress = useRef(false);
  const latest = useRef(opts);
  latest.current = opts;

  const runAction = useCallback(
    async (
      fn: () => Promise<VaultResult>,
      successNotice?: string,
      after?: (res: VaultResult) => void,
    ) => {
      if (inProgress.current) return;
      inProgress.current = true;
      setBusy(true);
      const {
        onRefresh,
        onError,
        onNotice,
        fallbackError,
        onLocked,
        onSuccess,
        refreshFirst,
      } = latest.current;
      try {
        const result = await fn();
        if ("error" in result) {
          onError(result.error);
          return;
        }
        if ("state" in result && result.state === "locked") {
          onLocked?.();
          return;
        }
        if (refreshFirst) {
          await onRefresh();
          onSuccess?.();
          if (successNotice) onNotice(successNotice);
        } else {
          onSuccess?.();
          if (successNotice) onNotice(successNotice);
          await onRefresh();
        }
        after?.(result);
      } catch {
        onError(fallbackError);
      } finally {
        inProgress.current = false;
        setBusy(false);
      }
    },
    [],
  );

  return { busy, runAction };
}

export function SortableHeaderButton({
  label,
  active,
  direction,
  className,
  onClick,
}: {
  label: string;
  active: boolean;
  direction: "asc" | "desc";
  className?: string;
  onClick: () => void;
}) {
  const DirectionIcon = direction === "asc" ? ChevronUp : ChevronDown;
  return (
    <button
      type="button"
      className={cn("vault-sort-header", className)}
      aria-pressed={active}
      onClick={onClick}
    >
      <span>{label}</span>
      {active && (
        <>
          <DirectionIcon className="size-3.5 shrink-0" aria-hidden="true" />
          <span className="sr-only">
            {" "}
            ({direction === "asc" ? "ascending" : "descending"})
          </span>
        </>
      )}
    </button>
  );
}
