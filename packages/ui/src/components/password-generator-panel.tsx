import {
  Fragment,
  useEffect,
  useId,
  useRef,
  useState,
  type CSSProperties,
} from "react";
import { Check, Copy, History, RefreshCw } from "lucide-react";
import {
  DEFAULT_PASSWORD_OPTIONS,
  evaluatePasswordStrength,
  generatePassphrase,
  generatePassword,
  getCharacterSets,
  type PasswordGeneratorOptions,
} from "@passluma/vault-core";
import { cn } from "../lib/utils";
import { Button } from "./button";
import { ModalDialog } from "./dialog";

const SLIDER_MIN_LENGTH = 4;
const SLIDER_MAX_LENGTH = 40;

const STRENGTH_BAR_CONFIG = [
  { width: "18%", bar: "bg-danger-text", text: "text-danger-text" },
  { width: "36%", bar: "bg-danger-text", text: "text-danger-text" },
  { width: "60%", bar: "bg-warning-text", text: "text-warning-text" },
  { width: "82%", bar: "bg-success-text", text: "text-success-text" },
  { width: "100%", bar: "bg-success-text", text: "text-success-text" },
] as const;

function clampSliderLength(length: number) {
  return Math.min(SLIDER_MAX_LENGTH, Math.max(SLIDER_MIN_LENGTH, length));
}

function renderColoredPassword(value: string) {
  return Array.from(value).map((char, index) => {
    if (/[0-9]/.test(char)) {
      return (
        <span key={index} className="pl-gen-digit">
          {char}
        </span>
      );
    }
    if (/[^a-zA-Z0-9\s]/.test(char)) {
      return (
        <span key={index} className="pl-gen-symbol">
          {char}
        </span>
      );
    }
    return <Fragment key={index}>{char}</Fragment>;
  });
}

export function PasswordGeneratorPanel({
  compact = false,
  onUsePassword,
  onCopyPassword,
  className,
  initialOptions = DEFAULT_PASSWORD_OPTIONS,
  initialPassphrase = false,
  onPreferences,
  onGenerated,
  history,
}: {
  compact?: boolean;
  onUsePassword?: (password: string) => void;
  onCopyPassword?: (password: string) => Promise<void> | void;
  className?: string;
  initialOptions?: PasswordGeneratorOptions;
  initialPassphrase?: boolean;
  onPreferences?: (
    options: PasswordGeneratorOptions,
    passphrase: boolean,
  ) => void;
  onGenerated?: (value: string) => void;
  history?: readonly string[];
}) {
  const [options, setOptions] = useState<PasswordGeneratorOptions>(() => ({
    ...initialOptions,
    length: clampSliderLength(initialOptions.length),
  }));
  const [passphrase, setPassphrase] = useState(initialPassphrase);
  const [generated, setGenerated] = useState<string>(() =>
    initialPassphrase
      ? generatePassphrase()
      : generatePassword({
          ...initialOptions,
          length: clampSliderLength(initialOptions.length),
        }),
  );
  const [copied, setCopied] = useState(false);
  const [historyOpen, setHistoryOpen] = useState(false);
  const [error, setError] = useState("");
  const lengthId = useId();
  const modeRadioName = useId();
  const digitsId = useId();
  const lettersId = useId();
  const symbolsId = useId();
  const similarId = useId();
  const initialRecorded = useRef(false);

  useEffect(() => {
    if (initialRecorded.current || !onGenerated) return;
    initialRecorded.current = true;
    onGenerated(generated);
  }, [generated, onGenerated]);

  function generate(next: PasswordGeneratorOptions, usePassphrase: boolean) {
    setCopied(false);
    try {
      const value = usePassphrase
        ? generatePassphrase()
        : generatePassword(next);
      setGenerated(value);
      onGenerated?.(value);
      setError("");
      return true;
    } catch (cause) {
      setError(
        cause instanceof Error ? cause.message : "Unable to generate password.",
      );
      return false;
    }
  }

  function updateOptions(
    patch: Partial<PasswordGeneratorOptions>,
    mode = passphrase,
  ) {
    const requested = { ...options, ...patch };
    const next =
      !mode && !getCharacterSets(requested).length ? options : requested;
    setOptions(next);
    setPassphrase(mode);
    if (generate(next, mode)) onPreferences?.(next, mode);
  }

  function regenerate() {
    generate(options, passphrase);
  }

  async function handleCopy() {
    if (!generated) return;
    if (onCopyPassword) {
      await onCopyPassword(generated);
    } else {
      await navigator.clipboard.writeText(generated);
    }
    onGenerated?.(generated);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  }

  const sliderLength = clampSliderLength(options.length);
  const hasLetters = options.uppercase || options.lowercase;
  const activeClassCount =
    Number(options.numbers) + Number(hasLetters) + Number(options.symbols);
  const strength = evaluatePasswordStrength(generated, "credential");
  const strengthVisual = STRENGTH_BAR_CONFIG[strength.score];
  const progressPct =
    ((sliderLength - SLIDER_MIN_LENGTH) /
      (SLIDER_MAX_LENGTH - SLIDER_MIN_LENGTH)) *
    100;

  const modeSwitcher = (
    <div
      role="radiogroup"
      aria-label="Generator type"
      className="inline-flex rounded-sm border border-border bg-bg p-0.5"
    >
      {(
        [
          { value: false, label: "Password" },
          { value: true, label: "Passphrase" },
        ] as const
      ).map((option) => {
        const active = passphrase === option.value;
        return (
          <label
            key={option.label}
            className={cn(
              "relative cursor-pointer rounded-sm px-2.5 py-1 text-xs font-medium transition-colors",
              active ? "bg-selected text-heading" : "text-muted hover:text-fg",
            )}
          >
            <input
              type="radio"
              name={modeRadioName}
              checked={active}
              onChange={() => updateOptions({}, option.value)}
              className="appearance-none absolute inset-0 m-0 opacity-0 cursor-pointer"
            />
            {option.label}
          </label>
        );
      })}
    </div>
  );

  return (
    <div
      className={cn(
        compact ? "space-y-4" : "w-full space-y-6 py-4 px-4 sm:px-6",
        className,
      )}
    >
      {!compact && (
        <header className="grid grid-cols-[2.25rem_1fr_2.25rem] items-center gap-2">
          <span aria-hidden="true" />
          <h1 className="m-0 text-center text-sm font-medium text-heading">
            Generator
          </h1>
          <Button
            type="button"
            variant="secondary"
            size="icon"
            className="rounded-full"
            aria-label="Generator history"
            title="Generator history"
            onClick={() => setHistoryOpen(true)}
          >
            <History className="h-4 w-4" aria-hidden="true" />
          </Button>
        </header>
      )}

      <div className={cn(!compact && "mx-auto w-full max-w-[29rem]", "space-y-5")}>
        {/* Password display + strength underline + copy CTA */}
        <div className="rounded-xl border border-border bg-surface p-5 space-y-4">
          <div className="flex items-start justify-between gap-3">
            <output
              aria-label="Generated password"
              className="block flex-1 break-all font-mono text-base sm:text-lg font-medium leading-relaxed text-heading select-all"
            >
              {renderColoredPassword(generated)}
            </output>
            <div className="flex shrink-0 items-center gap-1">
              {compact && (
                <Button
                  type="button"
                  size="icon"
                  variant="ghost"
                  className="rounded-full text-accent-text"
                  aria-label="Generator history"
                  title="Generator history"
                  onClick={() => setHistoryOpen(true)}
                >
                  <History className="h-4 w-4" aria-hidden="true" />
                </Button>
              )}
              <Button
                type="button"
                size="icon"
                variant="ghost"
                className="rounded-full text-accent-text"
                aria-label="Regenerate password"
                title="Regenerate password"
                onClick={regenerate}
              >
                <RefreshCw className="h-4 w-4" aria-hidden="true" />
              </Button>
            </div>
          </div>

          <div className="space-y-1.5">
            <div
              aria-hidden="true"
              className="h-0.5 w-full overflow-hidden rounded-full bg-elevated"
            >
              <div
                className={cn(
                  "h-full rounded-full transition-all duration-150",
                  strengthVisual.bar,
                )}
                style={{ width: strengthVisual.width }}
              />
            </div>
            <p
              className={cn(
                "m-0 text-xs font-medium",
                strengthVisual.text,
              )}
            >
              {passphrase
                ? `${strength.label} passphrase`
                : `${strength.label} password`}
            </p>
          </div>

          <Button
            type="button"
            variant="primary"
            className="w-full rounded-full"
            onClick={() => void handleCopy()}
          >
            {copied ? (
              <>
                <Check className="h-4 w-4" aria-hidden="true" />
                Copied
              </>
            ) : (
              <>
                <Copy className="h-4 w-4" aria-hidden="true" />
                {passphrase ? "Copy this passphrase" : "Copy this password"}
              </>
            )}
          </Button>
        </div>

        {/* Quiet mode toggle + length / options */}
        {!passphrase ? (
          <>
            <div className="space-y-1.5">
              <div className="flex items-center justify-between gap-2">
                <label
                  htmlFor={lengthId}
                  className="text-xs font-medium text-fg tabular-nums"
                >
                  Length: {sliderLength}
                </label>
                {modeSwitcher}
              </div>
              <div className="flex items-center gap-3">
                <span className="text-xs text-muted tabular-nums">
                  {SLIDER_MIN_LENGTH}
                </span>
                <input
                  id={lengthId}
                  type="range"
                  min={SLIDER_MIN_LENGTH}
                  max={SLIDER_MAX_LENGTH}
                  value={sliderLength}
                  onChange={(event) =>
                    updateOptions({ length: Number(event.currentTarget.value) })
                  }
                  className="pl-range flex-1"
                  style={
                    {
                      "--attr-min": SLIDER_MIN_LENGTH,
                      "--attr-max": SLIDER_MAX_LENGTH,
                      "--control-value": sliderLength,
                      "--range-progress": `${progressPct}%`,
                    } as CSSProperties
                  }
                />
                <span className="text-xs text-muted tabular-nums">
                  {SLIDER_MAX_LENGTH}
                </span>
              </div>
            </div>

            <fieldset className="m-0 border-0 p-0 space-y-2">
              <legend className="text-xs font-medium text-muted">
                Options
              </legend>
              <div className="overflow-hidden rounded-xl border border-border bg-surface divide-y divide-border-subtle">
                <div className="flex items-center justify-between gap-4 px-4 py-3">
                  <label
                    htmlFor={digitsId}
                    className="flex-1 text-sm text-fg cursor-pointer"
                  >
                    Digits (e.g. <span className="pl-gen-digit">345</span>)
                  </label>
                  <input
                    id={digitsId}
                    type="checkbox"
                    role="switch"
                    aria-checked={options.numbers}
                    checked={options.numbers}
                    disabled={options.numbers && activeClassCount <= 1}
                    onChange={(event) =>
                      updateOptions({ numbers: event.currentTarget.checked })
                    }
                    className="pl-switch"
                  />
                </div>

                <div className="flex items-center justify-between gap-4 px-4 py-3">
                  <label
                    htmlFor={lettersId}
                    className="flex-1 text-sm text-fg cursor-pointer"
                  >
                    Letters (e.g. Aa)
                  </label>
                  <input
                    id={lettersId}
                    type="checkbox"
                    role="switch"
                    aria-checked={hasLetters}
                    checked={hasLetters}
                    disabled={hasLetters && activeClassCount <= 1}
                    onChange={(event) =>
                      updateOptions({
                        uppercase: event.currentTarget.checked,
                        lowercase: event.currentTarget.checked,
                      })
                    }
                    className="pl-switch"
                  />
                </div>

                <div className="flex items-center justify-between gap-4 px-4 py-3">
                  <label
                    htmlFor={symbolsId}
                    className="flex-1 text-sm text-fg cursor-pointer"
                  >
                    Symbols (e.g. <span className="pl-gen-symbol">@$#</span>)
                  </label>
                  <input
                    id={symbolsId}
                    type="checkbox"
                    role="switch"
                    aria-checked={options.symbols}
                    checked={options.symbols}
                    disabled={options.symbols && activeClassCount <= 1}
                    onChange={(event) =>
                      updateOptions({ symbols: event.currentTarget.checked })
                    }
                    className="pl-switch"
                  />
                </div>

                <div className="flex items-center justify-between gap-4 px-4 py-3">
                  <label
                    htmlFor={similarId}
                    className="flex-1 text-sm text-fg cursor-pointer"
                  >
                    Similar characters (e.g.{" "}
                    <span className="pl-gen-digit">1</span>lI O
                    <span className="pl-gen-digit">0</span> Z
                    <span className="pl-gen-digit">2</span>)
                  </label>
                  <input
                    id={similarId}
                    type="checkbox"
                    role="switch"
                    aria-checked={!options.excludeAmbiguous}
                    checked={!options.excludeAmbiguous}
                    onChange={(event) =>
                      updateOptions({
                        excludeAmbiguous: !event.currentTarget.checked,
                      })
                    }
                    className="pl-switch"
                  />
                </div>
              </div>
            </fieldset>
          </>
        ) : (
          <div className="rounded-xl border border-border bg-surface px-4 py-3 flex items-center justify-between gap-3">
            <span className="text-sm text-muted">
              6-word random Diceware passphrase
            </span>
            {modeSwitcher}
          </div>
        )}

        {error && (
          <p role="alert" className="m-0 text-xs font-medium text-danger-text">
            {error}
          </p>
        )}

        {onUsePassword && !compact && (
          <div className="flex justify-center pt-1">
            <Button
              type="button"
              variant="ghost"
              size="sm"
              disabled={!generated}
              onClick={() => {
                onGenerated?.(generated);
                onUsePassword(generated);
              }}
            >
              Use generated password
            </Button>
          </div>
        )}
      </div>

      <ModalDialog
        open={historyOpen}
        title="Generator history"
        description="Recently generated passwords from this session."
        onClose={() => setHistoryOpen(false)}
      >
        {history && history.length > 0 ? (
          <ul className="m-0 list-none divide-y divide-border-subtle p-0 max-h-72 overflow-y-auto rounded-lg border border-border bg-bg">
            {history.map((value, index) => (
              <li
                key={index}
                className="flex items-center justify-between gap-3 px-3.5 py-2.5"
              >
                <code className="min-w-0 flex-1 truncate font-mono text-xs text-fg">
                  {value}
                </code>
                <Button
                  type="button"
                  variant="secondary"
                  size="sm"
                  aria-label={`Restore generated password ${index + 1}`}
                  onClick={() => {
                    setGenerated(value);
                    setCopied(false);
                    setHistoryOpen(false);
                  }}
                >
                  Restore
                </Button>
              </li>
            ))}
          </ul>
        ) : (
          <p className="m-0 text-sm text-muted">
            No generated passwords recorded yet.
          </p>
        )}
      </ModalDialog>
    </div>
  );
}
