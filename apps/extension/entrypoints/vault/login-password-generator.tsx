import { useId, type CSSProperties } from "react";
import { MessageSquareMore } from "lucide-react";
import {
  generatePassphrase,
  generatePassword,
  getCharacterSets,
  type PasswordGeneratorOptions,
} from "@passluma/vault-core";
import { Button, Checkbox } from "@passluma/ui";

export const INLINE_MIN_LENGTH = 4;
export const INLINE_MAX_LENGTH = 40;

export const DEFAULT_INLINE_GENERATOR_OPTIONS: PasswordGeneratorOptions = {
  length: 16,
  lowercase: true,
  uppercase: true,
  symbols: true,
  numbers: true,
  excludeAmbiguous: false,
};

export function createInlinePassword(
  options: PasswordGeneratorOptions,
  passphrase: boolean,
): string {
  if (passphrase) return generatePassphrase();
  const safe = getCharacterSets(options).length
    ? options
    : DEFAULT_INLINE_GENERATOR_OPTIONS;
  return generatePassword({
    ...safe,
    length: Math.min(
      INLINE_MAX_LENGTH,
      Math.max(INLINE_MIN_LENGTH, Math.round(safe.length)),
    ),
  });
}

export function LoginInlinePasswordGenerator({
  options,
  passphrase,
  disabled = false,
  onChangeOptions,
  onChangePassphrase,
  onRegenerate,
  onClose,
}: {
  options: PasswordGeneratorOptions;
  passphrase: boolean;
  disabled?: boolean;
  onChangeOptions: (next: PasswordGeneratorOptions) => void;
  onChangePassphrase: (next: boolean) => void;
  onRegenerate: () => void;
  onClose: () => void;
}) {
  const lengthId = useId();
  const radioName = useId();

  const clampedLength = Math.min(
    INLINE_MAX_LENGTH,
    Math.max(INLINE_MIN_LENGTH, options.length),
  );
  const progressPct =
    ((clampedLength - INLINE_MIN_LENGTH) /
      (INLINE_MAX_LENGTH - INLINE_MIN_LENGTH)) *
    100;

  const enabledCount =
    Number(options.lowercase) +
    Number(options.uppercase) +
    Number(options.symbols) +
    Number(options.numbers);

  function toggleCharSet(
    key: "lowercase" | "uppercase" | "symbols" | "numbers",
    checked: boolean,
  ) {
    if (!checked && enabledCount <= 1) return;
    onChangeOptions({ ...options, [key]: checked });
  }

  return (
    <div
      className="vault-inline-generator"
      role="region"
      aria-label="Password generator"
    >
      <fieldset className="m-0 border-0 p-0 space-y-2.5">
        <legend className="text-sm font-medium text-heading mb-2.5">
          Type
        </legend>
        <label className="flex items-center gap-2.5 text-sm text-fg cursor-pointer">
          <input
            type="radio"
            name={radioName}
            className="pl-radio"
            checked={!passphrase}
            disabled={disabled}
            onChange={() => onChangePassphrase(false)}
          />
          <span>Password</span>
        </label>
        <label className="flex items-center gap-2.5 text-sm text-fg cursor-pointer">
          <input
            type="radio"
            name={radioName}
            className="pl-radio"
            checked={passphrase}
            disabled={disabled}
            onChange={() => onChangePassphrase(true)}
          />
          <span>Passphrase</span>
        </label>
      </fieldset>

      <hr className="vault-inline-generator-divider" />

      {!passphrase ? (
        <>
          <div className="space-y-3">
            <div className="flex items-center justify-between gap-2">
              <label htmlFor={lengthId} className="text-sm text-fg">
                Length{" "}
                <span className="text-muted">
                  ({INLINE_MIN_LENGTH} - {INLINE_MAX_LENGTH})
                </span>
              </label>
              <span className="text-sm font-medium tabular-nums text-fg">
                {clampedLength}
              </span>
            </div>
            <input
              id={lengthId}
              type="range"
              min={INLINE_MIN_LENGTH}
              max={INLINE_MAX_LENGTH}
              value={clampedLength}
              disabled={disabled}
              onChange={(event) =>
                onChangeOptions({
                  ...options,
                  length: Number(event.currentTarget.value),
                })
              }
              className="pl-range"
              style={
                {
                  "--range-progress": `${progressPct}%`,
                } as CSSProperties
              }
            />
          </div>

          <div className="grid grid-cols-2 gap-x-4 gap-y-2.5 pt-1">
            {(
              [
                ["lowercase", "Lowercase (abc)"],
                ["symbols", "Symbols (@&$!#?)"],
                ["uppercase", "Uppercase (ABC)"],
                ["numbers", "Digits (e.g. 345)"],
              ] as const
            ).map(([key, label]) => {
              const checked = options[key];
              const isLastEnabled = checked && enabledCount <= 1;
              return (
                <label
                  key={key}
                  className="flex items-center gap-2.5 text-sm text-fg cursor-pointer select-none"
                >
                  <Checkbox
                    checked={checked}
                    disabled={disabled || isLastEnabled}
                    onChange={(event) =>
                      toggleCharSet(key, event.currentTarget.checked)
                    }
                  />
                  <span>{label}</span>
                </label>
              );
            })}
          </div>
        </>
      ) : (
        <p className="m-0 text-xs text-muted">
          Generates a 6-word random passphrase using the EFF Diceware wordlist.
        </p>
      )}

      <div className="space-y-2.5 pt-1">
        <Button
          type="button"
          variant="primary"
          className="w-full"
          disabled={disabled}
          onClick={onRegenerate}
        >
          <MessageSquareMore className="size-4" aria-hidden="true" />
          {passphrase
            ? "Generate another passphrase"
            : "Generate another password"}
        </Button>
        <Button
          type="button"
          variant="neutral"
          className="w-full"
          disabled={disabled}
          onClick={onClose}
        >
          Close generator
        </Button>
      </div>
    </div>
  );
}
