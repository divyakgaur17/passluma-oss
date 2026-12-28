import { useEffect, useState, type ComponentProps } from "react";
import { PasswordGeneratorPanel } from "@passluma/ui";
import { browser } from "wxt/browser";
import {
  DEFAULT_PASSWORD_OPTIONS,
  MAX_GENERATED_PASSWORD_LENGTH,
  MIN_GENERATED_PASSWORD_LENGTH,
  getCharacterSets,
  type PasswordGeneratorOptions,
} from "@passluma/vault-core";
import { requestVault } from "../lib/vault-messages";

const preferenceKey = "passluma.generator-preferences.v1";
const defaults = { options: DEFAULT_PASSWORD_OPTIONS, passphrase: false };

function parsePreferences(value: unknown): typeof defaults {
  if (
    !value ||
    typeof value !== "object" ||
    !("options" in value) ||
    !("passphrase" in value)
  )
    return defaults;
  const options = value.options as PasswordGeneratorOptions | undefined;
  if (
    !options ||
    !Number.isInteger(options.length) ||
    options.length < MIN_GENERATED_PASSWORD_LENGTH ||
    options.length > MAX_GENERATED_PASSWORD_LENGTH ||
    !(
      [
        "uppercase",
        "lowercase",
        "numbers",
        "symbols",
        "excludeAmbiguous",
      ] as const
    ).every((key) => typeof options[key] === "boolean") ||
    !getCharacterSets(options).length ||
    typeof value.passphrase !== "boolean"
  )
    return defaults;
  return { options, passphrase: value.passphrase };
}

export function VaultPasswordGenerator(
  props: Pick<
    ComponentProps<typeof PasswordGeneratorPanel>,
    "className" | "compact" | "onCopyPassword" | "onUsePassword"
  >,
) {
  const [preferences, setPreferences] = useState<typeof defaults>();
  const [history, setHistory] = useState<string[]>([]);
  const [historyError, setHistoryError] = useState(false);
  useEffect(() => {
    let active = true;
    void browser.storage.local.get(preferenceKey).then(
      (result) => {
        if (active) setPreferences(parsePreferences(result[preferenceKey]));
      },
      () => {
        if (active) setPreferences(defaults);
      },
    );
    void requestVault({ action: "password-history" })
      .then((result) => {
        if (active && "passwordHistory" in result)
          setHistory(result.passwordHistory);
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, []);
  if (!preferences) return <p role="status">Loading generator…</p>;
  return (
    <>
      <PasswordGeneratorPanel
        {...props}
        initialOptions={preferences.options}
        initialPassphrase={preferences.passphrase}
        onPreferences={(options, passphrase) => {
          void browser.storage.local
            .set({ [preferenceKey]: { options, passphrase } })
            .catch(() => {});
        }}
        onGenerated={(value) => {
          void requestVault({ action: "password-history", generated: value })
            .then((result) => {
              if (!("passwordHistory" in result))
                throw new Error("History unavailable");
              setHistory(result.passwordHistory);
              setHistoryError(false);
            })
            .catch(() => setHistoryError(true));
        }}
        history={history}
      />
      {historyError && (
        <p role="status" className="text-sm text-muted">
          Couldn’t save generator history.
        </p>
      )}
    </>
  );
}
