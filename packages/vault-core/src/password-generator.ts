import { dicewareWords } from "./eff-diceware.js";

export type PasswordGeneratorOptions = {
  length: number;
  uppercase: boolean;
  lowercase: boolean;
  numbers: boolean;
  symbols: boolean;
  excludeAmbiguous: boolean;
};

export const DEFAULT_PASSWORD_OPTIONS: PasswordGeneratorOptions = {
  length: 16,
  uppercase: true,
  lowercase: true,
  numbers: true,
  symbols: true,
  excludeAmbiguous: true,
};

export const MIN_GENERATED_PASSWORD_LENGTH = 4;
export const MAX_GENERATED_PASSWORD_LENGTH = 128;

const UPPER_ALL = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const UPPER_UNAMBIGUOUS = "ABCDEFGHJKLMNPQRSTUVWXYZ";
const LOWER_ALL = "abcdefghijklmnopqrstuvwxyz";
const LOWER_UNAMBIGUOUS = "abcdefghijkmnpqrstuvwxyz";
const NUMBERS_ALL = "0123456789";
const NUMBERS_UNAMBIGUOUS = "23456789";
const SYMBOLS_ALL = "!@#$%^&*()-_=+[]{};:,.?~";
const SYMBOLS_UNAMBIGUOUS = "!@#$%^&*()-_=+[]{}:,.?";

function nextRandomInt(max: number): number {
  if (!Number.isSafeInteger(max) || max < 1 || max > 0xffffffff) {
    throw new Error("Invalid random upper bound");
  }
  const limit = 0x1_0000_0000 - (0x1_0000_0000 % max);
  const buffer = new Uint32Array(1);
  let value: number;
  do {
    crypto.getRandomValues(buffer);
    value = buffer[0]!;
  } while (value >= limit);
  return value % max;
}

export function generatePassphrase(): string {
  return Array.from(
    { length: 6 },
    () => dicewareWords[nextRandomInt(dicewareWords.length)],
  ).join(" ");
}

export function getCharacterSets(options: PasswordGeneratorOptions): string[] {
  const sets: string[] = [];
  if (options.uppercase) {
    sets.push(options.excludeAmbiguous ? UPPER_UNAMBIGUOUS : UPPER_ALL);
  }
  if (options.lowercase) {
    sets.push(options.excludeAmbiguous ? LOWER_UNAMBIGUOUS : LOWER_ALL);
  }
  if (options.numbers) {
    sets.push(options.excludeAmbiguous ? NUMBERS_UNAMBIGUOUS : NUMBERS_ALL);
  }
  if (options.symbols) {
    sets.push(options.excludeAmbiguous ? SYMBOLS_UNAMBIGUOUS : SYMBOLS_ALL);
  }
  return sets;
}

export function normalizeGeneratorOptions(
  input?: Partial<PasswordGeneratorOptions>,
): PasswordGeneratorOptions {
  const merged: PasswordGeneratorOptions = {
    ...DEFAULT_PASSWORD_OPTIONS,
    ...input,
  };
  const rawLength = Number.isFinite(merged.length)
    ? merged.length
    : DEFAULT_PASSWORD_OPTIONS.length;
  const length = Math.min(
    MAX_GENERATED_PASSWORD_LENGTH,
    Math.max(MIN_GENERATED_PASSWORD_LENGTH, Math.round(rawLength)),
  );
  return {
    length,
    uppercase: Boolean(merged.uppercase),
    lowercase: Boolean(merged.lowercase),
    numbers: Boolean(merged.numbers),
    symbols: Boolean(merged.symbols),
    excludeAmbiguous: Boolean(merged.excludeAmbiguous),
  };
}

export function generatePassword(
  input?: Partial<PasswordGeneratorOptions>,
): string {
  const options = normalizeGeneratorOptions(input);
  const sets = getCharacterSets(options);
  if (sets.length === 0) {
    throw new Error(
      "Select at least one character type to generate a password.",
    );
  }

  const combined = sets.join("");
  const chars: string[] = [];

  if (options.length >= sets.length) {
    for (const set of sets) {
      chars.push(set[nextRandomInt(set.length)]!);
    }
  }

  while (chars.length < options.length) {
    chars.push(combined[nextRandomInt(combined.length)]!);
  }

  // Cryptographically uniform Fisher-Yates shuffle.
  for (let i = chars.length - 1; i > 0; i--) {
    const j = nextRandomInt(i + 1);
    const tmp = chars[i]!;
    chars[i] = chars[j]!;
    chars[j] = tmp;
  }

  return chars.join("");
}
