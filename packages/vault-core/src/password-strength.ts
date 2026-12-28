import { ZxcvbnFactory } from "@zxcvbn-ts/core";
import {
  adjacencyGraphs,
  dictionary as commonDictionary,
} from "@zxcvbn-ts/language-common";
import {
  dictionary as enDictionary,
  translations as enTranslations,
} from "@zxcvbn-ts/language-en";
import {
  MIN_MASTER_PASSWORD_LENGTH,
  validMasterPassword,
  validNewMasterPassword,
} from "@passluma/crypto";

export type PasswordStrengthScore = 0 | 1 | 2 | 3 | 4;

export type PasswordStrengthResult = {
  score: PasswordStrengthScore;
  label: "Very weak" | "Weak" | "Fair" | "Strong" | "Very strong";
  entropyBits: number;
  feedback: string;
};

export type PasswordPatternFindings = {
  strength: PasswordStrengthResult;
  isCommon: boolean;
  isSequential: boolean;
  isPredictable: boolean;
};

export const MIN_MASTER_PASSWORD_SCORE: PasswordStrengthScore = 3;

let cachedZxcvbnEngine: ZxcvbnFactory | null = null;

function getZxcvbnEngine(): ZxcvbnFactory {
  if (!cachedZxcvbnEngine) {
    cachedZxcvbnEngine = new ZxcvbnFactory({
      graphs: adjacencyGraphs,
      dictionary: {
        ...commonDictionary,
        ...enDictionary,
      },
      translations: enTranslations,
    });
  }
  return cachedZxcvbnEngine;
}

const STRENGTH_LABELS: Record<
  PasswordStrengthScore,
  PasswordStrengthResult["label"]
> = {
  0: "Very weak",
  1: "Weak",
  2: "Fair",
  3: "Strong",
  4: "Very strong",
};

function hasSequentialRun(password: string, minRun = 4): boolean {
  const lower = password.toLowerCase();
  if (lower.length < minRun) return false;
  let asc = 1;
  let desc = 1;
  for (let i = 1; i < lower.length; i++) {
    const prev = lower.charCodeAt(i - 1);
    const curr = lower.charCodeAt(i);
    const isAlphaNum =
      (prev >= 48 && prev <= 57 && curr >= 48 && curr <= 57) ||
      (prev >= 97 && prev <= 122 && curr >= 97 && curr <= 122);
    if (isAlphaNum && curr === prev + 1) {
      asc += 1;
      desc = 1;
    } else if (isAlphaNum && curr === prev - 1) {
      desc += 1;
      asc = 1;
    } else {
      asc = 1;
      desc = 1;
    }
    if (asc >= minRun || desc >= minRun) return true;
  }
  return false;
}

export function inspectPasswordPatterns(
  password: string,
  userInputs: readonly string[] = [],
  mode: "credential" | "master" = "credential",
): PasswordPatternFindings {
  if (!password) {
    return {
      strength: {
        score: 0,
        label: "Very weak",
        entropyBits: 0,
        feedback:
          mode === "master"
            ? `Use at least ${MIN_MASTER_PASSWORD_LENGTH} characters. A longer, unique passphrase is stronger.`
            : "Enter or generate a password.",
      },
      isCommon: false,
      isSequential: false,
      isPredictable: false,
    };
  }

  if (!validMasterPassword(password)) {
    return {
      strength: {
        score: 0,
        label: "Very weak",
        entropyBits: 0,
        feedback:
          "Password exceeds maximum length or contains invalid characters.",
      },
      isCommon: false,
      isSequential: false,
      isPredictable: false,
    };
  }

  const length = [...password].length;
  const cleanedInputs = [
    "passluma",
    "PassLuma",
    ...userInputs.filter((v) => v.trim().length >= 3).slice(0, 12),
  ];
  const evaluation = getZxcvbnEngine().check(password, cleanedInputs);
  const entropyBits = Math.max(
    0,
    Math.round(evaluation.guessesLog10 * Math.log2(10)),
  );
  const rawScore = Math.min(
    4,
    Math.max(0, evaluation.score),
  ) as PasswordStrengthScore;

  let isCommon = false;
  let isSequential = hasSequentialRun(password, 4);
  let isPredictable = false;

  for (const match of evaluation.sequence) {
    const tokenLen = match.token.length;
    const coverage = length > 0 ? tokenLen / length : 0;
    if (
      match.pattern === "sequence" &&
      (tokenLen >= 4 || (tokenLen >= 3 && coverage >= 0.25))
    ) {
      isSequential = true;
    }
    if (match.pattern === "dictionary") {
      const dictName = String(match.dictionaryName ?? "").toLowerCase();
      const rank = typeof match.rank === "number" ? match.rank : Infinity;
      if (dictName === "userinputs" && tokenLen >= 3) {
        isPredictable = true;
      } else if (
        (dictName.includes("password") && rank <= 10_000 && coverage >= 0.5) ||
        (rank <= 1_000 && coverage >= 0.65 && rawScore <= 2)
      ) {
        isCommon = true;
      }
    }
    if (
      (match.pattern === "spatial" ||
        match.pattern === "repeat" ||
        match.pattern === "date") &&
      coverage >= 0.45 &&
      rawScore <= 2
    ) {
      isPredictable = true;
    }
  }

  if (mode === "master" && !validNewMasterPassword(password)) {
    const capped = (rawScore > 1 ? 1 : rawScore) as PasswordStrengthScore;
    return {
      strength: {
        score: capped,
        label: STRENGTH_LABELS[capped],
        entropyBits,
        feedback: `Use at least ${MIN_MASTER_PASSWORD_LENGTH} characters (${length}/${MIN_MASTER_PASSWORD_LENGTH}). Longer passphrases resist offline guessing.`,
      },
      isCommon,
      isSequential,
      isPredictable,
    };
  }

  const zxcvbnHint =
    evaluation.feedback.warning || evaluation.feedback.suggestions[0] || "";

  let feedback: string;
  if (zxcvbnHint && rawScore < 3) {
    feedback = zxcvbnHint;
  } else if (rawScore <= 1) {
    feedback =
      mode === "master"
        ? "Add more unrelated words or mix character types to strengthen your passphrase."
        : "Increase length or mix character types for stronger protection.";
  } else if (rawScore === 2) {
    feedback =
      mode === "master"
        ? "Too predictable for a master password. Add another word or unique characters to reach Strong."
        : "Acceptable, though a longer password adds margin against brute force.";
  } else if (rawScore === 3) {
    feedback = "Strong password with solid entropy.";
  } else {
    feedback = "Very strong password.";
  }

  return {
    strength: {
      score: rawScore,
      label: STRENGTH_LABELS[rawScore],
      entropyBits,
      feedback,
    },
    isCommon,
    isSequential,
    isPredictable,
  };
}

export function evaluatePasswordStrength(
  password: string,
  mode: "credential" | "master" = "credential",
  userInputs: readonly string[] = [],
): PasswordStrengthResult {
  return inspectPasswordPatterns(password, userInputs, mode).strength;
}

export function validateMasterPasswordStrength(
  password: string,
):
  | { ok: true; strength: PasswordStrengthResult }
  | { ok: false; message: string; strength: PasswordStrengthResult } {
  const strength = evaluatePasswordStrength(password, "master");
  if (!validMasterPassword(password)) {
    return {
      ok: false,
      message:
        "Master password exceeds length limits or contains invalid Unicode.",
      strength,
    };
  }
  if (!validNewMasterPassword(password)) {
    return {
      ok: false,
      message: `Use at least ${MIN_MASTER_PASSWORD_LENGTH} characters for your master password.`,
      strength,
    };
  }
  if (strength.score < MIN_MASTER_PASSWORD_SCORE) {
    return {
      ok: false,
      message: `Choose a stronger master password (Strong or Very strong required). ${strength.feedback}`,
      strength,
    };
  }
  return { ok: true, strength };
}
