import { evaluatePasswordStrength } from "@passluma/vault-core";
import { cn } from "../lib/utils";

const SEGMENT_TONES = [
  "bg-danger-text",
  "bg-danger-text",
  "bg-warning-text",
  "bg-accent-text",
  "bg-success-text",
] as const;

export function PasswordStrengthMeter({
  password,
  mode = "credential",
  className,
}: {
  password: string;
  mode?: "credential" | "master";
  className?: string;
}) {
  const result = evaluatePasswordStrength(password, mode);
  const activeCount = password ? result.score + 1 : 0;
  const barTone = SEGMENT_TONES[result.score];

  return (
    <div className={cn("space-y-1.5", className)}>
      <div className="flex items-center justify-between gap-2 text-xs">
        <span className="font-medium text-fg">
          Strength: {password ? result.label : "Not entered"}
        </span>
        {password && (
          <span className="text-muted tabular-nums">
            ~{result.entropyBits} bits
          </span>
        )}
      </div>
      <div aria-hidden="true" className="grid grid-cols-5 gap-1">
        {[0, 1, 2, 3, 4].map((index) => (
          <span
            key={index}
            className={cn(
              "h-1.5 rounded-full",
              index < activeCount ? barTone : "bg-elevated",
            )}
          />
        ))}
      </div>
      <p className="text-xs text-muted m-0">{result.feedback}</p>
    </div>
  );
}
