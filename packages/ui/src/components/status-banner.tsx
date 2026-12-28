import type { ReactNode } from "react";
import { AlertCircle, CheckCircle2, Info } from "lucide-react";
import { cn } from "../lib/utils";

export function StatusBanner({
  tone = "info",
  children,
  className,
}: {
  tone?: "info" | "success" | "warning" | "danger";
  children: ReactNode;
  className?: string;
}) {
  const isAlert = tone === "danger";
  const Icon =
    tone === "danger" ? AlertCircle : tone === "success" ? CheckCircle2 : Info;

  const toneClass =
    tone === "danger"
      ? "bg-danger-soft text-danger-text border-danger-text/30"
      : tone === "success"
        ? "bg-success-soft text-success-text border-success-text/25"
        : tone === "warning"
          ? "bg-warning-soft text-warning-text border-warning-text/25"
          : "bg-accent-soft text-accent-text border-accent-text/25";

  return (
    <div
      role={isAlert ? "alert" : "status"}
      className={cn(
        "flex items-start gap-2.5 rounded-md border px-3 py-2 text-sm",
        toneClass,
        className,
      )}
    >
      <Icon className="h-4 w-4 shrink-0 mt-0.5" aria-hidden="true" />
      <div className="min-w-0 flex-1">{children}</div>
    </div>
  );
}
