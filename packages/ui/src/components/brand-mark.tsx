import { cn } from "../lib/utils";

export function PassLumaMark({ className, size = 28 }: {
  className?: string;
  size?: number;
  standalone?: boolean;
}) {
  return <img src="/icons/passluma-128.png" width={size} height={size} alt="" aria-hidden="true" className={cn("shrink-0", className)} />;
}
