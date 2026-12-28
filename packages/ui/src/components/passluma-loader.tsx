import type { CSSProperties } from "react";
import { cn } from "../lib/utils";

export type PassLumaLoaderSize = "sm" | "md" | "lg";

const MARK_SIZE: Record<PassLumaLoaderSize, number> = {
  sm: 28,
  md: 42,
  lg: 56,
};

const SHEEN_STYLE: CSSProperties = {
  maskImage: 'url("/icons/passluma-128.png")',
  WebkitMaskImage: 'url("/icons/passluma-128.png")',
};

export function PassLumaLoader({
  label = "Opening your vault…",
  size = "lg",
  fullScreen = false,
  className,
}: {
  label?: string;
  size?: PassLumaLoaderSize;
  fullScreen?: boolean;
  className?: string;
}) {
  const markSize = MARK_SIZE[size];
  const loader = (
    <div className={cn("pl-loader", `pl-loader--${size}`)}>
      <span className="pl-loader-aura" aria-hidden="true" />
      <progress className="pl-loader-ring" aria-label={label} />
      <span className="pl-loader-mark" aria-hidden="true">
        <img
          src="/icons/passluma-128.png"
          width={markSize}
          height={markSize}
          alt=""
        />
        <span className="pl-loader-sheen" style={SHEEN_STYLE} />
      </span>
      <span role="status" className="sr-only">
        {label}
      </span>
    </div>
  );

  if (fullScreen) {
    return <div className={cn("pl-loader-screen", className)}>{loader}</div>;
  }

  return <div className={cn("pl-loader-inline", className)}>{loader}</div>;
}
