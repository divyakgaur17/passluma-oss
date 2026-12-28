import {
  createContext,
  useContext,
  useState,
  type CSSProperties,
  type ReactNode,
} from "react";
import {
  Code2,
  Layers,
  MapPin,
  Smartphone,
  Terminal,
  Wifi,
} from "lucide-react";
import {
  PASSLUMA_ICONS_ORIGIN,
  buildRichIconUrl,
  getSiteVisual,
  parseUrlInfo,
} from "@passluma/vault-core";
import { cn } from "../lib/utils";
import {
  VaultBankIcon,
  VaultCollectionIcon,
  VaultGeneratorIcon,
  VaultGlobeIcon,
  VaultIdCardIcon,
  VaultPasskeyIcon,
  VaultPaymentIcon,
  VaultPersonalInfoIcon,
  VaultSecureNoteIcon,
} from "./vault-icons";

export type VaultItemIconType =
  | "LOGIN"
  | "PASSKEY"
  | "SECURE_NOTE"
  | "WIFI_CREDENTIAL"
  | "SSH_KEY"
  | "API_KEY"
  | "SOFTWARE_LICENSE"
  | "CUSTOM_ITEM"
  | "PAYMENT_CARD"
  | "BANK_ACCOUNT"
  | "UPI_ACCOUNT"
  | "PERSONAL_IDENTITY"
  | "ADDRESS"
  | "GOVERNMENT_ID"
  | "COLLECTION";

export type VaultItemIconSize = "sm" | "md" | "lg" | "xl";

/**
 * Superellipse squircle paths (n ≈ 3.34, cubic Bezier k = 0.84) matching
 * Smooth continuous-curvature double-ring item badges (60% inner).
 */
export const SQUIRCLE_OUTER_PATH =
  "M 50 1.5 C 90.74 1.5 98.5 9.26 98.5 50 C 98.5 90.74 90.74 98.5 50 98.5 C 9.26 98.5 1.5 90.74 1.5 50 C 1.5 9.26 9.26 1.5 50 1.5 Z";
export const SQUIRCLE_INNER_PATH =
  "M 50 20 C 75.2 20 80 24.8 80 50 C 80 75.2 75.2 80 50 80 C 24.8 80 20 75.2 20 50 C 20 24.8 24.8 20 50 20 Z";

/** Secure Note badge swatches (gray uses default neutral token). */
export const SECURE_NOTE_COLOR_HEX: Record<string, string | undefined> = {
  blue: "#4b8fd2",
  gray: undefined,
  purple: "#8b6ce0",
  pink: "#d94e8a",
  red: "#e2614d",
  brown: "#a56e44",
  green: "#9cad27",
  orange: "#e0862b",
  yellow: "#d1a524",
};

export function getSecureNoteColorHex(
  color: string | undefined,
): string | undefined {
  return color ? SECURE_NOTE_COLOR_HEX[color] : undefined;
}

const PRIVATE_HOST_SUFFIXES = [
  ".local",
  ".localhost",
  ".internal",
  ".lan",
  ".home",
  ".corp",
  ".intranet",
  ".arpa",
];

/**
 * Checks whether a hostname looks like a public internet domain.
 * Prevents disclosing local, internal, single-label, or IP-based hostnames.
 */
export function isPublicWebsiteHostname(hostname: string): boolean {
  const normalized = hostname.trim().toLowerCase().replace(/\.$/, "");
  if (!normalized || !normalized.includes(".")) return false;
  if (normalized === "localhost") return false;
  if (normalized.startsWith("[") || /^[0-9.]+$/.test(normalized)) return false;
  if (PRIVATE_HOST_SUFFIXES.some((suffix) => normalized.endsWith(suffix))) {
    return false;
  }
  return true;
}

/**
 * Only allows local/safe raster image sources (data:image/*, blob:,
 * extension-bundled assets, or the PassLuma privacy-preserving icon proxy).
 * Never permits arbitrary remote third-party URLs.
 */
export function isSafeLocalFaviconSrc(src: string | undefined): src is string {
  if (!src) return false;
  const trimmed = src.trim();
  if (
    /^data:image\/(?:png|jpeg|webp|gif|avif|x-icon|vnd\.microsoft\.icon);base64,/i.test(
      trimmed,
    ) ||
    trimmed.startsWith("blob:") ||
    trimmed.startsWith("chrome-extension:") ||
    trimmed.startsWith("moz-extension:")
  ) {
    return true;
  }
  try {
    const parsed = new URL(trimmed);
    return (
      parsed.origin === PASSLUMA_ICONS_ORIGIN &&
      parsed.pathname === "/v1/icon"
    );
  } catch {
    return false;
  }
}

const sizeStyles: Record<
  VaultItemIconSize,
  {
    outer: string;
    icon: string;
    favicon: string;
    initials: string;
  }
> = {
  sm: {
    outer: "size-8",
    icon: "size-3.5",
    favicon: "size-[19px] rounded-[5px]",
    initials: "text-[10px]",
  },
  md: {
    outer: "size-10",
    icon: "size-4",
    favicon: "size-6 rounded-[6px]",
    initials: "text-[11px]",
  },
  lg: {
    outer: "size-[52px]",
    icon: "size-5",
    favicon: "size-8 rounded-[8px]",
    initials: "text-[13px]",
  },
  xl: {
    outer: "size-16",
    icon: "size-6",
    favicon: "size-[38px] rounded-[10px]",
    initials: "text-sm",
  },
};

const RichIconsContext = createContext(false);

export const RichIconsProvider = RichIconsContext.Provider;

export function VaultItemIcon({
  type = "LOGIN",
  title,
  url,
  faviconSrc,
  showRichIcons,
  innerBackground,
  icon,
  size = "md",
  className,
}: {
  type?: VaultItemIconType | undefined;
  title?: string | undefined;
  url?: string | undefined;
  faviconSrc?: string | undefined;
  showRichIcons?: boolean | undefined;
  innerBackground?: string | undefined;
  icon?: ReactNode | undefined;
  size?: VaultItemIconSize | undefined;
  className?: string | undefined;
}) {
  const contextRichIcons = useContext(RichIconsContext);
  const effectiveRichIcons = showRichIcons ?? contextRichIcons;
  const [failedSrc, setFailedSrc] = useState<string | null>(null);
  const styles = sizeStyles[size];

  const isOffline =
    typeof navigator !== "undefined" && navigator.onLine === false;
  const resolvedFavicon =
    faviconSrc ??
    (effectiveRichIcons && !isOffline && type === "LOGIN" && url
      ? buildRichIconUrl(url)
      : undefined);

  const safeFavicon =
    !icon &&
    type === "LOGIN" &&
    resolvedFavicon &&
    failedSrc !== resolvedFavicon &&
    isSafeLocalFaviconSrc(resolvedFavicon)
      ? resolvedFavicon
      : undefined;

  let innerContent: ReactNode;
  if (icon) {
    innerContent = icon;
  } else if (type === "LOGIN") {
    const { hostname } = parseUrlInfo(url ?? "");
    const showGlobe =
      !hostname || hostname.startsWith("[") || /^[0-9.]+$/.test(hostname);
    if (showGlobe) {
      innerContent = <VaultGlobeIcon className={styles.icon} aria-hidden="true" />;
    } else {
      const { initials } = getSiteVisual(title ?? "Login", url ?? "");
      innerContent = (
        <span className={cn("font-medium tracking-tight", styles.initials)}>
          {initials}
        </span>
      );
    }
  } else {
    const iconMap: Record<Exclude<VaultItemIconType, "LOGIN">, ReactNode> = {
      PASSKEY: <VaultPasskeyIcon className={styles.icon} aria-hidden="true" />,
      SECURE_NOTE: (
        <VaultSecureNoteIcon className={styles.icon} aria-hidden="true" />
      ),
      WIFI_CREDENTIAL: <Wifi className={styles.icon} aria-hidden="true" />,
      SSH_KEY: <Terminal className={styles.icon} aria-hidden="true" />,
      API_KEY: <Code2 className={styles.icon} aria-hidden="true" />,
      SOFTWARE_LICENSE: (
        <VaultGeneratorIcon className={styles.icon} aria-hidden="true" />
      ),
      CUSTOM_ITEM: <Layers className={styles.icon} aria-hidden="true" />,
      PAYMENT_CARD: (
        <VaultPaymentIcon className={styles.icon} aria-hidden="true" />
      ),
      BANK_ACCOUNT: <VaultBankIcon className={styles.icon} aria-hidden="true" />,
      UPI_ACCOUNT: <Smartphone className={styles.icon} aria-hidden="true" />,
      PERSONAL_IDENTITY: (
        <VaultPersonalInfoIcon className={styles.icon} aria-hidden="true" />
      ),
      ADDRESS: <MapPin className={styles.icon} aria-hidden="true" />,
      GOVERNMENT_ID: (
        <VaultIdCardIcon className={styles.icon} aria-hidden="true" />
      ),
      COLLECTION: (
        <VaultCollectionIcon className={styles.icon} aria-hidden="true" />
      ),
    };
    innerContent = iconMap[type];
  }

  const tintStyle = innerBackground
    ? ({ "--pl-item-tint": innerBackground } as CSSProperties)
    : undefined;

  return (
    <span
      aria-hidden="true"
      className={cn(
        "pl-item-icon relative inline-flex shrink-0 items-center justify-center select-none",
        styles.outer,
        className,
      )}
      style={tintStyle}
    >
      <svg
        viewBox="0 0 100 100"
        className="pointer-events-none absolute inset-0 size-full"
        aria-hidden="true"
      >
        <path
          d={SQUIRCLE_OUTER_PATH}
          className="pl-item-icon-outer"
          vectorEffect="non-scaling-stroke"
        />
        {!safeFavicon && (
          <path d={SQUIRCLE_INNER_PATH} className="pl-item-icon-inner" />
        )}
      </svg>
      {safeFavicon ? (
        <>
          <span
            aria-hidden="true"
            className="pointer-events-none absolute inset-[2px] overflow-hidden rounded-[34%]"
          >
            <img
              src={safeFavicon}
              alt=""
              decoding="async"
              referrerPolicy="no-referrer"
              className="size-full scale-[1.9] object-cover opacity-20 blur-[6px]"
            />
          </span>
          <img
            src={safeFavicon}
            alt=""
            decoding="async"
            referrerPolicy="no-referrer"
            className={cn("relative z-10 object-contain", styles.favicon)}
            onError={() => setFailedSrc(safeFavicon)}
          />
        </>
      ) : (
        <span className="relative z-10 inline-flex items-center justify-center leading-none text-item-icon-fg">
          {innerContent}
        </span>
      )}
    </span>
  );
}
