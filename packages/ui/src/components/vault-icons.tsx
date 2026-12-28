import type { SVGProps } from "react";
import { cn } from "../lib/utils";

export type VaultIconProps = SVGProps<SVGSVGElement>;

function VaultIconBase({
  className,
  children,
  ...props
}: VaultIconProps) {
  return (
    <svg
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.65}
      strokeLinecap="round"
      strokeLinejoin="round"
      className={cn("pl-icon", className)}
      {...props}
    >
      {children}
    </svg>
  );
}

/** Closed padlock for Logins. */
export function VaultLockIcon(props: VaultIconProps) {
  return (
    <VaultIconBase {...props}>
      <path d="M8.25 10V7.5a3.75 3.75 0 0 1 7.5 0V10" />
      <rect x="5" y="10" width="14" height="10.25" rx="2.5" />
      <circle cx="12" cy="14.5" r="1.1" fill="currentColor" stroke="none" />
      <path d="M12 15.4v1.9" />
    </VaultIconBase>
  );
}

/** Person + key silhouette for Passkeys (FIDO2). */
export function VaultPasskeyIcon(props: VaultIconProps) {
  return (
    <VaultIconBase {...props}>
      <circle cx="9.25" cy="7.5" r="3" />
      <path d="M3.75 19.25a5.5 5.5 0 0 1 9.15-4.1" />
      <circle cx="17.25" cy="13.25" r="2.2" />
      <path d="M17.25 15.45v4.8" />
      <path d="M17.25 18.1h2.25" />
      <path d="M17.25 19.9h1.75" />
    </VaultIconBase>
  );
}

/** Horizontal card with magnetic stripe for Payments. */
export function VaultPaymentIcon(props: VaultIconProps) {
  return (
    <VaultIconBase {...props}>
      <rect x="2.75" y="5.25" width="18.5" height="13.5" rx="2.25" />
      <path d="M2.75 9.75h18.5" />
      <path d="M6.25 14.5h3.5" />
      <path d="M12.5 14.5h1.5" />
    </VaultIconBase>
  );
}

/** Clean chamfered note page with minimal keyhole notch for Secure Notes. */
export function VaultSecureNoteIcon(props: VaultIconProps) {
  return (
    <VaultIconBase {...props}>
      <path d="M6.25 3.75h7.85l4.15 4.15v11.35a1 1 0 0 1-1 1H6.25a1 1 0 0 1-1-1V4.75a1 1 0 0 1 1-1Z" />
      <circle cx="11.75" cy="11.5" r="1.05" fill="currentColor" stroke="none" />
      <path d="M11.75 12.4v2.6" />
    </VaultIconBase>
  );
}

/** Clean person outline for Personal Info. */
export function VaultPersonalInfoIcon(props: VaultIconProps) {
  return (
    <VaultIconBase {...props}>
      <circle cx="12" cy="8" r="3.5" />
      <path d="M4.75 19.75a7.25 7.25 0 0 1 14.5 0" />
    </VaultIconBase>
  );
}

/** Horizontal ID card with portrait and detail lines for IDs. */
export function VaultIdCardIcon(props: VaultIconProps) {
  return (
    <VaultIconBase {...props}>
      <rect x="2.75" y="5.25" width="18.5" height="13.5" rx="2.25" />
      <circle cx="8.25" cy="10.75" r="1.55" />
      <path d="M5.75 15.25a2.6 2.6 0 0 1 5 0" />
      <path d="M13.5 10.25h4.5" />
      <path d="M13.5 13.75h3.25" />
    </VaultIconBase>
  );
}

/** Crisp 5-point star for Favorites. */
export function VaultFavoritesIcon(props: VaultIconProps) {
  return (
    <VaultIconBase {...props}>
      <path d="M12 3.75l2.45 4.97 5.48.8-3.96 3.86.93 5.47L12 16.27l-4.9 2.58.93-5.47-3.96-3.86 5.48-.8L12 3.75Z" />
    </VaultIconBase>
  );
}

/** People / collaborative sharing icon for Sharing Center. */
export function VaultSharingIcon(props: VaultIconProps) {
  return (
    <VaultIconBase {...props}>
      <circle cx="9.25" cy="8.25" r="3" />
      <path d="M3.75 19.25a5.5 5.5 0 0 1 11 0" />
      <circle cx="16.5" cy="9.5" r="2.05" />
      <path d="M16.75 14a4.1 4.1 0 0 1 3.5 4.25" />
    </VaultIconBase>
  );
}

/** ECG heartbeat pulse line for Password Health. */
export function VaultHealthPulseIcon(props: VaultIconProps) {
  return (
    <VaultIconBase {...props}>
      <path d="M3 12.25h4.25l2.1-6 3.85 11.5 2.25-5.5H21" />
    </VaultIconBase>
  );
}

/** Sleek horizontal key for Password Generator. */
export function VaultGeneratorIcon(props: VaultIconProps) {
  return (
    <VaultIconBase {...props}>
      <circle cx="7.75" cy="12" r="3.4" />
      <path d="M11.15 12h9.6" />
      <path d="M17.5 12v2.9" />
      <path d="M20.25 12v2.1" />
    </VaultIconBase>
  );
}

/** Vertical binder / tabbed collection icon for Collections. */
export function VaultCollectionIcon(props: VaultIconProps) {
  return (
    <VaultIconBase {...props}>
      <rect x="4" y="4.25" width="16" height="15.5" rx="2" />
      <path d="M9.25 4.25v15.5" />
      <path d="M12.75 9.25h3.75" />
      <path d="M12.75 13h2.75" />
    </VaultIconBase>
  );
}

/** Multi-section divider icon for All Collections. */
export function VaultAllCollectionsIcon(props: VaultIconProps) {
  return (
    <VaultIconBase {...props}>
      <rect x="3.75" y="4.25" width="16.5" height="15.5" rx="2" />
      <path d="M9.25 4.25v15.5" />
      <path d="M14.75 4.25v15.5" />
    </VaultIconBase>
  );
}

/** Crisp magnifying glass for Search. */
export function VaultSearchIcon(props: VaultIconProps) {
  return (
    <VaultIconBase {...props}>
      <circle cx="10.75" cy="10.75" r="6.25" />
      <path d="M15.4 15.4L20 20" />
    </VaultIconBase>
  );
}

/** Balanced notification bell for Notifications. */
export function VaultBellIcon(props: VaultIconProps) {
  return (
    <VaultIconBase {...props}>
      <path d="M18 14.5V10a6 6 0 1 0-12 0v4.5L4.5 16.75h15L18 14.5Z" />
      <path d="M9.75 19.5a2.35 2.35 0 0 0 4.5 0" />
    </VaultIconBase>
  );
}

/** Clean settings gear. */
export function VaultSettingsIcon(props: VaultIconProps) {
  return (
    <VaultIconBase {...props}>
      <circle cx="12" cy="12" r="2.85" />
      <path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09a1.65 1.65 0 0 0-1.08-1.51 1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09a1.65 1.65 0 0 0 1.51-1.08 1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1Z" />
    </VaultIconBase>
  );
}

/** Crisp tray + downward arrow for Import data. */
export function VaultImportIcon(props: VaultIconProps) {
  return (
    <VaultIconBase {...props}>
      <path d="M4.25 14.25v3.25a2 2 0 0 0 2 2h11.5a2 2 0 0 0 2-2v-3.25" />
      <path d="M12 4.25v10" />
      <path d="M8.5 10.75L12 14.25l3.5-3.5" />
    </VaultIconBase>
  );
}

/** Classical bank columns for Bank Accounts. */
export function VaultBankIcon(props: VaultIconProps) {
  return (
    <VaultIconBase {...props}>
      <path d="M3.5 9.25L12 4.5l8.5 4.75H3.5Z" />
      <path d="M6.25 9.75v7.5" />
      <path d="M10.1 9.75v7.5" />
      <path d="M13.9 9.75v7.5" />
      <path d="M17.75 9.75v7.5" />
      <path d="M3.5 19.25h17" />
    </VaultIconBase>
  );
}

/** Minimal globe for website/login fallback. */
export function VaultGlobeIcon(props: VaultIconProps) {
  return (
    <VaultIconBase {...props}>
      <circle cx="12" cy="12" r="8.25" />
      <path d="M3.75 12h16.5" />
      <path d="M12 3.75a12.5 12.5 0 0 1 0 16.5" />
      <path d="M12 3.75a12.5 12.5 0 0 0 0 16.5" />
    </VaultIconBase>
  );
}
