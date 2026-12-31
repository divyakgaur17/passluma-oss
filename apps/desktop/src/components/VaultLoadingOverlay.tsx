import { useEffect, useState } from "react";
import passlumaLogo from "../assets/passluma-app-icon.png";

const SETUP_MESSAGES = [
  "Securing your connection...",
  "Setting up your encrypted vault...",
  "Preparing your local database...",
  "Unlocking your items privately on this device...",
  "Almost ready...",
];

export type VaultLoadingOverlayProps = {
  visible: boolean;
  /** When true, fills the current relative container instead of the full window. */
  contained?: boolean;
};

/**
 * Desktop counterpart of `apps/mobile/src/components/VaultLoadingOverlay.tsx`:
 * PassLuma app emblem, calm teal spinner, and rotating encrypted-vault status copy.
 */
export function VaultLoadingOverlay({
  visible,
  contained = false,
}: VaultLoadingOverlayProps) {
  const [step, setStep] = useState(0);
  const [fading, setFading] = useState(false);

  useEffect(() => {
    if (!visible) {
      setStep(0);
      setFading(false);
      return;
    }
    let fadeTimer: ReturnType<typeof setTimeout> | undefined;
    const timer = setInterval(() => {
      setFading(true);
      fadeTimer = setTimeout(() => {
        setStep((prev) =>
          prev < SETUP_MESSAGES.length - 1
            ? prev + 1
            : SETUP_MESSAGES.length - 1,
        );
        setFading(false);
      }, 220);
    }, 2600);
    return () => {
      clearInterval(timer);
      if (fadeTimer !== undefined) clearTimeout(fadeTimer);
    };
  }, [visible]);

  if (!visible) return null;

  return (
    <div
      role="status"
      aria-live="polite"
      aria-label="Loading your encrypted vault"
      className={`${
        contained ? "absolute inset-0 z-10" : "fixed inset-0 z-[999]"
      } flex flex-col items-center justify-center bg-[var(--background)] px-8 select-none`}
    >
      {!contained && (
        <div className="pl-desktop-drag absolute inset-x-0 top-0 h-12" />
      )}

      <div className="flex flex-col items-center text-center">
        <img
          src={passlumaLogo}
          alt="PassLuma"
          draggable={false}
          className="mb-8 h-[92px] w-[92px] rounded-[24px] object-contain shadow-[0_12px_32px_rgb(0_0_0/0.32)]"
        />

        <span
          aria-hidden="true"
          className="pl-passluma-spinner mb-[22px] inline-block h-9 w-9 rounded-full"
        />

        <div
          className={`mb-2.5 min-h-[24px] text-[16px] font-semibold text-[var(--text-heading)] transition-opacity duration-250 ${
            fading ? "opacity-0" : "opacity-100"
          }`}
        >
          {SETUP_MESSAGES[step]}
        </div>

        <p className="text-[13px] leading-[19px] text-[var(--text-muted)]">
          Everything stays end-to-end encrypted.
          <br />
          Only you hold the key.
        </p>
      </div>
    </div>
  );
}
