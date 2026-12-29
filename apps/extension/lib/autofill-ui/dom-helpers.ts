import { browser } from "wxt/browser";
import type { ThemePreference } from "@passluma/vault-core";
import {
  getRegistrationContactKind,
  isEligibleAddressInput,
  isEligibleLoginInput,
  isEligiblePaymentInput,
  isRegistrationPasswordInput,
  isVerificationInput,
} from "../inline-autofill";

export type InlineSuggestion = {
  itemId: string;
  editToken?: string;
  crossOrigin?: boolean;
  title: string;
  username: string;
  identifier: string;
  email: string;
  alternateUsername?: string;
  secondaryContext?: string;
  custom?: Array<{ label: string; value: string; hidden?: boolean }>;
  matchedIdentifier?: string;
  displayLabel: string;
  initials: string;
  hasTotp?: boolean;
};

export type Verification = { code: string; expiresAt: number };

export type PersonalContactSuggestion = {
  itemId: string;
  editToken: string;
  kind: "email" | "phone" | "name";
  value: string;
  label: string;
  lastUsedAt?: number;
};

export type InlinePaymentCardSuggestion = {
  itemId: string;
  editToken: string;
  title: string;
  cardBrand: string;
  last4: string;
  cardholderName: string;
  expirationMonth: number;
  expirationYear: number;
  expired: boolean;
  cardType: string;
  lastUsedAt?: number;
};

export type InlineAddressSuggestion = {
  itemId: string;
  editToken: string;
  title: string;
  subtitle: string;
  streetLine1: string;
  streetLine2: string;
  city: string;
  state: string;
  postalCode: string;
  country: string;
  lastUsedAt?: number;
};

export type BadgeAvailability = {
  state: "unlocked" | "locked" | "paused";
  hasLogin: boolean;
  hasTotp: boolean;
  hasEmail: boolean;
  hasPhone: boolean;
  hasName: boolean;
  hasPaymentCard: boolean;
  hasAddress: boolean;
};

export const isTopLevelWindow = () => window === window.top;

export const eligible = (input: HTMLInputElement) =>
  isTopLevelWindow()
    ? isEligibleLoginInput(input) ||
      isVerificationInput(input) ||
      isRegistrationPasswordInput(input) ||
      getRegistrationContactKind(input, document) !== null ||
      isEligiblePaymentInput(input, document) ||
      isEligibleAddressInput(input, document)
    : isEligiblePaymentInput(input, document);

export type SuggestionsReply = { theme: ThemePreference } & (
  | { state: "locked"; lockedPromptDismissed?: boolean }
  | { state: "paused" }
  | {
      state: "unlocked";
      mode?: "login" | "personal" | "payment" | "address";
      items: InlineSuggestion[];
      contacts?: PersonalContactSuggestion[];
      cards?: InlinePaymentCardSuggestion[];
      addresses?: InlineAddressSuggestion[];
      generatedPassword?: string;
      crossOriginFrame?: boolean;
      generation: number;
    }
);

export type PasswordPromptCandidate = {
  itemId: string;
  editToken: string;
  title: string;
  identifier: string;
  displayLabel: string;
  initials: string;
  lastUsedAt?: string;
};

export type PasswordPromptReply =
  | { state: "none"; theme: ThemePreference }
  | {
      state: "prompt";
      theme: ThemePreference;
      promptId: string;
      password: string;
      username: string;
      hostname: string;
      candidates: PasswordPromptCandidate[];
    }
  | {
      state: "confirmation";
      theme: ThemePreference;
      kind: "updated" | "saved";
      itemId: string;
      title: string;
      username: string;
      hostname: string;
      weakPassword?: boolean;
      compromisedPassword?: boolean;
    };

export const paths = {
  mark: "",
  search: "M15.5 15.5 20 20 M17 11a6 6 0 1 1-12 0 6 6 0 0 1 12 0Z",
  settings: "M5 7h4m4 0h6M9 4v6m-4 7h8m4 0h2m-2-3v6",
  more: "M5 12h.01m6.99 0h.01m6.99 0h.01",
  back: "M19 12H5m0 0 6-6m-6 6 6 6",
  edit: "m5 16-1 4 4-1L19 8l-3-3L5 16Zm9-9 3 3",
  close: "M18 6 6 18M6 6l12 12",
  plus: "M12 5v14M5 12h14",
  info: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18ZM12 11v5M12 8h.01",
  mail: "M4 7a2 2 0 0 1 2-2h12a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V7Zm.5-.5L12 12l7.5-5.5",
  user: "M19 20a7 7 0 0 0-14 0M12 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8Z",
  phone:
    "M20 15.9v2.4a1.6 1.6 0 0 1-1.7 1.6 15.8 15.8 0 0 1-6.9-2.5 15.6 15.6 0 0 1-4.8-4.8A15.8 15.8 0 0 1 4.1 5.7 1.6 1.6 0 0 1 5.7 4h2.4a1.6 1.6 0 0 1 1.6 1.4c.1.8.3 1.5.6 2.2a1.6 1.6 0 0 1-.4 1.7L8.9 10.3a12.8 12.8 0 0 0 4.8 4.8l1-1a1.6 1.6 0 0 1 1.7-.4c.7.3 1.4.5 2.2.6a1.6 1.6 0 0 1 1.4 1.6Z",
  eye: "M2.5 12s3.5-6.5 9.5-6.5S21.5 12 21.5 12s-3.5 6.5-9.5 6.5S2.5 12 2.5 12Zm9.5 3a3 3 0 1 0 0-6 3 3 0 0 0 0 6Z",
  eyeOff:
    "M3 3l18 18M10.6 10.6a2.5 2.5 0 0 0 3.4 3.4M9.9 5.2A9.8 9.8 0 0 1 12 5c6 0 9.5 7 9.5 7a16.8 16.8 0 0 1-3.1 4.1M6.4 6.4A16.5 16.5 0 0 0 2.5 12s3.5 7 9.5 7c1.6 0 3-.4 4.2-1",
  lock: "M7 11V8a5 5 0 0 1 10 0v3m-9 0h8a2 2 0 0 1 2 2v6a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2v-6a2 2 0 0 1 2-2Z",
  home: "M3 10.5 12 3l9 7.5V20a1 1 0 0 1-1 1h-5v-6H9v6H4a1 1 0 0 1-1-1v-9.5Z",
  chevronDown: "m6 9 6 6 6-6",
  chevronRight: "m9 6 6 6-6 6",
  refresh:
    "M20 11a8 8 0 0 0-14.9-3M4 4v4h4M4 13a8 8 0 0 0 14.9 3M20 20v-4h-4",
  passkey:
    "M10 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8Zm-6 9a6 6 0 0 1 11.2-3M17.5 15a2.5 2.5 0 1 0 0-5 2.5 2.5 0 0 0 0 5Zm0 0v6m0-3h2.5",
} as const;

let markBitmapPromise: Promise<ImageBitmap | null> | undefined;

export function loadOfficialMarkBitmap(): Promise<ImageBitmap | null> {
  markBitmapPromise ??= fetch(browser.runtime.getURL("/icons/passluma-32.png"))
    .then((res) => (res.ok ? res.blob() : null))
    .then((blob) =>
      blob && typeof createImageBitmap === "function"
        ? createImageBitmap(blob)
        : null,
    )
    .catch(() => null);
  return markBitmapPromise;
}

export function createCanvasMarkFallback(): HTMLCanvasElement {
  const canvas = document.createElement("canvas");
  canvas.width = 32;
  canvas.height = 32;
  canvas.setAttribute("aria-hidden", "true");
  void loadOfficialMarkBitmap().then((bitmap) => {
    if (!bitmap || !canvas.isConnected) return;
    const ctx = canvas.getContext("2d");
    if (ctx) {
      ctx.clearRect(0, 0, canvas.width, canvas.height);
      ctx.drawImage(bitmap, 0, 0, canvas.width, canvas.height);
    }
  });
  return canvas;
}

export function icon(
  name: keyof typeof paths,
): SVGSVGElement | HTMLImageElement | HTMLCanvasElement {
  if (name === "mark") {
    const image = document.createElement("img");
    image.src = browser.runtime.getURL("/icons/passluma-32.png");
    image.width = 18;
    image.height = 18;
    image.alt = "";
    // If a strict iframe img-src CSP blocks <img>, render the exact same PNG via <canvas>.
    image.addEventListener(
      "error",
      () => {
        if (image.isConnected) {
          image.replaceWith(createCanvasMarkFallback());
        }
      },
      { once: true },
    );
    return image;
  }
  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  svg.setAttribute("width", "18");
  svg.setAttribute("height", "18");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("fill", "none");
  svg.setAttribute("aria-hidden", "true");
  const path = document.createElementNS(ns, "path");
  path.setAttribute("d", paths[name]);
  path.setAttribute("stroke", "currentColor");
  path.setAttribute("stroke-width", name === "more" ? "3" : "1.8");
  path.setAttribute("stroke-linejoin", "round");
  path.setAttribute("stroke-linecap", "round");
  svg.append(path);
  return svg;
}

export function node<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  className: string,
  text?: string,
): HTMLElementTagNameMap[K] {
  const element = document.createElement(tag);
  element.className = className;
  if (text !== undefined) element.textContent = text;
  return element;
}

export function button(
  className: string,
  label: string,
  symbol?: keyof typeof paths,
) {
  const control = node("button", className, symbol ? undefined : label);
  control.type = "button";
  if (symbol) {
    control.setAttribute("aria-label", label);
    control.title = label;
    control.append(icon(symbol));
  }
  return control;
}

export function onActivate(control: HTMLButtonElement, action: () => void) {
  control.addEventListener("click", (event) => {
    if (event.isTrusted && navigator.userActivation.isActive) action();
  });
}

export function visibleViewport() {
  const viewport = window.visualViewport;
  return {
    left: viewport?.offsetLeft ?? 0,
    top: viewport?.offsetTop ?? 0,
    right: (viewport?.offsetLeft ?? 0) + (viewport?.width ?? window.innerWidth),
    bottom:
      (viewport?.offsetTop ?? 0) + (viewport?.height ?? window.innerHeight),
  };
}

export function effectiveBackground(input: HTMLElement): {
  color?: string;
  dark: boolean;
} {
  let hasGradient = false;
  for (
    let element: HTMLElement | null = input;
    element;
    element = element.parentElement
  ) {
    const css = getComputedStyle(element);
    if (css.backgroundImage !== "none") {
      hasGradient = true;
    }
    const channels = css.backgroundColor.match(/[\d.]+/g)?.map(Number);
    if (!channels || channels.length < 3 || (channels[3] ?? 1) < 0.5) continue;
    const [r = 0, g = 0, b = 0] = channels;
    return {
      ...(!hasGradient
        ? {
            color:
              (channels[3] ?? 1) >= 0.99
                ? css.backgroundColor
                : `rgb(${r} ${g} ${b})`,
          }
        : {}),
      dark: 0.2126 * r + 0.7152 * g + 0.0722 * b < 128,
    };
  }
  return { dark: false };
}
