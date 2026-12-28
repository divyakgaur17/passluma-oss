import { browser } from "wxt/browser";
import type { ThemePreference } from "@passluma/vault-core";
import {
  canFillAddressField,
  canFillInlineLoginField,
  canFillPaymentField,
  extractAccountHints,
  extractClickedAccountHint,
  fillAddressFields,
  fillInlineCustomField,
  fillInlineLoginField,
  fillInlineLoginFields,
  fillPaymentCardFields,
  fillRegistrationContact,
  fillRegistrationPassword,
  fillSingleAddressField,
  fillSinglePaymentField,
  fillVerificationCode,
  findEligibleAddressInputs,
  findEligiblePaymentInputs,
  findStepIdentifierValue,
  getPersonalContactKind,
  getRegistrationContactKind,
  hasPrefilledPeerIdentifier,
  isEligibleAddressInput,
  isEligiblePaymentInput,
  isRegistrationPasswordInput,
  isStepIdentifierInput,
  isVerificationInput,
  findEligibleLoginInputs,
  INLINE_LOGIN_FIELDS,
  isEligibleLoginInput,
  isLoginErrorVisible,
  isPasswordInput,
  isSafeLoginForm,
  isSafeRegistrationContactForm,
  isSafeRegistrationPasswordForm,
  normalizeAccountHint,
  recordPasswordMutations,
  rememberPasswordInput,
  type AddressFieldKind,
  type InlineAddressFill,
  type InlineCredentialFill,
  type InlineLoginField,
  type InlinePaymentCardFill,
  type PaymentCardFieldKind,
  type RegistrationContactKind,
} from "../lib/inline-autofill";
import { currentSiteIcon } from "../lib/inline-site-icon";
import tokens from "./styles/autofill-tokens.css?inline";
import {
  INLINE_PASSKEY_BRIDGE_KEY,
  type InlineConditionalPasskeyState,
  type InlinePasskeyBridge,
} from "../lib/passkey-constants";
import styles from "./styles/inline-autofill.css?inline";

type InlineSuggestion = {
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

type Verification = { code: string; expiresAt: number };
type PersonalContactSuggestion = {
  itemId: string;
  editToken: string;
  kind: "email" | "phone" | "name";
  value: string;
  label: string;
  lastUsedAt?: number;
};
type InlinePaymentCardSuggestion = {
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
type InlineAddressSuggestion = {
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
type BadgeAvailability = {
  state: "unlocked" | "locked" | "paused";
  hasLogin: boolean;
  hasTotp: boolean;
  hasEmail: boolean;
  hasPhone: boolean;
  hasName: boolean;
  hasPaymentCard: boolean;
  hasAddress: boolean;
};
const isTopLevelWindow = () => window === window.top;
const eligible = (input: HTMLInputElement) =>
  isTopLevelWindow()
    ? isEligibleLoginInput(input) ||
      isVerificationInput(input) ||
      isRegistrationPasswordInput(input) ||
      getRegistrationContactKind(input, document) !== null ||
      isEligiblePaymentInput(input, document) ||
      isEligibleAddressInput(input, document)
    : isEligiblePaymentInput(input, document);

type SuggestionsReply = { theme: ThemePreference } & (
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

type PasswordPromptCandidate = {
  itemId: string;
  editToken: string;
  title: string;
  identifier: string;
  displayLabel: string;
  initials: string;
  lastUsedAt?: string;
};

type PasswordPromptReply =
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

const paths = {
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

function loadOfficialMarkBitmap(): Promise<ImageBitmap | null> {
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

function createCanvasMarkFallback(): HTMLCanvasElement {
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

function icon(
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

function node<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  className: string,
  text?: string,
): HTMLElementTagNameMap[K] {
  const element = document.createElement(tag);
  element.className = className;
  if (text !== undefined) element.textContent = text;
  return element;
}

function button(className: string, label: string, symbol?: keyof typeof paths) {
  const control = node("button", className, symbol ? undefined : label);
  control.type = "button";
  if (symbol) {
    control.setAttribute("aria-label", label);
    control.title = label;
    control.append(icon(symbol));
  }
  return control;
}

function onActivate(control: HTMLButtonElement, action: () => void) {
  control.addEventListener("click", (event) => {
    if (event.isTrusted && navigator.userActivation.isActive) action();
  });
}

function visibleViewport() {
  const viewport = window.visualViewport;
  return {
    left: viewport?.offsetLeft ?? 0,
    top: viewport?.offsetTop ?? 0,
    right: (viewport?.offsetLeft ?? 0) + (viewport?.width ?? window.innerWidth),
    bottom:
      (viewport?.offsetTop ?? 0) + (viewport?.height ?? window.innerHeight),
  };
}

function effectiveBackground(input: HTMLElement): {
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

export default defineContentScript({
  matches: ["https://*/*"],
  runAt: "document_idle",
  allFrames: true,
  main() {
    if (location.protocol !== "https:") return;
    const isTopFrame = window === window.top;

    const origin = location.origin;
    const host = document.createElement("div");
    host.popover = "manual";
    const shadow = host.attachShadow({ mode: "closed" });
    const sheet = new CSSStyleSheet();
    sheet.replaceSync(tokens + "\n" + styles);
    shadow.adoptedStyleSheets = [sheet];

    const root = node("div", "pl-autofill-theme");
    const dropdown = node("div", "pl-dropdown");
    const promptOverlay = node("div", "pl-prompt-overlay");
    const systemTheme = matchMedia("(prefers-color-scheme: light)");
    let theme: ThemePreference = "dark";
    const applyTheme = () => {
      root.dataset.theme =
        theme === "system" ? (systemTheme.matches ? "light" : "dark") : theme;
    };
    systemTheme.addEventListener("change", applyTheme);
    dropdown.id = "passluma-inline-autofill";
    dropdown.setAttribute("role", "dialog");
    dropdown.setAttribute("aria-label", "PassLuma autofill suggestions");
    dropdown.hidden = true;
    promptOverlay.id = "passluma-password-prompt";
    promptOverlay.setAttribute("role", "dialog");
    promptOverlay.setAttribute("aria-label", "PassLuma save or replace password");
    promptOverlay.hidden = true;
    root.append(dropdown, promptOverlay);
    shadow.append(root);

    // Isolate pointer/mouse/click events at the Shadow DOM boundary so clicking
    // PassLuma badges, Generate Password, or dropdown buttons never bubbles to
    // the host page's document/window click-outside handlers (which would
    // otherwise dismiss website login/signup modals) and never steals focus
    // from modal inputs.
    const stopBubbleToPage = (event: Event) => {
      event.stopPropagation();
    };
    const preservePageFocusAndStopBubble = (event: Event) => {
      const targetEl = event.target;
      if (
        !(targetEl instanceof HTMLInputElement) &&
        !(targetEl instanceof HTMLTextAreaElement) &&
        !(targetEl instanceof HTMLSelectElement)
      ) {
        event.preventDefault();
      }
      event.stopPropagation();
    };
    root.addEventListener("pointerdown", preservePageFocusAndStopBubble);
    root.addEventListener("mousedown", preservePageFocusAndStopBubble);
    root.addEventListener("pointerup", stopBubbleToPage);
    root.addEventListener("mouseup", stopBubbleToPage);
    root.addEventListener("click", stopBubbleToPage);
    root.addEventListener("touchstart", stopBubbleToPage, { passive: true });
    root.addEventListener("touchend", stopBubbleToPage, { passive: true });

    const badges = new Map<HTMLInputElement, HTMLButtonElement>();
    const dismissed = new WeakSet<HTMLInputElement>();
    const resizeObserver = new ResizeObserver(schedulePosition);
    const STEP_IDENTIFIER_TTL_MS = 120_000;
    let activeInput: HTMLInputElement | null = null;
    let activeSubframeAnchor:
      | {
          iframe: HTMLIFrameElement;
          frameId: number;
          frameOrigin: string;
          crossOrigin: boolean;
          inputRect: {
            left: number;
            top: number;
            right: number;
            bottom: number;
            width: number;
            height: number;
          };
        }
      | undefined;
    let paymentModeActive = false;
    let registeredPaymentFrame = false;
    let scanTimer: number | undefined;
    let positionFrame: number | undefined;
    let version = 0;
    let selecting = false;
    let vaultPort: ReturnType<typeof browser.runtime.connect> | undefined;
    let visitPaused = false;
    let lockedPromptSuppressed = false;
    let badgeAvailability: BadgeAvailability | undefined;
    let badgeStateVersion = 0;
    let backFromView: (() => void) | undefined;
    let disposeSearch: (() => void) | undefined;
    let enteredIdentifier: { value: string; expiresAt: number } | undefined;
    let lastSentStepIdentifier: string | undefined;
    let filledStepSelection:
      | { input: HTMLInputElement; value: string }
      | undefined;
    let stagedGenerated:
      | {
          input: HTMLInputElement;
          form: HTMLFormElement | null;
          password: string;
          username?: string;
        }
      | undefined;
    let confirmationTimer: number | undefined;
    let activePromptId: string | undefined;

    function clearConfirmationTimer() {
      if (confirmationTimer !== undefined) {
        clearTimeout(confirmationTimer);
        confirmationTimer = undefined;
      }
    }

    function hidePromptOverlay() {
      clearConfirmationTimer();
      activePromptId = undefined;
      promptOverlay.hidden = true;
      promptOverlay.replaceChildren();
    }

    function makeSiteAvatar(
      initials: string,
      bitmap: ReturnType<typeof currentSiteIcon>,
    ) {
      const avatar = node("span", "pl-avatar");
      const inner = node("span", "pl-avatar-inner", initials);
      avatar.append(inner);
      avatar.setAttribute("aria-hidden", "true");
      void bitmap.then((image) => {
        if (!image || !avatar.isConnected) return;
        const canvas = document.createElement("canvas");
        canvas.width = image.width;
        canvas.height = image.height;
        const drawing = canvas.getContext("2d");
        if (drawing) {
          drawing.drawImage(image, 0, 0);
          avatar.replaceChildren(canvas);
        }
      });
      return avatar;
    }

    function openVaultItem(itemId: string, edit = false) {
      void browser.runtime
        .sendMessage({
          passLumaOpenVault: edit ? { itemId, edit: true } : { itemId },
        })
        .catch(() => {});
    }

    function createCountdownPie(durationMs: number) {
      const SVG_NS = "http://www.w3.org/2000/svg";
      const wrap = node("span", "pl-prompt-countdown");
      wrap.setAttribute("aria-hidden", "true");
      wrap.style.setProperty("--pl-countdown-ms", `${durationMs}ms`);
      const svg = document.createElementNS(SVG_NS, "svg");
      svg.setAttribute("viewBox", "0 0 20 20");
      const bg = document.createElementNS(SVG_NS, "circle");
      bg.setAttribute("cx", "10");
      bg.setAttribute("cy", "10");
      bg.setAttribute("r", "8");
      bg.setAttribute("class", "pl-prompt-countdown-bg");
      const wedge = document.createElementNS(SVG_NS, "circle");
      wedge.setAttribute("cx", "10");
      wedge.setAttribute("cy", "10");
      wedge.setAttribute("r", "4");
      wedge.setAttribute("transform", "rotate(-90 10 10)");
      wedge.setAttribute("class", "pl-prompt-countdown-fill");
      svg.append(bg, wedge);
      wrap.append(svg);
      return wrap;
    }

    function renderPasswordConfirmation(data: {
      kind: "updated" | "saved";
      itemId: string;
      title: string;
      username: string;
      hostname: string;
      weakPassword?: boolean;
      compromisedPassword?: boolean;
    }) {
      const CONFIRM_DURATION_MS = 3000;
      mount();
      clearConfirmationTimer();
      activePromptId = undefined;
      const bitmap = currentSiteIcon();
      const header = node("div", "pl-prompt-header");
      const brand = node("div", "pl-brand");
      brand.append(
        icon("mark"),
        node(
          "span",
          "pl-heading",
          data.kind === "updated" ? "Login updated." : "New login created.",
        ),
      );
      const headerActions = node("div", "pl-prompt-header-actions");
      const countdown = createCountdownPie(CONFIRM_DURATION_MS);
      const closeBtn = button("pl-icon", "Dismiss", "close");
      onActivate(closeBtn, () => hidePromptOverlay());
      headerActions.append(countdown, closeBtn);
      header.append(brand, headerActions);

      const card = node("div", "pl-autofill-surface pl-prompt-toast-card");
      const initials = (data.hostname || data.title || "PL")
        .replace(/^www\./i, "")
        .slice(0, 2)
        .toUpperCase();
      const textWrap = node("div", "pl-prompt-row-text");
      textWrap.append(node("span", "pl-primary", data.hostname || data.title));
      if (data.compromisedPassword || data.weakPassword) {
        const metaRow = node("span", "pl-prompt-meta-row");
        const statusTag = node(
          "span",
          data.compromisedPassword ? "pl-prompt-compromised" : "pl-prompt-weak",
        );
        statusTag.append(
          icon("info"),
          node("span", "", data.compromisedPassword ? "Compromised" : "Weak"),
        );
        metaRow.append(statusTag);
        if (data.username) {
          metaRow.append(
            node("span", "pl-secondary", `· ${data.username}`),
          );
        }
        textWrap.append(metaRow);
      } else {
        textWrap.append(node("span", "pl-secondary", data.username));
      }
      const editBtn = button("pl-icon pl-prompt-eye", "Edit login", "edit");
      onActivate(editBtn, () => {
        openVaultItem(data.itemId, true);
        hidePromptOverlay();
      });
      card.append(makeSiteAvatar(initials, bitmap), textWrap, editBtn);

      mount(true);
      promptOverlay.replaceChildren(header, card);
      promptOverlay.hidden = false;
      void browser.runtime
        .sendMessage({
          passLumaDismissPasswordPrompt: { confirmationOnly: true },
        })
        .catch(() => {});

      let remainingMs = CONFIRM_DURATION_MS;
      let startedAt = Date.now();
      const startCountdown = () => {
        clearConfirmationTimer();
        if (remainingMs <= 0) {
          hidePromptOverlay();
          return;
        }
        startedAt = Date.now();
        countdown.dataset.paused = "false";
        confirmationTimer = window.setTimeout(() => {
          hidePromptOverlay();
        }, remainingMs);
      };
      promptOverlay.onpointerenter = () => {
        clearConfirmationTimer();
        remainingMs = Math.max(0, remainingMs - (Date.now() - startedAt));
        countdown.dataset.paused = "true";
      };
      promptOverlay.onpointerleave = () => {
        startCountdown();
      };
      startCountdown();
    }

    function renderPasswordPrompt(
      payload: Extract<PasswordPromptReply, { state: "prompt" }>,
    ) {
      if (!promptOverlay.hidden && activePromptId === payload.promptId) return;
      mount();
      clearConfirmationTimer();
      promptOverlay.onpointerenter = null;
      promptOverlay.onpointerleave = null;
      activePromptId = payload.promptId;
      const bitmap = currentSiteIcon();
      const submittedUser = payload.username.trim().toLowerCase();
      const matchesCandidate =
        submittedUser.length > 0 &&
        payload.candidates.some(
          (candidate) =>
            candidate.identifier.trim().toLowerCase() === submittedUser,
        );
      let revealed = false;
      let busy = false;
      let createMode =
        payload.candidates.length === 0 ||
        (submittedUser.length > 0 && !matchesCandidate);
      let showMoreOptions = false;
      let draftUsername = payload.username;
      let draftTitle = payload.hostname;

      const errorText = node("p", "pl-prompt-error");
      errorText.setAttribute("role", "alert");
      errorText.hidden = true;

      function setError(message: string) {
        errorText.textContent = message;
        errorText.hidden = !message;
      }

      function dismiss() {
        const id = payload.promptId;
        hidePromptOverlay();
        void browser.runtime
          .sendMessage({ passLumaDismissPasswordPrompt: { promptId: id } })
          .catch(() => {});
      }

      async function resolveReplace(candidate: PasswordPromptCandidate) {
        if (busy) return;
        busy = true;
        setError("");
        draw();
        try {
          const reply = (await browser.runtime.sendMessage({
            passLumaResolvePasswordPrompt: {
              mode: "replace",
              promptId: payload.promptId,
              itemId: candidate.itemId,
              editToken: candidate.editToken,
            },
          })) as
            | {
                ok: true;
                kind: "updated" | "saved";
                itemId: string;
                title: string;
                username: string;
                hostname: string;
                weakPassword?: boolean;
                compromisedPassword?: boolean;
              }
            | { error?: string }
            | undefined;
          if (activePromptId !== payload.promptId) return;
          if (reply && "ok" in reply && reply.ok) {
            renderPasswordConfirmation(reply);
            return;
          }
          busy = false;
          setError(
            (reply && "error" in reply && reply.error) ||
              "Couldn’t update this login. Try again.",
          );
          draw();
        } catch {
          if (activePromptId !== payload.promptId) return;
          busy = false;
          setError("Couldn’t update this login. Try again.");
          draw();
        }
      }

      async function resolveCreate(usernameValue: string, titleValue?: string) {
        if (busy) return;
        busy = true;
        setError("");
        draw();
        try {
          const trimmedTitle = titleValue?.trim();
          const reply = (await browser.runtime.sendMessage({
            passLumaResolvePasswordPrompt: {
              mode: "create",
              promptId: payload.promptId,
              username: usernameValue.trim(),
              ...(trimmedTitle ? { title: trimmedTitle } : {}),
            },
          })) as
            | {
                ok: true;
                kind: "updated" | "saved";
                itemId: string;
                title: string;
                username: string;
                hostname: string;
                weakPassword?: boolean;
                compromisedPassword?: boolean;
              }
            | { error?: string }
            | undefined;
          if (activePromptId !== payload.promptId) return;
          if (reply && "ok" in reply && reply.ok) {
            renderPasswordConfirmation(reply);
            return;
          }
          busy = false;
          setError(
            (reply && "error" in reply && reply.error) ||
              "Couldn’t save this login. Try again.",
          );
          draw();
        } catch {
          if (activePromptId !== payload.promptId) return;
          busy = false;
          setError("Couldn’t save this login. Try again.");
          draw();
        }
      }

      function draw() {
        const header = node("div", "pl-prompt-header");
        const brand = node("div", "pl-brand");
        if (createMode) {
          if (payload.candidates.length > 0) {
            const backBtn = button("pl-icon", "Replace an existing login", "back");
            onActivate(backBtn, () => {
              createMode = false;
              setError("");
              draw();
            });
            brand.append(
              backBtn,
              node("span", "pl-heading", "Save this login in PassLuma?"),
            );
          } else {
            brand.append(
              icon("mark"),
              node("span", "pl-heading", "Save this login in PassLuma?"),
            );
          }
        } else {
          brand.append(
            icon("mark"),
            node(
              "span",
              "pl-heading",
              payload.candidates.length > 0
                ? "Replace an existing password"
                : "Save new password",
            ),
          );
        }
        const closeBtn = button("pl-icon", "Dismiss", "close");
        onActivate(closeBtn, dismiss);
        header.append(brand, closeBtn);

        const makePwBox = (withLock = false) => {
          const pwBox = node("div", "pl-prompt-password-box");
          const pwMeta = node("div", "pl-prompt-password-meta");
          const pwValueRow = node("div", "pl-prompt-password-row");
          if (withLock) {
            const lockWrap = node("span", "pl-prompt-lock");
            lockWrap.append(icon("lock"));
            pwValueRow.append(lockWrap);
          }
          const pwValue = node(
            "span",
            "pl-prompt-password-value",
            revealed
              ? payload.password
              : "•".repeat(Math.min(24, Math.max(8, payload.password.length))),
          );
          pwValue.dataset.revealed = String(revealed);
          pwValueRow.append(pwValue);
          pwMeta.append(
            node("span", "pl-prompt-kicker", "NEW PASSWORD"),
            pwValueRow,
          );
          const eyeBtn = button(
            "pl-icon pl-prompt-eye",
            revealed ? "Hide password" : "Show password",
            revealed ? "eyeOff" : "eye",
          );
          onActivate(eyeBtn, () => {
            revealed = !revealed;
            draw();
          });
          pwBox.append(pwMeta, eyeBtn);
          return pwBox;
        };

        if (createMode) {
          const initials = (payload.hostname || "PL")
            .replace(/^www\./i, "")
            .slice(0, 2)
            .toUpperCase();
          const siteBanner = node("div", "pl-prompt-site-banner");
          siteBanner.append(
            makeSiteAvatar(initials, bitmap),
            node("span", "pl-prompt-site-name", payload.hostname),
          );

          const form = node("form", "pl-prompt-create-form");
          const field = node("label", "pl-prompt-field");
          field.append(node("span", "pl-prompt-kicker", "USERNAME"));
          const input = node("input", "pl-prompt-input");
          input.type = "text";
          input.placeholder = "you@example.com";
          input.value = draftUsername;
          input.disabled = busy;
          input.addEventListener("input", () => {
            draftUsername = input.value;
          });
          field.append(input);

          form.append(field, makePwBox(true));

          if (showMoreOptions) {
            const titleField = node("label", "pl-prompt-field");
            titleField.append(node("span", "pl-prompt-kicker", "ITEM NAME"));
            const titleInput = node("input", "pl-prompt-input");
            titleInput.type = "text";
            titleInput.placeholder = payload.hostname;
            titleInput.value = draftTitle;
            titleInput.disabled = busy;
            titleInput.addEventListener("input", () => {
              draftTitle = titleInput.value;
            });
            titleField.append(titleInput);
            form.append(titleField);
          }

          const footer = node("div", "pl-prompt-footer");
          const moreBtn = button("pl-prompt-more-btn", "");
          moreBtn.dataset.open = String(showMoreOptions);
          moreBtn.append(icon("chevronDown"), node("span", "", "More options"));
          onActivate(moreBtn, () => {
            showMoreOptions = !showMoreOptions;
            draw();
          });

          const actions = node("div", "pl-prompt-actions");
          const cancelBtn = button("pl-prompt-cancel", "Cancel");
          cancelBtn.disabled = busy;
          onActivate(cancelBtn, dismiss);
          const saveBtn = node(
            "button",
            "pl-prompt-submit",
            busy ? "Saving…" : "Save",
          );
          saveBtn.type = "submit";
          saveBtn.disabled = busy;
          actions.append(cancelBtn, saveBtn);
          footer.append(moreBtn, actions);
          form.append(footer);

          form.addEventListener("submit", (event) => {
            event.preventDefault();
            if (!event.isTrusted) return;
            void resolveCreate(draftUsername, draftTitle);
          });

          mount(true);
          promptOverlay.replaceChildren(header, siteBanner, form, errorText);
          promptOverlay.hidden = false;
          return;
        }

        const pwBox = makePwBox(false);
        const card = node("div", "pl-autofill-surface pl-prompt-card");
        {
          if (payload.candidates.length > 0) {
            const list = node("div", "pl-prompt-list");
            const first = payload.candidates[0]!;
            const rest = payload.candidates.slice(1);
            const appendCandidateRow = (candidate: PasswordPromptCandidate) => {
              const row = node("div", "pl-prompt-row");
              const text = node("div", "pl-prompt-row-text");
              text.append(
                node("span", "pl-primary", candidate.identifier),
                node("span", "pl-secondary", candidate.displayLabel),
              );
              const replaceBtn = button(
                "pl-prompt-replace",
                busy ? "Saving…" : "Replace",
              );
              replaceBtn.disabled = busy;
              replaceBtn.setAttribute(
                "aria-label",
                `Replace password for ${candidate.identifier}`,
              );
              onActivate(replaceBtn, () => void resolveReplace(candidate));
              row.append(
                makeSiteAvatar(candidate.initials, bitmap),
                text,
                replaceBtn,
              );
              list.append(row);
            };
            list.append(
              node(
                "span",
                "pl-prompt-group-label",
                first.lastUsedAt || rest.length > 0
                  ? "LAST USED"
                  : "SAVED LOGIN",
              ),
            );
            appendCandidateRow(first);
            if (rest.length > 0) {
              list.append(node("span", "pl-prompt-group-label", "OTHER LOGINS"));
              for (const candidate of rest) {
                appendCandidateRow(candidate);
              }
            }
            card.append(list);
          }
          const createBtn = button("pl-prompt-create-btn", "");
          createBtn.dataset.solo = String(payload.candidates.length === 0);
          createBtn.disabled = busy;
          const plusCircle = node("span", "pl-prompt-plus-circle");
          plusCircle.append(icon("plus"));
          const label = node("span", "pl-prompt-create-label", "Create new login");
          const trailingPlus = node("span", "pl-prompt-create-plus");
          trailingPlus.append(icon("plus"));
          createBtn.append(plusCircle, label, trailingPlus);
          onActivate(createBtn, () => {
            createMode = true;
            setError("");
            draw();
            promptOverlay
              .querySelector<HTMLInputElement>(".pl-prompt-input")
              ?.focus();
          });
          card.append(createBtn);
        }

        mount(true);
        promptOverlay.replaceChildren(header, pwBox, card, errorText);
        promptOverlay.hidden = false;
      }

      draw();
    }

    function applyPasswordPromptReply(reply: PasswordPromptReply | undefined) {
      if (!reply) return;
      theme = reply.theme;
      applyTheme();
      if (reply.state === "prompt") {
        if (isLoginErrorVisible(document)) {
          void browser.runtime
            .sendMessage({
              passLumaDismissPasswordPrompt: { promptId: reply.promptId },
            })
            .catch(() => {});
          return;
        }
        renderPasswordPrompt(reply);
      } else if (reply.state === "confirmation") {
        renderPasswordConfirmation(reply);
      }
    }

    async function checkPasswordPrompt() {
      try {
        const reply = (await browser.runtime.sendMessage({
          passLumaGetPasswordPrompt: true,
        })) as PasswordPromptReply | undefined;
        applyPasswordPromptReply(reply);
      } catch {
        // Ignore when worker is unavailable.
      }
    }

    function commitStagedGeneratedPassword(delayMs = 0) {
      const staged = stagedGenerated;
      if (!staged) return;
      const currentPw =
        staged.input.isConnected && staged.input.value
          ? staged.input.value
          : staged.password;
      const currentUser =
        (staged.form ? findStepIdentifierValue(staged.form) : null) ??
        findStepIdentifierValue(document) ??
        staged.username;
      stagedGenerated = undefined;
      void browser.runtime
        .sendMessage({
          passLumaCommitPendingPassword: {
            password: currentPw,
            ...(currentUser ? { username: currentUser } : {}),
          },
        })
        .then((reply) => {
          const typed = reply as PasswordPromptReply | undefined;
          if (!typed || typed.state === "none") return;
          if (delayMs > 0) {
            window.setTimeout(() => {
              if (!document.hidden) applyPasswordPromptReply(typed);
            }, delayMs);
          } else {
            applyPasswordPromptReply(typed);
          }
        })
        .catch(() => {});
    }

    function isUnmodifiedFilledStep() {
      return Boolean(
        filledStepSelection &&
          filledStepSelection.input.isConnected &&
          filledStepSelection.input.value === filledStepSelection.value,
      );
    }

    function recordLocalStepIdentifier(
      raw: string | null | undefined,
      syncBackground: boolean,
    ) {
      const value = normalizeAccountHint(raw);
      if (!value) return;
      filledStepSelection = undefined;
      enteredIdentifier = {
        value,
        expiresAt: Date.now() + STEP_IDENTIFIER_TTL_MS,
      };
      if (syncBackground && value !== lastSentStepIdentifier) {
        lastSentStepIdentifier = value;
        void browser.runtime
          .sendMessage({ passLumaStepIdentifier: value })
          .catch(() => {});
      }
    }

    function clearLocalStepIdentifier(syncBackground: boolean) {
      filledStepSelection = undefined;
      enteredIdentifier = undefined;
      if (syncBackground && lastSentStepIdentifier !== undefined) {
        lastSentStepIdentifier = undefined;
        void browser.runtime
          .sendMessage({ passLumaStepIdentifier: null })
          .catch(() => {});
      }
    }

    function mount(promote = false) {
      if (!host.isConnected) document.documentElement?.append(host);
      try {
        if (promote && host.matches(":popover-open")) host.hidePopover();
        if (!host.matches(":popover-open")) host.showPopover();
      } catch {
        // Fallback to fixed z-index when Top Layer popover API is unavailable.
      }
    }

    function close(restore?: HTMLElement, dismiss = false) {
      version++;
      if (dismiss && activeInput) dismissed.add(activeInput);
      if (activeInput)
        badges.get(activeInput)?.setAttribute("aria-expanded", "false");
      selecting = false;
      const port = vaultPort;
      vaultPort = undefined;
      port?.disconnect();
      activeInput = null;
      activeSubframeAnchor = undefined;
      paymentModeActive = false;
      backFromView = undefined;
      disposeSearch?.();
      disposeSearch = undefined;
      dropdown.hidden = true;
      dropdown.replaceChildren();
      if (restore?.isConnected) restore.focus({ preventScroll: true });
    }

    function fieldIsUncovered(
      input: HTMLInputElement | HTMLSelectElement,
      rect: DOMRect,
      view: ReturnType<typeof visibleViewport>,
    ) {
      if (
        rect.bottom <= view.top ||
        rect.top >= view.bottom ||
        rect.right <= view.left ||
        rect.left >= view.right
      )
        return false;
      const x = Math.max(
        view.left + 1,
        Math.min(view.right - 1, rect.left + rect.width / 2),
      );
      const y = Math.max(
        view.top + 1,
        Math.min(view.bottom - 1, rect.top + rect.height / 2),
      );
      const stack = document
        .elementsFromPoint(x, y)
        .filter((element) => element !== host);
      const hit = stack[0];
      if (hit === input || hit?.closest("label")?.control === input) return true;
      if (isTopFrame) return false;
      const inputIdx = stack.indexOf(input);
      if (inputIdx < 0) return false;
      for (let i = 0; i < inputIdx; i++) {
        const cover = stack[i]!;
        if (cover.closest("label")?.control === input) continue;
        const style = getComputedStyle(cover);
        const opacity = Number.parseFloat(style.opacity);
        const bg = style.backgroundColor.trim();
        const isTransparentBg =
          !bg ||
          bg === "transparent" ||
          /^rgba\([^,]+,[^,]+,[^,]+,\s*0(?:\.0+)?\s*\)$/.test(bg);
        const isBenignOverlay =
          (Number.isFinite(opacity) && opacity < 0.05) ||
          (style.pointerEvents === "none" &&
            isTransparentBg &&
            style.backgroundImage === "none");
        if (!isBenignOverlay) return false;
      }
      return true;
    }

    function positionDropdown() {
      const input = activeInput;
      const subAnchor = activeSubframeAnchor;
      if (dropdown.hidden || (!input && !subAnchor)) return;
      const view = visibleViewport();
      let rect: DOMRect;
      if (input) {
        rect = input.getBoundingClientRect();
        if (
          !input.isConnected ||
          !eligible(input) ||
          !fieldIsUncovered(input, rect, view)
        ) {
          close();
          return;
        }
      } else if (subAnchor) {
        if (!subAnchor.iframe.isConnected) {
          close();
          return;
        }
        const frameRect = subAnchor.iframe.getBoundingClientRect();
        rect = new DOMRect(
          frameRect.left + subAnchor.inputRect.left,
          frameRect.top + subAnchor.inputRect.top,
          subAnchor.inputRect.width,
          subAnchor.inputRect.height,
        );
        if (
          rect.bottom <= view.top ||
          rect.top >= view.bottom ||
          rect.right <= view.left ||
          rect.left >= view.right
        ) {
          close();
          return;
        }
      } else {
        return;
      }
      const margin = 8;
      const gap = 6;
      const minWidth = paymentModeActive ? 296 : 180;
      const width = Math.min(
        Math.max(minWidth, rect.width),
        Math.max(1, view.right - view.left - 2 * margin),
      );
      const left = Math.max(
        view.left + margin,
        Math.min(rect.left, view.right - width - margin),
      );
      const below = view.bottom - margin - rect.bottom - gap;
      const above = rect.top - view.top - gap - margin;
      const room = Math.max(above, below);
      if (room < 55) {
        close();
        return;
      }
      dropdown.style.width = `${width}px`;
      dropdown.style.left = `${left}px`;
      dropdown.style.maxHeight = `${room}px`;
      const height = dropdown.offsetHeight;
      const top =
        height <= below || below >= above
          ? rect.bottom + gap
          : rect.top - height - gap;
      dropdown.style.top = `${top}px`;
    }

    function positionAll() {
      positionFrame = undefined;
      // PERF-8: Avoid mounting/popover calls and layout work on pages with zero inputs.
      if (badges.size === 0 && dropdown.hidden && !activeSubframeAnchor) {
        return;
      }
      mount();
      const view = visibleViewport();
      const reserved: DOMRect[] = [];
      type BadgeWrite =
        | { badge: HTMLButtonElement; hidden: true }
        | {
            badge: HTMLButtonElement;
            hidden: false;
            contrast: "light" | "dark";
            bgColor?: string;
            size: number;
            top: number;
            left: number;
          };
      const writes: BadgeWrite[] = [];
      for (const [input, badge] of badges) {
        const rect = input.getBoundingClientRect();
        const css = getComputedStyle(input);
        const rtl = css.direction === "rtl";
        const border = parseFloat(
          rtl ? css.borderLeftWidth : css.borderRightWidth,
        );
        const visibleLeft = Math.max(rect.left, view.left);
        const visibleRight = Math.min(rect.right, view.right);
        const visibleWidth = Math.max(0, visibleRight - visibleLeft);
        const availableHeight = Math.max(0, view.bottom - view.top);
        const badgeSize =
          !isTopFrame || rect.height < 26
            ? Math.min(24, Math.max(16, Math.floor(Math.min(rect.height, availableHeight))))
            : 24;
        const edgeInset = badgeSize < 24 ? 2 : 4;
        const canPlaceInside = rect.height >= 14 && visibleWidth >= 40;
        const rawTop = rect.top + (rect.height - badgeSize) / 2;
        const top =
          !isTopFrame && availableHeight >= badgeSize
            ? Math.max(view.top, Math.min(rawTop, view.bottom - badgeSize))
            : rawTop;
        const maxInsideLeft = rtl
          ? Math.max(
              visibleLeft + edgeInset,
              visibleRight -
                border -
                Math.min(112, Math.max(badgeSize + edgeInset, visibleWidth - edgeInset)),
            )
          : Math.min(
              rect.right - border - badgeSize - edgeInset,
              view.right - badgeSize - 1,
            );
        const minInsideLeft = rtl
          ? Math.max(rect.left + border + edgeInset, view.left + 1)
          : Math.min(
              maxInsideLeft,
              visibleLeft +
                border +
                Math.min(88, Math.max(12, visibleWidth - badgeSize - edgeInset * 2)),
            );
        const insideLeft = rtl ? minInsideLeft : maxInsideLeft;
        const insideSecondary = rtl
          ? insideLeft + badgeSize + 6
          : insideLeft - badgeSize - 6;
        const exterior = rtl
          ? [rect.left - badgeSize - 3, rect.right + 3]
          : [rect.right + 3, rect.left - badgeSize - 3];
        const insideCandidates: Array<{ left: number; inside: boolean }> = [];
        const seenInside = new Set<number>();
        const queueInside = (left: number) => {
          const rounded = Math.round(left);
          if (
            rounded < Math.floor(minInsideLeft) ||
            rounded > Math.ceil(maxInsideLeft) ||
            seenInside.has(rounded)
          ) {
            return;
          }
          seenInside.add(rounded);
          insideCandidates.push({ left, inside: true });
        };
        if (canPlaceInside) {
          queueInside(insideLeft);
          if (rect.width >= 160) queueInside(insideSecondary);
        }
        const candidates = [
          ...insideCandidates,
          ...exterior.map((left) => ({ left, inside: false })),
        ];
        if (
          !eligible(input) ||
          !fieldIsUncovered(input, rect, view) ||
          top < view.top - 1 ||
          top + badgeSize > view.bottom + 1
        ) {
          writes.push({ badge, hidden: true });
          continue;
        }
        let placed = false;
        let insideShifts = 0;

        // Hit-test each edge to leave room for site controls and overlays.
        const control = (el: Element) =>
          el.matches(
            "input, button, select, a, label, textarea, [role='button'], [tabindex]",
          ) || Boolean(el.closest("button, a, [role='button']"));
        for (let i = 0; i < candidates.length; i += 1) {
          const { left, inside } = candidates[i]!;
          const area = new DOMRect(left, top, badgeSize, badgeSize);
          if (
            area.left < view.left - 1 ||
            area.right > view.right + 1 ||
            reserved.some(
              (other) =>
                area.left < other.right &&
                area.right > other.left &&
                area.top < other.bottom &&
                area.bottom > other.top,
            )
          )
            continue;
          let blocker: Element | undefined;
          let clear = true;
          const xs = [left + 1, left + badgeSize / 2, left + badgeSize - 1].map(
            (v) => Math.max(view.left + 1, Math.min(view.right - 1, v)),
          );
          const ys = [top + 1, top + badgeSize / 2, top + badgeSize - 1].map(
            (v) => Math.max(view.top + 1, Math.min(view.bottom - 1, v)),
          );
          for (const x of xs) {
            for (const y of ys) {
              const hit = document
                .elementsFromPoint(x, y)
                .find((el) => el !== host);
              const competingSubframeControl =
                Boolean(hit) &&
                hit !== input &&
                (hit!.matches(
                  "button, select, a, textarea, [role='button'], input",
                ) ||
                  Boolean(hit!.closest("button, a, [role='button']")));
              const blockedInside = isTopFrame
                ? !hit || hit !== input
                : competingSubframeControl;
              if (inside ? blockedInside : !hit || control(hit)) {
                clear = false;
                if (inside && hit && !blocker) blocker = hit;
                break;
              }
            }
            if (!clear) break;
          }
          if (!clear) {
            if (inside && blocker && insideShifts < 3) {
              insideShifts += 1;
              const edge = (
                blocker.closest("button, a, [role='button']") ?? blocker
              ).getBoundingClientRect();
              const shifted = rtl
                ? edge.right + edgeInset
                : edge.left - badgeSize - edgeInset;
              const rounded = Math.round(shifted);
              if (
                rounded >= Math.floor(minInsideLeft) &&
                rounded <= Math.ceil(maxInsideLeft) &&
                !seenInside.has(rounded)
              ) {
                seenInside.add(rounded);
                candidates.splice(i + 1, 0, { left: shifted, inside: true });
              }
            }
            continue;
          }
          reserved.push(area);
          const bg = effectiveBackground(
            inside ? input : (input.parentElement ?? input),
          );
          writes.push({
            badge,
            hidden: false,
            contrast: bg.dark ? "light" : "dark",
            ...(inside && bg.color ? { bgColor: bg.color } : {}),
            size: badgeSize,
            top,
            left,
          });
          placed = true;
          break;
        }
        if (!placed) {
          writes.push({ badge, hidden: true });
        }
      }
      // PERF-8: Apply all badge style/attribute writes in one batched write phase
      // after all layout reads complete (eliminates interleaved layout thrashing).
      for (const w of writes) {
        if (w.hidden) {
          if (!w.badge.hidden) w.badge.hidden = true;
          continue;
        }
        if (w.badge.dataset.contrast !== w.contrast) {
          w.badge.dataset.contrast = w.contrast;
        }
        if (w.bgColor) {
          w.badge.style.setProperty("--badge-bg", w.bgColor);
        } else {
          w.badge.style.removeProperty("--badge-bg");
        }
        w.badge.style.width = `${w.size}px`;
        w.badge.style.height = `${w.size}px`;
        w.badge.style.top = `${w.top}px`;
        w.badge.style.left = `${w.left}px`;
        if (w.badge.hidden) w.badge.hidden = false;
      }
      positionDropdown();
    }

    function schedulePosition() {
      if (badges.size === 0 && dropdown.hidden && !activeSubframeAnchor) return;
      positionFrame ??= requestAnimationFrame(positionAll);
    }

    function showMessage(text: string) {
      const status = dropdown.querySelector(".pl-feedback");
      if (status) {
        status.textContent = text;
        status.removeAttribute("hidden");
      }
      positionDropdown();
    }

    async function choose(
      target: HTMLInputElement,
      suggestion: InlineSuggestion,
      field?: InlineLoginField,
      customIndex?: number,
    ) {
      if (selecting || activeInput !== target || !suggestion.editToken) return;
      if (!isSafeLoginForm(target, origin, document.baseURI)) {
        showMessage(
          "This form can submit to a different site. PassLuma can’t fill it.",
        );
        return;
      }
      selecting = true;
      const form = target.form;
      const type = target.type;
      const targetWasPassword = isPasswordInput(target);
      const verification = isVerificationInput(target);
      const rememberSelection =
        !verification &&
        !targetWasPassword &&
        field !== "password" &&
        !Array.from(
          (form ?? document).querySelectorAll<HTMLInputElement>("input"),
        ).some((input) => isPasswordInput(input) && isEligibleLoginInput(input));
      const selectedVersion = version;
      let filled: HTMLInputElement[] = [];
      try {
        const creds = (await browser.runtime.sendMessage({
          passLumaInlineFill: {
            itemId: suggestion.itemId,
            editToken: suggestion.editToken,
            ...(customIndex !== undefined
              ? { customIndex }
              : { field: verification ? "totp" : field }),
            rememberSelection,
            ...(suggestion.crossOrigin ? { allowCrossOrigin: true } : {}),
          },
        })) as
          | Verification
          | InlineCredentialFill
          | { value: string }
          | { error?: string }
          | undefined;
        if (
          creds &&
          selectedVersion === version &&
          activeInput === target &&
          target.form === form &&
          (target.type === type ||
            (targetWasPassword && isPasswordInput(target))) &&
          fieldIsUncovered(
            target,
            target.getBoundingClientRect(),
            visibleViewport(),
          )
        ) {
          if (
            verification &&
            "code" in creds &&
            creds.expiresAt > Date.now() &&
            fillVerificationCode(target, creds.code, origin)
          ) {
            filled = [target];
          } else if (
            customIndex !== undefined &&
            "value" in creds &&
            fillInlineCustomField(target, creds.value, origin)
          ) {
            filled = [target];
          } else if (
            field &&
            "value" in creds &&
            fillInlineLoginField(target, field, creds.value, origin)
          )
            filled = [target];
          else if (!field && customIndex === undefined && "password" in creds)
            filled = fillInlineLoginFields(
              target,
              creds,
              origin,
              document,
              (el) =>
                fieldIsUncovered(
                  el,
                  el.getBoundingClientRect(),
                  visibleViewport(),
                ),
            );
        }
      } catch {
        // A disconnected worker leaves the form untouched.
      }
      if (selectedVersion !== version || activeInput !== target) return;
      selecting = false;
      if (filled.length === 0) {
        showMessage(
          "Couldn’t fill this form. Review the fields or reopen PassLuma.",
        );
        return;
      }
      if (rememberSelection) {
        enteredIdentifier = undefined;
        lastSentStepIdentifier = undefined;
        filledStepSelection = { input: target, value: target.value };
      } else if ((!field && customIndex === undefined) || field === "password") {
        enteredIdentifier = undefined;
        lastSentStepIdentifier = undefined;
        filledStepSelection = undefined;
      }
      for (const field of filled) dismissed.add(field);
      close(target, true);
    }

    async function chooseContact(
      target: HTMLInputElement,
      contact: PersonalContactSuggestion,
      scope: RegistrationContactKind | null,
    ) {
      if (selecting || activeInput !== target) return;
      if (!isSafeRegistrationContactForm(target, origin, document.baseURI)) {
        showMessage(
          "This form can submit to a different site. PassLuma can’t fill it.",
        );
        return;
      }
      selecting = true;
      const form = target.form;
      const type = target.type;
      const selectedVersion = version;
      let filled = false;
      const contactField =
        contact.kind === "phone"
          ? "contact_phone"
          : contact.kind === "name"
            ? scope === "firstName"
              ? "contact_first_name"
              : scope === "lastName"
                ? "contact_last_name"
                : "contact_name"
            : "contact_email";
      try {
        const res = (await browser.runtime.sendMessage({
          passLumaInlineFill: {
            itemId: contact.itemId,
            editToken: contact.editToken,
            field: contactField,
            contactValue: contact.value,
          },
        })) as { value?: string; error?: string } | undefined;
        if (
          res?.value &&
          selectedVersion === version &&
          activeInput === target &&
          target.form === form &&
          target.type === type &&
          fieldIsUncovered(
            target,
            target.getBoundingClientRect(),
            visibleViewport(),
          )
        ) {
          filled = fillRegistrationContact(target, res.value, origin, document);
        }
      } catch {
        // A disconnected worker leaves the form untouched.
      }
      if (selectedVersion !== version || activeInput !== target) return;
      selecting = false;
      if (!filled) {
        showMessage(
          "Couldn’t fill this form. Review the field or reopen PassLuma.",
        );
        return;
      }
      enteredIdentifier = undefined;
      lastSentStepIdentifier = undefined;
      filledStepSelection = undefined;
      recordLocalStepIdentifier(target.value, true);
      dismissed.add(target);
      close(target, true);
    }

    async function choosePaymentCard(
      target: HTMLInputElement | null,
      card: InlinePaymentCardSuggestion,
      field?: PaymentCardFieldKind,
    ) {
      if (selecting) return;
      if (target && activeInput !== target) return;
      if (!target && !activeSubframeAnchor) return;
      if (target && !isSafeLoginForm(target, origin, document.baseURI)) {
        showMessage(
          "This form can submit to a different site. PassLuma can’t fill it.",
        );
        return;
      }
      selecting = true;
      const selectedVersion = version;
      const subFrameId = activeSubframeAnchor?.frameId;
      let filledCount = 0;
      const filledInputs: HTMLInputElement[] = [];
      try {
        const res = (await browser.runtime.sendMessage({
          passLumaInlineFillPayment: {
            itemId: card.itemId,
            editToken: card.editToken,
            ...(field ? { field } : {}),
            ...(subFrameId !== undefined ? { targetFrameId: subFrameId } : {}),
          },
        })) as
          | {
              card?: InlinePaymentCardFill;
              field?: PaymentCardFieldKind;
              remoteFilled?: number;
              ok?: boolean;
              filledCount?: number;
              error?: string;
            }
          | undefined;
        if (res && selectedVersion === version) {
          if (res.card) {
            if (field && target) {
              if (
                fieldIsUncovered(
                  target,
                  target.getBoundingClientRect(),
                  visibleViewport(),
                ) &&
                fillSinglePaymentField(target, field, res.card, origin, document)
              ) {
                filledCount += 1;
                filledInputs.push(target);
              }
            } else {
              const localFilled = fillPaymentCardFields(
                target,
                res.card,
                origin,
                document,
                (el) =>
                  fieldIsUncovered(
                    el,
                    el.getBoundingClientRect(),
                    visibleViewport(),
                  ),
              );
              filledCount += localFilled.length;
              for (const el of localFilled) {
                if (el instanceof HTMLInputElement) filledInputs.push(el);
              }
            }
          }
          if (typeof res.remoteFilled === "number") {
            filledCount += res.remoteFilled;
          }
          if (typeof res.filledCount === "number") {
            filledCount += res.filledCount;
          }
        }
      } catch {
        // Disconnected worker leaves form untouched.
      }
      if (selectedVersion !== version) return;
      selecting = false;
      if (filledCount === 0) {
        showMessage(
          "Couldn’t fill this payment form. Review the fields or reopen PassLuma.",
        );
        return;
      }
      for (const el of filledInputs) dismissed.add(el);
      close(target ?? undefined, true);
    }

    async function chooseAddress(
      target: HTMLInputElement,
      address: InlineAddressSuggestion,
      field?: AddressFieldKind,
    ) {
      if (selecting || activeInput !== target) return;
      if (!isSafeLoginForm(target, origin, document.baseURI)) {
        showMessage(
          "This form can submit to a different site. PassLuma can’t fill it.",
        );
        return;
      }
      selecting = true;
      const selectedVersion = version;
      let filledInputs: HTMLInputElement[] = [];
      let filledCount = 0;
      try {
        const res = (await browser.runtime.sendMessage({
          passLumaInlineFillAddress: {
            itemId: address.itemId,
            editToken: address.editToken,
            ...(field ? { field } : {}),
          },
        })) as { address?: InlineAddressFill; error?: string } | undefined;
        if (
          res?.address &&
          selectedVersion === version &&
          activeInput === target &&
          target.isConnected
        ) {
          if (field) {
            if (
              fieldIsUncovered(
                target,
                target.getBoundingClientRect(),
                visibleViewport(),
              ) &&
              fillSingleAddressField(target, field, res.address, origin, document)
            ) {
              filledCount = 1;
              filledInputs = [target];
            }
          } else {
            const filled = fillAddressFields(
              target,
              res.address,
              origin,
              document,
              (el) =>
                fieldIsUncovered(
                  el,
                  el.getBoundingClientRect(),
                  visibleViewport(),
                ),
            );
            filledCount = filled.length;
            filledInputs = filled.filter(
              (el): el is HTMLInputElement => el instanceof HTMLInputElement,
            );
          }
        }
      } catch {
        // Disconnected worker leaves form untouched.
      }
      if (selectedVersion !== version || activeInput !== target) return;
      selecting = false;
      if (filledCount === 0) {
        showMessage(
          "Couldn’t fill this address. Review the fields or reopen PassLuma.",
        );
        return;
      }
      for (const el of filledInputs) dismissed.add(el);
      close(target, true);
    }

    function render(
      target: HTMLInputElement | null,
      reply: SuggestionsReply,
      focus: boolean,
      bitmap: ReturnType<typeof currentSiteIcon>,
      registrationKind: RegistrationContactKind | null = null,
      paymentRequested = false,
      addressRequested = false,
    ) {
      const items = reply.state === "unlocked" ? reply.items : [];
      const contacts =
        reply.state === "unlocked" ? (reply.contacts ?? []) : [];
      const cards = reply.state === "unlocked" ? (reply.cards ?? []) : [];
      const addresses =
        reply.state === "unlocked" ? (reply.addresses ?? []) : [];
      const personalMode = Boolean(
        registrationKind &&
          reply.state === "unlocked" &&
          reply.mode === "personal",
      );
      const paymentMode =
        paymentRequested ||
        (reply.state === "unlocked" && reply.mode === "payment");
      const addressMode =
        !paymentMode &&
        (addressRequested ||
          (reply.state === "unlocked" && reply.mode === "address"));
      const crossOriginPayment = Boolean(
        paymentMode &&
          ((reply.state === "unlocked" && reply.crossOriginFrame) ||
            activeSubframeAnchor?.crossOrigin ||
            !isTopFrame),
      );
      paymentModeActive = paymentMode || addressMode;
      const status = node("p", "pl-status pl-feedback");
      status.setAttribute("role", "status");
      let scope: "suggested" | "all" = "suggested";
      let allItems: InlineSuggestion[] | undefined;
      let query = "";
      let generatedPreview =
        reply.state === "unlocked" ? (reply.generatedPassword ?? "") : "";
      let generatedRevealed = false;
      let regeneratingPassword = false;

      function show(
        header: HTMLElement,
        content: HTMLElement[],
        back?: () => void,
      ) {
        const hadHostFocus = document.activeElement === host;
        backFromView = back;
        disposeSearch?.();
        disposeSearch = undefined;
        status.hidden = true;
        mount(true);
        dropdown.replaceChildren(header, ...content, status);
        dropdown.hidden = false;
        if (target) badges.get(target)?.setAttribute("aria-expanded", "true");
        positionDropdown();
        // Replacing focused shadow children drops focus to document.body and would trigger focusout -> close().
        if (hadHostFocus && !shadow.activeElement) {
          dropdown
            .querySelector<HTMLButtonElement>(
              ".pl-item, .pl-action, .pl-add-login, .pl-icon",
            )
            ?.focus({ preventScroll: true });
        }
      }

      function headerFor(title: string, back?: () => void) {
        const header = node("div", "pl-header");
        const brand = node("div", "pl-brand");
        const tools = node("div", "pl-tools");
        if (back) {
          const control = button("pl-icon", "Back", "back");
          onActivate(control, back);
          brand.append(control);
        } else {
          brand.append(icon("mark"));
        }
        brand.append(node("span", "pl-heading", title));
        header.append(brand, tools);
        return { header, tools };
      }

      function reopen() {
        if (target) void open(target, false, true);
        else if (activeSubframeAnchor) {
          void openForSubframe(
            activeSubframeAnchor.iframe,
            activeSubframeAnchor.frameId,
            activeSubframeAnchor.frameOrigin,
            activeSubframeAnchor.crossOrigin,
            activeSubframeAnchor.inputRect,
            false,
            true,
          );
        }
      }

      async function setSitePause(paused: boolean) {
        if (selecting) return;
        selecting = true;
        const requestedVersion = version;
        const saved = await browser.runtime
          .sendMessage({ passLumaInlinePause: paused })
          .catch(() => false);
        if (version !== requestedVersion) return;
        selecting = false;
        if (saved === true) reopen();
        else showMessage("Couldn’t change autofill for this site. Try again.");
      }

      function openPopup() {
        const requestedVersion = version;
        void browser.runtime
          .sendMessage({ passLumaOpenPopup: true })
          .catch(() => false)
          .then((opened) => {
            if (version !== requestedVersion) return;
            if (opened === true) close(undefined, true);
            else openVault();
          });
      }

      function suppressLockedPromptForSession() {
        lockedPromptSuppressed = true;
        void browser.runtime
          .sendMessage({ passLumaSuppressLockedPrompt: true })
          .catch(() => {});
        close(target ?? undefined, true);
      }

      function openVault(
        destination:
          | true
          | "search"
          | "personal"
          | "payments"
          | { createLogin: true }
          | { itemId: string; edit?: true; section?: "payments" | "personal" } = true,
      ) {
        const requestedVersion = version;
        void browser.runtime
          .sendMessage({
            passLumaOpenVault: destination,
          })
          .catch(() => false)
          .then((opened) => {
            if (version !== requestedVersion) return;
            if (opened === true) close(undefined, true);
            else showMessage("Couldn’t open the vault. Try again.");
          });
      }

      function options() {
        const back = () => home("options");
        const { header } = headerFor("Autofill options", back);
        const actions = node("div", "pl-options");
        const visit = button("pl-option", "Pause for this visit");
        onActivate(visit, () => {
          visitPaused = true;
          applyBadgeStates();
          reopen();
        });
        const site = button("pl-option", "Pause until I turn it back on");
        onActivate(site, () => void setSitePause(true));
        actions.append(visit, site);
        if (
          reply.state === "unlocked" &&
          !personalMode &&
          !paymentMode &&
          !addressMode
        ) {
          const other = button("pl-option", "Autofill something else");
          onActivate(other, () => {
            scope = "all";
            query = "";
            search(true);
          });
          actions.append(other);
        }
        const toolbar = button("pl-option", "Open toolbar autofill");
        onActivate(toolbar, () => {
          const requestedVersion = version;
          void browser.runtime
            .sendMessage({ passLumaOpenAutofillPreferences: true })
            .catch(() => false)
            .then((opened) => {
              if (version !== requestedVersion) return;
              if (opened === true) close(target ?? undefined, true);
              else
                showMessage(
                  "Open PassLuma from the browser toolbar and choose Autofill.",
                );
            });
        });
        actions.append(toolbar);
        show(header, [actions], back);
        visit.focus();
      }

      function avatarFor(item: InlineSuggestion) {
        const avatar = node("span", "pl-avatar");
        const inner = node("span", "pl-avatar-inner", item.initials);
        avatar.append(inner);
        avatar.setAttribute("aria-hidden", "true");
        if (item.editToken)
          void bitmap.then((image) => {
            if (!image || !avatar.isConnected) return;
            const canvas = document.createElement("canvas");
            canvas.width = image.width;
            canvas.height = image.height;
            const drawing = canvas.getContext("2d");
            if (drawing) {
              drawing.drawImage(image, 0, 0);
              avatar.replaceChildren(canvas);
            }
          });
        return avatar;
      }

      const labelFor = (item: InlineSuggestion) =>
        item.matchedIdentifier ||
        (target?.type === "email" ? item.email : "") ||
        item.identifier ||
        item.title;

      function verificationControl(item: InlineSuggestion) {
        const control = button("pl-option", "Show verification code");
        let current: Verification | undefined;
        let revealing = false;
        const requestedVersion = version;
        async function refresh() {
          if (!control.isConnected || requestedVersion !== version) return;
          const result = (await browser.runtime
            .sendMessage({
              passLumaInlineFill: {
                itemId: item.itemId,
                editToken: item.editToken,
                field: "totp",
              },
            })
            .catch(() => undefined)) as Verification | undefined;
          if (!control.isConnected || requestedVersion !== version) return;
          if (!result?.code || result.expiresAt <= Date.now()) {
            revealing = false;
            current = undefined;
            control.textContent = "Verification code unavailable. Retry";
            return;
          }
          current = result;
          control.textContent = `Copy verification code ${result.code}`;
          setTimeout(
            () => void refresh(),
            Math.max(1, result.expiresAt - Date.now()),
          );
        }
        onActivate(control, () => {
          if (current && current.expiresAt > Date.now()) {
            void navigator.clipboard.writeText(current.code).then(
              () => {
                void browser.runtime
                  .sendMessage({
                    passLumaScheduleClipboardClear: { delaySeconds: 30 },
                  })
                  .catch(() => {});
                if (control.isConnected)
                  control.textContent = "Verification code copied";
              },
              () => {
                if (control.isConnected)
                  control.textContent = "Couldn’t copy verification code";
              },
            );
          } else if (!revealing) {
            revealing = true;
            void refresh();
          }
        });
        return control;
      }

      function crossOriginWarning() {
        const notice = node("p", "pl-notice pl-notice--danger");
        const targetOrigin = activeSubframeAnchor?.crossOrigin
          ? activeSubframeAnchor.frameOrigin
          : undefined;
        notice.append(
          icon("info"),
          node(
            "span",
            "",
            targetOrigin
              ? `Make sure you trust ${targetOrigin}, as this form is hosted on a different domain.`
              : "Make sure you trust this site, as this form might be coming from a different domain.",
          ),
        );
        return notice;
      }

      function details(item: InlineSuggestion, back: () => void) {
        const { header, tools } = headerFor(
          labelFor(item) || "Saved login",
          back,
        );
        const edit = button("pl-icon", "Edit login", "edit");
        onActivate(edit, () => openVault({ itemId: item.itemId, edit: true }));
        tools.append(edit);
        const fields = node("div", "pl-autofill-surface pl-fields");
        const values = {
          password: ["Current password", "••••••••"],
          email: ["Email", item.email],
          username: ["Username", item.username],
          alternateUsername: [
            "Alternate username",
            item.alternateUsername ?? "",
          ],
        } as const;
        if (item.editToken && target) {
          if (isVerificationInput(target) && item.hasTotp) {
            const fill = button("pl-option", "Fill verification code");
            fill.disabled = Boolean(target.value);
            onActivate(fill, () => void choose(target, item));
            fields.append(fill);
          }
          for (const field of isVerificationInput(target)
            ? []
            : INLINE_LOGIN_FIELDS) {
            const [label, value] = values[field];
            if (field === "alternateUsername" && !value) continue;
            const control = button("pl-option", "");
            control.setAttribute("aria-label", "Fill " + label.toLowerCase());
            control.disabled =
              !value || !canFillInlineLoginField(target, field);
            control.append(
              node("span", "", label),
              node("span", "pl-field-value", value || "—"),
            );
            onActivate(control, () => void choose(target, item, field));
            fields.append(control);
          }
          if (!isVerificationInput(target) && item.custom?.length) {
            item.custom.forEach((customField, idx) => {
              const label = customField.label || `Field ${idx + 1}`;
              const displayValue = customField.hidden
                ? "••••••••"
                : customField.value;
              const control = button("pl-option", "");
              control.setAttribute("aria-label", "Fill " + label.toLowerCase());
              control.disabled = isPasswordInput(target);
              control.append(
                node("span", "", label),
                node("span", "pl-field-value", displayValue || "—"),
              );
              onActivate(control, () => void choose(target, item, undefined, idx));
              fields.append(control);
            });
          }
          if (item.hasTotp) fields.append(verificationControl(item));
        } else {
          fields.append(
            node(
              "p",
              "pl-notice",
              "This login isn’t available for autofill on this site.",
            ),
          );
        }
        const view = button("pl-action", "View in vault");
        onActivate(view, () => openVault({ itemId: item.itemId }));
        const detailContent: HTMLElement[] = [fields];
        if (item.crossOrigin) {
          const warning = crossOriginWarning();
          detailContent.push(warning);
          if (item.editToken) {
            const linkBtn = button(
              "pl-action",
              "Trust & add website to login",
            );
            onActivate(linkBtn, () => {
              linkBtn.disabled = true;
              linkBtn.textContent = "Adding website…";
              void browser.runtime
                .sendMessage({
                  passLumaInlineLinkWebsite: {
                    itemId: item.itemId,
                    editToken: item.editToken,
                  },
                })
                .then((res: unknown) => {
                  const data = res as {
                    ok?: boolean;
                    editToken?: string;
                    error?: string;
                  };
                  if (data?.ok && data.editToken) {
                    item.editToken = data.editToken;
                    item.crossOrigin = false;
                    warning.className = "pl-notice";
                    warning.replaceChildren(
                      icon("info"),
                      node("span", "", "Added to this login’s websites."),
                    );
                    linkBtn.remove();
                  } else {
                    linkBtn.disabled = false;
                    linkBtn.textContent =
                      data?.error === "limit"
                        ? "Website limit reached (20)"
                        : "Couldn’t add website";
                  }
                })
                .catch(() => {
                  linkBtn.disabled = false;
                  linkBtn.textContent = "Couldn’t add website";
                });
            });
            detailContent.push(linkBtn);
          }
        }
        detailContent.push(view);
        show(header, detailContent, back);
        (
          fields.querySelector<HTMLButtonElement>("button:not(:disabled)") ??
          view
        ).focus();
      }

      function accountList(label = "Saved logins") {
        const list = node("ul", "pl-autofill-surface pl-list");
        list.setAttribute("aria-label", label);
        return list;
      }

      function cardThumbFor(card: InlinePaymentCardSuggestion, index: number) {
        const thumb = node("span", "pl-card-thumb");
        thumb.setAttribute("aria-hidden", "true");
        const tones = ["teal", "slate", "crimson", "navy"] as const;
        const tone = card.expired
          ? "crimson"
          : tones[index % tones.length]!;
        if (tone !== "teal") thumb.dataset.tone = tone;
        const chip = node("span", "pl-card-thumb-chip");
        const dots = node("span", "pl-card-thumb-dots");
        dots.append(
          node("span", ""),
          node("span", ""),
          node("span", ""),
          node("span", ""),
        );
        thumb.append(chip, dots);
        return thumb;
      }

      function cardBrandMark(brand: string) {
        const normalized = brand.toLowerCase();
        if (normalized.includes("master")) {
          const mark = node("span", "pl-brand-mark pl-brand-mark--mc");
          mark.setAttribute("aria-label", "Mastercard");
          return mark;
        }
        if (normalized.includes("visa")) {
          return node("span", "pl-brand-mark pl-brand-mark--visa", "VISA");
        }
        if (normalized.includes("american") || normalized.includes("amex")) {
          return node("span", "pl-brand-mark pl-brand-mark--amex", "AMEX");
        }
        return node(
          "span",
          "pl-brand-mark pl-brand-mark--generic",
          brand && brand !== "Card" ? brand.toUpperCase() : "CARD",
        );
      }

      function paymentCardDetails(
        card: InlinePaymentCardSuggestion,
        back: () => void,
      ) {
        const { header, tools } = headerFor(
          card.title || "Payment card",
          back,
        );
        const edit = button("pl-icon", "Edit card", "edit");
        onActivate(edit, () =>
          openVault({ itemId: card.itemId, edit: true, section: "payments" }),
        );
        tools.append(edit);
        const fields = node("div", "pl-autofill-surface pl-fields");
        const mm = String(card.expirationMonth).padStart(2, "0");
        const yy = String(card.expirationYear).slice(-2);
        const fieldSpecs: Array<
          readonly [PaymentCardFieldKind, string, string]
        > = [
          ["cc-number", "Card number", `•••• ${card.last4}`],
          ["cc-exp", "Expiration date", `${mm}/${yy}`],
          ["cc-name", "Cardholder name", card.cardholderName || "—"],
        ];
        const fillAll = button("pl-option", "");
        fillAll.append(
          node("span", "", "Fill all card details"),
          node(
            "span",
            "pl-field-value",
            `${card.cardBrand || "Card"} •••• ${card.last4} · ${mm}/${yy}`,
          ),
        );
        onActivate(fillAll, () => void choosePaymentCard(target, card));
        fields.append(fillAll);
        for (const [fieldKind, label, displayVal] of fieldSpecs) {
          const control = button("pl-option", "");
          control.setAttribute("aria-label", "Fill " + label.toLowerCase());
          const canFillSingle = target
            ? canFillPaymentField(target, fieldKind, document)
            : true;
          control.disabled =
            !canFillSingle || (fieldKind === "cc-name" && !card.cardholderName);
          control.append(
            node("span", "", label),
            node("span", "pl-field-value", displayVal),
          );
          onActivate(
            control,
            () => void choosePaymentCard(target, card, fieldKind),
          );
          fields.append(control);
        }
        const view = button("pl-action", "View in vault");
        onActivate(view, () =>
          openVault({ itemId: card.itemId, section: "payments" }),
        );
        const detailContent: HTMLElement[] = [fields];
        if (crossOriginPayment) detailContent.push(crossOriginWarning());
        detailContent.push(view);
        show(header, detailContent, back);
        (
          fields.querySelector<HTMLButtonElement>("button:not(:disabled)") ??
          view
        ).focus();
      }

      function appendPaymentCardRows(
        list: HTMLUListElement,
        results: InlinePaymentCardSuggestion[],
        back: () => void,
      ) {
        results.forEach((card, index) => {
          const row = node("li", "pl-card");
          const select = button("pl-item", "");
          const titleRow = node("span", "pl-card-title-row");
          titleRow.append(
            node("span", "pl-primary", card.title || "Credit card"),
          );
          if (card.expired) {
            titleRow.append(node("span", "pl-expired-badge", "EXPIRED"));
          }
          const mm = String(card.expirationMonth).padStart(2, "0");
          const yy = String(card.expirationYear).slice(-2);
          const meta = node("span", "pl-card-meta");
          meta.append(
            cardBrandMark(card.cardBrand),
            node("span", "", `•••• ${card.last4}`),
            node("span", "", `${mm}/${yy}`),
          );
          const labels = node("span", "pl-item-text");
          labels.append(titleRow, meta);
          select.append(cardThumbFor(card, index), labels);
          onActivate(select, () => void choosePaymentCard(target, card));
          const more = button("pl-icon", "Card details", "chevronRight");
          more.setAttribute("aria-description", card.title || "Payment card");
          onActivate(more, () => paymentCardDetails(card, back));
          row.append(select, more);
          list.append(row);
        });
      }

      function addressDetails(
        address: InlineAddressSuggestion,
        back: () => void,
      ) {
        const { header, tools } = headerFor(address.title || "Address", back);
        const edit = button("pl-icon", "Edit address", "edit");
        onActivate(edit, () =>
          openVault({ itemId: address.itemId, edit: true, section: "personal" }),
        );
        tools.append(edit);
        const fields = node("div", "pl-autofill-surface pl-fields");
        if (target) {
          const fillAll = button("pl-option", "");
          fillAll.append(
            node("span", "", "Fill address"),
            node("span", "pl-field-value", address.subtitle || address.postalCode || "—"),
          );
          onActivate(fillAll, () => void chooseAddress(target, address));
          fields.append(fillAll);
          const fieldSpecs: Array<readonly [AddressFieldKind, string, string]> = [
            ["address-line1", "Street address", address.streetLine1],
            ["address-line2", "Apartment / Suite", address.streetLine2],
            ["city", "City", address.city],
            ["state", "State", address.state],
            ["postal-code", "Postal code", address.postalCode],
            ["country", "Country", address.country],
          ];
          for (const [fieldKind, label, val] of fieldSpecs) {
            if (!val) continue;
            const control = button("pl-option", "");
            control.setAttribute("aria-label", "Fill " + label.toLowerCase());
            control.disabled = !canFillAddressField(target, fieldKind, document);
            control.append(
              node("span", "", label),
              node("span", "pl-field-value", val),
            );
            onActivate(
              control,
              () => void chooseAddress(target, address, fieldKind),
            );
            fields.append(control);
          }
        }
        const view = button("pl-action", "View in vault");
        onActivate(view, () =>
          openVault({ itemId: address.itemId, section: "personal" }),
        );
        show(header, [fields, view], back);
        (
          fields.querySelector<HTMLButtonElement>("button:not(:disabled)") ??
          view
        ).focus();
      }

      function appendAddressRows(
        list: HTMLUListElement,
        results: InlineAddressSuggestion[],
        back: () => void,
      ) {
        for (const address of results) {
          const row = node("li", "pl-card");
          const select = button("pl-item", "");
          const avatar = node("span", "pl-avatar pl-avatar--contact");
          avatar.setAttribute("aria-hidden", "true");
          avatar.append(icon("home"));
          const primary = node(
            "span",
            "pl-primary",
            address.title || address.streetLine1 || address.postalCode || "Address",
          );
          const secondary = node(
            "span",
            "pl-secondary",
            address.subtitle || address.postalCode,
          );
          const labels = node("span", "pl-item-text");
          labels.append(primary, secondary);
          select.append(avatar, labels);
          if (target) {
            onActivate(select, () => void chooseAddress(target, address));
          }
          const more = button("pl-icon", "Address details", "more");
          more.setAttribute("aria-description", primary.textContent ?? "");
          onActivate(more, () => addressDetails(address, back));
          row.append(select, more);
          list.append(row);
        }
      }

      function appendContactRows(
        list: HTMLUListElement,
        results: PersonalContactSuggestion[],
      ) {
        for (const contact of results) {
          const row = node("li", "pl-card");
          const select = button("pl-item", "");
          const avatar = node("span", "pl-avatar pl-avatar--contact");
          avatar.setAttribute("aria-hidden", "true");
          avatar.append(
            icon(
              contact.kind === "phone"
                ? "phone"
                : contact.kind === "name"
                  ? "user"
                  : "mail",
            ),
          );
          const primary = node("span", "pl-primary", contact.value);
          const secondary = node("span", "pl-secondary", contact.label);
          const labels = node("span", "pl-item-text");
          labels.append(primary, secondary);
          select.append(avatar, labels);
          if (target) {
            onActivate(
              select,
              () => void chooseContact(target, contact, registrationKind),
            );
          }
          row.append(select);
          list.append(row);
        }
      }

      function appendRows(
        list: HTMLUListElement,
        results: InlineSuggestion[],
        back: () => void,
      ) {
        for (const item of results) {
          const row = node("li", "pl-card");
          const select = button("pl-item", "");
          const primary = node(
            "span",
            "pl-primary",
            labelFor(item) || "Saved login",
          );
          const secondaryText = item.secondaryContext
            ? `${item.secondaryContext} · ${item.displayLabel}`
            : item.displayLabel;
          const secondary = node("span", "pl-secondary", secondaryText);
          const labels = node("span", "pl-item-text");
          labels.append(primary, secondary);
          select.append(avatarFor(item), labels);
          onActivate(select, () =>
            item.editToken && target
              ? void choose(target, item)
              : details(item, back),
          );
          const more = button("pl-icon", "More actions", "more");
          more.setAttribute("aria-description", primary.textContent ?? "");
          onActivate(more, () => details(item, back));
          row.append(select, more);
          list.append(row);
        }
      }

      function search(fromOptions = false) {
        const back = fromOptions ? options : () => home("search");
        const header = node("div", "pl-search-bar");
        const backBtn = button("pl-icon", "Back", "back");
        onActivate(backBtn, back);
        const frame = node("iframe", "pl-search");
        frame.title = paymentMode
          ? "PassLuma payment card search"
          : addressMode
            ? "PassLuma address search"
            : personalMode
              ? "PassLuma contact search"
              : "PassLuma login search";
        const searchFallback = button(
          "pl-action",
          paymentMode
            ? "Open Payments"
            : addressMode || personalMode
              ? "Open Personal Info"
              : "Search in vault",
        );
        searchFallback.hidden = true;
        onActivate(searchFallback, () =>
          openVault(
            paymentMode
              ? "payments"
              : addressMode || personalMode
                ? "personal"
                : "search",
          ),
        );
        header.append(backBtn, searchFallback);
        const filters = node("div", "pl-filters");
        const filterGroup = node("div", "pl-filter-group");
        const suggested = button("pl-filter", "Suggested");
        const all = button("pl-filter", "All items");
        const count = node("span", "pl-status");
        count.setAttribute("role", "status");
        if (personalMode || paymentMode || addressMode) {
          filterGroup.hidden = true;
        }
        filterGroup.append(suggested, all);
        filters.append(filterGroup, count);
        const notice = crossOriginWarning();
        const list = accountList(
          paymentMode
            ? "Saved payment cards"
            : addressMode
              ? "Saved addresses"
              : personalMode
                ? registrationKind === "phone"
                  ? "Saved phone numbers"
                  : "Saved email and phone info"
                : "Saved logins",
        );
        const empty = node("p", "pl-status");
        const more = button("pl-action", "Show more");
        let limit = 25;
        let allTotal = 0;
        let frameReady = false;
        let allFailed = false;
        const channel = new MessageChannel();
        const requestAll = () => {
          if (
            personalMode ||
            paymentMode ||
            addressMode ||
            !frameReady ||
            scope !== "all"
          )
            return;
          allFailed = false;
          channel.port1.postMessage({
            loadAll: true,
            query,
            limit,
            verification: Boolean(target && isVerificationInput(target)),
          });
        };
        const filter = () => {
          const needle = query.trim().toLowerCase();
          if (addressMode) {
            notice.hidden = true;
            const filteredAddresses = addresses.filter((addr) =>
              [
                addr.title,
                addr.subtitle,
                addr.streetLine1,
                addr.streetLine2,
                addr.city,
                addr.state,
                addr.postalCode,
                addr.country,
              ]
                .join(" ")
                .toLowerCase()
                .includes(needle),
            );
            count.textContent =
              filteredAddresses.length +
              (filteredAddresses.length === 1 ? " address" : " addresses");
            empty.hidden = filteredAddresses.length > 0;
            empty.textContent = "No matching addresses.";
            list.replaceChildren();
            appendAddressRows(list, filteredAddresses.slice(0, limit), () =>
              search(fromOptions),
            );
            more.hidden = filteredAddresses.length <= limit;
            positionDropdown();
            return;
          }
          if (paymentMode) {
            notice.hidden = !crossOriginPayment;
            const filteredCards = cards.filter((card) =>
              [card.title, card.cardBrand, card.last4, card.cardholderName]
                .join(" ")
                .toLowerCase()
                .includes(needle),
            );
            count.textContent =
              filteredCards.length +
              (filteredCards.length === 1 ? " card" : " cards");
            empty.hidden = filteredCards.length > 0;
            empty.textContent = "No matching payment cards.";
            list.replaceChildren();
            appendPaymentCardRows(list, filteredCards.slice(0, limit), () =>
              search(fromOptions),
            );
            more.hidden = filteredCards.length <= limit;
            positionDropdown();
            return;
          }
          if (personalMode) {
            notice.hidden = true;
            const filteredContacts = contacts.filter((contact) =>
              [contact.value, contact.label]
                .join(" ")
                .toLowerCase()
                .includes(needle),
            );
            count.textContent =
              filteredContacts.length +
              (filteredContacts.length === 1 ? " item" : " items");
            empty.hidden = filteredContacts.length > 0;
            empty.textContent = "No matching contact info.";
            list.replaceChildren();
            appendContactRows(list, filteredContacts.slice(0, limit));
            more.hidden = filteredContacts.length <= limit;
            positionDropdown();
            return;
          }
          suggested.setAttribute("aria-pressed", String(scope === "suggested"));
          all.setAttribute("aria-pressed", String(scope === "all"));
          notice.hidden = scope !== "all";
          const results =
            scope === "suggested"
              ? items.filter((item) =>
                  [
                    item.title,
                    item.username,
                    item.email,
                    item.identifier,
                    item.matchedIdentifier ?? "",
                    item.displayLabel,
                  ]
                    .join(" ")
                    .toLowerCase()
                    .includes(needle),
                )
              : (allItems ?? []);
          const total = scope === "suggested" ? results.length : allTotal;
          count.textContent =
            scope === "all" && !allItems ? "" : String(total);
          empty.hidden = results.length > 0;
          empty.textContent =
            scope === "all" && !allItems
              ? allFailed
                ? "Couldn’t load logins. Select All items to retry."
                : "Loading logins…"
              : "No matching logins.";
          list.replaceChildren();
          appendRows(list, results.slice(0, limit), () => search(fromOptions));
          more.hidden = total <= results.length || results.length < limit;
          positionDropdown();
        };
        onActivate(suggested, () => {
          scope = "suggested";
          limit = 25;
          filter();
        });
        onActivate(all, () => {
          scope = "all";
          limit = 25;
          allItems = undefined;
          filter();
          requestAll();
        });
        onActivate(more, () => {
          const next = limit;
          limit += 25;
          if (scope === "all") {
            requestAll();
            return;
          }
          filter();
          list.children[next]?.querySelector("button")?.focus();
        });
        show(
          header,
          [filters, list, empty, more, notice],
          back,
        );
        header.querySelector("button")?.focus({ preventScroll: true });
        filter();
        const showSearchFallback = () => {
          clearTimeout(timeout);
          frameReady = false;
          channel.port1.close();
          const focused = shadow.activeElement === frame;
          frame.remove();
          searchFallback.hidden = false;
          if (focused) searchFallback.focus({ preventScroll: true });
          positionDropdown();
        };
        const timeout = window.setTimeout(showSearchFallback, 2500);
        disposeSearch = () => {
          clearTimeout(timeout);
          frameReady = false;
          channel.port1.close();
        };
        channel.port1.onmessage = ({ data }) => {
          if (!frame.isConnected) return;
          if (data?.ready === true) {
            clearTimeout(timeout);
            frameReady = true;
            if (scope === "all") requestAll();
          }
          if (data && "allResults" in data) {
            if (!list.isConnected || scope !== "all") return;
            const res = data.allResults as
              | (SuggestionsReply & { total?: number })
              | undefined;
            if (
              res?.state === "unlocked" &&
              reply.state === "unlocked" &&
              res.generation === reply.generation
            ) {
              allItems = res.items;
              allTotal =
                typeof res.total === "number" ? res.total : res.items.length;
              allFailed = false;
              filter();
            } else {
              allItems = undefined;
              allFailed = true;
              filter();
            }
          }
          if (typeof data?.query === "string") {
            query = data.query;
            limit = 25;
            if (scope === "all") {
              allItems = undefined;
              filter();
              requestAll();
            } else {
              filter();
            }
          }
          if (data?.key === "Escape") back();
          else if (data?.key === "ArrowDown") fillButtons()[0]?.focus();
          else if (data?.key === "ArrowUp") fillButtons().at(-1)?.focus();
        };
        void browser.runtime
          .sendMessage({ passLumaCreateInlineSearch: true })
          .then((token) => {
            if (
              !searchFallback.isConnected ||
              !searchFallback.hidden ||
              typeof token !== "string"
            )
              return;
            const searchUrl = browser.runtime.getURL("/inline-search.html");
            let loaded = false;
            frame.addEventListener("load", () => {
              if (loaded) {
                showSearchFallback();
                return;
              }
              loaded = true;
              frame.contentWindow?.postMessage(
                { token, query, theme: root.dataset.theme },
                browser.runtime.getURL("/").slice(0, -1),
                [channel.port2],
              );
            });
            frame.src = searchUrl + "#" + token;
            searchFallback.before(frame);
          })
          .catch(() => {});
      }

      async function generateAndFillRegistration(
        input: HTMLInputElement,
        chosenPassword?: string,
      ) {
        if (selecting || activeInput !== input) return;
        if (!isSafeRegistrationPasswordForm(input, origin, document.baseURI)) {
          showMessage(
            "This form isn’t secure enough to fill a generated password.",
          );
          return;
        }
        selecting = true;
        const selectedVersion = version;
        let filled: HTMLInputElement[] = [];
        let generatedPassword: string | undefined = chosenPassword || undefined;
        try {
          if (!generatedPassword) {
            const replyGen = (await browser.runtime.sendMessage({
              passLumaInlineGeneratePassword: true,
              previewOnly: true,
            })) as { password?: string } | undefined;
            generatedPassword = replyGen?.password;
          }
          if (
            generatedPassword &&
            selectedVersion === version &&
            activeInput === input
          ) {
            filled = fillRegistrationPassword(input, generatedPassword, origin);
          }
        } catch {
          // Disconnected worker leaves form untouched.
        }
        if (selectedVersion !== version || activeInput !== input) return;
        selecting = false;
        if (filled.length === 0 || !generatedPassword) {
          showMessage("Couldn’t fill a generated password here.");
          return;
        }
        const formUser =
          (input.form ? findStepIdentifierValue(input.form) : null) ??
          findStepIdentifierValue(document) ??
          undefined;
        stagedGenerated = {
          input,
          form: input.form,
          password: generatedPassword,
          ...(formUser ? { username: formUser } : {}),
        };
        void browser.runtime
          .sendMessage({
            passLumaStageGeneratedPassword: {
              password: generatedPassword,
              ...(formUser ? { username: formUser } : {}),
            },
          })
          .catch(() => {});
        for (const field of filled) dismissed.add(field);
        close(input, true);
      }

      async function regeneratePreviewPassword(onUpdated: () => void) {
        if (regeneratingPassword) return;
        regeneratingPassword = true;
        const selectedVersion = version;
        try {
          const replyGen = (await browser.runtime.sendMessage({
            passLumaInlineGeneratePassword: true,
            previewOnly: true,
          })) as { password?: string } | undefined;
          if (selectedVersion !== version) return;
          if (replyGen?.password) {
            generatedPreview = replyGen.password;
            onUpdated();
          }
        } catch {
          // Keep current generated preview if worker is unavailable.
        } finally {
          regeneratingPassword = false;
        }
      }

      function showSavedSiteLogins() {
        const { header } = headerFor("Log in as", () => home());
        const list = accountList();
        appendRows(list, items.slice(0, 12), () => showSavedSiteLogins());
        show(header, [list], () => home());
        dropdown
          .querySelector<HTMLButtonElement>(".pl-item")
          ?.focus({ preventScroll: true });
      }

      function home(restore?: "options" | "search") {
        const isLocked = reply.state === "locked" && !visitPaused;
        const isRegistration = Boolean(
          target && isRegistrationPasswordInput(target),
        );
        const headerTitle = isLocked
          ? paymentMode || addressMode
            ? "Unlock PassLuma to autofill"
            : "Unlock PassLuma to log in"
          : paymentMode
            ? "Credit card"
            : addressMode
              ? "Address"
              : isRegistration
                ? "Password Generator"
                : personalMode
                  ? registrationKind === "phone"
                    ? "Phone number"
                    : registrationKind === "firstName"
                      ? "First name"
                      : registrationKind === "lastName"
                        ? "Last name"
                        : registrationKind === "name"
                          ? "Name"
                          : "Email"
                  : reply.state === "unlocked" && !visitPaused
                    ? "Log in as"
                    : "PassLuma";
        const { header, tools } = headerFor(headerTitle);
        const content: HTMLElement[] = [];
        if (visitPaused || reply.state === "paused") {
          const resume = button("pl-action", "Resume autofill");
          onActivate(resume, () => {
            if (visitPaused) {
              visitPaused = false;
              applyBadgeStates();
              reopen();
            } else {
              void setSitePause(false);
            }
          });
          const message = node("div", "pl-autofill-surface pl-message");
          message.append(
            node("strong", "", "Autofill paused"),
            node(
              "p",
              "pl-description",
              visitPaused
                ? "Autofill resumes when you reload or leave this page."
                : "Autofill is paused for this site in this browser.",
            ),
            resume,
          );
          show(header, [message]);
          resume.focus();
          return;
        }
        if (isLocked) {
          const closeBtn = button("pl-icon", "Close", "close");
          onActivate(closeBtn, () => close(target ?? undefined, true));
          tools.append(closeBtn);

          const actions = node("div", "pl-locked-actions");
          const loginBtn = button("pl-locked-primary", "Log in now");
          onActivate(loginBtn, () => openPopup());
          const dismissSessionBtn = button(
            "pl-locked-secondary",
            "Don't ask again for this session",
          );
          onActivate(dismissSessionBtn, () => suppressLockedPromptForSession());
          actions.append(loginBtn, dismissSessionBtn);
          content.push(actions);
          if (crossOriginPayment) content.push(crossOriginWarning());

          show(header, content);
          if (focus && !dropdown.hidden) {
            loginBtn.focus({ preventScroll: true });
          }
          return;
        }
        const settings = button("pl-icon", "Autofill options", "settings");
        onActivate(settings, options);
        const find = button(
          "pl-icon",
          paymentMode
            ? "Search payment cards"
            : addressMode
              ? "Search addresses"
              : personalMode
                ? "Search contact info"
                : "Search logins",
          "search",
        );
        if (
          reply.state === "unlocked" &&
          (!personalMode || contacts.length > 0) &&
          (!paymentMode || cards.length > 0) &&
          (!addressMode || addresses.length > 0)
        ) {
          onActivate(find, () => {
            scope = "suggested";
            query = "";
            search();
          });
          tools.append(find);
        }
        tools.append(settings);
        if (isRegistration && target && reply.state === "unlocked") {
          const container = node("div", "pl-gen-card");
          const previewBox = node("div", "pl-autofill-surface pl-gen-box");
          const valueEl = node("span", "pl-gen-value", "");
          const previewTools = node("div", "pl-gen-tools");
          const revealBtn = button("pl-icon", "Show password", "eye");
          const syncPreviewDisplay = () => {
            valueEl.textContent =
              generatedRevealed && generatedPreview
                ? generatedPreview
                : "•".repeat(
                    Math.min(24, Math.max(16, generatedPreview.length || 20)),
                  );
            valueEl.dataset.revealed = String(
              generatedRevealed && Boolean(generatedPreview),
            );
            const revealLabel = generatedRevealed
              ? "Hide password"
              : "Show password";
            revealBtn.setAttribute("aria-label", revealLabel);
            revealBtn.title = revealLabel;
            revealBtn.replaceChildren(icon(generatedRevealed ? "eyeOff" : "eye"));
            positionDropdown();
          };
          syncPreviewDisplay();
          onActivate(revealBtn, () => {
            generatedRevealed = !generatedRevealed;
            syncPreviewDisplay();
          });
          const regenBtn = button(
            "pl-icon",
            "Generate a new password",
            "refresh",
          );
          onActivate(
            regenBtn,
            () => void regeneratePreviewPassword(syncPreviewDisplay),
          );
          previewTools.append(revealBtn, regenBtn);
          previewBox.append(valueEl, previewTools);
          container.append(previewBox);

          if (items.length > 0) {
            const warning = node("div", "pl-gen-warning");
            const warningBody = node("div", "pl-gen-warning-body");
            warningBody.append(
              node(
                "p",
                "",
                "You already have a password saved for this website. Are you sure you want to generate a new one?",
              ),
            );
            const seeSavedBtn = button("pl-gen-warning-link", "See password");
            onActivate(seeSavedBtn, () => showSavedSiteLogins());
            warningBody.append(seeSavedBtn);
            warning.append(icon("info"), warningBody);
            container.append(warning);
          }

          const generateBtn = button(
            "pl-add-login",
            "Use generated password",
          );
          onActivate(
            generateBtn,
            () => void generateAndFillRegistration(target, generatedPreview),
          );
          container.append(generateBtn);
          content.push(container);
        }
        if (paymentMode && reply.state === "unlocked") {
          if (cards.length) {
            const list = accountList("Saved payment cards");
            appendPaymentCardRows(list, cards.slice(0, 12), () => home());
            content.push(list);
          } else {
            const emptyBox = node("div", "pl-autofill-surface pl-empty-box");
            emptyBox.append(
              node("p", "pl-empty-text", "No payment cards saved yet."),
            );
            const addCard = button("pl-add-login", "");
            addCard.append(icon("plus"), node("span", "", "Add a payment card"));
            onActivate(addCard, () => openVault("payments"));
            content.push(emptyBox, addCard);
          }
          if (crossOriginPayment) {
            content.push(crossOriginWarning());
          }
        } else if (addressMode && reply.state === "unlocked") {
          if (addresses.length) {
            const list = accountList("Saved addresses");
            appendAddressRows(list, addresses.slice(0, 12), () => home());
            content.push(list);
          } else {
            const emptyBox = node("div", "pl-autofill-surface pl-empty-box");
            emptyBox.append(
              node("p", "pl-empty-text", "No addresses saved yet."),
            );
            const addAddress = button("pl-add-login", "");
            addAddress.append(icon("plus"), node("span", "", "Add an address"));
            onActivate(addAddress, () => openVault("personal"));
            content.push(emptyBox, addAddress);
          }
        } else if (personalMode && reply.state === "unlocked") {
          const isNameScope =
            registrationKind === "name" ||
            registrationKind === "firstName" ||
            registrationKind === "lastName";
          if (contacts.length) {
            const list = accountList(
              registrationKind === "phone"
                ? "Saved phone numbers"
                : isNameScope
                  ? "Saved names"
                  : "Saved email and phone info",
            );
            appendContactRows(list, contacts.slice(0, 12));
            content.push(list);
          } else {
            const message = node("div", "pl-autofill-surface pl-message");
            const vault = button("pl-action", "Open Personal Info");
            onActivate(vault, () => openVault("personal"));
            message.append(
              node(
                "strong",
                "",
                registrationKind === "phone"
                  ? "No saved phone numbers"
                  : isNameScope
                    ? "No saved names"
                    : "No saved email or phone info",
              ),
              node(
                "p",
                "pl-description",
                isNameScope
                  ? "Add your name in Personal Info to autofill it here."
                  : "Add your email or phone in Personal Info to autofill it here.",
              ),
              vault,
            );
            content.push(message);
          }
        } else if (items.length && !isRegistration) {
          const list = accountList();
          appendRows(list, items.slice(0, 12), () => home());
          content.push(list);
        } else if (!isRegistration) {
          const displayHost =
            location.hostname.replace(/^www\./i, "") || location.hostname;
          const emptyBox = node("div", "pl-autofill-surface pl-empty-box");
          emptyBox.append(
            node("p", "pl-empty-text", `No login saved for ${displayHost}.`),
          );
          const addLogin = button("pl-add-login", "");
          addLogin.append(icon("plus"), node("span", "", "Add a new login"));
          onActivate(addLogin, () => openVault({ createLogin: true }));
          content.push(emptyBox, addLogin);
        }
        show(header, content);
        if (restore) (restore === "options" ? settings : find).focus();
        else if (focus && !dropdown.hidden)
          dropdown
            .querySelector<HTMLButtonElement>(
              ".pl-item, .pl-action, .pl-add-login",
            )
            ?.focus({ preventScroll: true });
      }

      home();
    }

    async function openForSubframe(
      iframe: HTMLIFrameElement,
      frameId: number,
      frameOrigin: string,
      crossOrigin: boolean,
      inputRect: {
        left: number;
        top: number;
        right: number;
        bottom: number;
        width: number;
        height: number;
      },
      automatic: boolean,
      keyboard = false,
    ) {
      close();
      if (automatic && visitPaused) return;
      activeSubframeAnchor = {
        iframe,
        frameId,
        frameOrigin,
        crossOrigin,
        inputRect,
      };
      paymentModeActive = true;
      const requestedVersion = version;
      const bitmap = currentSiteIcon();
      if (visitPaused) {
        render(null, { state: "paused", theme }, true, bitmap, null, true);
        return;
      }
      let reply: SuggestionsReply = { state: "locked", theme };
      try {
        const result = (await browser.runtime.sendMessage({
          passLumaInlineSuggestions: true,
          paymentCard: true,
          crossOriginFrame: crossOrigin,
        })) as SuggestionsReply | undefined;
        if (result) reply = result;
      } catch {
        // Explicit badge activation can still show the unlock state.
      }
      if (
        requestedVersion !== version ||
        activeSubframeAnchor?.iframe !== iframe ||
        !iframe.isConnected
      ) {
        return;
      }
      theme = reply.theme;
      applyTheme();
      const hasCards =
        reply.state === "unlocked" &&
        reply.mode === "payment" &&
        (reply.cards?.length ?? 0) > 0;
      if (automatic && (reply.state !== "unlocked" || !hasCards)) {
        close();
        return;
      }
      if (reply.state !== "unlocked") {
        render(null, reply, keyboard, bitmap, null, true);
        return;
      }
      const { generation } = reply;
      const port = browser.runtime.connect({ name: "inline-autofill" });
      vaultPort = port;
      const dismissStale = () => close(undefined, true);
      port.onDisconnect.addListener(() => {
        if (vaultPort === port) dismissStale();
      });
      const receiveGeneration = (workerGeneration: unknown) => {
        port.onMessage.removeListener(receiveGeneration);
        if (vaultPort !== port) return;
        if (workerGeneration === generation) {
          render(null, reply, keyboard, bitmap, null, true);
        } else {
          dismissStale();
        }
      };
      port.onMessage.addListener(receiveGeneration);
    }

    function getInlinePasskeyBridge(): InlinePasskeyBridge | null {
      const candidate = (globalThis as Record<PropertyKey, unknown>)[
        INLINE_PASSKEY_BRIDGE_KEY
      ] as InlinePasskeyBridge | undefined;
      return candidate && typeof candidate.getConditionalState === "function"
        ? candidate
        : null;
    }

    function isWebAuthnInput(input: HTMLInputElement): boolean {
      return input.autocomplete
        .toLowerCase()
        .split(/\s+/)
        .includes("webauthn");
    }

    function getConditionalPasskeysForInput(
      input: HTMLInputElement,
    ): InlineConditionalPasskeyState | null {
      if (!isTopFrame) return null;
      const state = getInlinePasskeyBridge()?.getConditionalState() ?? null;
      if (!state || state.candidates.length === 0) return null;
      // SEC-15: Restrict conditional passkey UI strictly to autocomplete="webauthn" inputs.
      if (isWebAuthnInput(input)) return state;
      return null;
    }

    function renderInlinePasskeyMenu(
      target: HTMLInputElement,
      state: InlineConditionalPasskeyState,
      focus: boolean,
    ) {
      const bridge = getInlinePasskeyBridge();
      if (!bridge) return;
      const header = node("header", "pl-header");
      const brand = node("div", "pl-brand");
      brand.append(icon("mark"), node("span", "pl-title", "Log in as"));
      const tools = node("div", "pl-tools");
      const settings = button("pl-icon", "Autofill options", "settings");
      onActivate(settings, () => {
        close(target, true);
        void browser.runtime
          .sendMessage({ passLumaOpenVault: true })
          .catch(() => {});
      });
      tools.append(settings);
      header.append(brand, tools);

      const list = node("ul", "pl-list");
      list.setAttribute("aria-label", "Passkeys");
      for (const candidate of state.candidates) {
        const row = node("li", "pl-card");
        const select = button("pl-item", "");
        const avatar = node("span", "pl-avatar pl-avatar--contact");
        avatar.setAttribute("aria-hidden", "true");
        avatar.append(icon("passkey"));
        const primaryLabel =
          candidate.userDisplayName || candidate.userName || candidate.rpId;
        const secondaryLabel =
          candidate.userName && candidate.userName !== primaryLabel
            ? `${candidate.userName} · ${candidate.rpName || candidate.rpId}`
            : candidate.rpName || candidate.rpId;
        const labels = node("span", "pl-item-text");
        labels.append(
          node("span", "pl-primary", primaryLabel),
          node("span", "pl-secondary", secondaryLabel),
        );
        select.append(avatar, labels);
        onActivate(select, () => {
          if (
            !target.isConnected ||
            !fieldIsUncovered(
              target,
              target.getBoundingClientRect(),
              visibleViewport(),
            )
          ) {
            close(target, true);
            return;
          }
          close(target, true);
          void bridge.approve(candidate.itemId);
        });
        row.append(select);
        list.append(row);
      }

      const differentBtn = button("pl-passkey-alt", "");
      differentBtn.append(
        icon("passkey"),
        node("span", "", "Use a different passkey"),
      );
      onActivate(differentBtn, () => {
        close(target, true);
        bridge.useDifferentPasskey();
      });

      mount(true);
      dropdown.replaceChildren(header, list, differentBtn);
      dropdown.hidden = false;
      activeSubframeAnchor = undefined;
      badges.get(target)?.setAttribute("aria-expanded", "true");
      positionDropdown();
      if (focus) {
        dropdown
          .querySelector<HTMLButtonElement>(".pl-item")
          ?.focus({ preventScroll: true });
      }
    }

    async function open(
      target: HTMLInputElement,
      automatic: boolean,
      keyboard = false,
    ) {
      close();
      if (automatic && visitPaused) return;
      const conditionalPasskeys = getConditionalPasskeysForInput(target);
      if (conditionalPasskeys) {
        if (automatic && !conditionalPasskeys.promptDismissed) {
          // Let the top-right passkey prompt handle the initial focus.
          return;
        }
        activeInput = target;
        paymentModeActive = false;
        const targetBadge = badges.get(target);
        if (targetBadge) targetBadge.dataset.active = "true";
        renderInlinePasskeyMenu(target, conditionalPasskeys, keyboard);
        return;
      }
      const isPayment = isEligiblePaymentInput(target, document);
      if (
        !isTopFrame &&
        isPayment &&
        (window.innerHeight < 280 || window.innerWidth < 260)
      ) {
        // SEC-4: Require active user activation before delegating a subframe
        // payment picker to the top frame so background/ad iframes cannot
        // programmatically hijack payment autofill via synthetic input.focus().
        if (
          typeof navigator !== "undefined" &&
          navigator.userActivation &&
          !navigator.userActivation.isActive
        ) {
          return;
        }
        // Focus the subframe input so top.document.activeElement points to this exact iframe.
        if (document.activeElement !== target) {
          target.focus({ preventScroll: true });
        }
        const rect = target.getBoundingClientRect();
        void browser.runtime
          .sendMessage({
            passLumaOpenTopPaymentPicker: {
              inputRect: {
                left: rect.left,
                top: rect.top,
                right: rect.right,
                bottom: rect.bottom,
                width: rect.width,
                height: rect.height,
              },
              automatic,
              keyboard,
            },
          })
          .catch(() => {});
        return;
      }
      activeInput = target;
      paymentModeActive = isPayment;
      const requestedVersion = version;
      const bitmap = currentSiteIcon();
      if (visitPaused) {
        render(
          target,
          { state: "paused", theme },
          true,
          bitmap,
          null,
          isPayment,
        );
        return;
      }
      let reply: SuggestionsReply = { state: "locked", theme };
      if (isPayment) {
        try {
          const result = (await browser.runtime.sendMessage({
            passLumaInlineSuggestions: true,
            paymentCard: true,
          })) as SuggestionsReply | undefined;
          if (result) reply = result;
        } catch {
          // Explicit badge activation can still show the unlock state.
        }
        if (
          requestedVersion !== version ||
          activeInput !== target ||
          !target.isConnected ||
          (automatic &&
            (document.activeElement !== target || !document.hasFocus()))
        ) {
          return;
        }
        theme = reply.theme;
        applyTheme();
        const hasCards =
          reply.state === "unlocked" &&
          reply.mode === "payment" &&
          (reply.cards?.length ?? 0) > 0;
        const targetBadge = badges.get(target);
        if (targetBadge) {
          targetBadge.dataset.active = String(hasCards);
        }
        if (automatic && (reply.state !== "unlocked" || !hasCards)) {
          close();
          return;
        }
        if (reply.state !== "unlocked") {
          render(target, reply, keyboard, bitmap, null, true);
          return;
        }
        const { generation } = reply;
        const port = browser.runtime.connect({ name: "inline-autofill" });
        vaultPort = port;
        const dismissStale = () => {
          const restore = document.activeElement === host ? target : undefined;
          close(restore, true);
        };
        port.onDisconnect.addListener(() => {
          if (vaultPort === port) dismissStale();
        });
        const receiveGeneration = (workerGeneration: unknown) => {
          port.onMessage.removeListener(receiveGeneration);
          if (vaultPort !== port) return;
          if (workerGeneration === generation) {
            render(target, reply, keyboard, bitmap, null, true);
          } else {
            dismissStale();
          }
        };
        port.onMessage.addListener(receiveGeneration);
        return;
      }
      if (!isTopFrame) return;
      const isAddress = isEligibleAddressInput(target, document);
      if (isAddress) {
        paymentModeActive = true;
        try {
          const result = (await browser.runtime.sendMessage({
            passLumaInlineSuggestions: true,
            address: true,
          })) as SuggestionsReply | undefined;
          if (result) reply = result;
        } catch {
          // Explicit badge activation can still show the unlock state.
        }
        if (
          requestedVersion !== version ||
          activeInput !== target ||
          !target.isConnected ||
          (automatic &&
            (document.activeElement !== target || !document.hasFocus()))
        ) {
          return;
        }
        theme = reply.theme;
        applyTheme();
        const hasAddresses =
          reply.state === "unlocked" &&
          reply.mode === "address" &&
          (reply.addresses?.length ?? 0) > 0;
        const targetBadge = badges.get(target);
        if (targetBadge) {
          targetBadge.dataset.active = String(hasAddresses);
        }
        if (automatic && (reply.state !== "unlocked" || !hasAddresses)) {
          close();
          return;
        }
        if (reply.state !== "unlocked") {
          render(target, reply, keyboard, bitmap, null, false, true);
          return;
        }
        const { generation } = reply;
        const port = browser.runtime.connect({ name: "inline-autofill" });
        vaultPort = port;
        const dismissStale = () => {
          const restore = document.activeElement === host ? target : undefined;
          close(restore, true);
        };
        port.onDisconnect.addListener(() => {
          if (vaultPort === port) dismissStale();
        });
        const receiveGeneration = (workerGeneration: unknown) => {
          port.onMessage.removeListener(receiveGeneration);
          if (vaultPort !== port) return;
          if (workerGeneration === generation) {
            render(target, reply, keyboard, bitmap, null, false, true);
          } else {
            dismissStale();
          }
        };
        port.onMessage.addListener(receiveGeneration);
        return;
      }
      const verification = isVerificationInput(target);
      const isRegistration = isRegistrationPasswordInput(target);
      const registrationKind =
        !verification && !isRegistration
          ? getRegistrationContactKind(target, document)
          : null;
      const passwordStep =
        isPasswordInput(target) && !isRegistration && !registrationKind;
      const fallbackContactKind =
        !verification && !isRegistration && !registrationKind && !passwordStep
          ? getPersonalContactKind(target, document)
          : null;
      const contactKind = registrationKind ?? fallbackContactKind;
      const hints =
        passwordStep ||
        verification ||
        (!isRegistration &&
          !contactKind &&
          hasPrefilledPeerIdentifier(target, document))
          ? extractAccountHints(target, document, location.href)
          : undefined;
      const validEntered =
        passwordStep &&
        enteredIdentifier &&
        enteredIdentifier.expiresAt > Date.now()
          ? enteredIdentifier.value
          : undefined;
      try {
        const result = (await browser.runtime.sendMessage({
          passLumaInlineSuggestions: true,
          verification,
          passwordStep,
          ...(isRegistration ? { registrationPassword: true } : {}),
          ...(registrationKind ? { registrationField: registrationKind } : {}),
          ...(fallbackContactKind
            ? { fallbackContactField: fallbackContactKind }
            : {}),
          ...(hints?.primaryHints.length
            ? { primaryHints: hints.primaryHints }
            : {}),
          ...(hints?.secondaryHints.length
            ? { secondaryHints: hints.secondaryHints }
            : {}),
          ...(validEntered ? { enteredIdentifier: validEntered } : {}),
        })) as SuggestionsReply | undefined;
        if (result) reply = result;
      } catch {
        // Explicit badge activation can still show the unlock state.
      }
      if (
        requestedVersion !== version ||
        activeInput !== target ||
        !target.isConnected ||
        (automatic &&
          (document.activeElement !== target || !document.hasFocus()))
      )
        return;
      theme = reply.theme;
      applyTheme();
      const hasPersonalContacts =
        reply.state === "unlocked" &&
        reply.mode === "personal" &&
        (reply.contacts?.length ?? 0) > 0;
      const targetBadge = badges.get(target);
      if (targetBadge) {
        const hasSuggestions =
          reply.state === "unlocked" &&
          (isRegistration || hasPersonalContacts || reply.items.length > 0);
        targetBadge.dataset.active = String(hasSuggestions);
      }
      if (
        reply.state === "locked" &&
        reply.lockedPromptDismissed === true
      ) {
        lockedPromptSuppressed = true;
      }
      if (
        automatic &&
        (reply.state === "paused" ||
          (reply.state === "locked" && lockedPromptSuppressed) ||
          (reply.state === "unlocked" &&
            !isRegistration &&
            !hasPersonalContacts &&
            reply.items.length === 0))
      ) {
        close();
        return;
      }
      if (reply.state !== "unlocked") {
        render(target, reply, keyboard, bitmap, contactKind);
        return;
      }
      const { generation } = reply;
      const port = browser.runtime.connect({ name: "inline-autofill" });
      vaultPort = port;
      const dismissStale = () => {
        const restore = document.activeElement === host ? target : undefined;
        close(restore, true);
      };
      port.onDisconnect.addListener(() => {
        if (vaultPort === port) dismissStale();
      });
      const receiveGeneration = (workerGeneration: unknown) => {
        port.onMessage.removeListener(receiveGeneration);
        if (vaultPort !== port) return;
        if (workerGeneration === generation)
          render(target, reply, keyboard, bitmap, contactKind);
        else dismissStale();
      };
      port.onMessage.addListener(receiveGeneration);
    }

    function hasMatchingContact(
      kind: RegistrationContactKind | null,
      availability: BadgeAvailability,
    ) {
      if (kind === "email") return availability.hasEmail;
      if (kind === "phone") return availability.hasPhone;
      if (kind === "emailOrPhone")
        return availability.hasEmail || availability.hasPhone;
      if (kind === "name" || kind === "firstName" || kind === "lastName")
        return availability.hasName;
      return false;
    }

    function isBadgeActive(
      input: HTMLInputElement,
      availability: BadgeAvailability | undefined,
    ) {
      if (visitPaused || !availability || availability.state !== "unlocked") {
        return false;
      }
      if (isEligiblePaymentInput(input, document)) {
        return availability.hasPaymentCard;
      }
      if (!isTopFrame) return false;
      if (getConditionalPasskeysForInput(input)) return true;
      if (isEligibleAddressInput(input, document)) {
        return availability.hasAddress;
      }
      if (isRegistrationPasswordInput(input)) return true;
      if (isVerificationInput(input)) return availability.hasTotp;
      if (isPasswordInput(input)) return availability.hasLogin;
      const regKind = getRegistrationContactKind(input, document);
      if (regKind) return hasMatchingContact(regKind, availability);
      if (availability.hasLogin) return true;
      return hasMatchingContact(
        getPersonalContactKind(input, document),
        availability,
      );
    }

    function applyBadgeStates() {
      for (const [input, badge] of badges) {
        badge.dataset.active = String(isBadgeActive(input, badgeAvailability));
      }
    }

    getInlinePasskeyBridge()?.subscribe(() => {
      applyBadgeStates();
    });

    function refreshBadgeStates() {
      if (badges.size === 0) return;
      const requestVersion = ++badgeStateVersion;
      void browser.runtime
        .sendMessage({ passLumaInlineBadgeState: true })
        .then((reply) => {
          if (requestVersion !== badgeStateVersion) return;
          const typed = reply as BadgeAvailability | undefined;
          if (typed && typeof typed.state === "string") {
            badgeAvailability = typed;
            applyBadgeStates();
          }
        })
        .catch(() => {});
    }

    function syncBadges() {
      const paymentInputs = findEligiblePaymentInputs(document);
      const hasPaymentInputs = paymentInputs.length > 0;
      if (hasPaymentInputs !== registeredPaymentFrame) {
        registeredPaymentFrame = hasPaymentInputs;
        void browser.runtime
          .sendMessage({
            passLumaRegisterPaymentFrame: { active: hasPaymentInputs },
          })
          .catch(() => {});
      }
      const inputs = new Set<HTMLInputElement>();
      if (isTopFrame) {
        for (const pw of document.querySelectorAll<HTMLInputElement>(
          'input[type="password"]',
        )) {
          rememberPasswordInput(pw);
        }
        for (const el of findEligibleLoginInputs()) {
          inputs.add(el);
        }
        for (const input of document.querySelectorAll<HTMLInputElement>("input")) {
          if (inputs.size >= 8) break;
          if (inputs.has(input)) continue;
          if (
            isVerificationInput(input) ||
            isRegistrationPasswordInput(input) ||
            getRegistrationContactKind(input, document) !== null
          ) {
            inputs.add(input);
          }
        }
      }
      for (const el of paymentInputs) {
        if (inputs.size >= 14) break;
        inputs.add(el);
      }
      if (isTopFrame) {
        for (const el of findEligibleAddressInputs(document)) {
          if (inputs.size >= 18) break;
          inputs.add(el);
        }
      }
      if (inputs.size > 0 || badges.size > 0) {
        mount();
      }
      let badgesChanged = false;
      for (const [input, badge] of badges) {
        if (inputs.has(input)) continue;
        if (activeInput === input) close();
        resizeObserver.unobserve(input);
        badge.remove();
        badges.delete(input);
        badgesChanged = true;
      }
      for (const input of inputs) {
        if (badges.has(input)) continue;
        badgesChanged = true;
        const badge = button("pl-badge", "PassLuma autofill", "mark");
        badge.setAttribute("aria-haspopup", "dialog");
        badge.setAttribute("aria-keyshortcuts", "Alt+ArrowDown");
        badge.setAttribute("aria-controls", dropdown.id);
        badge.setAttribute("aria-expanded", "false");
        badge.dataset.active = String(isBadgeActive(input, badgeAvailability));
        badge.hidden = true;
        badge.addEventListener("pointerdown", (event) =>
          event.preventDefault(),
        );
        badge.addEventListener("click", (event) => {
          if (!event.isTrusted || !navigator.userActivation.isActive) return;
          if (!dropdown.hidden && activeInput === input) {
            close(event.detail === 0 ? badge : undefined, true);
            return;
          }
          dismissed.delete(input);
          void open(input, false, event.detail === 0);
        });
        dropdown.before(badge);
        badges.set(input, badge);
        resizeObserver.observe(input);
      }
      if (badges.size > 0) {
        schedulePosition();
        if (badgesChanged) {
          refreshBadgeStates();
        }
      }
    }

    function scheduleScan() {
      scanTimer ??= window.setTimeout(() => {
        scanTimer = undefined;
        syncBadges();
      }, 100);
    }

    document.addEventListener(
      "focusin",
      (event) => {
        const target = event.target;
        if (target === host) return;
        if (target instanceof HTMLInputElement && eligible(target)) {
          if (!badges.has(target)) syncBadges();
          if (!event.isTrusted) return;
          if (
            typeof navigator !== "undefined" &&
            navigator.userActivation &&
            !navigator.userActivation.isActive
          ) {
            return;
          }
          if (!dismissed.has(target) && activeInput !== target)
            void open(target, true);
        } else if (activeInput) close();
      },
      true,
    );

    document.addEventListener(
      "focusout",
      (event) => {
        const { target, relatedTarget } = event;
        if (target instanceof HTMLInputElement && relatedTarget !== host)
          dismissed.delete(target);
        if (
          (target === host || target === activeInput) &&
          relatedTarget !== host
        ) {
          requestAnimationFrame(() => {
            if (
              document.activeElement !== host &&
              document.activeElement !== activeInput &&
              !(shadow.activeElement instanceof HTMLIFrameElement) &&
              activeInput
            )
              close();
          });
        }
      },
      true,
    );

    document.addEventListener(
      "input",
      (event) => {
        if (!event.isTrusted) return;
        if (activeInput && event.target === activeInput)
          close(undefined, true);
        if (
          event.target instanceof HTMLInputElement &&
          isStepIdentifierInput(event.target) &&
          !isUnmodifiedFilledStep()
        ) {
          if (event.target.value.trim()) {
            recordLocalStepIdentifier(event.target.value, false);
          } else {
            clearLocalStepIdentifier(true);
          }
        }
      },
      true,
    );

    document.addEventListener(
      "change",
      (event) => {
        if (
          !event.isTrusted ||
          !(event.target instanceof HTMLInputElement) ||
          !isStepIdentifierInput(event.target) ||
          isUnmodifiedFilledStep()
        ) {
          return;
        }
        if (event.target.value.trim()) {
          recordLocalStepIdentifier(event.target.value, true);
        } else {
          clearLocalStepIdentifier(true);
        }
      },
      true,
    );

    document.addEventListener(
      "submit",
      (event) => {
        if (
          !event.isTrusted ||
          !(event.target instanceof HTMLFormElement)
        ) {
          return;
        }
        if (
          event.target instanceof HTMLInputElement &&
          eligible(event.target)
        ) {
          if (!badges.has(event.target)) syncBadges();
          if (
            dropdown.hidden &&
            activeInput !== event.target &&
            !selecting &&
            (!dismissed.has(event.target) || !event.target.value.trim())
          ) {
            dismissed.delete(event.target);
            void open(event.target, true);
          }
        }
        if (stagedGenerated) {
          commitStagedGeneratedPassword(450);
        }
        if (isUnmodifiedFilledStep()) return;
        const val = findStepIdentifierValue(event.target);
        if (val) recordLocalStepIdentifier(val, true);
      },
      true,
    );

    document.addEventListener(
      "click",
      (event) => {
        if (
          !event.isTrusted ||
          !navigator.userActivation.isActive ||
          !(event.target instanceof Element) ||
          event.composedPath().includes(host)
        ) {
          return;
        }
        if (
          event.target instanceof HTMLInputElement &&
          eligible(event.target)
        ) {
          if (!badges.has(event.target)) syncBadges();
          if (
            dropdown.hidden &&
            activeInput !== event.target &&
            !selecting &&
            (!dismissed.has(event.target) || !event.target.value.trim())
          ) {
            dismissed.delete(event.target);
            void open(event.target, true);
          }
        }
        if (stagedGenerated) {
          const submitLike = event.target.closest(
            "button, input[type='submit'], input[type='button'], [role='button']",
          );
          if (submitLike) {
            const typeAttr = submitLike.getAttribute("type")?.toLowerCase();
            const label = (
              submitLike.textContent ||
              (submitLike instanceof HTMLInputElement ? submitLike.value : "")
            )
              .trim()
              .toLowerCase();
            const looksLikeSave =
              submitLike.matches("input[type='submit']") ||
              (submitLike instanceof HTMLButtonElement &&
                (!typeAttr || typeAttr === "submit")) ||
              /\b(save|update|change|reset|confirm|continue|submit|create|next|done)\b/.test(
                label,
              );
            if (looksLikeSave) {
              commitStagedGeneratedPassword(450);
            }
          }
        }
        if (isUnmodifiedFilledStep()) return;
        const clickable = event.target.closest(
          "button, input[type='submit'], input[type='button'], a, [role='button'], [role='option'], [role='link'], [data-identifier], [data-email], [data-user-email], [data-username]",
        );
        if (!clickable) return;
        const formScope = clickable.closest("form");
        const val =
          (formScope ? findStepIdentifierValue(formScope) : null) ??
          findStepIdentifierValue(document);
        if (val) {
          recordLocalStepIdentifier(val, true);
          return;
        }
        const clickedHint = extractClickedAccountHint(event.target);
        if (clickedHint) recordLocalStepIdentifier(clickedHint, true);
      },
      true,
    );

    document.addEventListener(
      "pointerdown",
      (event) => {
        const path = event.composedPath();
        if (
          (activeInput || activeSubframeAnchor) &&
          !path.includes(host) &&
          (!activeInput || !path.includes(activeInput))
        )
          close(undefined, true);
      },
      true,
    );

    const fillButtons = () => [
      ...dropdown.querySelectorAll<HTMLButtonElement>(
        ".pl-item, .pl-option:not(:disabled), .pl-action:not([hidden]), .pl-add-login, .pl-locked-primary, .pl-locked-secondary",
      ),
    ];

    document.addEventListener(
      "keydown",
      (event) => {
        if (!event.isTrusted) return;
        const focused = document.activeElement;
        if (
          event.key === "Enter" &&
          !event.altKey &&
          focused instanceof HTMLInputElement &&
          isStepIdentifierInput(focused) &&
          !isUnmodifiedFilledStep()
        ) {
          const val = normalizeAccountHint(focused.value);
          if (val) recordLocalStepIdentifier(val, true);
        }
        if (
          event.altKey &&
          event.key === "ArrowDown" &&
          focused instanceof HTMLInputElement &&
          eligible(focused)
        ) {
          event.preventDefault();
          event.stopPropagation();
          dismissed.delete(focused);
          void open(focused, false, true);
          return;
        }
        if (!activeInput || focused !== activeInput) return;
        if (event.key === "Escape") {
          event.preventDefault();
          event.stopPropagation();
          close(activeInput, true);
        } else if (
          !dropdown.hidden &&
          (event.key === "ArrowDown" || event.key === "ArrowUp")
        ) {
          const rows = fillButtons();
          const next = event.key === "ArrowDown" ? rows[0] : rows.at(-1);
          if (next) {
            event.preventDefault();
            event.stopPropagation();
            next.focus();
          }
        }
      },
      true,
    );

    shadow.addEventListener("keydown", (event) => {
      if (!(event instanceof KeyboardEvent) || !event.isTrusted) return;
      const focused = shadow.activeElement;
      if (
        event.key === "Escape" &&
        !promptOverlay.hidden &&
        focused &&
        promptOverlay.contains(focused)
      ) {
        event.preventDefault();
        event.stopPropagation();
        const id = activePromptId;
        hidePromptOverlay();
        if (id) {
          void browser.runtime
            .sendMessage({ passLumaDismissPasswordPrompt: { promptId: id } })
            .catch(() => {});
        }
        return;
      }
      if (dropdown.hidden) return;
      if (event.key === "Escape") {
        event.preventDefault();
        event.stopPropagation();
        if (backFromView) backFromView();
        else close(activeInput ?? undefined, true);
        return;
      }
      if (!focused) return;
      const rows = fillButtons();
      const current = rows.indexOf(focused as HTMLButtonElement);
      if (current < 0) return;
      let next: HTMLButtonElement | undefined;
      if (event.key === "ArrowDown") next = rows[(current + 1) % rows.length];
      if (event.key === "ArrowUp")
        next = rows[current <= 0 ? rows.length - 1 : current - 1];
      if (event.key === "Home" && current >= 0) next = rows[0];
      if (event.key === "End" && current >= 0) next = rows.at(-1);
      if (next) {
        event.preventDefault();
        event.stopPropagation();
        next.focus();
      }
    });

    window.addEventListener("scroll", schedulePosition, {
      passive: true,
      capture: true,
    });
    window.addEventListener(
      "resize",
      () => {
        schedulePosition();
        if (badges.size === 0 || !isTopFrame) scheduleScan();
      },
      { passive: true },
    );
    document.addEventListener(
      "transitionend",
      (event) => {
        if (
          event.target instanceof Element &&
          (event.target instanceof HTMLInputElement ||
            event.target.querySelector("input, iframe") !== null)
        ) {
          scheduleScan();
        }
      },
      { passive: true, capture: true },
    );
    window.visualViewport?.addEventListener("scroll", schedulePosition, {
      passive: true,
    });
    window.visualViewport?.addEventListener("resize", schedulePosition, {
      passive: true,
    });
    window.addEventListener("blur", () => {
      requestAnimationFrame(() => {
        if (
          activeInput &&
          !document.hasFocus() &&
          !(shadow.activeElement instanceof HTMLIFrameElement)
        )
          close();
      });
    });
    document.addEventListener("visibilitychange", () => {
      if (document.hidden && (activeInput || activeSubframeAnchor)) close();
      else if (!document.hidden && badges.size > 0) refreshBadgeStates();
    });
    window.addEventListener("pagehide", () => {
      if (registeredPaymentFrame) {
        registeredPaymentFrame = false;
        void browser.runtime
          .sendMessage({ passLumaRegisterPaymentFrame: { active: false } })
          .catch(() => {});
      }
      if (isTopFrame && stagedGenerated) {
        commitStagedGeneratedPassword(0);
      }
      if (isTopFrame && !isUnmodifiedFilledStep()) {
        const val =
          enteredIdentifier && enteredIdentifier.expiresAt > Date.now()
            ? enteredIdentifier.value
            : findStepIdentifierValue(document);
        if (val && val !== lastSentStepIdentifier) {
          lastSentStepIdentifier = val;
          void browser.runtime
            .sendMessage({ passLumaStepIdentifier: val })
            .catch(() => {});
        }
      }
      enteredIdentifier = undefined;
      lastSentStepIdentifier = undefined;
      filledStepSelection = undefined;
      visitPaused = false;
      close();
    });
    const onSpaNavigate = () => {
      close();
      scheduleScan();
      if (!isTopFrame) return;
      if (stagedGenerated) {
        commitStagedGeneratedPassword(0);
      } else {
        void checkPasswordPrompt();
      }
    };
    function iframeMatchesOrigin(
      iframe: HTMLIFrameElement,
      expectedOrigin: string,
    ): boolean {
      if (!iframe.src) return false;
      try {
        return new URL(iframe.src, document.baseURI).origin === expectedOrigin;
      } catch {
        return false;
      }
    }
    function findPaymentSubframeElement(
      frameOrigin: string,
    ): HTMLIFrameElement | null {
      // SEC-4: Verify document.activeElement's src origin matches frameOrigin;
      // if the user is focused inside a different iframe, refuse to anchor.
      if (
        document.activeElement instanceof HTMLIFrameElement &&
        document.activeElement.isConnected
      ) {
        return iframeMatchesOrigin(document.activeElement, frameOrigin)
          ? document.activeElement
          : null;
      }
      const iframes = Array.from(document.querySelectorAll("iframe"));
      for (const iframe of iframes) {
        const rect = iframe.getBoundingClientRect();
        if (rect.width < 20 || rect.height < 20) continue;
        if (iframeMatchesOrigin(iframe, frameOrigin)) {
          return iframe;
        }
      }
      return null;
    }
    browser.runtime.onMessage.addListener((message: unknown) => {
      if (!message || typeof message !== "object") return undefined;
      if (
        isTopFrame &&
        (message as { passLumaPasswordPromptReady?: boolean })
          .passLumaPasswordPromptReady === true
      ) {
        void checkPasswordPrompt();
        return undefined;
      }
      const subPicker = (
        message as {
          passLumaShowSubframePaymentPicker?: {
            frameId: number;
            frameOrigin: string;
            crossOrigin: boolean;
            inputRect: {
              left: number;
              top: number;
              right: number;
              bottom: number;
              width: number;
              height: number;
            };
            automatic: boolean;
            keyboard?: boolean;
          };
        }
      ).passLumaShowSubframePaymentPicker;
      if (isTopFrame && subPicker) {
        const iframe = findPaymentSubframeElement(subPicker.frameOrigin);
        if (iframe) {
          void openForSubframe(
            iframe,
            subPicker.frameId,
            subPicker.frameOrigin,
            subPicker.crossOrigin,
            subPicker.inputRect,
            subPicker.automatic,
            subPicker.keyboard === true,
          );
        }
        return undefined;
      }
      const fillFrame = (
        message as {
          passLumaFillPaymentCardFrame?: {
            card: InlinePaymentCardFill;
            field?: PaymentCardFieldKind;
          };
        }
      ).passLumaFillPaymentCardFrame;
      if (fillFrame?.card) {
        if (fillFrame.field) {
          const targetInput =
            (activeInput && activeInput.isConnected ? activeInput : null) ??
            (document.activeElement instanceof HTMLInputElement
              ? document.activeElement
              : null) ??
            findEligiblePaymentInputs(document).find((el) =>
              canFillPaymentField(el, fillFrame.field!, document),
            ) ??
            null;
          if (
            targetInput &&
            fieldIsUncovered(
              targetInput,
              targetInput.getBoundingClientRect(),
              visibleViewport(),
            ) &&
            fillSinglePaymentField(
              targetInput,
              fillFrame.field,
              fillFrame.card,
              origin,
              document,
            )
          ) {
            dismissed.add(targetInput);
            return Promise.resolve(1);
          }
          return Promise.resolve(0);
        }
        const filled = fillPaymentCardFields(
          null,
          fillFrame.card,
          origin,
          document,
          (el) =>
            fieldIsUncovered(
              el,
              el.getBoundingClientRect(),
              visibleViewport(),
            ),
        );
        for (const el of filled) {
          if (el instanceof HTMLInputElement) dismissed.add(el);
        }
        if (filled.length > 0 && activeInput) close(undefined, true);
        return Promise.resolve(filled.length);
      }
      return undefined;
    });
    window.addEventListener("popstate", onSpaNavigate);
    window.addEventListener("hashchange", onSpaNavigate);
    (
      window as typeof window & { navigation?: EventTarget }
    ).navigation?.addEventListener("currententrychange", onSpaNavigate);
    const docResizeObserver = new ResizeObserver(() => {
      schedulePosition();
      scheduleScan();
    });
    docResizeObserver.observe(document.documentElement);

    const layoutObserver =
      typeof PerformanceObserver !== "undefined" &&
      PerformanceObserver.supportedEntryTypes.includes("layout-shift")
        ? new PerformanceObserver(schedulePosition)
        : null;
    layoutObserver?.observe({ type: "layout-shift" });
    new MutationObserver((records) => {
      if (recordPasswordMutations(records, host)) scheduleScan();
    }).observe(document.documentElement, {
      childList: true,
      subtree: true,
      attributes: true,
      attributeOldValue: true,
      attributeFilter: [
        "type",
        "disabled",
        "readonly",
        "hidden",
        "style",
        "class",
        "autocomplete",
        "id",
        "name",
        "placeholder",
        "aria-label",
        "role",
        "inert",
      ],
    });
    syncBadges();
    if (isTopFrame) void checkPasswordPrompt();
    if (
      isTopFrame &&
      window.location.origin === "https://passluma.com" &&
      window.location.pathname === "/shared"
    ) {
      window.addEventListener("message", (event) => {
        if (event.origin !== window.location.origin || event.source !== window) {
          return;
        }
        const data = event.data as
          | {
              type?: string;
              shareId?: unknown;
              email?: unknown;
              claim?: unknown;
            }
          | null;
        if (data?.type === "PASSLUMA_SHARE_HANDOFF_PING") {
          window.postMessage(
            { type: "PASSLUMA_SHARE_HANDOFF_READY" },
            window.location.origin,
          );
        } else if (data?.type === "PASSLUMA_SHARE_HANDOFF_OPEN") {
          void browser.runtime
            .sendMessage({
              passLumaShareHandoff: {
                shareId: typeof data.shareId === "string" ? data.shareId : "",
                email: typeof data.email === "string" ? data.email : "",
                claim: typeof data.claim === "string" ? data.claim : "",
              },
            })
            .then(() => {
              window.postMessage(
                { type: "PASSLUMA_SHARE_HANDOFF_ACK" },
                window.location.origin,
              );
            })
            .catch(() => undefined);
        }
      });
    }
    const focused = document.activeElement;
    if (focused instanceof HTMLInputElement && badges.has(focused))
      void open(focused, true);
  },
});
