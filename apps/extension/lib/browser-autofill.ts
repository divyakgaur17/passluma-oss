import { browser } from "wxt/browser";
import { z } from "zod";

export const loginTargetSchema = z.object({
  tabId: z.number().int().nonnegative(),
  frameId: z.number().int().nonnegative().optional(),
  topOrigin: z.url().max(2048).optional(),
  documentId: z.string().min(1).max(128).optional(),
  origin: z.url().max(2048),
  token: z.uuid(),
});

export type LoginTarget = z.infer<typeof loginTargetSchema>;

export function isAllowedWebOrigin(url: URL): boolean {
  if (url.protocol === "https:") return true;
  if (url.protocol !== "http:") return false;
  const host = url.hostname.toLowerCase();
  return host === "localhost" || host === "127.0.0.1" || host === "[::1]";
}

export async function activeWebTab() {
  const [tab] = await browser.tabs.query({
    active: true,
    lastFocusedWindow: true,
  });
  if (tab?.id === undefined || !tab.url) return null;
  let url: URL;
  try {
    url = new URL(tab.url);
  } catch {
    return null;
  }
  return isAllowedWebOrigin(url) ? { id: tab.id, origin: url.origin } : null;
}

export async function activeHttpsTab() {
  const tab = await activeWebTab();
  return tab?.origin.startsWith("https://") ? tab : null;
}

export type AutofillFrame = {
  tabId: number;
  topOrigin: string;
  origin: string;
  frameId: number;
};

export async function probeLogin(
  allowFrames = false,
  requestedFrame?: AutofillFrame,
) {
  const tab = await activeWebTab();
  if (!tab) return null;
  if (
    requestedFrame?.tabId === tab.id &&
    requestedFrame.topOrigin === tab.origin
  ) {
    return probeLoginFrame(requestedFrame);
  }
  const primary = await probeLoginFrame({
    tabId: tab.id,
    topOrigin: tab.origin,
    origin: tab.origin,
    frameId: 0,
  });
  if (primary || !allowFrames || !tab.origin.startsWith("https://"))
    return primary;

  const injections = await browser.scripting.executeScript({
    target: { tabId: tab.id, allFrames: true },
    func: inspectLogin,
    args: [tab.origin, crypto.randomUUID(), true, false],
    world: "ISOLATED",
  });
  const embedded = injections.filter(
    ({ frameId, result }) => frameId > 0 && typeof result === "string",
  );
  if (embedded.length !== 1) return null;
  const frame = embedded[0]!;
  return {
    tabId: tab.id,
    topOrigin: tab.origin,
    origin: tab.origin,
    frameId: frame.frameId,
    ...(frame.documentId ? { documentId: frame.documentId } : {}),
    token: frame.result as string,
  };
}

export async function probeLoginFrame(
  frame: AutofillFrame,
  requireFocus = false,
): Promise<LoginTarget | null> {
  const [injection] = await browser.scripting.executeScript({
    target: { tabId: frame.tabId, frameIds: [frame.frameId] },
    func: inspectLogin,
    args: [
      frame.origin,
      crypto.randomUUID(),
      frame.frameId !== 0,
      requireFocus,
    ],
    world: "ISOLATED",
  });
  return injection?.frameId === frame.frameId &&
    typeof injection.result === "string"
    ? {
        ...frame,
        ...(injection.documentId ? { documentId: injection.documentId } : {}),
        token: injection.result,
      }
    : null;
}

export type FillLoginExtra = {
  alternateUsername?: string | undefined;
  custom?: readonly { label: string; value: string; hidden?: boolean }[] | undefined;
};

export async function fillLogin(
  target: LoginTarget,
  username: string,
  password: string,
  email?: string,
  extra?: FillLoginExtra,
) {
  const safeCustom = extra?.custom
    ?.filter((field) => !field.hidden && !field.label.startsWith("_") && field.value.trim())
    .map((field) => ({ label: field.label, value: field.value.trim() }));
  const scriptTarget = target.documentId
    ? { tabId: target.tabId, documentIds: [target.documentId] }
    : { tabId: target.tabId, frameIds: [target.frameId ?? 0] };
  const [injection] = await browser.scripting.executeScript({
    target: scriptTarget,
    func: inspectLogin,
    args: [
      target.origin,
      target.token,
      (target.frameId ?? 0) > 0,
      false,
      {
        username,
        password,
        ...(email ? { email } : {}),
        ...(extra?.alternateUsername
          ? { alternateUsername: extra.alternateUsername }
          : {}),
        ...(safeCustom?.length ? { custom: safeCustom } : {}),
      },
    ],
    world: "ISOLATED",
  });
  return (
    injection?.frameId === (target.frameId ?? 0) &&
    (!target.documentId || injection.documentId === target.documentId) &&
    injection.result === true
  );
}

// Chrome serializes this function into the target's isolated world.
function inspectLogin(
  origin: string,
  token: string,
  embedded: boolean,
  requireFocus: boolean,
  fill?: {
    username: string;
    password: string;
    email?: string;
    alternateUsername?: string;
    custom?: Array<{ label: string; value: string }>;
  },
) {
  type Login = {
    form: HTMLFormElement;
    username: HTMLInputElement;
    secondary?: HTMLInputElement;
    password: HTMLInputElement;
    action: string;
  };
  const scope = globalThis as typeof globalThis & {
    navigation?: EventTarget;
    passLumaLogin?: Login & {
      href: string;
      token: string;
      expiresAt: number;
      clear: () => void;
    };
  };
  const previous = scope.passLumaLogin;
  previous?.clear();
  const host = location.hostname.toLowerCase();
  const allowedProtocol =
    location.protocol === "https:" ||
    (location.protocol === "http:" &&
      (host === "localhost" || host === "127.0.0.1" || host === "[::1]"));
  if (
    (window !== window.top) !== embedded ||
    !allowedProtocol ||
    location.origin !== origin ||
    globalThis.origin !== origin
  )
    return false;

  function editable(input: HTMLInputElement) {
    if (
      input.readOnly ||
      input.matches(":disabled") ||
      input.closest("[inert]") ||
      !input.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true })
    ) {
      return false;
    }
    if (typeof getComputedStyle === "function") {
      const opacity = Number.parseFloat(getComputedStyle(input).opacity);
      if (Number.isFinite(opacity) && opacity < 0.05) {
        return false;
      }
    }
    const rect = input.getBoundingClientRect();
    if (rect.width < 40 || rect.height < 14) return false;
    if (window.innerWidth > 0 && window.innerHeight > 0) {
      const cx = rect.left + rect.width / 2;
      const cy = rect.top + rect.height / 2;
      if (cx < 0 || cy < 0 || cx > window.innerWidth || cy > window.innerHeight) {
        return false;
      }
      if (typeof document.elementsFromPoint === "function") {
        const top = document.elementsFromPoint(cx, cy)[0];
        if (
          top &&
          top !== input &&
          !input.contains(top) &&
          !(top instanceof HTMLLabelElement && top.control === input)
        ) {
          return false;
        }
      }
    }
    return true;
  }
  // Keep in sync with isNoopJsFormAction in inline-autofill.ts (serialized for executeScript).
  const noopJsActionRe =
    /^javascript:\s*(?:void\s*\(\s*0\s*\)|void\s+0|false|return\s+false|throw\s+new\s+Error\s*\(\s*(?:'(?:React form unexpectedly submitted\.|A React form was unexpectedly submitted\.(?:\\'|[^'"\\\r\n])*)'|"(?:React form unexpectedly submitted\.|A React form was unexpectedly submitted\.(?:\\"|[^"\\\r\n])*)")\s*\))?\s*;?\s*$/i;
  function isNoopJsAction(destination: string): boolean {
    const trimmed = destination.trim();
    if (!/^javascript:/i.test(trimmed)) return false;
    let decoded = trimmed;
    try {
      decoded = decodeURIComponent(trimmed);
    } catch {
      // Keep raw string when percent-encoding is malformed.
    }
    return noopJsActionRe.test(trimmed) || noopJsActionRe.test(decoded);
  }
  function sameOrigin(destination: string) {
    if (isNoopJsAction(destination)) return true;
    try {
      const url = new URL(destination, document.baseURI);
      return url.protocol === location.protocol && url.origin === origin;
    } catch {
      return false;
    }
  }
  function autocomplete(input: HTMLInputElement) {
    return input.autocomplete.toLowerCase().split(/\s+/);
  }
  function inputHint(input: HTMLInputElement) {
    const labels = input.labels
      ? Array.from(input.labels, (l) => l.textContent ?? "").join(" ")
      : "";
    return `${input.id} ${input.name} ${input.placeholder} ${input.getAttribute("aria-label") ?? ""} ${labels}`
      .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
      .replace(/[_-]+/g, " ")
      .toLowerCase();
  }
  function isSecondaryAccountField(input: HTMLInputElement) {
    if (input.type === "email") return false;
    const ac = autocomplete(input);
    if (ac.includes("username") || ac.includes("email")) return false;
    const hint = inputHint(input);
    if (/\b(e\s?mail|user\s?name|iam\s+user(?:name)?|login\s+(?:id|name)|user\s+id)\b/i.test(hint)) {
      return false;
    }
    return /\b(account(?:\s+(?:id|alias|num(?:ber)?|name))?|alias|tenant(?:\s+(?:id|name))?|org(?:anization)?\s+(?:id|code|name)|company\s+(?:id|code|name)|customer\s+(?:id|num(?:ber)?)|client\s+(?:id|num(?:ber)?)|workspace(?:\s+(?:id|name))?|domain|realm|directory)\b/i.test(
      hint,
    );
  }
  function resolveSecondaryValue(input: HTMLInputElement): string {
    if (!fill) return "";
    const hint = inputHint(input);
    const hintTokens = new Set(
      hint.split(/[^a-z0-9]+/).filter((t) => t.length > 1),
    );
    const strongKeywords = new Set([
      "account",
      "alias",
      "tenant",
      "customer",
      "client",
      "company",
      "org",
      "organization",
      "workspace",
      "domain",
      "realm",
      "directory",
      "member",
      "branch",
      "code",
    ]);
    if (fill.custom?.length) {
      for (const field of fill.custom) {
        const tokens = field.label
          .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
          .toLowerCase()
          .split(/[^a-z0-9]+/)
          .filter(
            (t) =>
              t.length > 1 &&
              !["or", "and", "the", "of", "your", "enter", "for"].includes(t),
          );
        if (
          tokens.length > 0 &&
          (tokens.every((t) => hintTokens.has(t)) ||
            tokens.some((t) => strongKeywords.has(t) && hintTokens.has(t)))
        ) {
          return field.value;
        }
      }
    }
    return isSecondaryAccountField(input) ? (fill.alternateUsername ?? "") : "";
  }
  function findLogin(): Login | undefined {
    const formControls = Object.getOwnPropertyDescriptor(
      HTMLFormElement.prototype,
      "elements",
    )?.get;
    const formAction = Object.getOwnPropertyDescriptor(
      HTMLFormElement.prototype,
      "action",
    )?.get;
    if (!formControls || !formAction) return;
    const matches: Login[] = [];
    for (const form of document.forms) {
      const controls: HTMLFormControlsCollection = formControls.call(form);
      const inputs = Array.from(controls).filter(
        (element): element is HTMLInputElement =>
          element instanceof HTMLInputElement && editable(element),
      );
      const passwords = inputs.filter((input) => input.type === "password");
      if (
        passwords.length !== 1 ||
        autocomplete(passwords[0]!).includes("new-password")
      )
        continue;
      const usernames = inputs.filter(
        (input) =>
          (input.type === "text" || input.type === "email") &&
          !autocomplete(input).includes("one-time-code"),
      );
      const labeled = usernames.filter((input) =>
        autocomplete(input).includes("username"),
      );
      let primaryUser: HTMLInputElement | undefined;
      let secondaryUser: HTMLInputElement | undefined;
      if (usernames.length === 2) {
        const [first, second] = [usernames[0]!, usernames[1]!];
        if (labeled.length === 1) {
          primaryUser = labeled[0]!;
          secondaryUser = primaryUser === first ? second : first;
        } else if (
          isSecondaryAccountField(first) &&
          !isSecondaryAccountField(second)
        ) {
          secondaryUser = first;
          primaryUser = second;
        } else if (
          isSecondaryAccountField(second) &&
          !isSecondaryAccountField(first)
        ) {
          secondaryUser = second;
          primaryUser = first;
        }
      } else {
        const candidates = labeled.length ? labeled : usernames;
        if (candidates.length === 1) primaryUser = candidates[0]!;
      }
      if (!primaryUser) continue;
      matches.push({
        form,
        username: primaryUser,
        ...(secondaryUser ? { secondary: secondaryUser } : {}),
        password: passwords[0]!,
        action: formAction.call(form),
      });
    }
    if (matches.length === 0) return;
    const activeEl = document.activeElement;
    const focused =
      activeEl instanceof HTMLInputElement
        ? matches.find(
            (m) =>
              m.username === activeEl ||
              m.secondary === activeEl ||
              m.password === activeEl ||
              m.form === activeEl.form,
          )
        : undefined;
    const login = focused ?? matches[0]!;
    if (login.form.getAttribute("method")?.trim().toLowerCase() === "get")
      return;
    if (!sameOrigin(login.action)) return;
    // Image submitters aren't listed in form.elements.
    for (const button of document.querySelectorAll<
      HTMLButtonElement | HTMLInputElement
    >("button[formaction], input[formaction], button[formmethod], input[formmethod]")) {
      if (
        button.form === login.form &&
        (button.type === "submit" || button.type === "image")
      ) {
        if (button.hasAttribute("formaction") && !sameOrigin(button.formAction))
          return;
        if (button.getAttribute("formmethod")?.trim().toLowerCase() === "get")
          return;
      }
    }
    return login;
  }

  const login = findLogin();
  if (
    !login ||
    (requireFocus &&
      document.activeElement !== login.username &&
      document.activeElement !== login.secondary &&
      document.activeElement !== login.password)
  )
    return false;
  if (!fill) {
    const controller = new AbortController();
    const clear = () => {
      delete scope.passLumaLogin;
      controller.abort();
    };
    scope.passLumaLogin = {
      ...login,
      href: location.href,
      token,
      expiresAt: Date.now() + 120_000,
      clear,
    };
    window.addEventListener("pagehide", clear, { signal: controller.signal });
    scope.navigation?.addEventListener("currententrychange", clear, {
      signal: controller.signal,
    });
    return token;
  }
  const username =
    (login.username.type === "email" && fill.email) || fill.username;
  const secondaryVal = login.secondary
    ? resolveSecondaryValue(login.secondary)
    : "";
  if (
    !previous ||
    previous.token !== token ||
    previous.expiresAt <= Date.now() ||
    previous.href !== location.href ||
    previous.form !== login.form ||
    previous.username !== login.username ||
    previous.secondary !== login.secondary ||
    previous.password !== login.password ||
    previous.action !== login.action ||
    login.password.value !== "" ||
    (login.username.value !== "" && login.username.value !== username) ||
    (login.secondary &&
      secondaryVal &&
      login.secondary.value !== "" &&
      login.secondary.value !== secondaryVal)
  )
    return false;

  const setValue = Object.getOwnPropertyDescriptor(
    HTMLInputElement.prototype,
    "value",
  )?.set;
  if (!setValue) return false;
  if (login.secondary && secondaryVal && login.secondary.value !== secondaryVal) {
    setValue.call(login.secondary, secondaryVal);
    login.secondary.dispatchEvent(
      new Event("input", { bubbles: true, composed: true }),
    );
    const afterSecondary = findLogin();
    if (
      !afterSecondary ||
      location.href !== previous.href ||
      afterSecondary.form !== login.form ||
      afterSecondary.username !== login.username ||
      afterSecondary.secondary !== login.secondary ||
      afterSecondary.password !== login.password ||
      afterSecondary.action !== login.action ||
      afterSecondary.password.value !== ""
    )
      return false;
  }
  if (login.username.value !== username) {
    setValue.call(login.username, username);
    login.username.dispatchEvent(
      new Event("input", { bubbles: true, composed: true }),
    );
    // The page can synchronously re-render in response to the username event.
    const current = findLogin();
    if (
      !current ||
      location.href !== previous.href ||
      current.form !== login.form ||
      current.username !== login.username ||
      current.secondary !== login.secondary ||
      current.password !== login.password ||
      current.action !== login.action ||
      current.password.value !== "" ||
      current.username.value !== username
    )
      return false;
  }
  setValue.call(login.password, fill.password);
  login.password.dispatchEvent(
    new Event("input", { bubbles: true, composed: true }),
  );
  return true;
}

export type PaymentAutofillPayload = {
  cardholderName: string;
  cardNumber: string;
  expirationMonth: number;
  expirationYear: number;
};

export type PersonalAutofillPayload = {
  fullName?: string | undefined;
  firstName?: string | undefined;
  middleName?: string | undefined;
  lastName?: string | undefined;
  email?: string | undefined;
  phone?: string | undefined;
  company?: string | undefined;
  jobTitle?: string | undefined;
  streetLine1?: string | undefined;
  streetLine2?: string | undefined;
  city?: string | undefined;
  state?: string | undefined;
  postalCode?: string | undefined;
  country?: string | undefined;
  dateOfBirth?: string | undefined;
};

export type ProbedFormCapabilities = {
  origin: string;
  hasPaymentForm: boolean;
  hasIdentityForm: boolean;
  hasAddressForm: boolean;
  hasShippingAddress: boolean;
  hasBillingAddress: boolean;
  hasContactForm: boolean;
  hasTotpForm: boolean;
  formSignature: string;
};

const paymentProbeTargets = new Map<
  string,
  { tabId: number; frameOrigin: string; frameIds: number[]; expiresAt: number }
>();

function prunePaymentProbeTargets(now = Date.now()) {
  for (const [token, entry] of paymentProbeTargets.entries()) {
    if (entry.expiresAt <= now) paymentProbeTargets.delete(token);
  }
}

export async function probeFormAutofill(): Promise<ProbedFormCapabilities | null> {
  const tab = await activeHttpsTab();
  if (!tab) return null;
  const token = crypto.randomUUID();
  const injections = await browser.scripting.executeScript({
    target: { tabId: tab.id, allFrames: true },
    func: inspectSensitiveForm,
    args: [tab.origin, token],
    world: "ISOLATED",
  });
  type ProbeResult = {
    frameOrigin: string;
    hasFocus: boolean;
    hasPaymentForm: boolean;
    hasIdentityForm: boolean;
    hasAddressForm: boolean;
    hasShippingAddress: boolean;
    hasBillingAddress: boolean;
    hasContactForm: boolean;
    hasTotpForm: boolean;
  };
  const top = injections.find((entry) => entry.frameId === 0)?.result as
    | ProbeResult
    | false
    | undefined;
  const paymentFrames = injections
    .filter((entry) => {
      const res = entry.result as ProbeResult | false | undefined;
      return Boolean(
        res && res.hasPaymentForm && typeof res.frameOrigin === "string",
      );
    })
    .map((entry) => ({
      frameId: entry.frameId,
      ...(entry.result as ProbeResult),
    }));
  const hasPaymentForm = paymentFrames.length > 0;
  if (hasPaymentForm) {
    prunePaymentProbeTargets();
    const focused = paymentFrames.find((frame) => frame.hasFocus);
    const subframeOrigins = [
      ...new Set(
        paymentFrames
          .filter((frame) => frame.frameId !== 0)
          .map((frame) => frame.frameOrigin),
      ),
    ];
    const targetOrigin =
      focused?.frameOrigin ??
      (subframeOrigins.length === 1
        ? subframeOrigins[0]!
        : top && top.hasPaymentForm
          ? tab.origin
          : paymentFrames[0]!.frameOrigin);
    paymentProbeTargets.set(token, {
      tabId: tab.id,
      frameOrigin: targetOrigin,
      frameIds: paymentFrames
        .filter((frame) => frame.frameOrigin === targetOrigin)
        .map((frame) => frame.frameId),
      expiresAt: Date.now() + 120_000,
    });
  }
  const hasIdentityForm = Boolean(top && top.hasIdentityForm);
  const hasAddressForm = Boolean(top && top.hasAddressForm);
  const hasTotpForm = Boolean(top && top.hasTotpForm);
  if (!hasPaymentForm && !hasIdentityForm && !hasAddressForm && !hasTotpForm) {
    return null;
  }
  return {
    origin: tab.origin,
    hasPaymentForm,
    hasIdentityForm,
    hasAddressForm,
    hasShippingAddress: Boolean(top && top.hasShippingAddress),
    hasBillingAddress: Boolean(top && top.hasBillingAddress),
    hasContactForm: Boolean(top && top.hasContactForm),
    hasTotpForm,
    formSignature: token,
  };
}

export async function fillPaymentCardOnTab(
  origin: string,
  formSignature: string,
  payload: PaymentAutofillPayload,
): Promise<number> {
  const tab = await activeHttpsTab();
  if (!tab || tab.origin !== origin) return 0;
  prunePaymentProbeTargets();
  const target = paymentProbeTargets.get(formSignature);
  if (!target || target.tabId !== tab.id || target.frameIds.length === 0) {
    return 0;
  }
  paymentProbeTargets.delete(formSignature);
  const injections = await browser.scripting.executeScript({
    target: { tabId: tab.id, frameIds: target.frameIds },
    func: inspectSensitiveForm,
    args: [
      origin,
      formSignature,
      { kind: "payment", payload, expectedFrameOrigin: target.frameOrigin },
    ],
    world: "ISOLATED",
  });
  return injections.reduce(
    (sum, entry) => sum + (typeof entry.result === "number" ? entry.result : 0),
    0,
  );
}

export async function fillPersonalInfoOnTab(
  origin: string,
  formSignature: string,
  payload: PersonalAutofillPayload,
): Promise<number> {
  const tab = await activeHttpsTab();
  if (!tab || tab.origin !== origin) return 0;
  const [injection] = await browser.scripting.executeScript({
    target: { tabId: tab.id, frameIds: [0] },
    func: inspectSensitiveForm,
    args: [origin, formSignature, { kind: "personal", payload }],
    world: "ISOLATED",
  });
  return injection?.frameId === 0 && typeof injection.result === "number"
    ? injection.result
    : 0;
}

export async function fillTotpOnTab(
  origin: string,
  formSignature: string,
  code: string,
): Promise<number> {
  const tab = await activeHttpsTab();
  if (!tab || tab.origin !== origin) return 0;
  const [injection] = await browser.scripting.executeScript({
    target: { tabId: tab.id, frameIds: [0] },
    func: inspectSensitiveForm,
    args: [origin, formSignature, { kind: "totp", code }],
    world: "ISOLATED",
  });
  return injection?.frameId === 0 && typeof injection.result === "number"
    ? injection.result
    : 0;
}

// Chrome serializes this function into the top HTTPS document's isolated world.
function inspectSensitiveForm(
  origin: string,
  token: string,
  fill?:
    | {
        kind: "payment";
        payload: PaymentAutofillPayload;
        expectedFrameOrigin?: string;
      }
    | { kind: "personal"; payload: PersonalAutofillPayload }
    | { kind: "totp"; code: string },
) {
  const scope = globalThis as typeof globalThis & {
    navigation?: EventTarget;
    passLumaFormProbe?: {
      href: string;
      token: string;
      expiresAt: number;
      clear: () => void;
    };
  };
  const isTopFrame = window === window.top;
  if (
    location.protocol !== "https:" ||
    (isTopFrame && (location.origin !== origin || globalThis.origin !== origin)) ||
    (!isTopFrame && fill && fill.kind !== "payment") ||
    (fill?.kind === "payment" &&
      fill.expectedFrameOrigin &&
      location.origin !== fill.expectedFrameOrigin)
  ) {
    return false;
  }

  const frameOrigin = location.origin;
  type FieldEl = HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement;
  const formActionGetter = Object.getOwnPropertyDescriptor(
    HTMLFormElement.prototype,
    "action",
  )?.get;
  // Keep in sync with isNoopJsFormAction in inline-autofill.ts (serialized for executeScript).
  const noopJsActionRe =
    /^javascript:\s*(?:void\s*\(\s*0\s*\)|void\s+0|false|return\s+false|throw\s+new\s+Error\s*\(\s*(?:'(?:React form unexpectedly submitted\.|A React form was unexpectedly submitted\.(?:\\'|[^'"\\\r\n])*)'|"(?:React form unexpectedly submitted\.|A React form was unexpectedly submitted\.(?:\\"|[^"\\\r\n])*)")\s*\))?\s*;?\s*$/i;
  function isNoopJsAction(destination: string): boolean {
    const trimmed = destination.trim();
    if (!/^javascript:/i.test(trimmed)) return false;
    let decoded = trimmed;
    try {
      decoded = decodeURIComponent(trimmed);
    } catch {
      // Keep raw string when percent-encoding is malformed.
    }
    return noopJsActionRe.test(trimmed) || noopJsActionRe.test(decoded);
  }
  function sameOriginHttps(destination: string): boolean {
    if (isNoopJsAction(destination)) return location.protocol === "https:";
    try {
      const url = new URL(destination, document.baseURI);
      return url.protocol === "https:" && url.origin === frameOrigin;
    } catch {
      return false;
    }
  }
  function isSafeEnclosingForm(form: HTMLFormElement | null): boolean {
    if (!form) return true;
    if (form.getAttribute("method")?.trim().toLowerCase() === "get") {
      return false;
    }
    const action = formActionGetter ? formActionGetter.call(form) : form.action;
    if (!sameOriginHttps(action)) return false;
    for (const button of document.querySelectorAll<
      HTMLButtonElement | HTMLInputElement
    >("button[formaction], input[formaction], button[formmethod], input[formmethod]")) {
      if (
        button.form === form &&
        (button.type === "submit" || button.type === "image")
      ) {
        if (
          button.hasAttribute("formaction") &&
          !sameOriginHttps(button.formAction)
        ) {
          return false;
        }
        if (button.getAttribute("formmethod")?.trim().toLowerCase() === "get") {
          return false;
        }
      }
    }
    return true;
  }
  function isEditable(el: Element): el is FieldEl {
    if (
      !(
        el instanceof HTMLInputElement ||
        el instanceof HTMLSelectElement ||
        el instanceof HTMLTextAreaElement
      )
    ) {
      return false;
    }
    if (
      el instanceof HTMLInputElement &&
      (el.type === "hidden" ||
        el.type === "password" ||
        el.type === "submit" ||
        el.type === "button" ||
        el.type === "checkbox" ||
        el.type === "radio" ||
        el.type === "file")
    ) {
      return false;
    }
    if ("readOnly" in el && el.readOnly) return false;
    if (el.matches(":disabled") || el.closest("[inert]")) return false;
    if (!el.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true })) {
      return false;
    }
    if (!isSafeEnclosingForm(el.form)) return false;
    const rect = el.getBoundingClientRect();
    if (rect.width < 4 || rect.height < 4) return false;
    const cx = rect.left + rect.width / 2;
    const cy = rect.top + rect.height / 2;
    if (window.innerWidth > 0 && window.innerHeight > 0) {
      if (cx < 0 || cy < 0 || cx > window.innerWidth || cy > window.innerHeight) {
        return false;
      }
      if (typeof document.elementsFromPoint === "function") {
        const top = document.elementsFromPoint(cx, cy)[0];
        if (
          top &&
          top !== el &&
          !el.contains(top) &&
          !(top instanceof HTMLLabelElement && top.control === el)
        ) {
          return false;
        }
      }
    }
    return true;
  }

  function classify(el: FieldEl): string | null {
    const ac = (el.getAttribute("autocomplete") ?? "")
      .toLowerCase()
      .split(/\s+/)
      .filter(Boolean);
    const acToken = ac.at(-1) ?? "";
    const hint = `${el.name} ${el.id} ${el.getAttribute("placeholder") ?? ""} ${el.getAttribute("aria-label") ?? ""}`.toLowerCase();

    // Never match or fill CVV / security code / PIN fields.
    if (
      acToken === "cc-csc" ||
      /\b(cvv|cvc|csc|security[-_\s]?code|pin)\b/.test(hint)
    ) {
      return null;
    }

    if (acToken === "cc-number" || /\b(card[-_\s]?num|cc[-_\s]?num|cardnumber)\b/.test(hint))
      return "cc-number";
    if (acToken === "cc-name" || /\b(card[-_\s]?holder|name[-_\s]?on[-_\s]?card|cc[-_\s]?name)\b/.test(hint))
      return "cc-name";
    if (acToken === "cc-exp-month" || /\b(exp[-_\s]?month|cc[-_\s]?month)\b/.test(hint))
      return "cc-exp-month";
    if (acToken === "cc-exp-year" || /\b(exp[-_\s]?year|cc[-_\s]?year)\b/.test(hint))
      return "cc-exp-year";
    if (acToken === "cc-exp" || /\b(cc[-_\s]?exp|expir(y|ation))\b/.test(hint))
      return "cc-exp";
    if (
      acToken === "one-time-code" ||
      /\b(totp|2fa|two[-_\s]?factor|auth(enticator)?[-_\s]?code|verification[-_\s]?code|one[-_\s]?time[-_\s]?code)\b/.test(
        hint,
      )
    )
      return "one-time-code";

    if (acToken === "given-name" || /\b(first[-_\s]?name|fname)\b/.test(hint))
      return "given-name";
    if (acToken === "additional-name" || /\b(middle[-_\s]?name)\b/.test(hint))
      return "additional-name";
    if (acToken === "family-name" || /\b(last[-_\s]?name|lname|surname)\b/.test(hint))
      return "family-name";
    if (acToken === "name" || /\b(full[-_\s]?name)\b/.test(hint))
      return "name";
    if (acToken === "email" || (el instanceof HTMLInputElement && el.type === "email"))
      return "email";
    if (acToken === "tel" || (el instanceof HTMLInputElement && el.type === "tel") || /\b(phone|mobile)\b/.test(hint))
      return "tel";
    if (acToken === "organization" || /\b(company|organization)\b/.test(hint))
      return "organization";
    if (acToken === "organization-title" || /\b(job[-_\s]?title|role)\b/.test(hint))
      return "organization-title";
    if (acToken === "bday" || /\b(birth[-_\s]?date|dob)\b/.test(hint))
      return "bday";
    if (acToken === "street-address" || acToken === "address-line1" || /\b(street|address[-_\s]?1|address[-_\s]?line[-_\s]?1)\b/.test(hint))
      return "address-line1";
    if (acToken === "address-line2" || /\b(apt|suite|address[-_\s]?2|address[-_\s]?line[-_\s]?2)\b/.test(hint))
      return "address-line2";
    if (acToken === "address-level2" || /\b(city|town)\b/.test(hint))
      return "city";
    if (acToken === "address-level1" || /\b(state|province|region)\b/.test(hint))
      return "state";
    if (acToken === "postal-code" || /\b(zip|postal[-_\s]?code|pincode|pin[-_\s]?code)\b/.test(hint))
      return "postal-code";
    if (acToken === "country-name" || acToken === "country" || /\bcountry\b/.test(hint))
      return "country";
    return null;
  }

  const controls = Array.from(
    document.querySelectorAll("input, select, textarea"),
  ).filter(isEditable);
  const classified: Array<{ el: FieldEl; kind: string }> = [];
  for (const el of controls) {
    const kind = classify(el);
    if (kind) classified.push({ el, kind });
  }

  const paymentKinds = new Set([
    "cc-number",
    "cc-name",
    "cc-exp",
    "cc-exp-month",
    "cc-exp-year",
  ]);
  const addressKinds = new Set([
    "address-line1",
    "address-line2",
    "city",
    "state",
    "postal-code",
    "country",
  ]);
  const identityKinds = new Set([
    "name",
    "given-name",
    "additional-name",
    "family-name",
    "email",
    "tel",
    "organization",
    "organization-title",
    "bday",
  ]);

  if (!fill) {
    const hasPaymentForm = classified.some((c) => paymentKinds.has(c.kind));
    if (!isTopFrame) {
      if (!hasPaymentForm) return false;
      scope.passLumaFormProbe?.clear();
      const controller = new AbortController();
      const clear = () => {
        delete scope.passLumaFormProbe;
        controller.abort();
      };
      scope.passLumaFormProbe = {
        href: location.href,
        token,
        expiresAt: Date.now() + 120_000,
        clear,
      };
      window.addEventListener("pagehide", clear, { signal: controller.signal });
      scope.navigation?.addEventListener("currententrychange", clear, {
        signal: controller.signal,
      });
      return {
        hasPaymentForm: true,
        hasIdentityForm: false,
        hasAddressForm: false,
        hasShippingAddress: false,
        hasBillingAddress: false,
        hasContactForm: false,
        hasTotpForm: false,
      };
    }
    const hasAddressForm = classified.some((c) => addressKinds.has(c.kind));
    const hasIdentityForm =
      classified.filter((c) => identityKinds.has(c.kind)).length >= 2 ||
      (classified.some((c) => identityKinds.has(c.kind)) && hasAddressForm);
    const hasTotpForm = classified.some((c) => c.kind === "one-time-code");
    const addressSectionText = (el: FieldEl) =>
      `${el.getAttribute("autocomplete") ?? ""} ${el.name} ${el.id} ${el.closest("fieldset, section, form")?.textContent?.slice(0, 120) ?? ""}`.toLowerCase();
    const hasShippingAddress =
      hasAddressForm &&
      classified.some(
        (c) =>
          addressKinds.has(c.kind) &&
          /\b(shipping|delivery|ship[-_\s]?to)\b/.test(
            addressSectionText(c.el),
          ),
      );
    const hasBillingAddress =
      hasAddressForm &&
      classified.some(
        (c) =>
          addressKinds.has(c.kind) &&
          /\b(billing|bill[-_\s]?to|invoice)\b/.test(addressSectionText(c.el)),
      );
    const hasContactForm =
      classified.some((c) => c.kind === "email" || c.kind === "tel") &&
      (hasIdentityForm || hasAddressForm);
    if (!hasPaymentForm && !hasIdentityForm && !hasAddressForm && !hasTotpForm)
      return false;
    scope.passLumaFormProbe?.clear();
    const controller = new AbortController();
    const clear = () => {
      delete scope.passLumaFormProbe;
      controller.abort();
    };
    scope.passLumaFormProbe = {
      href: location.href,
      token,
      expiresAt: Date.now() + 120_000,
      clear,
    };
    window.addEventListener("pagehide", clear, { signal: controller.signal });
    scope.navigation?.addEventListener("currententrychange", clear, {
      signal: controller.signal,
    });
    return {
      frameOrigin,
      hasFocus: document.hasFocus(),
      hasPaymentForm,
      hasIdentityForm,
      hasAddressForm,
      hasShippingAddress,
      hasBillingAddress,
      hasContactForm,
      hasTotpForm,
    };
  }

  const probe = scope.passLumaFormProbe;
  if (
    !probe ||
    probe.token !== token ||
    probe.expiresAt <= Date.now() ||
    probe.href !== location.href
  ) {
    return 0;
  }

  const inputSetter = Object.getOwnPropertyDescriptor(
    HTMLInputElement.prototype,
    "value",
  )?.set;
  const textareaSetter = Object.getOwnPropertyDescriptor(
    HTMLTextAreaElement.prototype,
    "value",
  )?.set;
  const selectSetter = Object.getOwnPropertyDescriptor(
    HTMLSelectElement.prototype,
    "value",
  )?.set;

  function applyValue(el: FieldEl, value: string | undefined): boolean {
    if (!value) return false;
    if (el instanceof HTMLSelectElement) {
      const normalized = value.trim().toLowerCase();
      const match = Array.from(el.options).find(
        (opt) =>
          opt.value.trim().toLowerCase() === normalized ||
          opt.text.trim().toLowerCase() === normalized ||
          (normalized.length === 2 &&
            opt.value.trim().padStart(2, "0") === normalized),
      );
      if (!match || !selectSetter) return false;
      selectSetter.call(el, match.value);
    } else if (el instanceof HTMLTextAreaElement) {
      if (!textareaSetter) return false;
      textareaSetter.call(el, value);
    } else {
      if (!inputSetter) return false;
      inputSetter.call(el, value);
    }
    el.dispatchEvent(new Event("input", { bubbles: true, composed: true }));
    el.dispatchEvent(new Event("change", { bubbles: true, composed: true }));
    return true;
  }

  let filled = 0;
  if (fill.kind === "totp") {
    for (const { el, kind } of classified) {
      if (kind !== "one-time-code") continue;
      if (applyValue(el, fill.code)) {
        filled++;
        break;
      }
    }
  } else if (fill.kind === "payment") {
    const mm = String(fill.payload.expirationMonth).padStart(2, "0");
    const yy = String(fill.payload.expirationYear).slice(-2);
    const yyyy = String(fill.payload.expirationYear);
    for (const { el, kind } of classified) {
      if (!paymentKinds.has(kind)) continue;
      if (kind === "cc-name" && applyValue(el, fill.payload.cardholderName))
        filled++;
      else if (kind === "cc-number" && applyValue(el, fill.payload.cardNumber))
        filled++;
      else if (kind === "cc-exp-month" && applyValue(el, mm)) filled++;
      else if (
        kind === "cc-exp-year" &&
        (applyValue(el, yyyy) || applyValue(el, yy))
      )
        filled++;
      else if (kind === "cc-exp" && applyValue(el, `${mm}/${yy}`)) filled++;
    }
  } else {
    const p = fill.payload;
    const map: Record<string, string | undefined> = {
      name: p.fullName,
      "given-name": p.firstName,
      "additional-name": p.middleName,
      "family-name": p.lastName,
      email: p.email,
      tel: p.phone,
      organization: p.company,
      "organization-title": p.jobTitle,
      bday: p.dateOfBirth,
      "address-line1": p.streetLine1,
      "address-line2": p.streetLine2,
      city: p.city,
      state: p.state,
      "postal-code": p.postalCode,
      country: p.country,
    };
    for (const { el, kind } of classified) {
      if (paymentKinds.has(kind)) continue;
      if (applyValue(el, map[kind])) filled++;
    }
  }
  if (filled > 0) {
    probe.clear();
  }
  return filled;
}
