const EXCLUDED_HINT_RE =
  /\b(search|query|filter|coupon|promo|discount|captcha|otp|totp|verification|comment|message|subject|postal|zip|card|cvv|cvc|csrf|nonce|iban|ifsc|swift|bic|micr|bsb|upi|vpa|beneficiary|payee|cheque|aadhaa?r|passport|ssn|gstin|kyc)\b|\bbank\s+(?:account|acc(?:t)?|name|branch|code|detail|no|num(?:ber)?|ifsc|routing)\b|\b(?:account|acct)\s+(?:no|num(?:ber)?|holder|name|type)\b|\b(?:routing\s+(?:no|num(?:ber)?)|sort\s+code)\b/i;

const OTP_FIELD_HINT_RE =
  /\b(otp|totp|hotp|2fa|mfa|two\s+factor|second\s+factor|multi\s+factor|captcha|cvv|cvc|csc)\b|\bone\s+time\s+(?:pass(?:word|code|phrase)?|code|pin)\b|\b(?:verification|verify|auth(?:entication|enticator)?|security|confirm(?:ation)?|sms|e\s?mail|mobile|phone|aadhaa?r|login|sign\s+in|signin|access|temp(?:orary)?|single\s+use|\d+\s+digit)\s+(?:code|otp|pin|token|passcode)\b|\b(?:enter|type|input)\s+(?:the\s+)?(?:\d+\s+digit\s+)?(?:otp|code|pin)\b/i;

const OTP_STEP_CONTEXT_RE =
  /\b(second\s+factor|two\s+factor|multi\s+factor|2fa|mfa|one\s+time\s+(?:pass(?:word|code)?|code|pin)|(?:verify|validate|confirm|enter|submit)\s+(?:the\s+)?(?:aadhaa?r\s+|e\s?mail\s+|mobile\s+|sms\s+)?(?:otp|code)|otp\s+(?:login|verification|auth(?:entication)?)|verification\s+code|code\s+sent\s+to)\b/i;

const LOGIN_IDENTIFIER_HINT_RE =
  /\b(email|e-mail|user(name)?|login|sign[-_\s]?in|account|phone|mobile|identifier)\b/i;

const NON_LOGIN_FORM_RE =
  /\b(subscribe|newsletter|sign\s*up|create\s*account|register|checkout|shipping|billing|waitlist|mailing\s*list|stay\s+in\s+touch|get\s+in\s+touch|contact\s+us)\b/i;

const PASSWORD_FIELD_HINT_RE = /\b(pass(word|phrase|code)?|pwd)\b/i;

const PASSWORD_NON_SECRET_HINT_RE =
  /\b(hint|question|security\s*answer|reset|forgot|recover)\b/i;

const PASSWORD_TOGGLE_CONTROL_RE =
  /\b(show|hide|reveal|mask|unmask|toggle|visibility|eye|password)\b/i;

const LOGIN_CONTEXT_RE = /\b(log\s*in|sign\s*in|continue|next)\b/i;

const REG_INTENT_RE =
  /\b(?:create[-_\s]+(?:(?:an?|your|my|free)[-_\s]+)?account|sign[-_\s]?up|register|registration|get[-_\s]+started|join[-_\s]+(?:now|free|us)|new[-_\s]+account|start[-_\s]+(?:your[-_\s]+)?free[-_\s]+trial|open[-_\s]+(?:an?[-_\s]+)?account)\b/i;

const LOGIN_INTENT_RE = /\b(?:log[-_\s]?in|sign[-_\s]?in)\b/i;

const SOCIAL_AUTH_BUTTON_RE =
  /\b(?:with|using|via)\s+(?:google|apple|facebook|github|linkedin|microsoft|sso|twitter|x|yahoo|okta)\b/i;

const TERMS_CONSENT_RE =
  /\b(?:terms(?:\s+of\s+(?:service|use))?|privacy(?:\s+policy)?|conditions|tos|eula|user\s+agreement)\b/i;

const PERSON_OR_ORG_NAME_HINT_RE =
  /\b(?:full[-_\s]*name|first[-_\s]*name|last[-_\s]*name|given[-_\s]*name|family[-_\s]*name|sur[-_\s]*name|your[-_\s]*name|display[-_\s]*name|company(?:[-_\s]*name)?|organization|business[-_\s]*name)\b/i;

const PERSON_NAME_HINT_RE =
  /\b(?:full[-_\s]*name|your[-_\s]*name|display[-_\s]*name)\b/i;

const FIRST_NAME_HINT_RE = /\b(?:first[-_\s]*name|given[-_\s]*name|fname)\b/i;

const LAST_NAME_HINT_RE =
  /\b(?:last[-_\s]*name|family[-_\s]*name|sur[-_\s]*name|lname)\b/i;

const NON_PERSON_NAME_HINT_RE =
  /\b(?:user[-_\s]?name|login|sign[-_\s]?in|account|handle|domain|company|organization|business|card|holder|bank|beneficiary|payee|project|product|item|file|folder|repo(?:sitory)?|channel|group|team|store|shop|site|app|workspace|street|city|state|country)\b/i;

const EMAIL_HINT_RE = /\b(?:e-?mail)\b/i;

const PHONE_HINT_RE = /\b(?:phone|mobile|cell|tel(?:ephone)?)\b/i;

export type RegistrationContactKind =
  | "email"
  | "phone"
  | "emailOrPhone"
  | "name"
  | "firstName"
  | "lastName";

const MAX_ACCOUNT_HINTS = 10;
const MAX_IDENTIFIER_LENGTH = 320;
const EMAIL_EXACT_RE =
  /^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$/;
const EMAIL_FIND_RE =
  /[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+/g;
const ACCOUNT_DATA_ATTRS = [
  "data-identifier",
  "data-email",
  "data-user-email",
  "data-username",
  "data-login",
  "data-account",
] as const;
const URL_HINT_PARAMS = [
  "login_hint",
  "email",
  "username",
  "identifier",
  "user",
  "account",
  "authuser",
] as const;
const IGNORED_HINT_CONTAINER_SELECTOR =
  "script, style, noscript, template, svg, select, option, datalist, footer, [role='contentinfo'], [role='menu'], [role='listbox'], [hidden], [aria-hidden='true'], [inert]";
const IGNORED_HINT_TEXT_CONTAINER_SELECTOR =
  `${IGNORED_HINT_CONTAINER_SELECTOR}, nav, [role='navigation']`;

export type InlineCustomField = {
  label: string;
  value: string;
  hidden?: boolean | undefined;
};

export type InlineCredentialFill = {
  username: string;
  email: string;
  alternateUsername?: string | undefined;
  password: string;
  custom?: readonly InlineCustomField[] | undefined;
};

export const INLINE_LOGIN_FIELDS = [
  "password",
  "email",
  "username",
  "alternateUsername",
] as const;
export type InlineLoginField = (typeof INLINE_LOGIN_FIELDS)[number];

const observedPasswordInputs = new WeakSet<HTMLInputElement>();

/** Record an input observed with type="password" so Show Password toggling keeps it recognized. */
export function rememberPasswordInput(input: HTMLInputElement): void {
  observedPasswordInputs.add(input);
}

function elementTouchesInput(node: Node): boolean {
  if (
    (typeof HTMLInputElement !== "undefined" &&
      node instanceof HTMLInputElement) ||
    (typeof HTMLSelectElement !== "undefined" &&
      node instanceof HTMLSelectElement) ||
    (typeof HTMLIFrameElement !== "undefined" &&
      node instanceof HTMLIFrameElement) ||
    (typeof HTMLFormElement !== "undefined" &&
      node instanceof HTMLFormElement) ||
    (typeof HTMLButtonElement !== "undefined" &&
      node instanceof HTMLButtonElement)
  ) {
    return true;
  }
  return (
    typeof Element !== "undefined" &&
    node instanceof Element &&
    node.querySelector("input, select, iframe") !== null
  );
}

/** Remember password inputs from DOM mutations and report whether any form control was affected. */
export function recordPasswordMutations(
  records: readonly MutationRecord[],
  ignoreTarget?: Node,
): boolean {
  let sawRelevant = false;
  for (const record of records) {
    if (
      ignoreTarget &&
      (record.target === ignoreTarget || ignoreTarget.contains?.(record.target))
    ) {
      continue;
    }
    if (record.type === "attributes") {
      if (
        record.attributeName === "type" &&
        typeof HTMLInputElement !== "undefined" &&
        record.target instanceof HTMLInputElement &&
        record.oldValue?.toLowerCase() === "password"
      ) {
        rememberPasswordInput(record.target);
      }
      if (!sawRelevant && elementTouchesInput(record.target)) {
        sawRelevant = true;
      }
    } else if (record.type === "childList") {
      for (const added of record.addedNodes) {
        if (
          typeof HTMLInputElement !== "undefined" &&
          added instanceof HTMLInputElement
        ) {
          sawRelevant = true;
          if (added.type.toLowerCase() === "password") {
            rememberPasswordInput(added);
          }
        } else if (typeof Element !== "undefined" && added instanceof Element) {
          for (const pw of added.querySelectorAll<HTMLInputElement>(
            'input[type="password"]',
          )) {
            rememberPasswordInput(pw);
          }
          if (!sawRelevant && elementTouchesInput(added)) {
            sawRelevant = true;
          }
        }
      }
      if (!sawRelevant) {
        for (const removed of record.removedNodes) {
          if (elementTouchesInput(removed)) {
            sawRelevant = true;
            break;
          }
        }
      }
    }
  }
  return sawRelevant;
}

function hasPasswordToggleControl(
  input: HTMLInputElement,
  doc: Document,
): boolean {
  let scope: HTMLElement | null = input.parentElement;
  for (let depth = 0; depth < 3 && scope; depth += 1) {
    if (scope === doc.body || scope === doc.documentElement) break;
    for (const toggle of scope.querySelectorAll(
      "button:not([type='submit']), [role='button'], input[type='checkbox']",
    )) {
      const label = [
        toggle.textContent ?? "",
        toggle.getAttribute("aria-label") ?? "",
        toggle.getAttribute("title") ?? "",
        toggle.id,
        toggle.getAttribute("class") ?? "",
      ]
        .join(" ")
        .trim();
      if (
        PASSWORD_TOGGLE_CONTROL_RE.test(label) ||
        toggle.querySelector("svg")
      ) {
        return true;
      }
    }
    scope = scope.parentElement;
  }
  return false;
}

function ownInputHint(input: HTMLInputElement, doc: Document): string {
  const extraAttrs = ["title", "data-testid", "data-name", "data-field"]
    .map((attr) => safeAttr(input, attr))
    .filter(Boolean)
    .join(" ");
  return normalizeHintForMatch(
    [fieldHintText(input), extraAttrs, adjacentLabelText(input, doc)].join(" "),
  );
}

/** Return true for OTP, email/SMS verification codes, captchas, or card security codes — even when masked as type="password". */
export function isOtpInput(
  input: HTMLInputElement,
  doc: Document = document,
): boolean {
  const ac = autocompleteTokens(input);
  if (
    ac.includes("one-time-code") ||
    ac.some((token) => token.startsWith("cc-"))
  ) {
    return true;
  }
  const ownHint = ownInputHint(input, doc);
  if (OTP_FIELD_HINT_RE.test(ownHint)) return true;

  // Fallback for bare masked OTP inputs (no password/otp label) inside a dedicated 2FA/OTP step.
  const isMasked =
    input.type.toLowerCase() === "password" || observedPasswordInputs.has(input);
  if (!isMasked || PASSWORD_FIELD_HINT_RE.test(ownHint)) return false;

  const container =
    input.form ??
    (typeof input.closest === "function"
      ? input.closest("main, [role='dialog'], section")
      : null) ??
    doc.body;
  const rawPasswords = Array.from(
    container?.querySelectorAll?.<HTMLInputElement>("input") ?? [],
  ).filter(
    (el) =>
      el.form === input.form &&
      (el.type.toLowerCase() === "password" || observedPasswordInputs.has(el)) &&
      isEditableVisibleInput(el),
  );
  if (rawPasswords.length > 1) return false;

  const context = normalizeHintForMatch(
    [
      findClosestHeadingText(input, doc),
      submitButtonsText(input.form ?? null, container),
      doc.title ?? "",
      doc.location?.pathname ?? "",
    ].join(" "),
  );
  return OTP_STEP_CONTEXT_RE.test(context);
}

/** Return true when input is a password field, including one temporarily revealed as text. */
export function isPasswordInput(
  input: HTMLInputElement,
  doc: Document = document,
): boolean {
  const type = input.type.toLowerCase();
  if (type !== "password" && type !== "text") return false;
  if (isOtpInput(input, doc)) return false;

  if (type === "password") {
    observedPasswordInputs.add(input);
    return true;
  }

  const ac = autocompleteTokens(input);
  if (ac.includes("username") || ac.includes("email")) {
    return false;
  }
  if (input.closest("search, [role='search']")) return false;
  const hint = fieldHintText(input);
  if (EXCLUDED_HINT_RE.test(ownInputHint(input, doc))) return false;

  if (ac.includes("current-password") || ac.includes("new-password")) {
    observedPasswordInputs.add(input);
    return true;
  }
  if (observedPasswordInputs.has(input)) {
    // Drop prior password status if an SPA reused this node for a pure identifier field.
    if (
      LOGIN_IDENTIFIER_HINT_RE.test(hint) &&
      !PASSWORD_FIELD_HINT_RE.test(hint)
    ) {
      return false;
    }
    return true;
  }
  if (
    PASSWORD_FIELD_HINT_RE.test(hint) &&
    !PASSWORD_NON_SECRET_HINT_RE.test(hint) &&
    !/\b(email|e-mail|user(name)?|phone|mobile|identifier)\b/i.test(hint) &&
    hasPasswordToggleControl(input, doc)
  ) {
    observedPasswordInputs.add(input);
    return true;
  }
  return false;
}

export function canFillInlineLoginField(
  input: HTMLInputElement,
  field: InlineLoginField,
) {
  return isPasswordInput(input)
    ? field === "password"
    : field !== "password";
}

function autocompleteTokens(input: HTMLInputElement): string[] {
  return input.autocomplete.toLowerCase().split(/\s+/).filter(Boolean);
}

function fieldHintText(input: HTMLInputElement): string {
  const parts = [
    input.id,
    input.name,
    input.placeholder,
    input.getAttribute("aria-label") ?? "",
  ];
  if (input.labels) {
    for (const label of input.labels) {
      parts.push(label.textContent ?? "");
    }
  } else {
    const parentLabel = input.closest("label");
    if (parentLabel) parts.push(parentLabel.textContent ?? "");
  }
  return parts.join(" ").trim();
}

export function isEditableVisibleInput(input: HTMLInputElement): boolean {
  if (
    input.readOnly ||
    input.disabled ||
    input.matches(":disabled") ||
    input.closest("[inert]")
  ) {
    return false;
  }
  if (
    typeof input.checkVisibility === "function" &&
    !input.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true })
  ) {
    return false;
  }
  if (typeof getComputedStyle === "function") {
    const style = getComputedStyle(input);
    const opacity = Number.parseFloat(style.opacity);
    if (Number.isFinite(opacity) && opacity < 0.05) {
      return false;
    }
    if (
      style.clipPath === "inset(100%)" ||
      style.clip === "rect(0px, 0px, 0px, 0px)"
    ) {
      return false;
    }
  }
  const rect = input.getBoundingClientRect();
  if (rect.width < 100 || rect.height < 20) return false;
  if (Number.isFinite(rect.right) && rect.right <= 0) return false;
  if (Number.isFinite(rect.bottom) && rect.bottom <= -2000) return false;
  if (
    typeof window !== "undefined" &&
    Number.isFinite(rect.left) &&
    window.innerWidth > 0 &&
    rect.left >= window.innerWidth
  ) {
    return false;
  }
  return true;
}

function safeAttr(el: Element | null | undefined, name: string): string {
  if (!el || typeof el.getAttribute !== "function") return "";
  return el.getAttribute(name) ?? "";
}

function buttonActionText(btn: HTMLButtonElement | HTMLInputElement): string {
  return (
    (btn instanceof HTMLInputElement
      ? btn.value || safeAttr(btn, "aria-label")
      : btn.textContent || safeAttr(btn, "aria-label")) ?? ""
  ).trim();
}

function submitButtonsFor(
  form: HTMLFormElement | null,
  container: Element | null | undefined,
): Array<HTMLButtonElement | HTMLInputElement> {
  const scope = form ?? container;
  if (!scope || typeof scope.querySelectorAll !== "function") return [];
  const inScope = (
    selector: string,
  ): Array<HTMLButtonElement | HTMLInputElement> =>
    Array.from(
      scope.querySelectorAll<HTMLButtonElement | HTMLInputElement>(selector),
    ).filter(
      (control) =>
        (!form || control.form === form) &&
        (typeof control.closest !== "function" || !control.closest("a")),
    );

  // Prefer explicit submit controls so social OAuth buttons inside the form don't mask "Sign Up".
  const explicit = inScope("button[type='submit'], input[type='submit']");
  if (explicit.length > 0) return explicit;

  const isNonAuthControl = (btn: HTMLButtonElement | HTMLInputElement) => {
    const label = [
      buttonActionText(btn),
      safeAttr(btn, "aria-label"),
      safeAttr(btn, "title"),
    ]
      .join(" ")
      .trim();
    return (
      SOCIAL_AUTH_BUTTON_RE.test(label) ||
      PASSWORD_TOGGLE_CONTROL_RE.test(label)
    );
  };

  const untyped = inScope("button:not([type])").filter(
    (btn) => !isNonAuthControl(btn),
  );
  if (untyped.length > 0) return untyped;

  return inScope("button[type='button'], input[type='button']").filter(
    (btn) => {
      if (isNonAuthControl(btn)) return false;
      const text = buttonActionText(btn);
      return REG_INTENT_RE.test(text) || LOGIN_INTENT_RE.test(text);
    },
  );
}

function closestScope(
  input: HTMLInputElement,
  doc: Document,
): Element | null {
  if (input.form) return input.form;
  let cursor: Element | null =
    (input as { parentElement?: Element | null }).parentElement ?? null;
  let fallbackDiv: Element | null = null;
  for (let depth = 0; depth < 8 && cursor; depth += 1) {
    if (cursor === doc.body || cursor === doc.documentElement) break;
    if (
      typeof cursor.matches === "function" &&
      cursor.matches("main, [role='dialog'], section")
    ) {
      return cursor;
    }
    if (typeof cursor.querySelectorAll === "function") {
      const inputs = cursor.querySelectorAll("input");
      const hasAction =
        cursor.querySelector(
          "button, input[type='submit'], input[type='button']",
        ) !== null;
      if (inputs.length >= 2 || hasAction) {
        return cursor;
      }
      if (!fallbackDiv && cursor.tagName?.toLowerCase() === "div") {
        fallbackDiv = cursor;
      }
    }
    cursor =
      (cursor as { parentElement?: Element | null }).parentElement ?? null;
  }
  return fallbackDiv ?? doc.body;
}

function findClosestHeadingText(
  input: HTMLInputElement,
  doc: Document,
): string {
  let cursor: Element | null =
    input.form ?? (input as { parentElement?: Element | null }).parentElement ?? null;
  for (let depth = 0; depth < 6 && cursor; depth += 1) {
    if (typeof cursor.querySelectorAll === "function") {
      const headings = Array.from(
        cursor.querySelectorAll(
          "h1, h2, h3, [role='heading'], [role='tab'][aria-selected='true']",
        ),
      ).filter(
        (h) =>
          (typeof h.closest !== "function" || !h.closest("a")) &&
          isElementVisibleForHint(h),
      );
      if (headings.length > 0) {
        return headings
          .map((h) => h.textContent ?? "")
          .join(" ")
          .trim()
          .slice(0, 240);
      }
    }
    if (
      cursor === doc.body ||
      (typeof cursor.matches === "function" &&
        cursor.matches("main, [role='main'], [role='dialog']"))
    ) {
      break;
    }
    cursor =
      (cursor as { parentElement?: Element | null }).parentElement ?? null;
  }
  return "";
}

function submitButtonsText(
  form: HTMLFormElement | null,
  container: Element | null | undefined,
): string {
  return submitButtonsFor(form, container)
    .map((btn) => buttonActionText(btn))
    .join(" ")
    .trim();
}

function checkboxConsentText(
  input: HTMLInputElement,
  doc: Document,
): string {
  const parts: string[] = [
    input.id ?? "",
    input.name ?? "",
    safeAttr(input, "aria-label"),
  ];
  if (input.labels) {
    for (const label of input.labels) {
      parts.push(label.textContent ?? "");
    }
  } else {
    const parentLabel =
      typeof input.closest === "function" ? input.closest("label") : null;
    if (parentLabel) parts.push(parentLabel.textContent ?? "");
  }
  parts.push(adjacentLabelText(input, doc));
  const parentText = (
    (input as { parentElement?: Element | null }).parentElement?.textContent ??
    ""
  ).trim();
  if (parentText && parentText.length <= 260) {
    parts.push(parentText);
  }
  return parts.join(" ").trim();
}

function visibleInputNameTexts(
  input: HTMLInputElement,
  doc: Document,
): string[] {
  return [
    input.placeholder ?? "",
    safeAttr(input, "aria-label"),
    adjacentLabelText(input, doc),
    ...(input.labels
      ? Array.from(input.labels, (label) => label.textContent ?? "")
      : []),
  ].filter(Boolean);
}

function matchesExactNameField(input: HTMLInputElement, doc: Document): boolean {
  const candidates = [
    ...visibleInputNameTexts(input, doc),
    input.name ?? "",
  ];
  return candidates.some((raw) => {
    const cleaned = raw.replace(/[^a-z\s]/gi, " ").trim().toLowerCase();
    return cleaned === "name";
  });
}

function getPersonNameKind(
  input: HTMLInputElement,
  doc: Document,
): "name" | "firstName" | "lastName" | null {
  if (input.type.toLowerCase() !== "text") return null;
  const ac = autocompleteTokens(input);
  if (
    ac.includes("username") ||
    ac.includes("email") ||
    ac.includes("tel") ||
    ac.includes("organization") ||
    ac.includes("one-time-code") ||
    ac.some((token) => token.startsWith("cc-"))
  ) {
    return null;
  }

  const ownHint = ownInputHint(input, doc);
  if (
    EXCLUDED_HINT_RE.test(ownHint) ||
    EMAIL_HINT_RE.test(ownHint) ||
    PHONE_HINT_RE.test(ownHint) ||
    NON_PERSON_NAME_HINT_RE.test(ownHint)
  ) {
    return null;
  }

  // Prefer visible label/placeholder over internal id/name (e.g. Zoho uses name="firstname" with label "Name *").
  const visibleTexts = visibleInputNameTexts(input, doc);
  const visibleHint = visibleTexts.join(" ");
  if (FIRST_NAME_HINT_RE.test(visibleHint)) return "firstName";
  if (LAST_NAME_HINT_RE.test(visibleHint)) return "lastName";
  if (
    PERSON_NAME_HINT_RE.test(visibleHint) ||
    visibleTexts.some(
      (raw) => raw.replace(/[^a-z\s]/gi, " ").trim().toLowerCase() === "name",
    )
  ) {
    return "name";
  }

  if (ac.includes("given-name")) return "firstName";
  if (ac.includes("family-name")) return "lastName";
  if (ac.includes("name")) return "name";

  if (FIRST_NAME_HINT_RE.test(ownHint)) return "firstName";
  if (LAST_NAME_HINT_RE.test(ownHint)) return "lastName";
  if (PERSON_NAME_HINT_RE.test(ownHint) || matchesExactNameField(input, doc)) {
    return "name";
  }
  return null;
}

function isPersonOrOrgNameInput(
  input: HTMLInputElement,
  doc: Document,
): boolean {
  if (getPersonNameKind(input, doc) !== null) return true;
  const type = input.type.toLowerCase();
  if (type !== "text") return false;
  const ac = autocompleteTokens(input);
  if (ac.includes("organization")) return true;
  const ownHint = ownInputHint(input, doc);
  if (
    EXCLUDED_HINT_RE.test(ownHint) ||
    EMAIL_HINT_RE.test(ownHint) ||
    PHONE_HINT_RE.test(ownHint)
  ) {
    return false;
  }
  return PERSON_OR_ORG_NAME_HINT_RE.test(ownHint);
}

function hasRegistrationFormStructure(
  form: HTMLFormElement | null,
  container: Element | null,
  doc: Document,
): boolean {
  const scope = form ?? container;
  if (!scope || typeof scope.querySelectorAll !== "function") return false;
  const inputs = Array.from(scope.querySelectorAll("input")).filter(
    (el): el is HTMLInputElement =>
      typeof HTMLInputElement !== "undefined" &&
      el instanceof HTMLInputElement &&
      (!form || el.form === form),
  );

  let hasEmail = false;
  let hasDedicatedPhone = false;
  let hasPersonOrOrgName = false;

  for (const el of inputs) {
    const type = el.type.toLowerCase();
    if (type === "checkbox") {
      if (TERMS_CONSENT_RE.test(checkboxConsentText(el, doc))) {
        return true;
      }
      continue;
    }
    if (!isEditableVisibleInput(el) || isPasswordInput(el, doc)) continue;
    const contactKind = getPersonalContactKind(el, doc);
    if (contactKind === "email") {
      hasEmail = true;
    } else if (contactKind === "phone") {
      hasDedicatedPhone = true;
    } else if (
      contactKind === "name" ||
      contactKind === "firstName" ||
      contactKind === "lastName" ||
      isPersonOrOrgNameInput(el, doc)
    ) {
      hasPersonOrOrgName = true;
    }
  }

  return (
    (hasEmail && hasDedicatedPhone) ||
    (hasPersonOrOrgName && (hasEmail || hasDedicatedPhone))
  );
}

function hasRegistrationFormIntent(
  input: HTMLInputElement,
  doc: Document,
  options: { includeDocTitle: boolean; allowUsernameAutocomplete: boolean },
): boolean {
  const form = input.form ?? null;
  const container = closestScope(input, doc);

  const submitText = submitButtonsText(form, container);
  const hasRegSubmit = REG_INTENT_RE.test(submitText);
  const hasLoginSubmit = LOGIN_INTENT_RE.test(submitText);
  if (hasRegSubmit && !hasLoginSubmit) return true;
  if (hasLoginSubmit && !hasRegSubmit) return false;

  const headingText = findClosestHeadingText(input, doc);
  if (headingText) {
    const regHeading = REG_INTENT_RE.test(headingText);
    const loginHeading = LOGIN_INTENT_RE.test(headingText);
    if (regHeading && !loginHeading) return true;
    if (loginHeading && !regHeading) return false;
  }

  if (hasRegistrationFormStructure(form, container, doc)) return true;

  if (!options.allowUsernameAutocomplete && autocompleteTokens(input).includes("username")) {
    return false;
  }
  const pagePath = doc.location
    ? `${doc.location.pathname ?? ""} ${doc.location.hash ?? ""}`
    : "";
  const formAction = form
    ? (Object.getOwnPropertyDescriptor(HTMLFormElement.prototype, "action")?.get?.call(
        form,
      ) ?? safeAttr(form, "action"))
    : "";
  let actionPath = "";
  if (typeof formAction === "string" && formAction) {
    try {
      actionPath = new URL(formAction, doc.baseURI || "https://example.invalid")
        .pathname;
    } catch {
      actionPath = formAction;
    }
  }
  const meta = [
    form?.id ?? "",
    (form as { name?: string } | null)?.name ?? "",
    safeAttr(form, "aria-label"),
    actionPath,
    pagePath,
    options.includeDocTitle ? (doc.title ?? "") : "",
  ]
    .join(" ")
    .trim();
  return REG_INTENT_RE.test(meta) && !LOGIN_INTENT_RE.test(meta);
}

/**
 * Returns true when an editable non-password identifier field sits in a account-creation/sign-up flow.
 * Ignores secondary navigation links (such as `<a href="/register">Create Account</a>` on login pages).
 */
export function isRegistrationFormContext(
  input: HTMLInputElement,
  doc: Document = document,
): boolean {
  if (isPasswordInput(input, doc) || isVerificationInput(input)) return false;
  const ac = autocompleteTokens(input);
  if (
    ac.includes("one-time-code") ||
    ac.includes("current-password") ||
    ac.some((token) => token.startsWith("cc-"))
  ) {
    return false;
  }

  const form = input.form ?? null;
  const container = closestScope(input, doc);
  const scopeInputs =
    container && typeof container.querySelectorAll === "function"
      ? Array.from(container.querySelectorAll("input"))
      : [];
  const formPasswords = scopeInputs.filter(
    (other): other is HTMLInputElement =>
      typeof HTMLInputElement !== "undefined" &&
      other instanceof HTMLInputElement &&
      other !== input &&
      (!form || other.form === form) &&
      isPasswordInput(other, doc) &&
      isEditableVisibleInput(other),
  );
  if (formPasswords.some((pw) => isRegistrationPasswordInput(pw, doc))) {
    return true;
  }
  if (
    formPasswords.some((pw) =>
      autocompleteTokens(pw).includes("current-password"),
    )
  ) {
    return false;
  }

  return hasRegistrationFormIntent(input, doc, {
    includeDocTitle: true,
    allowUsernameAutocomplete: false,
  });
}

/**
 * Classifies editable email/phone inputs regardless of whether they appear on a
 * login or registration form, so personal info can be suggested when no site login is saved.
 */
export function getPersonalContactKind(
  input: HTMLInputElement,
  doc: Document = document,
): RegistrationContactKind | null {
  if (!isEditableVisibleInput(input) || isPasswordInput(input, doc)) {
    return null;
  }
  const type = input.type.toLowerCase();
  if (type !== "text" && type !== "email" && type !== "tel") {
    return null;
  }
  const ac = autocompleteTokens(input);
  if (
    ac.includes("one-time-code") ||
    ac.includes("new-password") ||
    ac.includes("current-password") ||
    ac.some((token) => token.startsWith("cc-")) ||
    isOtpInput(input, doc)
  ) {
    return null;
  }
  if (typeof input.closest === "function" && input.closest("search, [role='search']")) {
    return null;
  }
  const hint = fieldHintText(input);
  if (EXCLUDED_HINT_RE.test(hint)) return null;

  const hasEmail =
    type === "email" || ac.includes("email") || EMAIL_HINT_RE.test(hint);
  const hasPhone =
    type === "tel" ||
    ac.includes("tel") ||
    ac.includes("tel-national") ||
    PHONE_HINT_RE.test(hint);
  if (hasEmail && hasPhone) return "emailOrPhone";
  if (hasEmail) return "email";
  if (hasPhone) return "phone";
  if (
    getPaymentCardFieldKind(input, doc) !== null ||
    getAddressFieldKind(input, doc) !== null
  ) {
    return null;
  }
  return getPersonNameKind(input, doc);
}

/**
 * Classifies email/phone inputs on registration forms so personal info can be suggested
 * instead of saved site logins.
 */
export function getRegistrationContactKind(
  input: HTMLInputElement,
  doc: Document = document,
): RegistrationContactKind | null {
  const kind = getPersonalContactKind(input, doc);
  if (!kind) return null;
  const ac = autocompleteTokens(input);
  const isRegistration = isRegistrationFormContext(input, doc);
  if (
    !isRegistration &&
    (ac.includes("username") || isEligibleLoginInput(input, doc))
  ) {
    return null;
  }
  return kind;
}

const DIAL_CODE_RE = /(\+\d{1,4})\b/;
const COUNTRY_CODE_CONTROL_RE = /\b(?:country[-_\s]?code|dial[-_\s]?code|isd|phone[-_\s]?code)\b/i;

function detectAdjacentCountryCode(
  input: HTMLInputElement,
  doc: Document,
): { hasPrefix: boolean; dialCode?: string } {
  let cursor: Element | null =
    (input as { parentElement?: Element | null }).parentElement ?? null;
  for (let depth = 0; depth < 2 && cursor; depth += 1) {
    if (
      cursor === doc.body ||
      cursor === doc.documentElement ||
      cursor === input.form ||
      (typeof cursor.matches === "function" &&
        cursor.matches("form, main, section, [role='dialog']"))
    ) {
      break;
    }
    if (typeof cursor.querySelectorAll === "function") {
      // Only inspect the phone input's own field wrapper (not a multi-field form container).
      const otherMainInputs = Array.from(cursor.querySelectorAll("input")).filter(
        (el) => {
          if (el === input) return false;
          const t = el.type.toLowerCase();
          if (t === "hidden" || t === "checkbox" || t === "radio") return false;
          if (
            /^\s*\+\d{1,4}\s*$/.test(el.value) ||
            COUNTRY_CODE_CONTROL_RE.test(`${el.id} ${el.name}`)
          ) {
            return false;
          }
          return true;
        },
      );
      if (otherMainInputs.length > 0) break;

      for (const select of cursor.querySelectorAll("select")) {
        const selectedText =
          (select as HTMLSelectElement).selectedOptions?.[0]?.textContent ??
          (select as HTMLSelectElement).value ??
          "";
        const match = selectedText.match(DIAL_CODE_RE);
        if (match) return { hasPrefix: true, dialCode: match[1]! };
        if (
          COUNTRY_CODE_CONTROL_RE.test(
            `${select.id} ${safeAttr(select, "name")} ${safeAttr(select, "aria-label")}`,
          )
        ) {
          return { hasPrefix: true };
        }
      }

      for (const sibling of cursor.querySelectorAll("input")) {
        if (sibling === input) continue;
        const match = sibling.value.match(/^\s*(\+\d{1,4})\s*$/);
        if (match) return { hasPrefix: true, dialCode: match[1]! };
      }

      for (const el of cursor.querySelectorAll("span, div, button, p, label")) {
        if (
          el === input ||
          (typeof el.contains === "function" && el.contains(input))
        ) {
          continue;
        }
        const text = (el.textContent ?? "").trim();
        if (!text || text.length > 40) continue;
        const match = text.match(DIAL_CODE_RE);
        if (match) return { hasPrefix: true, dialCode: match[1]! };
      }
    }
    cursor =
      (cursor as { parentElement?: Element | null }).parentElement ?? null;
  }
  return { hasPrefix: false };
}

function formatPhoneValueForInput(
  input: HTMLInputElement,
  rawValue: string,
  doc: Document,
): string {
  const value = rawValue.trim();
  if (!value.startsWith("+")) return value;

  const ac = autocompleteTokens(input);
  const adjacent = detectAdjacentCountryCode(input, doc);
  const pattern = safeAttr(input, "pattern");
  const digitsOnlyPattern =
    Boolean(pattern) &&
    /(?:\\d|\[0-9\])/.test(pattern) &&
    !pattern.includes("+");
  const maxLength =
    typeof input.maxLength === "number" && input.maxLength > 0
      ? input.maxLength
      : 0;
  const exceedsMaxLength = maxLength > 0 && value.length > maxLength;

  if (
    !ac.includes("tel-national") &&
    !adjacent.hasPrefix &&
    !digitsOnlyPattern &&
    !exceedsMaxLength
  ) {
    return value;
  }

  let national = value;
  if (adjacent.dialCode && value.startsWith(adjacent.dialCode)) {
    national = value.slice(adjacent.dialCode.length).replace(/^[\s-]+/, "").trim();
  } else {
    const split = value.match(/^\+\d{1,4}[\s-]+(.+)$/);
    if (split?.[1]) {
      national = split[1].trim();
    }
  }
  if (!national) return value;

  if (digitsOnlyPattern || (maxLength > 0 && national.length > maxLength)) {
    const digits = national.replace(/\D+/g, "");
    if (digits && (!maxLength || digits.length <= maxLength)) {
      return digits;
    }
  }
  return national;
}

export function fillRegistrationContact(
  input: HTMLInputElement,
  value: string,
  origin: string,
  doc: Document = document,
): boolean {
  const kind = getPersonalContactKind(input, doc);
  if (
    !value ||
    !input.isConnected ||
    kind === null ||
    !isSafeRegistrationContactForm(input, origin, doc.baseURI, doc)
  ) {
    return false;
  }
  const formatted =
    kind === "phone" || (kind === "emailOrPhone" && value.trim().startsWith("+"))
      ? formatPhoneValueForInput(input, value, doc)
      : value;
  return writeInputValue(input, formatted);
}

export function isEligibleLoginInput(
  input: HTMLInputElement,
  doc: Document = document,
): boolean {
  if (!isEditableVisibleInput(input)) return false;

  const type = input.type.toLowerCase();
  if (
    type !== "password" &&
    type !== "email" &&
    type !== "text" &&
    type !== "tel"
  ) {
    return false;
  }

  const ac = autocompleteTokens(input);
  if (
    ac.includes("one-time-code") ||
    ac.includes("new-password") ||
    ac.some((token) => token.startsWith("cc-")) ||
    isOtpInput(input, doc)
  ) {
    return false;
  }

  if (isPasswordInput(input, doc)) return true;

  if (input.closest("search, [role='search']")) return false;
  const hint = fieldHintText(input);
  if (EXCLUDED_HINT_RE.test(ownInputHint(input, doc))) return false;

  if (isRegistrationFormContext(input, doc)) return false;

  if (ac.includes("username")) return true;

  const container =
    input.form ??
    input.closest("main, [role='dialog'], section, div") ??
    doc.body;
  const containerInputs = container
    ? Array.from(container.querySelectorAll("input"))
    : [];
  const hasLoginPassword = containerInputs.some(
    (other) =>
      other !== input &&
      isPasswordInput(other, doc) &&
      !autocompleteTokens(other).includes("new-password") &&
      isEditableVisibleInput(other),
  );
  if (hasLoginPassword) return true;

  if (!ac.includes("email") && !LOGIN_IDENTIFIER_HINT_RE.test(hint)) {
    return false;
  }

  const inFooter =
    typeof input.closest === "function" &&
    Boolean(input.closest("footer, [role='contentinfo']"));
  const headingText = findClosestHeadingText(input, doc);
  const submitText = submitButtonsText(input.form ?? null, container);
  const formText = [
    input.form?.textContent ??
      container?.querySelector("h1, h2, h3, button[type='submit'], button")
        ?.textContent ??
      "",
    headingText,
  ]
    .join(" ")
    .slice(0, 500);
  if (
    (inFooter ||
      (NON_LOGIN_FORM_RE.test(formText) && !LOGIN_CONTEXT_RE.test(formText))) &&
    !LOGIN_CONTEXT_RE.test(submitText)
  ) {
    return false;
  }
  return true;
}

export function findEligibleLoginInputs(
  doc: Document = document,
): HTMLInputElement[] {
  const inputs: HTMLInputElement[] = [];
  for (const element of doc.querySelectorAll("input")) {
    if (
      element instanceof HTMLInputElement &&
      isEligibleLoginInput(element, doc)
    ) {
      inputs.push(element);
    }
    if (inputs.length >= 6) break;
  }
  return inputs;
}

// Match only inert placeholders and React 19's built-in unexpected-submit
// sentinel used on <form action={fn}> / Server Action forms (e.g. AuthKit).
const NOOP_JS_ACTION_RE =
  /^javascript:\s*(?:void\s*\(\s*0\s*\)|void\s+0|false|return\s+false|throw\s+new\s+Error\s*\(\s*(?:'(?:React form unexpectedly submitted\.|A React form was unexpectedly submitted\.(?:\\'|[^'"\\\r\n])*)'|"(?:React form unexpectedly submitted\.|A React form was unexpectedly submitted\.(?:\\"|[^"\\\r\n])*)")\s*\))?\s*;?\s*$/i;

export function isNoopJsFormAction(destination: string): boolean {
  const trimmed = destination.trim();
  if (!/^javascript:/i.test(trimmed)) return false;
  let decoded = trimmed;
  try {
    decoded = decodeURIComponent(trimmed);
  } catch {
    // Keep raw string when percent-encoding is malformed.
  }
  return NOOP_JS_ACTION_RE.test(trimmed) || NOOP_JS_ACTION_RE.test(decoded);
}

const MULTI_PART_PUBLIC_SUFFIXES = new Set([
  "co.uk",
  "org.uk",
  "ac.uk",
  "co.in",
  "org.in",
  "net.in",
  "com.au",
  "net.au",
  "org.au",
  "com.br",
  "com.sg",
  "co.jp",
  "co.nz",
  "co.za",
  "com.mx",
  "com.tr",
  "com.hk",
  "com.tw",
  "com.cn",
  "co.kr",
  "co.id",
  "com.my",
  "com.ph",
  "com.ar",
  "com.co",
  "com.pe",
]);

const SHARED_TENANT_HOST_SUFFIXES = new Set([
  "github.io",
  "gitlab.io",
  "vercel.app",
  "netlify.app",
  "pages.dev",
  "workers.dev",
  "web.app",
  "firebaseapp.com",
  "appspot.com",
  "herokuapp.com",
  "azurewebsites.net",
  "amazonaws.com",
  "cloudfront.net",
  "blogspot.com",
  "wordpress.com",
  "tumblr.com",
  "wixsite.com",
  "myshopify.com",
]);

function extractSiteIdentity(
  hostname: string,
): { registrable: string; brand: string } | null {
  const parts = hostname.toLowerCase().replace(/\.+$/, "").split(".").filter(Boolean);
  if (parts.length < 2) return null;
  const lastTwo = parts.slice(-2).join(".");
  if (SHARED_TENANT_HOST_SUFFIXES.has(lastTwo)) return null;
  if (parts.length >= 3 && MULTI_PART_PUBLIC_SUFFIXES.has(lastTwo)) {
    const brand = parts[parts.length - 3]!;
    return { registrable: `${brand}.${lastTwo}`, brand };
  }
  const brand = parts[parts.length - 2]!;
  return { registrable: lastTwo, brand };
}

const VERIFIED_RELATED_REGISTRATION_GROUPS: readonly (readonly string[])[] = [
  [
    "zoho.com",
    "zoho.in",
    "zoho.eu",
    "zoho.com.au",
    "zoho.jp",
    "zoho.com.cn",
    "zoho.sa",
    "zoho.uk",
    "zohocloud.ca",
    "zohomail.com",
    "zohomail.in",
    "zohomail.eu",
    "zohomail.com.au",
    "zohomail.jp",
  ],
  [
    "amazon.com",
    "amazon.co.uk",
    "amazon.in",
    "amazon.de",
    "amazon.fr",
    "amazon.es",
    "amazon.it",
    "amazon.ca",
    "amazon.co.jp",
    "amazon.com.au",
    "amazon.com.br",
    "amazon.com.mx",
    "amazon.nl",
    "amazon.sg",
    "amazon.ae",
  ],
  [
    "microsoft.com",
    "live.com",
    "outlook.com",
    "office.com",
    "microsoftonline.com",
  ],
  ["google.com", "gmail.com", "googlemail.com", "youtube.com"],
  ["apple.com", "icloud.com"],
  ["yahoo.com", "yahoo.co.jp", "yahoo.co.uk"],
];

function inSameVerifiedRegistrationGroup(
  registrableA: string,
  registrableB: string,
): boolean {
  return VERIFIED_RELATED_REGISTRATION_GROUPS.some(
    (group) => group.includes(registrableA) && group.includes(registrableB),
  );
}

type FormDestinationPolicy = "same-origin" | "related-site" | "any-https";

function isSafeFormDestination(
  destination: string,
  origin: string,
  baseURI: string,
  policy: FormDestinationPolicy,
): boolean {
  const trimmed = destination.trim();
  if (isNoopJsFormAction(trimmed)) return true;
  try {
    const url = new URL(trimmed, baseURI);
    if (url.protocol !== "https:") return false;
    if (policy === "any-https") return true;
    if (url.origin === origin) return true;
    if (policy === "same-origin") return false;
    const originHost = new URL(origin).hostname;
    const originSite = extractSiteIdentity(originHost);
    const destSite = extractSiteIdentity(url.hostname);
    if (!originSite || !destSite) return false;
    // SEC-33: Never match arbitrary cross-TLD lookalikes (e.g. chase.com ->
    // chase.xyz) by brand string alone; require same registrable site or a
    // curated verified regional/SSO group.
    return (
      originSite.registrable === destSite.registrable ||
      inSameVerifiedRegistrationGroup(
        originSite.registrable,
        destSite.registrable,
      )
    );
  } catch {
    return false;
  }
}

function checkFormSafety(
  input: HTMLInputElement | HTMLSelectElement,
  origin: string,
  baseURI: string,
  doc: Document,
  policy: FormDestinationPolicy,
): boolean {
  const form = input.form;
  if (!form) return true;

  if (form.getAttribute("method")?.trim().toLowerCase() === "get") {
    return false;
  }

  const formAction = Object.getOwnPropertyDescriptor(
    HTMLFormElement.prototype,
    "action",
  )?.get?.call(form);
  if (
    typeof formAction === "string" &&
    formAction &&
    !isSafeFormDestination(formAction, origin, baseURI, policy)
  ) {
    return false;
  }

  for (const button of doc.querySelectorAll<
    HTMLButtonElement | HTMLInputElement
  >("button[formaction], input[formaction], button[formmethod], input[formmethod]")) {
    if (
      button.form === form &&
      (button.type === "submit" || button.type === "image")
    ) {
      if (
        button.hasAttribute("formaction") &&
        !isSafeFormDestination(
          button.formAction,
          origin,
          baseURI,
          policy,
        )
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

export function isSafeLoginForm(
  input: HTMLInputElement | HTMLSelectElement,
  origin: string,
  baseURI: string,
  doc: Document = document,
): boolean {
  return checkFormSafety(input, origin, baseURI, doc, "same-origin");
}

/**
 * Allows Personal Info contact autofill (Name, Email, Phone) on HTTPS POST forms submitting to
 * the same origin, same registrable site, or same brand regional domain (e.g. www.zoho.com ->
 * accounts.zoho.in), while still blocking unrelated third-party domains, HTTP, and GET forms.
 */
export function isSafeRegistrationContactForm(
  input: HTMLInputElement,
  origin: string,
  baseURI: string,
  doc: Document = document,
): boolean {
  return checkFormSafety(input, origin, baseURI, doc, "related-site");
}

/**
 * Generated passwords are new random values (not existing vault secrets), so HTTPS POST
 * signup forms that submit to auth or regional domains (e.g. www.zoho.com -> accounts.zoho.in)
 * are safe to fill while still rejecting GET and non-HTTPS destinations.
 */
export function isSafeRegistrationPasswordForm(
  input: HTMLInputElement,
  origin: string,
  baseURI: string,
  doc: Document = document,
): boolean {
  return checkFormSafety(input, origin, baseURI, doc, "any-https");
}

function writeInputValue(input: HTMLInputElement, value: string): boolean {
  const setter = Object.getOwnPropertyDescriptor(
    HTMLInputElement.prototype,
    "value",
  )?.set;
  if (!setter) return false;
  setter.call(input, value);
  input.dispatchEvent(new Event("input", { bubbles: true, composed: true }));
  input.dispatchEvent(new Event("change", { bubbles: true }));
  return input.value === value;
}

export function isVerificationInput(input: HTMLInputElement): boolean {
  return (
    ["text", "tel", "number"].includes(input.type) &&
    autocompleteTokens(input).includes("one-time-code") &&
    isEditableVisibleInput(input)
  );
}

export function fillVerificationCode(
  input: HTMLInputElement,
  code: string,
  origin: string,
): boolean {
  return (
    input.isConnected &&
    !input.value &&
    isVerificationInput(input) &&
    isSafeLoginForm(input, origin, document.baseURI) &&
    writeInputValue(input, code)
  );
}

const CURRENT_PASSWORD_HINT_RE =
  /\b(current|old|existing|present|previous|prev)\s*(pass(word|phrase)?|pwd)\b/i;

const NEW_PASSWORD_HINT_RE =
  /\b(new|confirm|re\s?enter|re\s?type|repeat|verify|create|choose|set)(?:\s+(?:a|your|new))?\s+(pass(word|phrase)?|pwd)\b|\b(cnf|confirm)\s*(new\s*)?(pass(word|phrase)?|pwd)\b|\bcpass(word)?\b/i;

function classifyPasswordFieldRole(
  input: HTMLInputElement,
  doc: Document,
): "new" | "current" | "unknown" {
  const coreHint = normalizeHintForMatch(
    [
      input.id,
      input.name,
      input.placeholder,
      safeAttr(input, "aria-label"),
    ].join(" "),
  );
  const coreNew = NEW_PASSWORD_HINT_RE.test(coreHint);
  const coreCurrent = CURRENT_PASSWORD_HINT_RE.test(coreHint);
  if (coreNew && !coreCurrent) return "new";
  if (coreCurrent && !coreNew) return "current";

  const labelParts: string[] = [];
  if (input.labels) {
    for (const label of input.labels) {
      labelParts.push(label.textContent ?? "");
    }
  } else {
    const parentLabel = input.closest?.("label");
    if (parentLabel) labelParts.push(parentLabel.textContent ?? "");
  }
  labelParts.push(adjacentLabelText(input, doc));
  const labelHint = normalizeHintForMatch(labelParts.join(" "));
  const labelNew = NEW_PASSWORD_HINT_RE.test(labelHint);
  const labelCurrent = CURRENT_PASSWORD_HINT_RE.test(labelHint);
  if (labelNew && !labelCurrent) return "new";
  if (labelCurrent && !labelNew) return "current";
  if (labelNew && labelCurrent) {
    return labelHint.search(NEW_PASSWORD_HINT_RE) <
      labelHint.search(CURRENT_PASSWORD_HINT_RE)
      ? "new"
      : "current";
  }

  const ac = autocompleteTokens(input);
  if (ac.includes("new-password")) return "new";
  if (ac.includes("current-password")) return "current";
  return "unknown";
}

function findFormPasswordInputs(
  input: HTMLInputElement,
  doc: Document,
): HTMLInputElement[] {
  const form = input.form;
  if (form) {
    const controls = Object.getOwnPropertyDescriptor(
      HTMLFormElement.prototype,
      "elements",
    )?.get?.call(form) as HTMLFormControlsCollection | undefined;
    const raw = controls
      ? Array.from(controls)
      : Array.from(form.querySelectorAll("input"));
    return raw.filter(
      (el): el is HTMLInputElement =>
        el instanceof HTMLInputElement &&
        el.form === form &&
        isPasswordInput(el, doc) &&
        isEditableVisibleInput(el),
    );
  }
  const scope =
    (typeof input.closest === "function"
      ? input.closest("main, [role='dialog'], section")
      : null) ?? doc.body;
  const fromScope = Array.from(
    scope?.querySelectorAll<HTMLInputElement>("input") ?? [],
  ).filter(
    (el) =>
      el.form === null &&
      isPasswordInput(el, doc) &&
      isEditableVisibleInput(el),
  );
  if (fromScope.length >= 2 || !doc.body || scope === doc.body) {
    return fromScope;
  }
  return Array.from(
    doc.body.querySelectorAll<HTMLInputElement>("input"),
  ).filter(
    (el) =>
      el.form === null &&
      isPasswordInput(el, doc) &&
      isEditableVisibleInput(el),
  );
}

export function isRegistrationPasswordInput(
  input: HTMLInputElement,
  doc: Document = document,
): boolean {
  if (!isPasswordInput(input, doc) || !isEditableVisibleInput(input)) {
    return false;
  }
  const role = classifyPasswordFieldRole(input, doc);
  if (role === "new") return true;
  if (role === "current") return false;

  const visiblePasswords = findFormPasswordInputs(input, doc);
  if (visiblePasswords.length >= 2) {
    return !(visiblePasswords.length >= 3 && visiblePasswords[0] === input);
  }
  return hasRegistrationFormIntent(input, doc, {
    includeDocTitle: false,
    allowUsernameAutocomplete: true,
  });
}

export function findRegistrationPasswordTargets(
  primary: HTMLInputElement,
  doc: Document = document,
): HTMLInputElement[] {
  if (!isRegistrationPasswordInput(primary, doc)) return [];
  const candidates = findFormPasswordInputs(primary, doc);
  const targets = candidates.filter((el) => {
    if (el === primary) return true;
    const role = classifyPasswordFieldRole(el, doc);
    if (role === "current") return false;
    if (role === "new") return true;
    if (candidates.length >= 3 && el === candidates[0]) {
      return false;
    }
    return true;
  });
  if (targets.length <= 2) return targets;
  const primaryIndex = targets.indexOf(primary);
  if (primaryIndex < 0) return targets.slice(0, 2);
  const peer = targets[primaryIndex + 1] ?? targets[primaryIndex - 1];
  return peer
    ? primaryIndex < targets.indexOf(peer)
      ? [primary, peer]
      : [peer, primary]
    : [primary];
}

export function fillRegistrationPassword(
  primary: HTMLInputElement,
  generatedPassword: string,
  origin: string,
  doc: Document = document,
): HTMLInputElement[] {
  if (
    !generatedPassword ||
    !primary.isConnected ||
    !isRegistrationPasswordInput(primary, doc) ||
    !isSafeRegistrationPasswordForm(primary, origin, doc.baseURI, doc)
  ) {
    return [];
  }
  const targets = findRegistrationPasswordTargets(primary, doc);
  const filled: HTMLInputElement[] = [];
  for (const field of targets) {
    if (
      field.isConnected &&
      field.form === primary.form &&
      isSafeRegistrationPasswordForm(field, origin, doc.baseURI, doc) &&
      writeInputValue(field, generatedPassword)
    ) {
      filled.push(field);
    }
  }
  return filled;
}

const SECONDARY_ACCOUNT_HINT_RE =
  /\b(account(?:\s+(?:id|alias|num(?:ber)?|name))?|alias|tenant(?:\s+(?:id|name))?|org(?:anization)?\s+(?:id|code|name)|company\s+(?:id|code|name)|customer\s+(?:id|num(?:ber)?)|client\s+(?:id|num(?:ber)?)|workspace(?:\s+(?:id|name))?|domain|realm|directory)\b/i;

const PRIMARY_USERNAME_HINT_RE =
  /\b(e\s?mail|user\s?name|iam\s+user(?:name)?|login\s+(?:id|name)|sign\s?in\s+name|user\s+id)\b/i;

const CUSTOM_STOP_WORDS = new Set([
  "or",
  "and",
  "the",
  "of",
  "your",
  "enter",
  "for",
  "a",
  "an",
  "to",
  "my",
  "optional",
]);

const STRONG_SECONDARY_KEYWORDS = new Set([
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

function normalizeFieldTokens(raw: string): string[] {
  return normalizeHintForMatch(raw)
    .split(/\s+/)
    .filter((token) => token.length > 1 && !CUSTOM_STOP_WORDS.has(token));
}

/** Return true for a companion account/tenant/alias/customer-ID field paired with a username input. */
export function isSecondaryAccountInput(
  input: HTMLInputElement,
  doc: Document = document,
): boolean {
  if (isPasswordInput(input, doc) || isOtpInput(input, doc)) return false;
  if (input.type.toLowerCase() === "email") return false;
  const ac = autocompleteTokens(input);
  if (ac.includes("username") || ac.includes("email")) return false;
  const ownHint = ownInputHint(input, doc);
  if (PRIMARY_USERNAME_HINT_RE.test(ownHint)) return false;
  return SECONDARY_ACCOUNT_HINT_RE.test(ownHint);
}

/** Clean human-readable label for a captured secondary login input (e.g. "Account ID or alias"). */
export function extractSecondaryFieldLabel(
  input: HTMLInputElement,
  doc: Document = document,
): string {
  const candidates: string[] = [];
  if (input.labels) {
    for (const label of input.labels) {
      if (label.textContent) candidates.push(label.textContent);
    }
  } else {
    const parentLabel = input.closest?.("label");
    if (parentLabel?.textContent) candidates.push(parentLabel.textContent);
  }
  const adjacent = adjacentLabelText(input, doc);
  if (adjacent) candidates.push(adjacent);
  const aria = safeAttr(input, "aria-label");
  if (aria) candidates.push(aria);
  if (input.placeholder) candidates.push(input.placeholder);
  if (input.name) candidates.push(input.name);
  if (input.id) candidates.push(input.id);

  for (const raw of candidates) {
    const cleaned = raw
      .replace(/\([^)]*\?[^)]*\)/g, " ")
      .replace(/\(\s*optional\s*\)/gi, " ")
      .replace(/[*:\s]+$/g, "")
      .replace(/\s+/g, " ")
      .trim();
    if (cleaned.length >= 2 && cleaned.length <= 64) {
      return cleaned;
    }
  }
  return "Account ID";
}

/** Classify 2+ non-password login inputs into a primary username/email input and companion account inputs. */
export function classifyLoginFormIdentifiers(
  inputs: readonly HTMLInputElement[],
  doc: Document = document,
): { primary?: HTMLInputElement | undefined; secondary: HTMLInputElement[] } {
  if (inputs.length === 0) return { secondary: [] };
  if (inputs.length === 1) return { primary: inputs[0]!, secondary: [] };

  const secondarySet = new Set<HTMLInputElement>(
    inputs.filter((el) => isSecondaryAccountInput(el, doc)),
  );
  const nonSecondary = inputs.filter((el) => !secondarySet.has(el));

  const explicitPrimary = inputs.filter((el) => {
    if (el.type.toLowerCase() === "email") return true;
    const ac = autocompleteTokens(el);
    return ac.includes("username") || ac.includes("email");
  });
  if (explicitPrimary.length === 1) {
    const primary = explicitPrimary[0]!;
    return {
      primary,
      secondary: inputs.filter((el) => el !== primary),
    };
  }

  const hintPrimary = nonSecondary.filter((el) =>
    PRIMARY_USERNAME_HINT_RE.test(ownInputHint(el, doc)),
  );
  if (hintPrimary.length === 1) {
    const primary = hintPrimary[0]!;
    return {
      primary,
      secondary: inputs.filter((el) => el !== primary),
    };
  }

  if (nonSecondary.length === 1) {
    const primary = nonSecondary[0]!;
    return {
      primary,
      secondary: inputs.filter((el) => el !== primary),
    };
  }

  return { secondary: [...secondarySet] };
}

/**
 * Collect visible password and login-identifier inputs for a submitted login form,
 * scoping to the nearest container around `trigger` when the site omits a `<form>` element
 * (e.g. `<div id="form">` SPAs/WordPress login pages) and filtering out search/footer/excluded inputs.
 */
export function collectSubmittedLoginInputs(
  form: HTMLFormElement | null,
  trigger: Element | null,
  doc: Document = document,
): { passwords: HTMLInputElement[]; identifiers: HTMLInputElement[] } {
  const isVisibleEnabledInput = (
    control: unknown,
  ): control is HTMLInputElement =>
    typeof HTMLInputElement !== "undefined" &&
    control instanceof HTMLInputElement &&
    !control.disabled &&
    !control.matches(":disabled") &&
    (typeof control.checkVisibility !== "function" ||
      control.checkVisibility({
        checkOpacity: true,
        checkVisibilityCSS: true,
      }));

  let scopeInputs: HTMLInputElement[];
  if (form) {
    const controls =
      (Object.getOwnPropertyDescriptor(HTMLFormElement.prototype, "elements")
        ?.get?.call(form) as HTMLFormControlsCollection | undefined) ??
      form.querySelectorAll("input");
    scopeInputs = Array.from(controls).filter(isVisibleEnabledInput);
  } else {
    let bestScope: ParentNode | null = null;
    let fallbackScope: ParentNode | null = null;
    let cursor: Element | null = trigger;
    for (let depth = 0; depth < 8 && cursor; depth += 1) {
      if (cursor === doc.body || cursor === doc.documentElement) break;
      if (typeof cursor.querySelectorAll === "function") {
        const found = Array.from(cursor.querySelectorAll("input")).filter(
          isVisibleEnabledInput,
        );
        const hasPw = found.some((el) => isPasswordInput(el, doc));
        const hasId = found.some(
          (el) =>
            !isPasswordInput(el, doc) &&
            !isOtpInput(el, doc) &&
            (el.type === "text" || el.type === "email" || el.type === "tel"),
        );
        if (hasPw && hasId) {
          bestScope = cursor;
          break;
        }
        if (hasPw && !bestScope) {
          bestScope = cursor;
        } else if (hasId && !fallbackScope) {
          fallbackScope = cursor;
        }
      }
      cursor =
        (cursor as { parentElement?: Element | null }).parentElement ?? null;
    }
    const chosen = bestScope ?? fallbackScope ?? doc.body ?? doc;
    scopeInputs = Array.from(chosen.querySelectorAll("input")).filter(
      isVisibleEnabledInput,
    );
  }

  const passwords = scopeInputs.filter((input) => isPasswordInput(input, doc));
  const rawIdentifiers = scopeInputs.filter((input) => {
    if (isPasswordInput(input, doc) || isOtpInput(input, doc)) return false;
    const type = input.type.toLowerCase();
    if (type !== "text" && type !== "email" && type !== "tel") return false;
    if (
      typeof input.closest === "function" &&
      input.closest("search, [role='search'], footer, [role='contentinfo']")
    ) {
      return false;
    }
    if (EXCLUDED_HINT_RE.test(ownInputHint(input, doc))) return false;
    return true;
  });

  const filledIdentifiers = rawIdentifiers.filter(
    (input) => input.value.trim().length > 0,
  );
  const identifiers =
    filledIdentifiers.length > 0 ? filledIdentifiers : rawIdentifiers;

  return { passwords, identifiers };
}

const LOGIN_ERROR_TEXT_RE =
  /\b(invalid\s+(?:password|username|email|e-mail|credentials?|login|account)|incorrect\s+(?:password|username|email|e-mail|credentials?|login)|wrong\s+(?:password|username|email|e-mail|credentials?)|(?:password|username|email|e-mail|credentials?)\s+(?:is\s+|are\s+)?(?:invalid|incorrect|wrong|not\s+found|does\s+not\s+match|doesn'?t\s+match)|authentication\s+failed|login\s+failed|sign[- ]?in\s+failed|could\s+not\s+(?:log|sign)\s+in|couldn'?t\s+(?:log|sign)\s+in|unable\s+to\s+(?:log|sign)\s+in|please\s+check\s+your\s+(?:username|email|password)|invalid\s+user\s+name)\b/i;

const LOGIN_ERROR_SELECTOR =
  "[role='alert'], [aria-live='assertive'], [aria-live='polite'], [id*='error' i], [class*='error' i], [class*='invalid' i], [class*='alert' i], [class*='danger' i], [data-testid*='error' i]";

/**
 * Return true when a visible login error banner or validation message is present on the page
 * (e.g. "Your password is invalid!", "Incorrect username or password").
 */
export function isLoginErrorVisible(doc: Document = document): boolean {
  const root = doc.body ?? doc;
  if (!root || typeof root.querySelectorAll !== "function") return false;
  const view = doc.defaultView;
  const getStyle =
    typeof view?.getComputedStyle === "function"
      ? view.getComputedStyle.bind(view)
      : typeof getComputedStyle === "function"
        ? getComputedStyle
        : undefined;
  let checked = 0;
  for (const el of root.querySelectorAll(LOGIN_ERROR_SELECTOR)) {
    if (++checked > 80) break;
    if (el.closest?.(IGNORED_HINT_CONTAINER_SELECTOR)) continue;
    if (el instanceof HTMLElement) {
      if (el.hidden) continue;
      if (
        typeof el.checkVisibility === "function" &&
        !el.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true })
      ) {
        continue;
      }
      if (el.style.display === "none" || el.style.visibility === "hidden") {
        continue;
      }
      if (getStyle) {
        const style = getStyle(el);
        if (style.display === "none" || style.visibility === "hidden") {
          continue;
        }
        const opacity = Number.parseFloat(style.opacity);
        if (Number.isFinite(opacity) && opacity < 0.05) continue;
      }
      if (typeof el.getBoundingClientRect === "function") {
        const rect = el.getBoundingClientRect();
        if (rect.width <= 0 || rect.height <= 0) continue;
      }
    } else if (!isElementVisibleForHint(el)) {
      continue;
    }
    const text = (el.textContent ?? "").replace(/\s+/g, " ").trim();
    if (text.length === 0 || text.length > 260) continue;
    if (LOGIN_ERROR_TEXT_RE.test(text)) return true;
  }
  return false;
}

function matchCustomFieldForInput(
  input: HTMLInputElement,
  custom: readonly InlineCustomField[] | undefined,
  doc: Document,
): string {
  if (!custom?.length) return "";
  const rawHint = normalizeHintForMatch(ownInputHint(input, doc));
  const inputTokens = new Set(normalizeFieldTokens(rawHint));
  const exactCandidates = [
    input.id,
    input.name,
    input.placeholder,
    safeAttr(input, "aria-label"),
    extractSecondaryFieldLabel(input, doc),
  ]
    .map((part) => normalizeHintForMatch(part))
    .filter(Boolean);

  for (const field of custom) {
    if (field.hidden || field.label.startsWith("_")) continue;
    const value = field.value.trim();
    const labelNorm = normalizeHintForMatch(field.label);
    if (!value || !labelNorm) continue;
    if (exactCandidates.includes(labelNorm)) return value;
  }

  for (const field of custom) {
    if (field.hidden || field.label.startsWith("_")) continue;
    const value = field.value.trim();
    if (!value) continue;
    const labelTokens = normalizeFieldTokens(field.label);
    if (labelTokens.length === 0) continue;
    const allMatch = labelTokens.every((t) => inputTokens.has(t));
    if (allMatch) return value;
    if (
      labelTokens.some(
        (t) => STRONG_SECONDARY_KEYWORDS.has(t) && inputTokens.has(t),
      )
    ) {
      return value;
    }
  }
  return "";
}

function resolveSecondaryLoginValue(
  input: HTMLInputElement,
  credentials: InlineCredentialFill,
  doc: Document,
): string {
  const customMatch = matchCustomFieldForInput(input, credentials.custom, doc);
  if (customMatch) return customMatch;
  if (isSecondaryAccountInput(input, doc)) {
    return credentials.alternateUsername?.trim() ?? "";
  }
  return "";
}

/** Return true when another visible identifier input in the same form already holds a value (e.g. AWS Account ID). */
export function hasPrefilledPeerIdentifier(
  target: HTMLInputElement,
  doc: Document = document,
): boolean {
  if (isPasswordInput(target, doc)) return false;
  const scope =
    target.form ??
    target.closest("main, [role='dialog'], section") ??
    doc.body;
  if (!scope) return false;
  for (const el of scope.querySelectorAll("input")) {
    if (
      el instanceof HTMLInputElement &&
      el !== target &&
      el.form === target.form &&
      !isPasswordInput(el, doc) &&
      isEligibleLoginInput(el, doc) &&
      normalizeAccountHint(el.value)
    ) {
      return true;
    }
  }
  return false;
}

export function fillInlineLoginField(
  input: HTMLInputElement,
  field: InlineLoginField,
  value: string,
  origin: string,
): boolean {
  return (
    Boolean(value) &&
    input.isConnected &&
    isEligibleLoginInput(input) &&
    canFillInlineLoginField(input, field) &&
    isSafeLoginForm(input, origin, document.baseURI) &&
    writeInputValue(input, value)
  );
}

export function fillInlineCustomField(
  input: HTMLInputElement,
  value: string,
  origin: string,
): boolean {
  return (
    Boolean(value) &&
    input.isConnected &&
    !isPasswordInput(input) &&
    isEligibleLoginInput(input) &&
    isSafeLoginForm(input, origin, document.baseURI) &&
    writeInputValue(input, value)
  );
}

export function fillInlineLoginFields(
  activeInput: HTMLInputElement,
  credentials: InlineCredentialFill,
  origin: string,
  doc: Document = document,
  isUncovered: (input: HTMLInputElement) => boolean = () => true,
): HTMLInputElement[] {
  if (
    !activeInput.isConnected ||
    !isEligibleLoginInput(activeInput, doc) ||
    !isSafeLoginForm(activeInput, origin, doc.baseURI, doc)
  ) {
    return [];
  }

  const form = activeInput.form;
  const scope =
    activeInput.closest("main, [role='dialog'], section") ?? doc.body;
  const controls = form
    ? ((Object.getOwnPropertyDescriptor(
        HTMLFormElement.prototype,
        "elements",
      )?.get?.call(form) as HTMLFormControlsCollection | undefined) ??
        form.querySelectorAll("input"))
    : scope?.querySelectorAll("input");
  const peers = Array.from(controls ?? []).filter(
    (el): el is HTMLInputElement =>
      el instanceof HTMLInputElement &&
      el.form === form &&
      isEligibleLoginInput(el, doc),
  );
  const canFillPeer = (input: HTMLInputElement) =>
    input.isConnected &&
    input.form === form &&
    activeInput.form === form &&
    isEligibleLoginInput(input, doc) &&
    isSafeLoginForm(input, origin, doc.baseURI, doc) &&
    isUncovered(input);

  const primaryIdentifierFor = (input: HTMLInputElement) =>
    (input.type.toLowerCase() === "email" && credentials.email) ||
    credentials.username;

  const matchesSavedPrimary = (input: HTMLInputElement) => {
    const existing = input.value.trim().toLowerCase();
    if (!existing) return false;
    return [
      credentials.username,
      credentials.email,
      credentials.alternateUsername,
    ].some(
      (candidate) => candidate && candidate.trim().toLowerCase() === existing,
    );
  };

  const filled: HTMLInputElement[] = [];
  const activeIsPassword = isPasswordInput(activeInput, doc);
  const identifierInputs = peers.filter((el) => !isPasswordInput(el, doc));
  const { primary: primaryInput } = classifyLoginFormIdentifiers(
    identifierInputs,
    doc,
  );

  const fillSecondaryPeers = (exclude?: HTMLInputElement): boolean => {
    let matchedSecondary = false;
    for (const peer of identifierInputs) {
      if (peer === exclude || peer === primaryInput) continue;
      const secondaryValue = resolveSecondaryLoginValue(peer, credentials, doc);
      if (!secondaryValue || !canFillPeer(peer)) continue;
      matchedSecondary = true;
      if (peer.value !== secondaryValue) {
        if (!writeInputValue(peer, secondaryValue)) continue;
        filled.push(peer);
      }
    }
    return matchedSecondary;
  };

  if (activeIsPassword) {
    if (identifierInputs.length === 1) {
      const idInput = identifierInputs[0]!;
      const idValue = primaryIdentifierFor(idInput);
      if (
        idValue &&
        canFillPeer(idInput) &&
        idInput.value !== idValue &&
        !matchesSavedPrimary(idInput)
      ) {
        if (!writeInputValue(idInput, idValue)) return [];
        filled.push(idInput);
      }
    } else if (identifierInputs.length >= 2) {
      const matchedSecondary = fillSecondaryPeers();
      if (primaryInput && canFillPeer(primaryInput)) {
        const idValue = primaryIdentifierFor(primaryInput);
        const allowOverwritePrimary =
          matchedSecondary || primaryInput.value.trim() === "";
        if (
          idValue &&
          allowOverwritePrimary &&
          primaryInput.value !== idValue &&
          !matchesSavedPrimary(primaryInput)
        ) {
          if (!writeInputValue(primaryInput, idValue)) return [];
          filled.push(primaryInput);
        }
      }
    }
    if (
      credentials.password &&
      canFillPeer(activeInput) &&
      writeInputValue(activeInput, credentials.password)
    ) {
      filled.push(activeInput);
    }
    return filled;
  }

  if (identifierInputs.length >= 2 && activeInput !== primaryInput) {
    const secondaryValue = resolveSecondaryLoginValue(
      activeInput,
      credentials,
      doc,
    );
    const activeValue =
      secondaryValue || (!primaryInput ? primaryIdentifierFor(activeInput) : "");
    if (activeValue) {
      if (
        activeInput.value !== activeValue &&
        !writeInputValue(activeInput, activeValue)
      ) {
        return [];
      }
      filled.push(activeInput);
    }
    if (primaryInput && primaryInput !== activeInput && canFillPeer(primaryInput)) {
      const idValue = primaryIdentifierFor(primaryInput);
      if (idValue) {
        if (primaryInput.value !== idValue) {
          if (!writeInputValue(primaryInput, idValue)) return [];
        }
        filled.push(primaryInput);
      }
    }
    fillSecondaryPeers(activeInput);
  } else {
    const idValue = primaryIdentifierFor(activeInput);
    if (idValue) {
      if (
        activeInput.value !== idValue &&
        !writeInputValue(activeInput, idValue)
      ) {
        return [];
      }
      filled.push(activeInput);
    }
    if (identifierInputs.length >= 2) {
      fillSecondaryPeers(activeInput);
    }
  }

  const passwordInputs = peers.filter(
    (el) => el !== activeInput && isPasswordInput(el, doc),
  );
  if (passwordInputs.length === 1) {
    const pwInput = passwordInputs[0]!;
    if (
      credentials.password &&
      canFillPeer(pwInput) &&
      writeInputValue(pwInput, credentials.password)
    ) {
      filled.push(pwInput);
    }
  }

  return filled;
}

export function normalizeAccountHint(
  raw: string | null | undefined,
): string | null {
  if (!raw) return null;
  const trimmed = raw.trim();
  if (
    !trimmed ||
    trimmed.length > MAX_IDENTIFIER_LENGTH ||
    /[\r\n]/.test(trimmed)
  ) {
    return null;
  }
  return trimmed;
}

function hasVisibleLoginPassword(
  scope: ParentNode | null | undefined,
  doc: Document = document,
): boolean {
  if (!scope) return false;
  for (const el of scope.querySelectorAll("input")) {
    if (
      el instanceof HTMLInputElement &&
      isPasswordInput(el, doc) &&
      !autocompleteTokens(el).includes("new-password") &&
      isEditableVisibleInput(el)
    ) {
      return true;
    }
  }
  return false;
}

export function isStepIdentifierInput(
  input: HTMLInputElement,
  doc: Document = document,
): boolean {
  if (isPasswordInput(input, doc)) return false;
  if (
    !isEligibleLoginInput(input, doc) &&
    getRegistrationContactKind(input, doc) === null
  ) {
    return false;
  }
  const scope =
    input.form ??
    input.closest("main, [role='main'], [role='dialog'], section") ??
    doc.body;
  return !hasVisibleLoginPassword(scope, doc);
}

export function findStepIdentifierValue(
  root: ParentNode | null | undefined,
  doc: Document = document,
): string | null {
  if (!root || hasVisibleLoginPassword(root, doc)) return null;
  const candidates: HTMLInputElement[] = [];
  for (const el of root.querySelectorAll("input")) {
    if (
      el instanceof HTMLInputElement &&
      !isPasswordInput(el, doc) &&
      (isEligibleLoginInput(el, doc) ||
        getRegistrationContactKind(el, doc) !== null) &&
      normalizeAccountHint(el.value)
    ) {
      candidates.push(el);
    }
  }
  if (candidates.length === 1) {
    return normalizeAccountHint(candidates[0]!.value);
  }
  const labeled = candidates.filter((el) => {
    const ac = autocompleteTokens(el);
    return ac.includes("username") || ac.includes("email");
  });
  return labeled.length === 1 ? normalizeAccountHint(labeled[0]!.value) : null;
}

function isElementVisibleForHint(
  el: Element,
  ignoredSelector = IGNORED_HINT_CONTAINER_SELECTOR,
): boolean {
  if (el.closest(ignoredSelector)) return false;
  if (el instanceof HTMLElement) {
    if (el.hidden) return false;
    if (typeof el.checkVisibility === "function") {
      return el.checkVisibility({
        checkOpacity: false,
        checkVisibilityCSS: true,
      });
    }
    if (el.style.display === "none" || el.style.visibility === "hidden") {
      return false;
    }
  }
  return true;
}

function extractEmailsFromText(
  text: string | null | undefined,
  onMatch: (email: string) => void,
) {
  if (!text) return;
  const sample = text.slice(0, 2000);
  for (const match of sample.matchAll(EMAIL_FIND_RE)) {
    onMatch(match[0]);
  }
}

function walkVisibleTextEmails(
  root: Node,
  doc: Document,
  ignoredSelector: string,
  maxNodes: number,
  maxChars: number,
  onMatch: (email: string) => void,
) {
  let visitedNodes = 0;
  let scannedChars = 0;
  if (typeof doc.createTreeWalker === "function" && typeof NodeFilter !== "undefined") {
    const walker = doc.createTreeWalker(root, NodeFilter.SHOW_TEXT, {
      acceptNode(node) {
        const parent = node.parentElement;
        if (!parent || !isElementVisibleForHint(parent, ignoredSelector)) {
          return NodeFilter.FILTER_REJECT;
        }
        return NodeFilter.FILTER_ACCEPT;
      },
    });
    let current = walker.nextNode();
    while (current && visitedNodes < maxNodes && scannedChars < maxChars) {
      visitedNodes++;
      const text = current.nodeValue;
      if (text) {
        scannedChars += text.length;
        extractEmailsFromText(text, onMatch);
      }
      current = walker.nextNode();
    }
    return;
  }

  const stack: Node[] = [root];
  while (stack.length > 0 && visitedNodes < maxNodes && scannedChars < maxChars) {
    const current = stack.pop()!;
    if (current.nodeType === 3) {
      visitedNodes++;
      const text = current.nodeValue;
      if (text) {
        scannedChars += text.length;
        extractEmailsFromText(text, onMatch);
      }
      continue;
    }
    if (
      current instanceof Element &&
      !isElementVisibleForHint(current, ignoredSelector)
    ) {
      continue;
    }
    for (let i = current.childNodes.length - 1; i >= 0; i--) {
      stack.push(current.childNodes[i]!);
    }
  }
}

function extractAttrHint(
  el: Element,
  onHint: (value: string) => void,
) {
  for (const attr of ACCOUNT_DATA_ATTRS) {
    const raw = normalizeAccountHint(el.getAttribute(attr));
    if (!raw) continue;
    if (EMAIL_EXACT_RE.test(raw)) {
      onHint(raw);
    } else if (!/\s/.test(raw) && !/^(?:https?:\/\/|\/)/i.test(raw)) {
      onHint(raw);
    } else {
      extractEmailsFromText(raw, onHint);
    }
  }
}

export function extractClickedAccountHint(
  target: Element | null,
  doc: Document = document,
): string | null {
  if (!target) return null;
  const clickable = target.closest(
    "button, a, [role='button'], [role='option'], [role='link'], [data-identifier], [data-email], [data-user-email], [data-username]",
  );
  if (
    !clickable ||
    clickable.closest(IGNORED_HINT_TEXT_CONTAINER_SELECTOR) ||
    clickable.matches("a[href^='mailto:']")
  ) {
    return null;
  }

  const attrValues = new Set<string>();
  const collectAttr = (value: string) => attrValues.add(value);
  extractAttrHint(clickable, collectAttr);
  if (attrValues.size === 0) {
    let checked = 0;
    for (const child of clickable.querySelectorAll(
      "[data-identifier], [data-email], [data-user-email], [data-username]",
    )) {
      extractAttrHint(child, collectAttr);
      if (++checked >= 10) break;
    }
  }
  if (attrValues.size === 1) {
    return [...attrValues][0]!;
  }

  if (hasVisibleLoginPassword(doc.body, doc)) return null;
  const textSample = (clickable.textContent ?? "").trim();
  if (textSample.length > 240) return null;
  const emails = new Map<string, string>();
  const addEmail = (email: string) => {
    const key = email.toLowerCase();
    if (!emails.has(key)) emails.set(key, email);
  };
  extractEmailsFromText(clickable.getAttribute("aria-label"), addEmail);
  walkVisibleTextEmails(
    clickable,
    doc,
    IGNORED_HINT_TEXT_CONTAINER_SELECTOR,
    30,
    400,
    addEmail,
  );
  return emails.size === 1 ? [...emails.values()][0]! : null;
}

function extractUrlAccountHints(
  pageUrl: string,
  addPrimary: (value: string | null | undefined) => void,
  addSecondary: (value: string | null | undefined) => void,
) {
  if (!pageUrl) return;
  let parsed: URL;
  try {
    parsed = new URL(pageUrl);
  } catch {
    return;
  }
  const paramSets: URLSearchParams[] = [parsed.searchParams];
  const hashQueryIndex = parsed.hash.indexOf("?");
  if (hashQueryIndex >= 0) {
    paramSets.push(new URLSearchParams(parsed.hash.slice(hashQueryIndex + 1)));
  } else if (parsed.hash.includes("=")) {
    paramSets.push(new URLSearchParams(parsed.hash.slice(1)));
  }
  for (const params of paramSets) {
    for (const param of URL_HINT_PARAMS) {
      const val = normalizeAccountHint(params.get(param));
      if (!val) continue;
      if (EMAIL_EXACT_RE.test(val)) {
        addPrimary(val);
      } else if (
        param !== "authuser" &&
        param !== "user" &&
        !/\s/.test(val) &&
        val.length <= 128
      ) {
        addSecondary(val);
      }
    }
  }
}

function isHintIdentifierInput(
  el: HTMLInputElement,
  doc: Document,
): boolean {
  if (isPasswordInput(el, doc)) return false;
  const type = el.type.toLowerCase();
  if (
    type === "submit" ||
    type === "button" ||
    type === "checkbox" ||
    type === "radio" ||
    type === "file" ||
    type === "reset" ||
    type === "image"
  ) {
    return false;
  }
  const val = normalizeAccountHint(el.value);
  if (!val) return false;
  const ac = autocompleteTokens(el);
  if (
    ac.includes("one-time-code") ||
    ac.some((t) => t.startsWith("cc-")) ||
    isOtpInput(el, doc)
  ) {
    return false;
  }
  const hint = fieldHintText(el);
  if (EXCLUDED_HINT_RE.test(hint)) return false;
  if (isEligibleLoginInput(el, doc)) return true;
  if (type === "email" || ac.includes("username") || ac.includes("email")) {
    return true;
  }
  if (
    LOGIN_IDENTIFIER_HINT_RE.test(hint) &&
    (!/\s/.test(val) || EMAIL_EXACT_RE.test(val)) &&
    !/^(?:https?:\/\/|\/)/i.test(val)
  ) {
    return true;
  }
  return (
    (type === "hidden" || el.readOnly || el.disabled) && EMAIL_EXACT_RE.test(val)
  );
}

export function extractAccountHints(
  target: HTMLInputElement,
  doc: Document = document,
  pageUrl: string = doc.location?.href ?? "",
): { primaryHints: string[]; secondaryHints: string[] } {
  const primaryHints: string[] = [];
  const secondaryHints: string[] = [];
  const seenPrimary = new Set<string>();
  const seenSecondary = new Set<string>();

  const addPrimary = (raw: string | null | undefined) => {
    if (primaryHints.length >= MAX_ACCOUNT_HINTS) return;
    const val = normalizeAccountHint(raw);
    if (!val) return;
    const key = val.toLowerCase();
    if (seenPrimary.has(key)) return;
    seenPrimary.add(key);
    primaryHints.push(val);
  };

  const addSecondary = (raw: string | null | undefined) => {
    if (secondaryHints.length >= MAX_ACCOUNT_HINTS) return;
    const val = normalizeAccountHint(raw);
    if (!val) return;
    const key = val.toLowerCase();
    if (seenPrimary.has(key) || seenSecondary.has(key)) return;
    seenSecondary.add(key);
    secondaryHints.push(val);
  };

  const form = target.form;
  const container =
    target.closest("main, [role='main'], [role='dialog']") ??
    form ??
    target.closest("section") ??
    doc.body;
  const scopes: ParentNode[] = [];
  if (form) scopes.push(form);
  if (container && container !== form) scopes.push(container);
  if (scopes.length === 0 && doc.body) scopes.push(doc.body);

  const seenInputs = new Set<HTMLInputElement>();
  for (const scope of scopes) {
    for (const el of scope.querySelectorAll("input")) {
      if (
        !(el instanceof HTMLInputElement) ||
        el === target ||
        seenInputs.has(el)
      ) {
        continue;
      }
      seenInputs.add(el);
      if (isHintIdentifierInput(el, doc)) {
        addPrimary(el.value);
      }
    }
  }

  const attrSelector = ACCOUNT_DATA_ATTRS.map((attr) => `[${attr}]`).join(", ");
  const hiddenAttrValues = new Map<string, string>();
  const seenAttrElements = new Set<Element>();
  for (const scope of scopes) {
    let checked = 0;
    for (const el of scope.querySelectorAll(attrSelector)) {
      if (seenAttrElements.has(el)) continue;
      seenAttrElements.add(el);
      if (el.closest("footer, [role='contentinfo'], [role='menu'], [role='listbox'], template, script, style, noscript")) {
        continue;
      }
      if (isElementVisibleForHint(el)) {
        extractAttrHint(el, addPrimary);
      } else {
        extractAttrHint(el, (val) => {
          const key = val.toLowerCase();
          if (!hiddenAttrValues.has(key)) hiddenAttrValues.set(key, val);
        });
      }
      if (++checked >= 60) break;
    }
  }
  if (hiddenAttrValues.size === 1) {
    addPrimary([...hiddenAttrValues.values()][0]);
  }

  const chipSelector = [
    "button",
    "[role='button']",
    "[role='combobox']",
    "[aria-haspopup]",
    "a[href^='mailto:']",
    "[id*='identifier' i]",
    "[id*='email' i]",
    "[id*='account' i]",
    "[class*='identifier' i]",
    "[class*='email' i]",
    "[class*='account' i]",
  ].join(", ");
  const seenChips = new Set<Element>();
  for (const scope of scopes) {
    let checked = 0;
    for (const el of scope.querySelectorAll(chipSelector)) {
      if (seenChips.has(el)) continue;
      seenChips.add(el);
      if (
        !isElementVisibleForHint(el, IGNORED_HINT_TEXT_CONTAINER_SELECTOR) ||
        el.querySelector("form") ||
        Array.from(el.querySelectorAll("input")).some(
          (input) =>
            input instanceof HTMLInputElement && isPasswordInput(input, doc),
        )
      ) {
        continue;
      }
      if (el instanceof HTMLAnchorElement) {
        const href = el.getAttribute("href") ?? "";
        if (href.toLowerCase().startsWith("mailto:")) {
          const address = href.slice(7).split("?", 1)[0];
          if (address && EMAIL_EXACT_RE.test(address.trim())) {
            addPrimary(address);
          }
        }
      }
      extractEmailsFromText(el.getAttribute("aria-label"), addPrimary);
      extractEmailsFromText(el.getAttribute("title"), addPrimary);
      walkVisibleTextEmails(
        el,
        doc,
        IGNORED_HINT_TEXT_CONTAINER_SELECTOR,
        30,
        400,
        addPrimary,
      );
      if (++checked >= 80) break;
    }
  }

  extractUrlAccountHints(pageUrl, addPrimary, addSecondary);

  for (const scope of scopes) {
    walkVisibleTextEmails(
      scope,
      doc,
      IGNORED_HINT_TEXT_CONTAINER_SELECTOR,
      400,
      20_000,
      addSecondary,
    );
  }

  return { primaryHints, secondaryHints };
}

export const PAYMENT_CARD_FIELDS = [
  "cc-number",
  "cc-name",
  "cc-exp",
  "cc-exp-month",
  "cc-exp-year",
] as const;
export type PaymentCardFieldKind = (typeof PAYMENT_CARD_FIELDS)[number];
export type PaymentBillingFieldKind = "postal-code" | "country";
export type PaymentFormFieldKind =
  | PaymentCardFieldKind
  | PaymentBillingFieldKind;

export type InlinePaymentCardFill = {
  cardholderName: string;
  cardNumber: string;
  expirationMonth: number;
  expirationYear: number;
  postalCode?: string | undefined;
  country?: string | undefined;
};

const PAYMENT_CSC_HINT_RE =
  /\b(cvv|cvc|csc|cvn|cid|security\s*code|card\s*code|verification\s*(code|number)|pin)\b/i;
const PAYMENT_CSC_PLACEHOLDER_RE =
  /^\s*(?:cvv|cvc|csc|[•*·●.]{3,4}|(?:[•*·●.]\s+){2,3}[•*·●.]|123|1234)\s*$/i;
const PAYMENT_NUMBER_HINT_RE =
  /\b(card\s*num(ber)?|cc\s*num(ber)?|cardnumber|credit\s*card\s*num(ber)?|debit\s*card\s*num(ber)?|pan)\b/i;
const PAYMENT_NAME_HINT_RE =
  /\b(card\s*holder(\s*name)?|cardholder(\s*name)?|name\s*on\s*card|cc\s*name|holder\s*name|billing\s*name)\b/i;
const PAYMENT_EXP_MONTH_HINT_RE =
  /\b(exp(ir(y|ation))?\s*month|cc\s*month|card\s*month)\b/i;
const PAYMENT_EXP_YEAR_HINT_RE =
  /\b(exp(ir(y|ation))?\s*year|cc\s*year|card\s*year)\b/i;
const PAYMENT_EXP_HINT_RE =
  /\b(cc\s*exp(ir(y|ation))?|exp(ir(y|ation))\s*date|expir(y|ation)|valid\s*thru|mm\s*[/-]\s*yy(yy)?)\b/i;
const PAYMENT_EXP_PLACEHOLDER_RE = /^\s*mm\s*[/-]\s*yy(?:yy)?\s*$/i;
const PAYMENT_POSTAL_HINT_RE =
  /\b(postal\s*code|zip(\s*code)?|pincode|pin\s*code|post\s*code|postcode)\b/i;
const PAYMENT_COUNTRY_HINT_RE = /\bcountry\b/i;
const PAYMENT_IFRAME_HINT_RE =
  /\b(stripe|adyen|braintree|checkout|card|payment|recurly|chargebee|cybersource|worldpay|spreedly|zuora|hosted|pci|token|pay|cc|exp|number)\b/i;

const MONTH_NAMES = [
  "january",
  "february",
  "march",
  "april",
  "may",
  "june",
  "july",
  "august",
  "september",
  "october",
  "november",
  "december",
] as const;

type PaymentControl = HTMLInputElement | HTMLSelectElement;

function normalizeHintForMatch(raw: string): string {
  return raw
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .replace(/[._-]+/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

function looksLikeCardNumberPlaceholder(placeholder: string): boolean {
  const trimmed = placeholder.trim();
  if (!trimmed) return false;
  const compact = trimmed.replace(/[\s-]+/g, "");
  if (compact.length >= 12 && compact.length <= 19 && /^[•*·●xX0-9]+$/.test(compact)) {
    return true;
  }
  const dots = trimmed.match(/[•*·●]/g);
  return (dots?.length ?? 0) >= 12;
}

function adjacentLabelText(control: PaymentControl, doc: Document): string {
  const parts: string[] = [];
  const labelledBy = control.getAttribute?.("aria-labelledby");
  if (labelledBy && typeof doc.getElementById === "function") {
    for (const id of labelledBy.split(/\s+/)) {
      const target = id ? doc.getElementById(id) : null;
      if (target?.textContent) parts.push(target.textContent);
    }
  }
  let wrapper: Element | null = control.parentElement;
  for (let depth = 0; depth < 3 && wrapper; depth += 1) {
    if (wrapper === doc.body || wrapper === doc.documentElement) break;
    const controlsInWrapper = wrapper.querySelectorAll?.("input, select").length ?? 0;
    if (controlsInWrapper > 1) break;
    const labels = wrapper.querySelectorAll?.("label, legend, [role='label']");
    if (labels && labels.length > 0) {
      for (const lbl of labels) {
        if (lbl.textContent) parts.push(lbl.textContent);
      }
      break;
    }
    const prev = wrapper.previousElementSibling;
    if (
      prev &&
      prev.matches?.("label, span, p, div, h3, h4, h5, td, th") &&
      (prev.querySelectorAll?.("input, select").length ?? 0) === 0
    ) {
      const text = (prev.textContent ?? "").trim();
      if (text && text.length <= 60) {
        parts.push(text);
        break;
      }
    }
    // Check direct preceding sibling of the input itself inside the wrapper.
    if (depth === 0) {
      const prevControlSibling = control.previousElementSibling;
      if (
        prevControlSibling &&
        (prevControlSibling.querySelectorAll?.("input, select").length ?? 0) === 0
      ) {
        const text = (prevControlSibling.textContent ?? "").trim();
        if (text && text.length <= 60) {
          parts.push(text);
          break;
        }
      }
    }
    wrapper = wrapper.parentElement;
  }
  return parts.join(" ").trim();
}

function controlHintText(control: PaymentControl, doc: Document = document): string {
  const base =
    typeof HTMLInputElement !== "undefined" && control instanceof HTMLInputElement
      ? fieldHintText(control)
      : [
          control.id,
          control.name,
          control.getAttribute?.("aria-label") ?? "",
          ...(control.labels
            ? Array.from(control.labels, (l) => l.textContent ?? "")
            : [control.closest?.("label")?.textContent ?? ""]),
        ].join(" ");
  const extraAttrs = [
    "title",
    "data-testid",
    "data-qa",
    "data-field",
    "data-fieldtype",
    "data-recurly",
    "data-stripe",
    "data-braintree-name",
    "data-name",
    "data-test",
  ]
    .map((attr) => control.getAttribute?.(attr) ?? "")
    .filter(Boolean)
    .join(" ");
  const nearby = adjacentLabelText(control, doc);
  return normalizeHintForMatch([base, extraAttrs, nearby].join(" "));
}

function subframeContextHint(doc: Document): string {
  const view = doc.defaultView;
  if (!view || view === view.top) return "";
  const raw = [
    view.name ?? "",
    doc.title ?? "",
    doc.location?.pathname ?? "",
    doc.location?.search ?? "",
  ].join(" ");
  return normalizeHintForMatch(raw);
}

function controlAutocompleteToken(control: PaymentControl): string {
  const raw =
    control.getAttribute?.("autocomplete") ??
    (control as { autocomplete?: string }).autocomplete ??
    "";
  return raw.toLowerCase().split(/\s+/).filter(Boolean).at(-1) ?? "";
}

function isEditableVisiblePaymentControl(control: PaymentControl): boolean {
  if (
    ("readOnly" in control && control.readOnly) ||
    control.disabled ||
    control.matches?.(":disabled") ||
    control.closest?.("[inert]")
  ) {
    return false;
  }
  if (
    typeof control.checkVisibility === "function" &&
    !control.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true })
  ) {
    return false;
  }
  if (typeof getComputedStyle === "function") {
    const opacity = Number.parseFloat(getComputedStyle(control).opacity);
    if (Number.isFinite(opacity) && opacity < 0.05) {
      return false;
    }
  }
  const rect = control.getBoundingClientRect();
  if (rect.width < 40 || rect.height < 14) return false;
  if (
    typeof window !== "undefined" &&
    window.innerWidth > 0 &&
    window.innerHeight > 0 &&
    (rect.right <= 0 ||
      rect.bottom <= 0 ||
      rect.left >= window.innerWidth ||
      rect.top >= window.innerHeight)
  ) {
    return false;
  }
  return true;
}

/**
 * Classify a visible input or select as a primary payment card field.
 * Strictly returns null for CVV/CVC/CSC/PIN fields.
 */
export function getPaymentCardFieldKind(
  control: PaymentControl,
  doc: Document = document,
): PaymentCardFieldKind | null {
  if (!isEditableVisiblePaymentControl(control)) return null;
  const isInput =
    typeof HTMLInputElement !== "undefined" &&
    control instanceof HTMLInputElement;
  if (isInput) {
    const type = control.type.toLowerCase();
    if (type !== "text" && type !== "tel" && type !== "number") {
      return null;
    }
  }
  if (control.closest?.("search, [role='search']")) return null;

  const acToken = controlAutocompleteToken(control);
  const hint = controlHintText(control, doc);
  const frameHint = subframeContextHint(doc);
  const combinedHint = frameHint ? `${hint} ${frameHint}` : hint;
  const placeholder = isInput ? control.placeholder ?? "" : "";

  if (
    acToken === "cc-csc" ||
    PAYMENT_CSC_HINT_RE.test(hint) ||
    (frameHint && PAYMENT_CSC_HINT_RE.test(frameHint)) ||
    (isInput &&
      PAYMENT_CSC_PLACEHOLDER_RE.test(placeholder) &&
      (/\bcode\b/i.test(combinedHint) || Boolean(frameHint)))
  ) {
    return null;
  }

  // 1. Explicit HTML autocomplete tokens take top priority.
  if (acToken === "cc-exp") return "cc-exp";
  if (acToken === "cc-exp-month") return "cc-exp-month";
  if (acToken === "cc-exp-year") return "cc-exp-year";
  if (acToken === "cc-name") return "cc-name";
  if (acToken === "cc-number") return "cc-number";

  // 2. Unambiguous placeholders (e.g. "MM/YY" or "•••• •••• •••• ••••") beat generic frame hints.
  if (isInput && PAYMENT_EXP_PLACEHOLDER_RE.test(placeholder)) {
    return "cc-exp";
  }
  if (
    isInput &&
    looksLikeCardNumberPlaceholder(placeholder) &&
    !PHONE_HINT_RE.test(hint)
  ) {
    return "cc-number";
  }

  // 3. Explicit field-specific hint text (cardholder, expiry, card number).
  if (PAYMENT_NAME_HINT_RE.test(combinedHint)) {
    return "cc-name";
  }
  if (PAYMENT_EXP_MONTH_HINT_RE.test(combinedHint)) {
    return "cc-exp-month";
  }
  if (PAYMENT_EXP_YEAR_HINT_RE.test(combinedHint)) {
    return "cc-exp-year";
  }
  if (PAYMENT_EXP_HINT_RE.test(combinedHint)) {
    return "cc-exp";
  }
  if (PAYMENT_NUMBER_HINT_RE.test(combinedHint)) {
    return "cc-number";
  }

  // 4. Broad subframe-only fallbacks when a hosted field iframe omits specific labels.
  if (frameHint) {
    if (/\bmonth\b/i.test(combinedHint) && !/\byear\b/i.test(combinedHint)) {
      return "cc-exp-month";
    }
    if (/\byear\b/i.test(combinedHint) && !/\bmonth\b/i.test(combinedHint)) {
      return "cc-exp-year";
    }
    if (
      /\b(number|pan)\b/i.test(combinedHint) &&
      !PHONE_HINT_RE.test(combinedHint) &&
      !PAYMENT_POSTAL_HINT_RE.test(combinedHint)
    ) {
      return "cc-number";
    }
  }
  return null;
}

export function getPaymentBillingFieldKind(
  control: PaymentControl,
  doc: Document = document,
): PaymentBillingFieldKind | null {
  if (!isEditableVisiblePaymentControl(control)) return null;
  const isInput =
    typeof HTMLInputElement !== "undefined" &&
    control instanceof HTMLInputElement;
  if (isInput) {
    const type = control.type.toLowerCase();
    if (type !== "text" && type !== "tel" && type !== "number") {
      return null;
    }
  }
  if (control.closest?.("search, [role='search']")) return null;
  const acToken = controlAutocompleteToken(control);
  const hint = controlHintText(control, doc);
  if (acToken === "postal-code" || PAYMENT_POSTAL_HINT_RE.test(hint)) {
    return "postal-code";
  }
  if (
    acToken === "country" ||
    acToken === "country-name" ||
    PAYMENT_COUNTRY_HINT_RE.test(hint)
  ) {
    return "country";
  }
  return null;
}

function hasPaymentContextNearby(
  control: PaymentControl,
  doc: Document,
): boolean {
  const scope =
    control.form ??
    control.closest?.("main, [role='dialog'], section, form") ??
    doc.body;
  if (!scope || typeof scope.querySelectorAll !== "function") return false;
  for (const el of scope.querySelectorAll("input, select")) {
    if (el === control) continue;
    if (
      ((typeof HTMLInputElement !== "undefined" &&
        el instanceof HTMLInputElement) ||
        (typeof HTMLSelectElement !== "undefined" &&
          el instanceof HTMLSelectElement)) &&
      getPaymentCardFieldKind(el, doc) !== null
    ) {
      return true;
    }
  }
  for (const frame of scope.querySelectorAll("iframe")) {
    const meta = normalizeHintForMatch(
      [
        frame.getAttribute("name") ?? "",
        frame.getAttribute("title") ?? "",
        frame.getAttribute("src") ?? "",
        frame.id,
        frame.getAttribute("class") ?? "",
      ].join(" "),
    );
    if (PAYMENT_IFRAME_HINT_RE.test(meta)) return true;
  }
  return false;
}

/**
 * Return the payment field kind for an input that should show PassLuma's inline
 * payment card autofill badge (primary card fields only; postal/address fields use the Address picker).
 */
export function getEligiblePaymentInputKind(
  input: HTMLInputElement,
  doc: Document = document,
): PaymentCardFieldKind | null {
  return getPaymentCardFieldKind(input, doc);
}

export function isEligiblePaymentInput(
  input: HTMLInputElement,
  doc: Document = document,
): boolean {
  return getEligiblePaymentInputKind(input, doc) !== null;
}

export function findEligiblePaymentInputs(
  doc: Document = document,
): HTMLInputElement[] {
  const inputs: HTMLInputElement[] = [];
  for (const element of doc.querySelectorAll("input")) {
    if (
      element instanceof HTMLInputElement &&
      isEligiblePaymentInput(element, doc)
    ) {
      inputs.push(element);
    }
    if (inputs.length >= 8) break;
  }
  return inputs;
}

function formatCardNumberForInput(
  rawDigits: string,
  input: HTMLInputElement,
): string {
  const digits = rawDigits.replace(/\D+/g, "");
  if (!digits) return "";
  const formatted =
    digits.length === 15 && /^3[47]/.test(digits)
      ? `${digits.slice(0, 4)} ${digits.slice(4, 10)} ${digits.slice(10)}`
      : digits.replace(/(.{4})(?=.)/g, "$1 ").trim();
  if (input.maxLength > 0 && input.maxLength < formatted.length) {
    return digits;
  }
  return formatted;
}

function formatExpiryForInput(
  month: number,
  year: number,
  input: HTMLInputElement,
): string {
  const mm = String(month).padStart(2, "0");
  const yyyy = String(year);
  const yy = yyyy.slice(-2);
  const placeholder = input.placeholder ?? "";
  if (/yyyy/i.test(placeholder)) {
    const val = /\s\/\s/.test(placeholder) ? `${mm} / ${yyyy}` : `${mm}/${yyyy}`;
    if (input.maxLength < 0 || input.maxLength >= val.length) return val;
  }
  if (input.maxLength === 4) return `${mm}${yy}`;
  if (/\s\/\s/.test(placeholder) && (input.maxLength < 0 || input.maxLength >= 7)) {
    return `${mm} / ${yy}`;
  }
  return `${mm}/${yy}`;
}

function writeSelectOption(select: HTMLSelectElement, candidates: string[]): boolean {
  const setter = Object.getOwnPropertyDescriptor(
    HTMLSelectElement.prototype,
    "value",
  )?.set;
  if (!setter) return false;
  const normalized = candidates
    .map((c) => c.trim().toLowerCase())
    .filter(Boolean);
  if (normalized.length === 0) return false;
  const options = Array.from(select.options);
  for (const want of normalized) {
    const match = options.find((opt) => {
      const val = opt.value.trim().toLowerCase();
      const text = opt.text.trim().toLowerCase();
      return (
        val === want ||
        text === want ||
        (want.length === 2 && val.padStart(2, "0") === want) ||
        text.startsWith(`${want} `) ||
        text.startsWith(`${want}-`)
      );
    });
    if (match) {
      setter.call(select, match.value);
      select.dispatchEvent(new Event("input", { bubbles: true, composed: true }));
      select.dispatchEvent(new Event("change", { bubbles: true }));
      return select.value === match.value;
    }
  }
  return false;
}

function writePaymentInputValue(input: HTMLInputElement, value: string): boolean {
  const setter = Object.getOwnPropertyDescriptor(
    HTMLInputElement.prototype,
    "value",
  )?.set;
  if (!setter) return false;
  setter.call(input, value);
  input.dispatchEvent(new Event("input", { bubbles: true, composed: true }));
  input.dispatchEvent(new Event("change", { bubbles: true }));
  if (input.value === value) return true;
  const expectedDigits = value.replace(/\D+/g, "");
  return (
    expectedDigits.length > 0 &&
    input.value.replace(/\D+/g, "") === expectedDigits
  );
}

function fillPaymentControl(
  control: PaymentControl,
  kind: PaymentFormFieldKind,
  payload: InlinePaymentCardFill,
): boolean {
  const mm = String(payload.expirationMonth).padStart(2, "0");
  const m = String(payload.expirationMonth);
  const yyyy = String(payload.expirationYear);
  const yy = yyyy.slice(-2);
  const monthName = MONTH_NAMES[payload.expirationMonth - 1] ?? "";

  if (
    typeof HTMLSelectElement !== "undefined" &&
    control instanceof HTMLSelectElement
  ) {
    if (kind === "cc-exp-month") {
      return writeSelectOption(control, [
        mm,
        m,
        monthName,
        monthName.slice(0, 3),
      ]);
    }
    if (kind === "cc-exp-year") {
      return writeSelectOption(control, [yyyy, yy]);
    }
    if (kind === "country" && payload.country) {
      return writeSelectOption(control, [payload.country]);
    }
    return false;
  }

  const input = control as HTMLInputElement;
  if (kind === "cc-number") {
    const formatted = formatCardNumberForInput(payload.cardNumber, input);
    if (!formatted) return false;
    if (writePaymentInputValue(input, formatted)) return true;
    const digits = payload.cardNumber.replace(/\D+/g, "");
    return digits !== formatted ? writePaymentInputValue(input, digits) : false;
  }
  if (kind === "cc-name") {
    return payload.cardholderName
      ? writePaymentInputValue(input, payload.cardholderName)
      : false;
  }
  if (kind === "cc-exp") {
    return writePaymentInputValue(
      input,
      formatExpiryForInput(payload.expirationMonth, payload.expirationYear, input),
    );
  }
  if (kind === "cc-exp-month") {
    return writePaymentInputValue(input, mm);
  }
  if (kind === "cc-exp-year") {
    const val = input.maxLength === 2 ? yy : yyyy;
    return writePaymentInputValue(input, val);
  }
  if (kind === "postal-code") {
    return payload.postalCode
      ? writePaymentInputValue(input, payload.postalCode)
      : false;
  }
  if (kind === "country") {
    return payload.country
      ? writePaymentInputValue(input, payload.country)
      : false;
  }
  return false;
}

export function canFillPaymentField(
  input: HTMLInputElement,
  field: PaymentCardFieldKind,
  doc: Document = document,
): boolean {
  const kind = getEligiblePaymentInputKind(input, doc);
  if (!kind) return false;
  if (kind === field) return true;
  if (
    field === "cc-exp" &&
    (kind === "cc-exp-month" || kind === "cc-exp-year")
  ) {
    return true;
  }
  return false;
}

export function fillSinglePaymentField(
  target: HTMLInputElement,
  field: PaymentCardFieldKind,
  payload: InlinePaymentCardFill,
  origin: string,
  doc: Document = document,
): boolean {
  if (
    !target.isConnected ||
    !isSafeLoginForm(target, origin, doc.baseURI, doc)
  ) {
    return false;
  }
  const actualKind = getEligiblePaymentInputKind(target, doc);
  if (!actualKind || !canFillPaymentField(target, field, doc)) return false;
  return fillPaymentControl(target, actualKind, payload);
}

/**
 * Fill all eligible payment card (and nearby billing) controls in the current frame/form.
 * Strictly never fills CVV/CVC/PIN fields.
 */
export function fillPaymentCardFields(
  target: HTMLInputElement | null,
  payload: InlinePaymentCardFill,
  origin: string,
  doc: Document = document,
  isUncovered?: (el: PaymentControl) => boolean,
): PaymentControl[] {
  const scope: ParentNode | null = target
    ? (target.form ??
      target.closest("main, [role='dialog'], section") ??
      doc.body ??
      doc)
    : (doc.body ?? doc);
  if (!scope || typeof scope.querySelectorAll !== "function") return [];

  const controls = Array.from(scope.querySelectorAll("input, select")).filter(
    (el): el is PaymentControl =>
      ((typeof HTMLInputElement !== "undefined" &&
        el instanceof HTMLInputElement) ||
        (typeof HTMLSelectElement !== "undefined" &&
          el instanceof HTMLSelectElement)) &&
      el.isConnected &&
      (!target?.form || el.form === target.form) &&
      (!isUncovered || isUncovered(el)),
  );

  const primaryTargets: Array<{ el: PaymentControl; kind: PaymentCardFieldKind }> =
    [];
  const billingTargets: Array<{
    el: PaymentControl;
    kind: PaymentBillingFieldKind;
  }> = [];

  for (const el of controls) {
    if (!isSafeLoginForm(el, origin, doc.baseURI, doc)) {
      continue;
    }
    const primary = getPaymentCardFieldKind(el, doc);
    if (primary) {
      primaryTargets.push({ el, kind: primary });
      continue;
    }
    const billing = getPaymentBillingFieldKind(el, doc);
    if (billing) {
      billingTargets.push({ el, kind: billing });
    }
  }

  const hasContext =
    primaryTargets.length > 0 ||
    (target !== null && hasPaymentContextNearby(target, doc)) ||
    (billingTargets[0] !== undefined &&
      hasPaymentContextNearby(billingTargets[0].el, doc));
  const toFill: Array<{ el: PaymentControl; kind: PaymentFormFieldKind }> = [
    ...primaryTargets,
    ...(hasContext ? billingTargets : []),
  ];

  const filled: PaymentControl[] = [];
  for (const { el, kind } of toFill) {
    if (fillPaymentControl(el, kind, payload)) {
      filled.push(el);
    }
  }
  return filled;
}

/** Extract a likely postal code and country from a free-form billing address string. */
export function extractBillingPostalAndCountry(billingAddress?: string): {
  postalCode?: string;
  country?: string;
} {
  if (!billingAddress?.trim()) return {};
  const text = billingAddress.trim();
  const postalMatch = text.match(
    /\b(\d{5}(?:-\d{4})?|\d{6}|[A-Z]\d[A-Z]\s?\d[A-Z]\d|[A-Z]{1,2}\d[A-Z\d]?\s?\d[A-Z]{2})\b/i,
  );
  const lines = text
    .split(/[\n,]+/)
    .map((part) => part.trim())
    .filter(Boolean);
  const lastSegment = lines.at(-1);
  const country =
    lastSegment &&
    /^[A-Za-z][A-Za-z\s.'-]{1,40}$/.test(lastSegment) &&
    !/\d/.test(lastSegment)
      ? lastSegment
      : undefined;
  return {
    ...(postalMatch?.[1] ? { postalCode: postalMatch[1].trim() } : {}),
    ...(country ? { country } : {}),
  };
}

export const ADDRESS_FIELDS = [
  "address-line1",
  "address-line2",
  "city",
  "state",
  "postal-code",
  "country",
] as const;
export type AddressFieldKind = (typeof ADDRESS_FIELDS)[number];

export type InlineAddressFill = {
  streetLine1?: string | undefined;
  streetLine2?: string | undefined;
  city?: string | undefined;
  state?: string | undefined;
  postalCode?: string | undefined;
  country?: string | undefined;
};

const ADDRESS_LINE1_HINT_RE =
  /\b(street(\s*address|\s*name)?|address\s*line\s*1|address\s*1|mailing\s*address|shipping\s*address|billing\s*address|home\s*address)\b/i;
const ADDRESS_LINE2_HINT_RE =
  /\b(apt|apartment|suite|unit|address\s*line\s*2|address\s*2|landmark|floor)\b/i;
const ADDRESS_CITY_HINT_RE = /\b(city|town|locality)\b/i;
const ADDRESS_STATE_HINT_RE = /\b(state|province|region|county|territory)\b/i;

export function getAddressFieldKind(
  control: PaymentControl,
  doc: Document = document,
): AddressFieldKind | null {
  if (!isEditableVisiblePaymentControl(control)) return null;
  const isInput =
    typeof HTMLInputElement !== "undefined" &&
    control instanceof HTMLInputElement;
  if (isInput) {
    const type = control.type.toLowerCase();
    if (type !== "text" && type !== "tel" && type !== "number") {
      return null;
    }
  }
  if (control.closest?.("search, [role='search']")) return null;
  if (getPaymentCardFieldKind(control, doc) !== null) return null;

  const acToken = controlAutocompleteToken(control);
  const hint = controlHintText(control, doc);
  if (
    acToken === "cc-csc" ||
    acToken === "one-time-code" ||
    acToken === "email" ||
    acToken === "username" ||
    acToken === "new-password" ||
    acToken === "current-password" ||
    PAYMENT_CSC_HINT_RE.test(hint) ||
    EMAIL_HINT_RE.test(hint) ||
    PHONE_HINT_RE.test(hint)
  ) {
    return null;
  }

  if (acToken === "postal-code" || PAYMENT_POSTAL_HINT_RE.test(hint)) {
    return "postal-code";
  }
  if (
    acToken === "street-address" ||
    acToken === "address-line1" ||
    ADDRESS_LINE1_HINT_RE.test(hint)
  ) {
    return "address-line1";
  }
  if (acToken === "address-line2" || ADDRESS_LINE2_HINT_RE.test(hint)) {
    return "address-line2";
  }
  if (acToken === "address-level2" || ADDRESS_CITY_HINT_RE.test(hint)) {
    return "city";
  }
  if (acToken === "address-level1" || ADDRESS_STATE_HINT_RE.test(hint)) {
    return "state";
  }
  if (
    acToken === "country" ||
    acToken === "country-name" ||
    PAYMENT_COUNTRY_HINT_RE.test(hint)
  ) {
    return "country";
  }
  return null;
}

export function isEligibleAddressInput(
  input: HTMLInputElement,
  doc: Document = document,
): boolean {
  const kind = getAddressFieldKind(input, doc);
  return kind !== null && kind !== "country";
}

export function findEligibleAddressInputs(
  doc: Document = document,
): HTMLInputElement[] {
  const inputs: HTMLInputElement[] = [];
  for (const element of doc.querySelectorAll("input")) {
    if (
      element instanceof HTMLInputElement &&
      isEligibleAddressInput(element, doc)
    ) {
      inputs.push(element);
    }
    if (inputs.length >= 8) break;
  }
  return inputs;
}

function addressValueForKind(
  kind: AddressFieldKind,
  payload: InlineAddressFill,
): string | undefined {
  switch (kind) {
    case "address-line1":
      return payload.streetLine1;
    case "address-line2":
      return payload.streetLine2;
    case "city":
      return payload.city;
    case "state":
      return payload.state;
    case "postal-code":
      return payload.postalCode;
    case "country":
      return payload.country;
  }
}

function fillAddressControl(
  control: PaymentControl,
  kind: AddressFieldKind,
  payload: InlineAddressFill,
): boolean {
  const value = addressValueForKind(kind, payload)?.trim();
  if (!value) return false;
  if (
    typeof HTMLSelectElement !== "undefined" &&
    control instanceof HTMLSelectElement
  ) {
    return writeSelectOption(control, [value]);
  }
  return writePaymentInputValue(control as HTMLInputElement, value);
}

export function canFillAddressField(
  input: HTMLInputElement,
  field: AddressFieldKind,
  doc: Document = document,
): boolean {
  return getAddressFieldKind(input, doc) === field;
}

export function fillSingleAddressField(
  target: HTMLInputElement,
  field: AddressFieldKind,
  payload: InlineAddressFill,
  origin: string,
  doc: Document = document,
): boolean {
  if (
    !target.isConnected ||
    !isSafeLoginForm(target, origin, doc.baseURI, doc)
  ) {
    return false;
  }
  const actualKind = getAddressFieldKind(target, doc);
  if (!actualKind || actualKind !== field) return false;
  return fillAddressControl(target, actualKind, payload);
}

export function fillAddressFields(
  target: HTMLInputElement,
  payload: InlineAddressFill,
  origin: string,
  doc: Document = document,
  isUncovered?: (el: PaymentControl) => boolean,
): PaymentControl[] {
  const scope: ParentNode | null =
    target.form ??
    target.closest("main, [role='dialog'], section") ??
    doc.body ??
    doc;
  if (!scope || typeof scope.querySelectorAll !== "function") return [];

  const controls = Array.from(scope.querySelectorAll("input, select")).filter(
    (el): el is PaymentControl =>
      ((typeof HTMLInputElement !== "undefined" &&
        el instanceof HTMLInputElement) ||
        (typeof HTMLSelectElement !== "undefined" &&
          el instanceof HTMLSelectElement)) &&
      el.isConnected &&
      (!target.form || el.form === target.form) &&
      (!isUncovered || isUncovered(el)),
  );

  const filled: PaymentControl[] = [];
  for (const el of controls) {
    if (!isSafeLoginForm(el, origin, doc.baseURI, doc)) {
      continue;
    }
    const kind = getAddressFieldKind(el, doc);
    if (!kind) continue;
    if (fillAddressControl(el, kind, payload)) {
      filled.push(el);
    }
  }
  return filled;
}
