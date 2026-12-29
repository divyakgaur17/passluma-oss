import { browser } from "wxt/browser";
import {
  classifyLoginFormIdentifiers,
  collectSubmittedLoginInputs,
  extractSecondaryFieldLabel,
  isEditableVisibleInput,
  isLoginErrorVisible,
  isNoopJsFormAction,
  recordPasswordMutations,
  rememberPasswordInput,
} from "../lib/inline-autofill";

function parsePageUrl(raw: string) {
  try {
    return new URL(raw);
  } catch {
    return null;
  }
}

export default defineContentScript({
  matches: ["https://*/*"],
  runAt: "document_start",
  allFrames: false,
  main() {
    const origin = location.origin;
    if (
      window !== window.top ||
      origin !== globalThis.origin ||
      location.protocol !== "https:"
    ) {
      return;
    }

    const scope = globalThis as typeof globalThis & {
      passLumaStopLoginObserver?: () => void;
    };
    scope.passLumaStopLoginObserver?.();
    const controller = new AbortController();
    let observer: ReturnType<typeof browser.runtime.connect> | undefined;
    // Only skip capture when the live background worker explicitly reports disarmed
    // (vault locked or site save prompts turned off). When the MV3 service worker sleeps
    // and disconnects the port, allow trusted submissions to wake it so background can check.
    let explicitlyDisarmed = false;
    let lastStepUsername: { value: string; expiresAt: number } | undefined;

    function connect() {
      if (observer) return;
      try {
        observer = browser.runtime.connect({ name: "login-observer" });
        observer.onMessage.addListener((message) => {
          explicitlyDisarmed = message !== true;
          if (explicitlyDisarmed) lastStepUsername = undefined;
        });
        observer.onDisconnect.addListener(() => {
          explicitlyDisarmed = false;
          observer = undefined;
        });
      } catch {
        observer = undefined;
      }
    }

    let stopOutcomeWatch: (() => void) | undefined;

    function cancelOutcomeWatch() {
      stopOutcomeWatch?.();
      stopOutcomeWatch = undefined;
    }

    function watchSubmissionOutcome(passwordInput: HTMLInputElement) {
      cancelOutcomeWatch();
      const submittedHref = location.href;
      const hadErrorBeforeSubmit = isLoginErrorVisible(document);
      let finished = false;
      const timers: number[] = [];
      const observer = new MutationObserver(() => {
        evaluate(false);
      });
      const onPasswordEdit = () => {
        finish(false);
      };
      const cleanup = () => {
        for (const id of timers) clearTimeout(id);
        timers.length = 0;
        observer.disconnect();
        passwordInput.removeEventListener("input", onPasswordEdit);
      };
      const finish = (confirmed: boolean) => {
        if (finished) return;
        finished = true;
        cleanup();
        stopOutcomeWatch = undefined;
        void browser.runtime
          .sendMessage(
            confirmed
              ? { passLumaConfirmSubmittedLogin: true }
              : { passLumaCancelSubmittedLogin: true },
          )
          .catch(() => {});
      };
      const evaluate = (isFinalCheck: boolean) => {
        if (finished) return;
        const urlChanged = location.href !== submittedHref;
        const passwordGone =
          !passwordInput.isConnected || !isEditableVisibleInput(passwordInput);
        if (urlChanged || passwordGone) {
          // Wait briefly to confirm no error message flashes in right after hiding/navigating.
          const confirmTimer = window.setTimeout(() => {
            if (finished) return;
            if (isLoginErrorVisible(document)) {
              finish(false);
              return;
            }
            finish(true);
          }, 250);
          timers.push(confirmTimer);
          return;
        }
        if (isLoginErrorVisible(document) && (!hadErrorBeforeSubmit || isFinalCheck)) {
          finish(false);
          return;
        }
        if (isFinalCheck) {
          // Still on the same URL with the password input still visible -> login did not complete.
          finish(false);
        }
      };

      stopOutcomeWatch = cleanup;
      passwordInput.addEventListener("input", onPasswordEdit);
      if (document.body) {
        observer.observe(document.body, {
          childList: true,
          subtree: true,
          characterData: true,
          attributes: true,
          attributeFilter: ["class", "style", "hidden", "aria-hidden"],
        });
      }
      timers.push(window.setTimeout(() => evaluate(false), 500));
      timers.push(window.setTimeout(() => evaluate(false), 1200));
      timers.push(window.setTimeout(() => evaluate(true), 2400));
    }

    function stop() {
      explicitlyDisarmed = true;
      lastStepUsername = undefined;
      cancelOutcomeWatch();
      passwordTypeObserver.disconnect();
      observer?.disconnect();
      controller.abort();
      delete scope.passLumaStopLoginObserver;
    }

    const passwordTypeObserver = new MutationObserver((records) => {
      recordPasswordMutations(records);
    });
    passwordTypeObserver.observe(document, {
      childList: true,
      subtree: true,
      attributes: true,
      attributeOldValue: true,
      attributeFilter: ["type"],
    });

    scope.passLumaStopLoginObserver = stop;
    window.addEventListener("focus", connect, { signal: controller.signal });
    document.addEventListener(
      "focusin",
      (event) => {
        if (
          event.target instanceof HTMLInputElement &&
          event.target.type.toLowerCase() === "password"
        ) {
          rememberPasswordInput(event.target);
        }
        connect();
      },
      {
        signal: controller.signal,
      },
    );
    connect();

    let lastCaptured: { key: string; at: number } | undefined;

    function isSafeSubmission(
      form: HTMLFormElement | null,
      button: HTMLButtonElement | HTMLInputElement | null,
    ): boolean {
      if (!form) return true;
      const explicitMethod = (
        button?.getAttribute("formmethod") ??
        form.getAttribute("method") ??
        ""
      )
        .trim()
        .toLowerCase();
      if (explicitMethod === "get") return false;
      const action = Object.getOwnPropertyDescriptor(
        HTMLFormElement.prototype,
        "action",
      )?.get?.call(form);
      const rawDest = button?.hasAttribute("formaction")
        ? button.formAction
        : action;
      if (typeof rawDest === "string" && rawDest && !isNoopJsFormAction(rawDest)) {
        const destination = parsePageUrl(rawDest);
        if (destination?.protocol !== "https:" || destination.origin !== origin) {
          return false;
        }
      }
      return true;
    }

    function captureCredentials(
      form: HTMLFormElement | null,
      button: HTMLButtonElement | HTMLInputElement | null,
      triggerElement: Element | null = button,
    ) {
      if (explicitlyDisarmed || !isSafeSubmission(form, button)) return;

      const { passwords, identifiers: usernames } = collectSubmittedLoginInputs(
        form,
        triggerElement,
        document,
      );
      if (passwords.length > 3) return;

      const labeled = usernames.filter((input) => {
        const ac = input.autocomplete.toLowerCase().split(/\s+/);
        return ac.includes("username") || ac.includes("email");
      });
      const candidates = labeled.length ? labeled : usernames;

      if (passwords.length === 0) {
        if (candidates.length === 1) {
          const username = candidates[0]!.value;
          if (username.trim() && username.length <= 512) {
            const key = `step:${username}`;
            if (
              lastCaptured?.key === key &&
              Date.now() - lastCaptured.at < 1500
            ) {
              return;
            }
            lastCaptured = { key, at: Date.now() };
            lastStepUsername = {
              value: username,
              expiresAt: Date.now() + 120_000,
            };
            void browser.runtime
              .sendMessage({ passLumaStepUsername: username })
              .catch(() => {});
          }
        }
        return;
      }

      let password = "";
      let capturedPasswordInput: HTMLInputElement | undefined;
      if (passwords.length === 1) {
        capturedPasswordInput = passwords[0]!;
        password = capturedPasswordInput.value;
      } else if (passwords.length === 2) {
        // Registration form: new password + confirmation must match.
        if (
          !passwords[0]!.value ||
          passwords[0]!.value !== passwords[1]!.value
        ) {
          return;
        }
        capturedPasswordInput = passwords[0]!;
        password = capturedPasswordInput.value;
      } else if (passwords.length === 3) {
        // Password change form: current password + new password + confirmation.
        if (
          !passwords[1]!.value ||
          passwords[1]!.value !== passwords[2]!.value
        ) {
          return;
        }
        capturedPasswordInput = passwords[1]!;
        password = capturedPasswordInput.value;
      }
      if (!password || password.length > 4096 || !capturedPasswordInput) return;

      const classified =
        usernames.length >= 2 && usernames.length <= 3
          ? classifyLoginFormIdentifiers(usernames, document)
          : null;
      const primaryInput =
        classified?.primary ?? (candidates.length === 1 ? candidates[0] : undefined);
      if (primaryInput) {
        const username = primaryInput.value;
        if (!username.trim() || username.length > 512) return;
        const customFields = (classified?.secondary ?? [])
          .filter((el) => el !== primaryInput)
          .map((el) => ({
            label: extractSecondaryFieldLabel(el, document),
            value: el.value.trim(),
            hidden: false,
          }))
          .filter((field) => field.value.length > 0 && field.value.length <= 512)
          .slice(0, 2);
        const customKey = customFields
          .map((field) => `${field.label}=${field.value}`)
          .join("\0");
        const key = `login:${username}\0${password}\0${customKey}`;
        if (
          lastCaptured?.key === key &&
          Date.now() - lastCaptured.at < 1500
        ) {
          return;
        }
        lastCaptured = { key, at: Date.now() };
        lastStepUsername = undefined;
        void browser.runtime
          .sendMessage({
            passLumaSubmittedLogin: {
              username,
              password,
              pageUrl: location.href,
              ...(customFields.length > 0 ? { customFields } : {}),
            },
          })
          .catch(() => {});
        watchSubmissionOutcome(capturedPasswordInput);
        return;
      }

      if (candidates.length === 0) {
        const stepUser =
          lastStepUsername && lastStepUsername.expiresAt > Date.now()
            ? lastStepUsername.value
            : undefined;
        const key = `pw:${stepUser ?? ""}\0${password}`;
        if (
          lastCaptured?.key === key &&
          Date.now() - lastCaptured.at < 1500
        ) {
          return;
        }
        lastCaptured = { key, at: Date.now() };
        lastStepUsername = undefined;
        void browser.runtime
          .sendMessage({
            passLumaSubmittedPassword: {
              password,
              pageUrl: location.href,
              ...(stepUser ? { username: stepUser } : {}),
            },
          })
          .catch(() => {});
        watchSubmissionOutcome(capturedPasswordInput);
      }
    }

    document.addEventListener(
      "submit",
      (event) => {
        const form = event.target;
        if (
          explicitlyDisarmed ||
          !event.isTrusted ||
          !navigator.userActivation.isActive ||
          !(event instanceof SubmitEvent) ||
          !(form instanceof HTMLFormElement)
        ) {
          return;
        }
        const submitter = event.submitter;
        const button =
          submitter instanceof HTMLButtonElement ||
          submitter instanceof HTMLInputElement
            ? submitter
            : null;
        captureCredentials(form, button, submitter instanceof Element ? submitter : form);
      },
      { capture: true, signal: controller.signal },
    );

    const SUBMIT_LABEL_RE =
      /\b(sign\s*in|log\s*in|continue|next|submit|save|update|change|reset|create|confirm)\b/i;

    document.addEventListener(
      "click",
      (event) => {
        if (
          explicitlyDisarmed ||
          !event.isTrusted ||
          !navigator.userActivation.isActive ||
          !(event.target instanceof Element)
        ) {
          return;
        }
        const clickable = event.target.closest(
          "button, input[type='submit'], input[type='button'], [role='button'], a[href='#'], a[href^='javascript:']",
        );
        if (!clickable) return;
        const typeAttr = clickable.getAttribute("type")?.toLowerCase();
        const label = (
          clickable.textContent ||
          (clickable instanceof HTMLInputElement ? clickable.value : "")
        ).trim();
        const looksLikeSubmit =
          clickable.matches("input[type='submit']") ||
          (clickable instanceof HTMLButtonElement &&
            (!typeAttr || typeAttr === "submit")) ||
          SUBMIT_LABEL_RE.test(label);
        if (!looksLikeSubmit) return;
        const button =
          clickable instanceof HTMLButtonElement ||
          clickable instanceof HTMLInputElement
            ? clickable
            : null;
        const form = button?.form ?? clickable.closest("form");
        captureCredentials(form, button, clickable);
      },
      { capture: true, signal: controller.signal },
    );

    document.addEventListener(
      "keydown",
      (event) => {
        if (
          explicitlyDisarmed ||
          !event.isTrusted ||
          event.key !== "Enter" ||
          !(event.target instanceof HTMLInputElement)
        ) {
          return;
        }
        captureCredentials(event.target.form, null, event.target);
      },
      { capture: true, signal: controller.signal },
    );
  },
});
