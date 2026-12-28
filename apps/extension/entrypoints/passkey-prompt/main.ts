import { browser } from "wxt/browser";
import type {
  ClaimedPasskeyPrompt,
  PasskeyCandidateSummary,
  PromptFrameToBridgeMessage,
  WebAuthnApproveCreateReply,
  WebAuthnApproveGetReply,
  WebAuthnUnlockForGetReply,
} from "../../lib/passkey-constants";
import "./style.css";

const root = document.getElementById("root")!;
const token = location.hash.slice(1);

function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  className?: string,
  text?: string,
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function makeBrandMark(): HTMLImageElement {
  const img = document.createElement("img");
  img.src = browser.runtime.getURL("/icons/passluma-32.png");
  img.width = 18;
  img.height = 18;
  img.alt = "";
  return img;
}

function makeIcon(kind: "userKey" | "close" | "eye" | "eyeOff"): SVGSVGElement {
  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  const size = kind === "userKey" ? "18" : "16";
  svg.setAttribute("width", size);
  svg.setAttribute("height", size);
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("fill", "none");
  svg.setAttribute("aria-hidden", "true");

  const path = document.createElementNS(ns, "path");
  const d =
    kind === "userKey"
      ? "M10 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8Zm-6 9a6 6 0 0 1 11.2-3M17.5 15a2.5 2.5 0 1 0 0-5 2.5 2.5 0 0 0 0 5Zm0 0v6m0-3h2.5"
      : kind === "close"
        ? "M18 6 6 18M6 6l12 12"
        : kind === "eye"
          ? "M2.5 12s3.5-6.5 9.5-6.5S21.5 12 21.5 12s-3.5 6.5-9.5 6.5S2.5 12 2.5 12Zm9.5 3a3 3 0 1 0 0-6 3 3 0 0 0 0 6Z"
          : "M3 3l18 18M10.6 10.6a2.5 2.5 0 0 0 3.4 3.4M9.9 5.2A9.8 9.8 0 0 1 12 5c6 0 9.5 7 9.5 7a16.8 16.8 0 0 1-3.1 4.1M6.4 6.4A16.5 16.5 0 0 0 2.5 12s3.5 7 9.5 7c1.6 0 3-.4 4.2-1";
  path.setAttribute("d", d);
  path.setAttribute("stroke", "currentColor");
  path.setAttribute("stroke-width", "1.75");
  path.setAttribute("stroke-linecap", "round");
  path.setAttribute("stroke-linejoin", "round");
  svg.append(path);
  return svg;
}

function applyTheme(theme: string) {
  const light =
    theme === "light" ||
    (theme === "system" && matchMedia("(prefers-color-scheme: light)").matches);
  document.body.dataset.theme = light ? "light" : "dark";
}

async function connect(event: MessageEvent) {
  const { data, ports } = event;
  if (
    !token ||
    event.source !== parent ||
    !event.origin.startsWith("https://") ||
    data?.token !== token ||
    !ports[0]
  ) {
    return;
  }

  window.removeEventListener("message", connect);
  const port = ports[0];

  const claimed = (await browser.runtime
    .sendMessage({ passLumaClaimPasskeyPrompt: token })
    .catch(() => null)) as ClaimedPasskeyPrompt | null;

  if (!claimed || claimed.origin !== event.origin) {
    port.close();
    return;
  }

  applyTheme(claimed.theme);

  let resolved = false;
  let busy = false;
  let selectedItemId =
    claimed.kind === "get" ? (claimed.candidates[0]?.itemId ?? "") : "";
  let candidates: PasskeyCandidateSummary[] =
    claimed.kind === "get" ? claimed.candidates : [];
  let unlockedDuringPrompt = false;

  // Step 1 is confirmation; Step 2 is "Complete security verification" (Master Password).
  // If vault was locked on a `get` request, we unlock first to discover matching passkeys.
  let step: "confirm" | "verify" =
    claimed.kind === "get" && claimed.locked ? "verify" : "confirm";
  let revealed = false;
  let errorMessage = "";

  function postToBridge(message: PromptFrameToBridgeMessage) {
    try {
      port.postMessage(message);
    } catch {
      // Host frame already closed.
    }
  }

  function reportHeight(initial = false) {
    const height = Math.ceil(root.getBoundingClientRect().height);
    postToBridge({ type: initial ? "ready" : "resize", height });
  }

  const resizeObserver = new ResizeObserver(() => reportHeight(false));
  resizeObserver.observe(root);

  function cancelPrompt() {
    if (resolved || busy) return;
    resolved = true;
    // For conditional mediation, dismissing the top-right prompt keeps the
    // request armed so clicking the inline passkey icon inside the text box
    // can still sign in directly (matching the inline passkey menu).
    if (claimed!.kind === "get" && claimed!.conditional) {
      postToBridge({ type: "dismiss-conditional" });
      return;
    }
    void browser.runtime
      .sendMessage({ passLumaWebAuthnCancel: { requestId: claimed!.requestId } })
      .catch(() => {});
    // Fall back to the browser/OS native WebAuthn prompt when PassLuma is dismissed.
    const outcome = { status: "fallback" as const };
    postToBridge(
      claimed!.kind === "create"
        ? { type: "resolve-create", outcome }
        : { type: "resolve-get", outcome },
    );
  }

  window.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      e.preventDefault();
      cancelPrompt();
    }
  });

  async function submitGetApproval(masterPassword?: string) {
    if (resolved || busy || !selectedItemId) return;
    busy = true;
    errorMessage = "";
    render();
    try {
      const reply = (await browser.runtime.sendMessage({
        passLumaWebAuthnApproveGet: {
          requestId: claimed!.requestId,
          itemId: selectedItemId,
          ...(masterPassword !== undefined ? { masterPassword } : {}),
        },
      })) as WebAuthnApproveGetReply | undefined;

      if (reply?.ok) {
        resolved = true;
        postToBridge({
          type: "resolve-get",
          outcome: { status: "ok", response: reply.response },
        });
        return;
      }
      if (reply && !reply.ok && !reply.retryable) {
        resolved = true;
        postToBridge({
          type: "resolve-get",
          outcome: {
            status: "error",
            name: reply.name,
            message: reply.message,
          },
        });
        return;
      }
      busy = false;
      errorMessage =
        reply?.message || "Master password didn’t match. Try again.";
      if (!masterPassword) {
        step = "verify";
      }
      render();
    } catch {
      busy = false;
      errorMessage = "Couldn’t verify master password. Try again.";
      render();
    }
  }

  async function submitCreateApproval(masterPassword?: string) {
    if (resolved || busy) return;
    busy = true;
    errorMessage = "";
    render();
    try {
      const reply = (await browser.runtime.sendMessage({
        passLumaWebAuthnApproveCreate: {
          requestId: claimed!.requestId,
          ...(masterPassword !== undefined ? { masterPassword } : {}),
        },
      })) as WebAuthnApproveCreateReply | undefined;

      if (reply?.ok) {
        resolved = true;
        postToBridge({
          type: "resolve-create",
          outcome: { status: "ok", response: reply.response },
        });
        return;
      }
      if (reply && !reply.ok && !reply.retryable) {
        resolved = true;
        postToBridge({
          type: "resolve-create",
          outcome: {
            status: "error",
            name: reply.name,
            message: reply.message,
          },
        });
        return;
      }
      busy = false;
      errorMessage =
        reply?.message || "Master password didn’t match. Try again.";
      if (!masterPassword) {
        step = "verify";
      }
      render();
    } catch {
      busy = false;
      errorMessage = "Couldn’t verify master password. Try again.";
      render();
    }
  }

  async function submitMasterPassword(masterPassword: string) {
    if (resolved || busy || !masterPassword) return;
    if (claimed!.kind === "create") {
      await submitCreateApproval(masterPassword);
      return;
    }

    // `get` request when vault was initially locked: unlock first to load matching passkeys.
    if (claimed!.kind === "get" && claimed!.locked && !unlockedDuringPrompt) {
      busy = true;
      errorMessage = "";
      render();
      try {
        const reply = (await browser.runtime.sendMessage({
          passLumaWebAuthnUnlockForGet: {
            requestId: claimed!.requestId,
            masterPassword,
          },
        })) as WebAuthnUnlockForGetReply | undefined;

        if (reply?.ok) {
          if (reply.action === "fallback") {
            resolved = true;
            postToBridge({
              type: "resolve-get",
              outcome: { status: "fallback" },
            });
            return;
          }
          unlockedDuringPrompt = true;
          candidates = reply.candidates;
          selectedItemId = candidates[0]?.itemId ?? "";
          busy = false;
          errorMessage = "";
          step = "confirm";
          render();
          return;
        }
        if (reply && !reply.ok && !reply.retryable) {
          resolved = true;
          postToBridge({
            type: "resolve-get",
            outcome: {
              status: "error",
              name: reply.name,
              message: reply.message,
            },
          });
          return;
        }
        busy = false;
        errorMessage =
          reply?.message || "Master password didn’t match. Try again.";
        render();
      } catch {
        busy = false;
        errorMessage = "Couldn’t unlock vault. Try again.";
        render();
      }
      return;
    }

    // `get` request after user confirmed passkey: verify master password & sign.
    await submitGetApproval(masterPassword);
  }

  function renderHeader(title: string): HTMLElement {
    const header = el("div", "pk-header");
    const brand = el("div", "pk-brand");
    brand.append(makeBrandMark(), el("h1", "pk-title", title));
    const closeBtn = el("button", "pk-close");
    closeBtn.type = "button";
    closeBtn.setAttribute("aria-label", "Cancel");
    closeBtn.append(makeIcon("close"));
    closeBtn.addEventListener("click", (e) => {
      if (e.isTrusted) cancelPrompt();
    });
    header.append(brand, closeBtn);
    return header;
  }

  function renderConfirmStep(shell: HTMLElement) {
    const title =
      claimed!.kind === "create" ? "Create new passkey" : "Sign in with passkey";
    shell.append(renderHeader(title));

    if (claimed!.kind === "create") {
      const card = el("div", "pk-card");
      const row = el("div", "pk-identity");
      const avatar = el("span", "pk-avatar");
      avatar.append(makeIcon("userKey"));
      const meta = el("div", "pk-meta");
      const primaryText =
        claimed!.userDisplayName || claimed!.userName || claimed!.rpId;
      const secondaryText = claimed!.rpName || claimed!.rpId;
      meta.append(
        el("span", "pk-primary", primaryText),
        el("span", "pk-secondary", secondaryText),
      );
      row.append(avatar, meta);
      card.append(row);
      shell.append(card);
    } else if (candidates.length === 1) {
      const only = candidates[0]!;
      selectedItemId = only.itemId;
      const card = el("div", "pk-card");
      const row = el("div", "pk-identity");
      const avatar = el("span", "pk-avatar");
      avatar.append(makeIcon("userKey"));
      const meta = el("div", "pk-meta");
      const primaryText =
        only.userDisplayName || only.userName || claimed!.rpId;
      const secondaryText = only.rpName || only.rpId;
      meta.append(
        el("span", "pk-primary", primaryText),
        el("span", "pk-secondary", secondaryText),
      );
      row.append(avatar, meta);
      card.append(row);
      shell.append(card);
    } else {
      const card = el("div", "pk-card pk-card--list");
      card.setAttribute("role", "radiogroup");
      card.setAttribute("aria-label", "Choose a passkey");
      for (const candidate of candidates) {
        const rowBtn = el("button", "pk-row-btn");
        rowBtn.type = "button";
        rowBtn.setAttribute("role", "radio");
        rowBtn.setAttribute(
          "aria-checked",
          String(candidate.itemId === selectedItemId),
        );
        const avatar = el("span", "pk-avatar");
        avatar.append(makeIcon("userKey"));
        const meta = el("div", "pk-meta");
        const primaryText =
          candidate.userDisplayName || candidate.userName || candidate.rpId;
        const secondaryText =
          candidate.userName && candidate.userName !== primaryText
            ? `${candidate.userName} · ${candidate.rpName || candidate.rpId}`
            : candidate.rpName || candidate.rpId;
        meta.append(
          el("span", "pk-primary", primaryText),
          el("span", "pk-secondary", secondaryText),
        );
        rowBtn.append(avatar, meta);
        rowBtn.addEventListener("click", (e) => {
          if (!e.isTrusted || busy) return;
          selectedItemId = candidate.itemId;
          render();
        });
        card.append(rowBtn);
      }
      shell.append(card);
    }

    if (errorMessage) {
      const err = el("p", "pk-error", errorMessage);
      err.setAttribute("role", "alert");
      shell.append(err);
    }

    const footer = el("div", "pk-footer");
    const cancelBtn = el("button", "pk-btn pk-btn-cancel", "Cancel");
    cancelBtn.type = "button";
    cancelBtn.disabled = busy;
    cancelBtn.addEventListener("click", (e) => {
      if (e.isTrusted) cancelPrompt();
    });

    const confirmBtn = el(
      "button",
      "pk-btn pk-btn-primary",
      busy ? "Signing in…" : "Confirm",
    );
    confirmBtn.type = "button";
    confirmBtn.disabled = busy;
    confirmBtn.addEventListener("click", (e) => {
      if (!e.isTrusted || busy) return;
      if (
        claimed!.kind === "get" &&
        ((!claimed!.locked && !claimed!.requiresVerification) ||
          unlockedDuringPrompt)
      ) {
        void submitGetApproval();
        return;
      }
      if (
        claimed!.kind === "create" &&
        !claimed!.locked &&
        !claimed!.requiresVerification
      ) {
        void submitCreateApproval();
        return;
      }
      errorMessage = "";
      revealed = false;
      step = "verify";
      render();
    });

    footer.append(cancelBtn, confirmBtn);
    shell.append(footer);
    queueMicrotask(() => confirmBtn.focus());
  }

  function renderVerifyStep(shell: HTMLElement) {
    shell.append(renderHeader("Complete security verification"));

    const form = el("form");
    form.style.display = "flex";
    form.style.flexDirection = "column";
    form.style.gap = "12px";

    const card = el("div", "pk-card");
    const inputWrap = el("div", "pk-input-wrap");
    const input = el("input", "pk-input");
    input.type = revealed ? "text" : "password";
    input.placeholder = "Master Password";
    input.setAttribute("aria-label", "Master Password");
    input.autocomplete = "current-password";
    input.disabled = busy;

    const eyeBtn = el("button", "pk-eye");
    eyeBtn.type = "button";
    eyeBtn.setAttribute(
      "aria-label",
      revealed ? "Hide master password" : "Show master password",
    );
    eyeBtn.disabled = busy;
    eyeBtn.append(makeIcon(revealed ? "eyeOff" : "eye"));
    eyeBtn.addEventListener("click", (e) => {
      if (!e.isTrusted || busy) return;
      revealed = !revealed;
      input.type = revealed ? "text" : "password";
      eyeBtn.setAttribute(
        "aria-label",
        revealed ? "Hide master password" : "Show master password",
      );
      eyeBtn.replaceChildren(makeIcon(revealed ? "eyeOff" : "eye"));
      input.focus();
    });

    inputWrap.append(input, eyeBtn);
    card.append(inputWrap);

    if (claimed!.accountEmail) {
      const loggedIn = el("p", "pk-logged-in");
      loggedIn.append(
        document.createTextNode("You're logged in as "),
        el("span", "pk-email", claimed!.accountEmail),
      );
      card.append(loggedIn);
    }

    if (errorMessage) {
      const err = el("p", "pk-error", errorMessage);
      err.setAttribute("role", "alert");
      card.append(err);
    }

    const footer = el("div", "pk-footer");
    const cancelBtn = el("button", "pk-btn pk-btn-cancel", "Cancel");
    cancelBtn.type = "button";
    cancelBtn.disabled = busy;
    cancelBtn.addEventListener("click", (e) => {
      if (e.isTrusted) cancelPrompt();
    });

    const unlockBtn = el(
      "button",
      "pk-btn pk-btn-primary",
      busy ? "Verifying…" : claimed!.locked ? "Unlock" : "Verify",
    );
    unlockBtn.type = "submit";
    unlockBtn.disabled = true;

    input.addEventListener("input", () => {
      unlockBtn.disabled = busy || input.value.length === 0;
    });

    form.addEventListener("submit", (e) => {
      e.preventDefault();
      if (!e.isTrusted || busy || !input.value) return;
      const password = input.value;
      input.value = "";
      void submitMasterPassword(password);
    });

    footer.append(cancelBtn, unlockBtn);
    form.append(card, footer);
    shell.append(form);
    queueMicrotask(() => input.focus());
  }

  function render() {
    const shell = el("div", "pk-shell");
    shell.setAttribute("role", "dialog");
    shell.setAttribute(
      "aria-label",
      step === "verify"
        ? "Complete security verification"
        : claimed!.kind === "create"
          ? "Create new passkey"
          : "Sign in with passkey",
    );
    if (step === "confirm") {
      renderConfirmStep(shell);
    } else {
      renderVerifyStep(shell);
    }
    root.replaceChildren(shell);
    reportHeight(false);
  }

  render();
  reportHeight(true);
}

window.addEventListener("message", (event) => {
  void connect(event);
});
