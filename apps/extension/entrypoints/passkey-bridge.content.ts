import { browser } from "wxt/browser";
import {
  INLINE_PASSKEY_BRIDGE_KEY,
  PASSKEY_WINDOW_CHANNEL,
  type BridgeToPageMessage,
  type InlinePasskeyBridge,
  type PageToBridgeMessage,
  type PasskeyCandidateSummary,
  type PromptFrameToBridgeMessage,
  type SerializedCreatePublicKeyOptions,
  type SerializedGetPublicKeyOptions,
  type WebAuthnApproveGetReply,
  type WebAuthnBeginCreateReply,
  type WebAuthnBeginGetReply,
} from "../lib/passkey-constants";
import styles from "./styles/passkey-prompt.css?inline";

function isWebAuthnAutocompleteInput(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLInputElement)) return false;
  return target.autocomplete
    .toLowerCase()
    .split(/\s+/)
    .includes("webauthn");
}

export default defineContentScript({
  matches: ["https://*/*"],
  runAt: "document_start",
  allFrames: false,
  main() {
    if (window !== window.top || location.protocol !== "https:") return;

    const promptPageUrl = browser.runtime.getURL("/passkey-prompt.html");
    const extensionOrigin = browser.runtime.getURL("/").slice(0, -1);

    const host = document.createElement("div");
    host.popover = "manual";
    const shadow = host.attachShadow({ mode: "closed" });
    const sheet = new CSSStyleSheet();
    sheet.replaceSync(styles);
    shadow.adoptedStyleSheets = [sheet];

    const container = document.createElement("div");
    container.className = "pl-pk-frame-host";
    container.hidden = true;
    shadow.append(container);

    type ActiveFlow = {
      pageMessageId: string;
      kind: "create" | "get";
      requestId?: string | undefined;
      promptToken?: string | undefined;
      conditional?: boolean | undefined;
      conditionalWaiting?: boolean | undefined;
      conditionalDismissed?: boolean | undefined;
      requiresVerification?: boolean | undefined;
      rpId?: string | undefined;
      candidates?: PasskeyCandidateSummary[] | undefined;
      port?: MessagePort | undefined;
      iframe?: HTMLIFrameElement | undefined;
    };

    let activeFlow: ActiveFlow | null = null;
    let pagePort: MessagePort | null = null;
    let inlineApproving = false;
    const stateListeners = new Set<() => void>();

    function notifyStateListeners() {
      for (const listener of stateListeners) {
        try {
          listener();
        } catch {
          // Listener failure must not break WebAuthn flow.
        }
      }
    }

    const inlinePasskeyBridge: InlinePasskeyBridge = {
      getConditionalState() {
        if (
          !activeFlow ||
          activeFlow.kind !== "get" ||
          !activeFlow.conditional ||
          !activeFlow.requestId ||
          !activeFlow.rpId ||
          !activeFlow.candidates?.length
        ) {
          return null;
        }
        return {
          requestId: activeFlow.requestId,
          rpId: activeFlow.rpId,
          candidates: activeFlow.candidates,
          promptDismissed: Boolean(activeFlow.conditionalDismissed),
        };
      },
      async approve(itemId: string): Promise<boolean> {
        const flow = activeFlow;
        if (
          inlineApproving ||
          !flow ||
          flow.kind !== "get" ||
          !flow.conditional ||
          !flow.requestId
        ) {
          return false;
        }
        // SEC-15: When userVerification === "required", route through the
        // extension-origin passkey-prompt iframe for Master Password verification.
        if (flow.requiresVerification) {
          if (flow.promptToken && !flow.iframe) {
            flow.conditionalWaiting = false;
            openPromptFrame(flow, flow.promptToken);
          }
          return false;
        }
        inlineApproving = true;
        try {
          const reply = (await browser.runtime.sendMessage({
            passLumaWebAuthnApproveGet: {
              requestId: flow.requestId,
              itemId,
            },
          })) as WebAuthnApproveGetReply | undefined;
          if (activeFlow !== flow) return false;
          if (reply?.ok) {
            finishActiveFlow(flow, {
              channel: PASSKEY_WINDOW_CHANNEL,
              direction: "bridge-to-page",
              id: flow.pageMessageId,
              kind: "get",
              outcome: { status: "ok", response: reply.response },
            });
            return true;
          }
          if (reply && !reply.ok && !reply.retryable) {
            finishActiveFlow(flow, {
              channel: PASSKEY_WINDOW_CHANNEL,
              direction: "bridge-to-page",
              id: flow.pageMessageId,
              kind: "get",
              outcome: {
                status: "error",
                name: reply.name,
                message: reply.message,
              },
            });
          }
          return false;
        } catch {
          return false;
        } finally {
          inlineApproving = false;
        }
      },
      useDifferentPasskey() {
        const flow = activeFlow;
        if (!flow || flow.kind !== "get" || !flow.conditional) return;
        finishActiveFlow(
          flow,
          {
            channel: PASSKEY_WINDOW_CHANNEL,
            direction: "bridge-to-page",
            id: flow.pageMessageId,
            kind: "get",
            outcome: { status: "fallback" },
          },
          true,
        );
      },
      subscribe(listener: () => void) {
        stateListeners.add(listener);
        return () => {
          stateListeners.delete(listener);
        };
      },
    };

    (globalThis as Record<PropertyKey, unknown>)[INLINE_PASSKEY_BRIDGE_KEY] =
      inlinePasskeyBridge;

    function mountHost() {
      if (!host.isConnected && document.documentElement) {
        document.documentElement.append(host);
      }
      try {
        if (host.matches(":popover-open")) host.hidePopover();
        host.showPopover();
      } catch {
        // Fallback to fixed z-index when Top Layer popover API is unavailable.
      }
    }

    function teardownFrame(flow: ActiveFlow) {
      flow.port?.close();
      flow.port = undefined;
      flow.iframe?.remove();
      flow.iframe = undefined;
      container.hidden = true;
      container.replaceChildren();
      try {
        if (host.matches(":popover-open")) host.hidePopover();
      } catch {
        // Ignore if host is already detached or popover API is unavailable.
      }
    }

    function postToPage(message: BridgeToPageMessage) {
      pagePort?.postMessage(message);
    }

    function cancelBackgroundRequest(requestId: string | undefined) {
      if (!requestId) return;
      void browser.runtime
        .sendMessage({ passLumaWebAuthnCancel: { requestId } })
        .catch(() => {});
    }

    function finishActiveFlow(
      flow: ActiveFlow,
      message: BridgeToPageMessage,
      cancelPending = false,
    ) {
      if (activeFlow !== flow) return;
      if (cancelPending) {
        cancelBackgroundRequest(flow.requestId);
      }
      activeFlow = null;
      teardownFrame(flow);
      notifyStateListeners();
      postToPage(message);
    }

    function openPromptFrame(flow: ActiveFlow, promptToken: string) {
      mountHost();
      const iframe = document.createElement("iframe");
      iframe.className = "pl-pk-frame";
      iframe.src = `${promptPageUrl}#${promptToken}`;
      iframe.title = "PassLuma Passkey";
      iframe.setAttribute("allow", "none");

      const channel = new MessageChannel();
      flow.iframe = iframe;
      flow.port = channel.port1;

      channel.port1.onmessage = (event: MessageEvent<unknown>) => {
        if (activeFlow !== flow) return;
        const msg = event.data as PromptFrameToBridgeMessage | null | undefined;
        if (!msg || typeof msg !== "object") return;
        if (msg.type === "ready" || msg.type === "resize") {
          if (typeof msg.height === "number" && msg.height > 0) {
            iframe.style.height = `${Math.min(480, Math.max(120, Math.ceil(msg.height)))}px`;
          }
          container.hidden = false;
          return;
        }
        if (msg.type === "dismiss-conditional") {
          flow.conditionalDismissed = true;
          flow.conditionalWaiting = false;
          teardownFrame(flow);
          return;
        }
        if (msg.type === "resolve-create") {
          finishActiveFlow(flow, {
            channel: PASSKEY_WINDOW_CHANNEL,
            direction: "bridge-to-page",
            id: flow.pageMessageId,
            kind: "create",
            outcome: msg.outcome,
          });
          return;
        }
        if (msg.type === "resolve-get") {
          finishActiveFlow(flow, {
            channel: PASSKEY_WINDOW_CHANNEL,
            direction: "bridge-to-page",
            id: flow.pageMessageId,
            kind: "get",
            outcome: msg.outcome,
          });
        }
      };

      iframe.addEventListener(
        "load",
        () => {
          if (activeFlow !== flow || !iframe.contentWindow) return;
          iframe.contentWindow.postMessage(
            { token: promptToken },
            extensionOrigin,
            [channel.port2],
          );
        },
        { once: true },
      );

      container.replaceChildren(iframe);
      container.hidden = false;
    }

    // Conditional mediation: open prompt frame only on a genuine user focus of an autocomplete="webauthn" input.
    document.addEventListener(
      "focusin",
      (event) => {
        if (
          !event.isTrusted ||
          !activeFlow?.conditionalWaiting ||
          !activeFlow.promptToken ||
          !isWebAuthnAutocompleteInput(event.target)
        ) {
          return;
        }
        const flow = activeFlow;
        const token = flow.promptToken;
        if (!token) return;
        flow.conditionalWaiting = false;
        openPromptFrame(flow, token);
      },
      true,
    );

    async function beginCreateFlow(
      flow: ActiveFlow,
      options: SerializedCreatePublicKeyOptions,
    ) {
      try {
        const reply = (await browser.runtime.sendMessage({
          passLumaWebAuthnBeginCreate: options,
        })) as WebAuthnBeginCreateReply | undefined;
        if (activeFlow !== flow) return;
        if (!reply || reply.action === "fallback") {
          finishActiveFlow(flow, {
            channel: PASSKEY_WINDOW_CHANNEL,
            direction: "bridge-to-page",
            id: flow.pageMessageId,
            kind: "create",
            outcome: { status: "fallback" },
          });
          return;
        }
        if (reply.action === "error") {
          finishActiveFlow(flow, {
            channel: PASSKEY_WINDOW_CHANNEL,
            direction: "bridge-to-page",
            id: flow.pageMessageId,
            kind: "create",
            outcome: {
              status: "error",
              name: reply.name,
              message: reply.message,
            },
          });
          return;
        }
        flow.requestId = reply.requestId;
        flow.promptToken = reply.promptToken;
        openPromptFrame(flow, reply.promptToken);
      } catch {
        finishActiveFlow(flow, {
          channel: PASSKEY_WINDOW_CHANNEL,
          direction: "bridge-to-page",
          id: flow.pageMessageId,
          kind: "create",
          outcome: { status: "fallback" },
        });
      }
    }

    async function beginGetFlow(
      flow: ActiveFlow,
      options: SerializedGetPublicKeyOptions,
    ) {
      try {
        const reply = (await browser.runtime.sendMessage({
          passLumaWebAuthnBeginGet: options,
        })) as WebAuthnBeginGetReply | undefined;
        if (activeFlow !== flow) return;
        if (!reply || reply.action === "fallback") {
          finishActiveFlow(flow, {
            channel: PASSKEY_WINDOW_CHANNEL,
            direction: "bridge-to-page",
            id: flow.pageMessageId,
            kind: "get",
            outcome: { status: "fallback" },
          });
          return;
        }
        if (reply.action === "error") {
          finishActiveFlow(flow, {
            channel: PASSKEY_WINDOW_CHANNEL,
            direction: "bridge-to-page",
            id: flow.pageMessageId,
            kind: "get",
            outcome: {
              status: "error",
              name: reply.name,
              message: reply.message,
            },
          });
          return;
        }
        flow.requestId = reply.requestId;
        flow.promptToken = reply.promptToken;
        if (reply.conditional) {
          flow.conditional = true;
          flow.conditionalWaiting = true;
          flow.requiresVerification = Boolean(reply.requiresVerification);
          flow.rpId = reply.rpId;
          flow.candidates = reply.candidates;
          notifyStateListeners();
          return;
        }
        openPromptFrame(flow, reply.promptToken);
      } catch {
        finishActiveFlow(flow, {
          channel: PASSKEY_WINDOW_CHANNEL,
          direction: "bridge-to-page",
          id: flow.pageMessageId,
          kind: "get",
          outcome: { status: "fallback" },
        });
      }
    }

    function handlePageMessage(event: MessageEvent<unknown>) {
      const data = event.data as PageToBridgeMessage | null | undefined;
      if (
        !data ||
        typeof data !== "object" ||
        data.channel !== PASSKEY_WINDOW_CHANNEL ||
        data.direction !== "page-to-bridge" ||
        typeof data.id !== "string"
      ) {
        return;
      }

      if (data.kind === "check-enabled") {
        void (async () => {
          let enabled: boolean;
          try {
            const reply = (await browser.runtime.sendMessage({
              passLumaWebAuthnCheck: true,
            })) as { enabled?: boolean } | undefined;
            enabled = reply?.enabled === true;
          } catch {
            enabled = false;
          }
          postToPage({
            channel: PASSKEY_WINDOW_CHANNEL,
            direction: "bridge-to-page",
            id: data.id,
            kind: "check-enabled",
            enabled,
          });
        })();
        return;
      }

      if (data.kind === "abort") {
        if (activeFlow && activeFlow.pageMessageId === data.id) {
          const flow = activeFlow;
          activeFlow = null;
          cancelBackgroundRequest(flow.requestId);
          teardownFrame(flow);
          notifyStateListeners();
        }
        return;
      }

      if (data.kind === "create" || data.kind === "get") {
        if (activeFlow) {
          const prev = activeFlow;
          finishActiveFlow(
            prev,
            prev.kind === "create"
              ? {
                  channel: PASSKEY_WINDOW_CHANNEL,
                  direction: "bridge-to-page",
                  id: prev.pageMessageId,
                  kind: "create",
                  outcome: {
                    status: "error",
                    name: "AbortError",
                    message: "A newer WebAuthn request superseded this operation.",
                  },
                }
              : {
                  channel: PASSKEY_WINDOW_CHANNEL,
                  direction: "bridge-to-page",
                  id: prev.pageMessageId,
                  kind: "get",
                  outcome: {
                    status: "error",
                    name: "AbortError",
                    message: "A newer WebAuthn request superseded this operation.",
                  },
                },
            true,
          );
        }

        const flow: ActiveFlow = {
          pageMessageId: data.id,
          kind: data.kind,
        };
        activeFlow = flow;

        if (data.kind === "create") {
          void beginCreateFlow(flow, data.options);
        } else {
          void beginGetFlow(flow, data.options);
        }
      }
    }

    function onHandshakeWindowMessage(event: MessageEvent<unknown>) {
      if (
        pagePort ||
        event.source !== window ||
        event.origin !== location.origin ||
        !event.ports[0]
      ) {
        return;
      }
      const data = event.data as
        | { channel?: string; direction?: string; kind?: string }
        | null
        | undefined;
      if (
        !data ||
        typeof data !== "object" ||
        data.channel !== PASSKEY_WINDOW_CHANNEL ||
        data.direction !== "page-to-bridge" ||
        data.kind !== "connect"
      ) {
        return;
      }
      pagePort = event.ports[0];
      window.removeEventListener("message", onHandshakeWindowMessage);
      pagePort.onmessage = handlePageMessage;
      pagePort.postMessage({
        channel: PASSKEY_WINDOW_CHANNEL,
        direction: "bridge-to-page",
        kind: "connected",
      });
    }

    window.addEventListener("message", onHandshakeWindowMessage);
    window.postMessage(
      {
        channel: PASSKEY_WINDOW_CHANNEL,
        direction: "bridge-to-page",
        kind: "bridge-ready",
      },
      location.origin,
    );
  },
});
