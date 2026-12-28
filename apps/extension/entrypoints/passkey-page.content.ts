import type {
  PasskeyAssertionResponseData,
  PasskeyCreateResponseData,
} from "@passluma/crypto";
import {
  PASSKEY_WINDOW_CHANNEL,
  type BridgeToPageMessage,
  type PageToBridgeMessage,
  type SerializedCreatePublicKeyOptions,
  type SerializedGetPublicKeyOptions,
} from "../lib/passkey-constants";

let passkeyInterceptorInstalled = false;

function toBytes(source: BufferSource): Uint8Array {
  if (source instanceof ArrayBuffer) {
    return new Uint8Array(source);
  }
  return new Uint8Array(source.buffer, source.byteOffset, source.byteLength);
}

function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/u, "");
}

function base64UrlToArrayBuffer(value: string): ArrayBuffer {
  const padded =
    value.replace(/-/g, "+").replace(/_/g, "/") +
    "=".repeat((4 - (value.length % 4)) % 4);
  const binary = atob(padded);
  const buffer = new ArrayBuffer(binary.length);
  const view = new Uint8Array(buffer);
  for (let i = 0; i < binary.length; i++) {
    view[i] = binary.charCodeAt(i);
  }
  return buffer;
}

function serializeCreateOptions(
  publicKey: PublicKeyCredentialCreationOptions,
): SerializedCreatePublicKeyOptions {
  return {
    rp: {
      ...(publicKey.rp.id !== undefined ? { id: String(publicKey.rp.id) } : {}),
      name: String(publicKey.rp.name ?? ""),
    },
    user: {
      id: bytesToBase64Url(toBytes(publicKey.user.id)),
      name: String(publicKey.user.name ?? ""),
      displayName: String(publicKey.user.displayName ?? ""),
    },
    challenge: bytesToBase64Url(toBytes(publicKey.challenge)),
    ...(Array.isArray(publicKey.pubKeyCredParams)
      ? {
          pubKeyCredParams: publicKey.pubKeyCredParams.map((param) => ({
            type: String(param.type),
            alg: Number(param.alg),
          })),
        }
      : {}),
    ...(Array.isArray(publicKey.excludeCredentials)
      ? {
          excludeCredentials: publicKey.excludeCredentials.map((cred) => ({
            type: String(cred.type),
            id: bytesToBase64Url(toBytes(cred.id)),
          })),
        }
      : {}),
    ...(publicKey.authenticatorSelection
      ? {
          authenticatorSelection: {
            ...(publicKey.authenticatorSelection.authenticatorAttachment !==
            undefined
              ? {
                  authenticatorAttachment: String(
                    publicKey.authenticatorSelection.authenticatorAttachment,
                  ),
                }
              : {}),
            ...(publicKey.authenticatorSelection.residentKey !== undefined
              ? {
                  residentKey: String(
                    publicKey.authenticatorSelection.residentKey,
                  ),
                }
              : {}),
            ...(publicKey.authenticatorSelection.requireResidentKey !==
            undefined
              ? {
                  requireResidentKey: Boolean(
                    publicKey.authenticatorSelection.requireResidentKey,
                  ),
                }
              : {}),
            ...(publicKey.authenticatorSelection.userVerification !== undefined
              ? {
                  userVerification: String(
                    publicKey.authenticatorSelection.userVerification,
                  ),
                }
              : {}),
          },
        }
      : {}),
    ...(publicKey.attestation !== undefined
      ? { attestation: String(publicKey.attestation) }
      : {}),
    ...(typeof publicKey.timeout === "number" &&
    Number.isFinite(publicKey.timeout) &&
    publicKey.timeout > 0
      ? { timeout: Math.min(600_000, Math.floor(publicKey.timeout)) }
      : {}),
  };
}

function serializeGetOptions(
  publicKey: PublicKeyCredentialRequestOptions,
  mediation?: CredentialMediationRequirement,
): SerializedGetPublicKeyOptions {
  return {
    ...(publicKey.rpId !== undefined ? { rpId: String(publicKey.rpId) } : {}),
    challenge: bytesToBase64Url(toBytes(publicKey.challenge)),
    ...(Array.isArray(publicKey.allowCredentials)
      ? {
          allowCredentials: publicKey.allowCredentials.map((cred) => ({
            type: String(cred.type),
            id: bytesToBase64Url(toBytes(cred.id)),
          })),
        }
      : {}),
    ...(publicKey.userVerification !== undefined
      ? { userVerification: String(publicKey.userVerification) }
      : {}),
    ...(typeof publicKey.timeout === "number" &&
    Number.isFinite(publicKey.timeout) &&
    publicKey.timeout > 0
      ? { timeout: Math.min(600_000, Math.floor(publicKey.timeout)) }
      : {}),
    ...(mediation !== undefined ? { mediation: String(mediation) } : {}),
  };
}

function buildAttestationCredential(
  data: PasskeyCreateResponseData,
): PublicKeyCredential {
  const rawId = base64UrlToArrayBuffer(data.credentialId);
  const clientDataJSON = base64UrlToArrayBuffer(data.clientDataJSON);
  const attestationObject = base64UrlToArrayBuffer(data.attestationObject);
  const authenticatorData = base64UrlToArrayBuffer(data.authenticatorData);
  const publicKey = base64UrlToArrayBuffer(data.publicKeySpki);
  const transports = [...data.transports];

  const response = Object.create(AuthenticatorAttestationResponse.prototype);
  Object.defineProperties(response, {
    clientDataJSON: { value: clientDataJSON, enumerable: true },
    attestationObject: { value: attestationObject, enumerable: true },
    getTransports: {
      value: () => [...transports],
      enumerable: true,
    },
    getAuthenticatorData: {
      value: () => authenticatorData.slice(0),
      enumerable: true,
    },
    getPublicKey: {
      value: () => publicKey.slice(0),
      enumerable: true,
    },
    getPublicKeyAlgorithm: {
      value: () => data.publicKeyAlgorithm,
      enumerable: true,
    },
  });

  const credential = Object.create(PublicKeyCredential.prototype);
  Object.defineProperties(credential, {
    id: { value: data.credentialId, enumerable: true },
    rawId: { value: rawId, enumerable: true },
    type: { value: "public-key", enumerable: true },
    authenticatorAttachment: {
      value: data.authenticatorAttachment,
      enumerable: true,
    },
    response: { value: response, enumerable: true },
    getClientExtensionResults: {
      value: () => ({}),
      enumerable: true,
    },
    toJSON: {
      value: () => ({
        id: data.credentialId,
        rawId: data.credentialId,
        type: "public-key",
        authenticatorAttachment: data.authenticatorAttachment,
        clientExtensionResults: {},
        response: {
          clientDataJSON: data.clientDataJSON,
          attestationObject: data.attestationObject,
          authenticatorData: data.authenticatorData,
          publicKey: data.publicKeySpki,
          publicKeyAlgorithm: data.publicKeyAlgorithm,
          transports: [...transports],
        },
      }),
      enumerable: true,
    },
  });

  return credential as PublicKeyCredential;
}

function buildAssertionCredential(
  data: PasskeyAssertionResponseData,
): PublicKeyCredential {
  const rawId = base64UrlToArrayBuffer(data.credentialId);
  const clientDataJSON = base64UrlToArrayBuffer(data.clientDataJSON);
  const authenticatorData = base64UrlToArrayBuffer(data.authenticatorData);
  const signature = base64UrlToArrayBuffer(data.signature);
  const userHandle = data.userHandle
    ? base64UrlToArrayBuffer(data.userHandle)
    : null;

  const response = Object.create(AuthenticatorAssertionResponse.prototype);
  Object.defineProperties(response, {
    clientDataJSON: { value: clientDataJSON, enumerable: true },
    authenticatorData: { value: authenticatorData, enumerable: true },
    signature: { value: signature, enumerable: true },
    userHandle: { value: userHandle, enumerable: true },
  });

  const credential = Object.create(PublicKeyCredential.prototype);
  Object.defineProperties(credential, {
    id: { value: data.credentialId, enumerable: true },
    rawId: { value: rawId, enumerable: true },
    type: { value: "public-key", enumerable: true },
    authenticatorAttachment: {
      value: data.authenticatorAttachment,
      enumerable: true,
    },
    response: { value: response, enumerable: true },
    getClientExtensionResults: {
      value: () => ({}),
      enumerable: true,
    },
    toJSON: {
      value: () => ({
        id: data.credentialId,
        rawId: data.credentialId,
        type: "public-key",
        authenticatorAttachment: data.authenticatorAttachment,
        clientExtensionResults: {},
        response: {
          clientDataJSON: data.clientDataJSON,
          authenticatorData: data.authenticatorData,
          signature: data.signature,
          ...(data.userHandle ? { userHandle: data.userHandle } : {}),
        },
      }),
      enumerable: true,
    },
  });

  return credential as PublicKeyCredential;
}

export default defineContentScript({
  matches: ["https://*/*"],
  runAt: "document_start",
  allFrames: false,
  world: "MAIN",
  main() {
    if (window !== window.top || location.protocol !== "https:") return;
    if (
      typeof navigator === "undefined" ||
      !navigator.credentials ||
      typeof PublicKeyCredential === "undefined"
    ) {
      return;
    }

    if (passkeyInterceptorInstalled) return;
    passkeyInterceptorInstalled = true;

    const credentialsContainer = navigator.credentials;
    const nativeCreate = CredentialsContainer.prototype.create;
    const nativeGet = CredentialsContainer.prototype.get;
    const nativeIsUVPAA =
      typeof PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable ===
      "function"
        ? PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable.bind(
            PublicKeyCredential,
          )
        : null;
    const nativeIsCMA =
      typeof PublicKeyCredential.isConditionalMediationAvailable === "function"
        ? PublicKeyCredential.isConditionalMediationAvailable.bind(
            PublicKeyCredential,
          )
        : null;

    const pending = new Map<
      string,
      {
        resolve: (msg: BridgeToPageMessage) => void;
        cleanup: () => void;
      }
    >();

    let bridgePort: MessagePort | null = null;
    const handshakePorts = new Set<MessagePort>();
    let bridgeConnected = false;
    const outboundQueue: PageToBridgeMessage[] = [];

    function handleBridgeMessage(
      port: MessagePort,
      event: MessageEvent<unknown>,
    ) {
      const data = event.data as
        | BridgeToPageMessage
        | { channel?: string; direction?: string; kind?: string }
        | null
        | undefined;
      if (
        !data ||
        typeof data !== "object" ||
        data.channel !== PASSKEY_WINDOW_CHANNEL ||
        data.direction !== "bridge-to-page"
      ) {
        return;
      }
      if (data.kind === "connected") {
        if (!bridgeConnected) {
          bridgeConnected = true;
          bridgePort = port;
          for (const candidate of handshakePorts) {
            if (candidate !== port) {
              candidate.onmessage = null;
              candidate.close();
            }
          }
          handshakePorts.clear();
          window.removeEventListener("message", onHandshakeWindowMessage);
          while (outboundQueue.length > 0 && bridgePort) {
            bridgePort.postMessage(outboundQueue.shift()!);
          }
        }
        return;
      }
      const msg = data as BridgeToPageMessage;
      if (typeof msg.id !== "string") return;
      const entry = pending.get(msg.id);
      if (!entry) return;
      pending.delete(msg.id);
      entry.cleanup();
      entry.resolve(msg);
    }

    function sendHandshake() {
      if (bridgeConnected) return;
      const channel = new MessageChannel();
      const port = channel.port1;
      handshakePorts.add(port);
      port.onmessage = (event) => handleBridgeMessage(port, event);
      window.postMessage(
        {
          channel: PASSKEY_WINDOW_CHANNEL,
          direction: "page-to-bridge",
          kind: "connect",
        },
        location.origin,
        [channel.port2],
      );
    }

    function onHandshakeWindowMessage(event: MessageEvent<unknown>) {
      if (
        bridgeConnected ||
        event.source !== window ||
        event.origin !== location.origin
      ) {
        return;
      }
      const data = event.data as
        | { channel?: string; direction?: string; kind?: string }
        | null
        | undefined;
      if (
        data &&
        typeof data === "object" &&
        data.channel === PASSKEY_WINDOW_CHANNEL &&
        data.direction === "bridge-to-page" &&
        data.kind === "bridge-ready"
      ) {
        sendHandshake();
      }
    }

    window.addEventListener("message", onHandshakeWindowMessage);
    sendHandshake();

    function postToBridge(message: PageToBridgeMessage) {
      if (bridgeConnected && bridgePort) {
        bridgePort.postMessage(message);
      } else {
        outboundQueue.push(message);
      }
    }

    function nextRequestId(): string {
      return typeof crypto.randomUUID === "function"
        ? crypto.randomUUID()
        : `${Date.now()}-${Math.random().toString(36).slice(2)}`;
    }

    function sendToBridge(
      message: PageToBridgeMessage,
      options?: { signal?: AbortSignal | undefined; timeoutMs?: number },
    ): Promise<BridgeToPageMessage | null> {
      return new Promise((resolve, reject) => {
        if (options?.signal?.aborted) {
          reject(new DOMException("The operation was aborted.", "AbortError"));
          return;
        }
        let timer: number | undefined;
        const onAbort = () => {
          pending.delete(message.id);
          cleanup();
          postToBridge({
            channel: PASSKEY_WINDOW_CHANNEL,
            direction: "page-to-bridge",
            id: message.id,
            kind: "abort",
          });
          reject(new DOMException("The operation was aborted.", "AbortError"));
        };
        const cleanup = () => {
          if (timer !== undefined) {
            window.clearTimeout(timer);
            timer = undefined;
          }
          options?.signal?.removeEventListener("abort", onAbort);
        };

        options?.signal?.addEventListener("abort", onAbort, { once: true });
        if (options?.timeoutMs !== undefined) {
          timer = window.setTimeout(() => {
            if (pending.delete(message.id)) {
              cleanup();
              resolve(null);
            }
          }, options.timeoutMs);
        }

        pending.set(message.id, { resolve, cleanup });
        postToBridge(message);
      });
    }

    async function checkPassLumaEnabled(): Promise<boolean> {
      try {
        const reply = await sendToBridge(
          {
            channel: PASSKEY_WINDOW_CHANNEL,
            direction: "page-to-bridge",
            id: nextRequestId(),
            kind: "check-enabled",
          },
          { timeoutMs: 400 },
        );
        return Boolean(
          reply && reply.kind === "check-enabled" && reply.enabled,
        );
      } catch {
        return false;
      }
    }

    const hookedCreate: CredentialsContainer["create"] = async function (
      this: CredentialsContainer,
      options?: CredentialCreationOptions,
    ): Promise<Credential | null> {
      if (this !== credentialsContainer || !options?.publicKey) {
        return nativeCreate.call(this, options);
      }
      if (options.signal?.aborted) {
        throw new DOMException("The operation was aborted.", "AbortError");
      }

      let serialized: SerializedCreatePublicKeyOptions;
      try {
        serialized = serializeCreateOptions(options.publicKey);
      } catch {
        return nativeCreate.call(this, options);
      }

      const reply = await sendToBridge(
        {
          channel: PASSKEY_WINDOW_CHANNEL,
          direction: "page-to-bridge",
          id: nextRequestId(),
          kind: "create",
          options: serialized,
        },
        { signal: options.signal },
      );

      if (!reply || reply.kind !== "create") {
        return nativeCreate.call(this, options);
      }
      if (reply.outcome.status === "fallback") {
        return nativeCreate.call(this, options);
      }
      if (reply.outcome.status === "error") {
        throw new DOMException(reply.outcome.message, reply.outcome.name);
      }
      return buildAttestationCredential(reply.outcome.response);
    };

    const hookedGet: CredentialsContainer["get"] = async function (
      this: CredentialsContainer,
      options?: CredentialRequestOptions,
    ): Promise<Credential | null> {
      if (this !== credentialsContainer || !options?.publicKey) {
        return nativeGet.call(this, options);
      }
      if (options.signal?.aborted) {
        throw new DOMException("The operation was aborted.", "AbortError");
      }

      let serialized: SerializedGetPublicKeyOptions;
      try {
        serialized = serializeGetOptions(options.publicKey, options.mediation);
      } catch {
        return nativeGet.call(this, options);
      }

      const reply = await sendToBridge(
        {
          channel: PASSKEY_WINDOW_CHANNEL,
          direction: "page-to-bridge",
          id: nextRequestId(),
          kind: "get",
          options: serialized,
        },
        { signal: options.signal },
      );

      if (!reply || reply.kind !== "get") {
        return nativeGet.call(this, options);
      }
      if (reply.outcome.status === "fallback") {
        return nativeGet.call(this, options);
      }
      if (reply.outcome.status === "error") {
        throw new DOMException(reply.outcome.message, reply.outcome.name);
      }
      return buildAssertionCredential(reply.outcome.response);
    };

    try {
      Object.defineProperty(CredentialsContainer.prototype, "create", {
        value: hookedCreate,
        configurable: true,
        writable: true,
      });
      Object.defineProperty(CredentialsContainer.prototype, "get", {
        value: hookedGet,
        configurable: true,
        writable: true,
      });
    } catch {
      Object.defineProperty(credentialsContainer, "create", {
        value: hookedCreate,
        configurable: true,
        writable: true,
      });
      Object.defineProperty(credentialsContainer, "get", {
        value: hookedGet,
        configurable: true,
        writable: true,
      });
    }

    if (nativeIsUVPAA) {
      try {
        Object.defineProperty(
          PublicKeyCredential,
          "isUserVerifyingPlatformAuthenticatorAvailable",
          {
            value: async () => {
              const nativeAvailable = await nativeIsUVPAA().catch(() => false);
              if (nativeAvailable) return true;
              return checkPassLumaEnabled();
            },
            configurable: true,
            writable: true,
          },
        );
      } catch {
        // Ignore if non-configurable in a hardened browser context.
      }
    }

    if (nativeIsCMA) {
      try {
        Object.defineProperty(
          PublicKeyCredential,
          "isConditionalMediationAvailable",
          {
            value: async () => {
              const nativeAvailable = await nativeIsCMA().catch(() => false);
              if (nativeAvailable) return true;
              return checkPassLumaEnabled();
            },
            configurable: true,
            writable: true,
          },
        );
      } catch {
        // Ignore if non-configurable in a hardened browser context.
      }
    }
  },
});
