import {
  DEFAULT_ARGON2ID_PARAMS,
  deriveArgon2idKeyBytes,
  setArgon2idProvider,
  type Argon2idProvider,
} from "@passluma/crypto";
import QuickCrypto, { install as installQuickCrypto } from "react-native-quick-crypto";

export type CryptoRuntimeStatus = {
  hasSubtleCrypto: boolean;
  hasNativeArgon2id: boolean;
};

let initialized = false;

const nativeQuickCryptoArgon2id: Argon2idProvider = (
  password,
  salt,
  params,
) =>
  new Promise<Uint8Array>((resolve, reject) => {
    QuickCrypto.argon2(
      "argon2id",
      {
        message: password,
        nonce: salt,
        memory: params.m,
        passes: params.t,
        parallelism: params.p,
        tagLength: 32,
        version: params.kdfVersion,
      },
      (err, result) => {
        if (err) {
          reject(err);
          return;
        }
        resolve(new Uint8Array(result.buffer, result.byteOffset, result.byteLength));
      },
    );
  });

/**
 * Strips `undefined` own properties emitted by react-native-quick-crypto's Nitro
 * `JSIConverter<JWK>::toJSI` bridge so `crypto.subtle.exportKey("jwk", ...)`
 * matches standard WebCrypto semantics (`Object.keys(jwk)` and `"d" in jwk`).
 */
function patchExportKeyJwkSanitizer(): void {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle || typeof subtle.exportKey !== "function") return;
  const originalExportKey = subtle.exportKey.bind(subtle);
  const patchedExportKey = (async (
    format: KeyFormat,
    key: CryptoKey,
  ): Promise<ArrayBuffer | JsonWebKey> => {
    const exported = await originalExportKey(
      format as Parameters<typeof originalExportKey>[0],
      key,
    );
    if (
      format === "jwk" &&
      exported &&
      typeof exported === "object" &&
      !Array.isArray(exported) &&
      !(exported instanceof ArrayBuffer)
    ) {
      const cleaned: Record<string, unknown> = {};
      for (const [prop, val] of Object.entries(
        exported as Record<string, unknown>,
      )) {
        if (val !== undefined) {
          cleaned[prop] = val;
        }
      }
      return cleaned as JsonWebKey;
    }
    return exported;
  }) as SubtleCrypto["exportKey"];

  try {
    subtle.exportKey = patchedExportKey;
  } catch {
    try {
      Object.defineProperty(subtle, "exportKey", {
        value: patchedExportKey,
        configurable: true,
        writable: true,
      });
    } catch {
      // Fall back to @passluma/crypto's normalizeP256PublicKeyJwk handling
    }
  }
}

/**
 * Installs `react-native-quick-crypto` (`globalThis.crypto.subtle` + OpenSSL C++ Nitro)
 * and registers native async Argon2id (`64 MiB, t=3, p=1` off the JS thread) with `@passluma/crypto`.
 */
export function initMobileCryptoRuntime(): CryptoRuntimeStatus {
  if (!initialized) {
    installQuickCrypto();
    patchExportKeyJwkSanitizer();
    setArgon2idProvider(nativeQuickCryptoArgon2id);
    initialized = true;
  }
  return {
    hasSubtleCrypto: typeof globalThis.crypto?.subtle?.encrypt === "function",
    hasNativeArgon2id: initialized && typeof QuickCrypto.argon2 === "function",
  };
}

/**
 * Benchmarks 64 MiB Argon2id (`DEFAULT_ARGON2ID_PARAMS`) on the current device
 * and verifies 32-byte key output. Target: < 500ms on mid-range mobile devices.
 */
export async function benchmarkNativeArgon2id(): Promise<{
  durationMs: number;
  byteLength: number;
}> {
  initMobileCryptoRuntime();
  const start = Date.now();
  const salt = new Uint8Array(16).fill(0x42);
  const key = await deriveArgon2idKeyBytes(
    "passluma-mobile-benchmark-vector",
    salt,
    DEFAULT_ARGON2ID_PARAMS,
  );
  const byteLength = key.byteLength;
  key.fill(0);
  return {
    durationMs: Date.now() - start,
    byteLength,
  };
}
