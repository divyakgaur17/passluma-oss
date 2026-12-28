# Phase 3 encrypted vault protocol, envelopes, and recovery proof

This record freezes the Phase 3 cryptographic envelopes, Argon2id bounds, nonce budget, backup format, and zero-exposure recovery proof prior to credential-record and sync implementation.

## 1. Key hierarchy and domain separation

- **Vault encryption key (`vaultKey`):** 256-bit random AES-256-GCM key generated on the client (`crypto.getRandomValues(new Uint8Array(32))`), imported as non-extractable in the extension service worker once unwrapped. `keyVersion` starts at `1`.
- **Master password wrapping (`keyEnvelope` v1):**
  - `@noble/hashes` `argon2idAsync` (v19), default profile `m = 65536` (64 MiB), `t = 3`, `p = 1`, `dkLen = 32`, random 16-byte salt.
  - Passwords are UTF-8 encoded without normalization; inputs > 1,024 UTF-8 bytes or containing lone UTF-16 surrogates are rejected before derivation. New setups, password changes, and backup exports require at least 10 Unicode code points and offline `@zxcvbn-ts/core` strength score `>= 3/4` (existing legacy 8+ character vaults remain unlockable and upgradable).
  - Wrapping uses AES-256-GCM with a random 12-byte nonce, 16-byte tag, and canonical AAD:
    `UTF-8(JSON.stringify(["passluma-vault-key", 1, issuer, subject, vaultId, keyVersion]))`.
  - An active registered browser can change a synced master password directly when the vault has a browser sign-in verifier. The client signs the account, vault, current revision and key version, replacement envelope, and replacement verifier with the existing password-derived Ed25519 key under the `passluma-password-change` domain. The API verifies the proof alongside the device signature and existing authenticator policy. The conditional write replaces the envelope and verifier together and advances the revision. Older clients and vaults without a verifier retain the recent email sign-in path.
- **User-held recovery key (`recoveryEnvelope` v1 & recovery proof):**
  - New cloud vaults and new local-to-cloud upgrades start with a master-password envelope. In Settings → Recovery, a user can generate a key, save it, then activate it by verifying their saved copy and master password. They can also replace it or turn off cloud recovery. These changes use the current account session with active device proof and authenticator verification when enrolled. Existing recovery keys remain usable until replaced or turned off. If an older migration created a key that the user never saved, the user can replace it in Settings.
  - Client generates a 256-bit random recovery secret (displayed as 52 uppercase Base32 characters in 4-character groups, never uploaded or persisted unencrypted).
  - HKDF-SHA-256 (`salt = UTF-8("PassLuma-recovery-v1")`) derives two independent keys:
    1. `recoveryWrapKey` (`info = UTF-8("passluma-recovery-wrap-v1:" + issuer + ":" + subject + ":" + vaultId + ":v" + keyVersion)`): 256-bit AES-GCM key wrapping `vaultKey` with AAD `UTF-8(JSON.stringify(["passluma-vault-recovery", 1, issuer, subject, vaultId, keyVersion]))`.
    2. `recoveryAuthSeed` (`info = UTF-8("passluma-recovery-auth-v1:" + issuer + ":" + subject)`): 32-byte seed imported as an Ed25519 PKCS8 private signing key. Only its public coordinate `recoveryPublicKey` (43-char base64url JWK `x`) is uploaded to the server.
  - **Total-device-loss recovery proof:** After fresh email sign-in (and TOTP verification if `authenticatorState = "enrolled"`), the replacement device requests a 2-minute challenge (`POST /api/v1/vault/recovery/challenge`), signs `"PassLuma recovery device v1\n" + challenge` with its new non-extractable P-256 device key, signs `"PassLuma recovery device v1\n" + challenge + "\n" + candidateDeviceId` with `recoveryAuthSeed`, and submits both to `POST /api/v1/vault/recovery/enroll`. Neither the recovery secret nor `recoveryWrapKey` leaves the browser, and a DynamoDB dump of `recoveryPublicKey` cannot forge a recovery proof or unwrap `recoveryEnvelope`.

## 2. Record encryption, nonce budget, and parameter bounds

- **Credential record envelope (`v1`):**
  - AES-256-GCM with fresh 96-bit CSPRNG nonce per write, 16-byte tag, and AAD:
    `UTF-8(JSON.stringify(["passluma-vault-record", 1, issuer, subject, vaultId, itemId, keyVersion, clientRevision]))`.
  - Plaintext JSON `{ schema: 1, title, url, username, password, notes, favorite, custom, updatedAt }` stays inside ciphertext; local IndexedDB and future server metadata retain only `itemId`, `revision`, `keyVersion`, `updatedAt`, and ciphertext length.
- **Nonce collision budget and rotation:** Under NIST SP 800-38D, random 96-bit nonces keep collision probability ≤ 2^-32 up to 2^32 encryptions under one 256-bit `vaultKey`. Clients cap per-`keyVersion` encryptions at 1,000,000 operations before requiring `keyVersion` rotation via `POST /api/v1/vault/rotate-key` (staged batch re-encryption into `#v<next>` followed by atomic metadata cutover and recovery envelope regeneration).
- **Malicious-input and KDF parameter ceilings:** Before allocating Argon2id memory or decrypting any cloud/local/backup envelope, the client and API validate:
  - `version === 1`, `kdf === "argon2id"`, `kdfVersion === 19`
  - `16384 <= m <= 131072` (16–128 MiB), `1 <= t <= 6`, `1 <= p <= 2`
  - `salt` = 16 bytes, `nonce` = 12 bytes, `wrappedKey` = 48 bytes (32-byte key + 16-byte GCM tag)
  - Encrypted backups bound total size ≤ 10 MiB, item count ≤ 10,000, and verify an authenticated manifest (`itemCount`, `itemIdsDigest`) and every item decryption before mutating local vault storage.

## 3. Encrypted vault transfer and local cache

- **Existing local envelopes (`v1`):** Backwards-compatible local envelopes (`["passluma-local-vault-key", 1, issuer, subject]`) continue unlocking locally offline.
- **Synced vault cache (`v2`):** Approved additional browsers call `GET /api/v1/vault` with a valid device session + DPoP proof, prompt for the existing master password, verify/unwrap `vaultKey` locally, and persist the wrapped local cache—never creating a divergent vault for an account that already initialized one.
- **Worker-owned memory & auto-lock:** The extension background service worker holds the unwrapped vault key in memory. The normal inactivity timeout defaults to five minutes. If the user opts in at password unlock, extension IndexedDB stores a non-extractable password-derived wrapping key until a fixed 14-day deadline. The worker checks the deadline before resuming and uses a browser alarm for expiry cleanup. The saved unlock is removed on manual lock, sign-out, or vault purge and invalidated by a different password envelope. Anyone with access to the browser profile during the window can open the vault.
