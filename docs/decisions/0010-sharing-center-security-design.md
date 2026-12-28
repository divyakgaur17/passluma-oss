# Phase 3 Security Design & Threat Model: End-to-End Encrypted Sharing Center

Date: 2026-11-30
Status: Accepted (Phase 3 — Section 15)

## 1. Scope and Security Objectives

PassLuma Sharing Center enables end-to-end encrypted (E2EE) sharing of individual vault items between verified PassLuma users with zero server-side plaintext access.

### Functional Scope
- Share individual vault items (`LOGIN`, `SECURE_NOTE`, `PAYMENT_CARD`, `BANK_ACCOUNT`, `UPI_ACCOUNT`, `PERSONAL_IDENTITY`, `ADDRESS`, `GOVERNMENT_ID`, `WIFI_CREDENTIAL`, `SSH_KEY`, `API_KEY`, `SOFTWARE_LICENSE`, `CUSTOM_ITEM`).
- Recipient lookup and invitation workflow.
- Incoming shares and outgoing shares workspaces.
- Read-only (`read`) and collaborative edit (`edit`) permissions.
- Explicit accept or decline of incoming invitations.
- Immediate revocation of shared access.
- Tamper-evident sharing history / audit timeline per share.
- Optional expiration timestamps enforced both cryptographically (AAD + signature) and server-side.
- Extensible envelope domain tags (`scope: "item"`) so shared collections and shared vaults can be added in a subsequent release without breaking item-level shares.

### Non-Negotiable Security Guarantees
1. **Zero-knowledge backend**: AWS API Gateway, Lambda, DynamoDB, and CloudWatch never receive plaintext vault items, titles, item types, per-share symmetric keys, or user private keys.
2. **Standard Web Crypto primitives only**: Zero custom cryptographic algorithms. Uses NIST P-256 ECDH (`{ name: "ECDH", namedCurve: "P-256" }`), ECDSA (`{ name: "ECDSA", namedCurve: "P-256", hash: "SHA-256" }`), HKDF-SHA256, AES-256-GCM (`tagLength: 128`), and SHA-256 via `crypto.subtle` across Chrome MV3 (`minimum_chrome_version: "123"`) and Node 24.
3. **Public-key substitution resistance**: Senders verify and pin recipient Safety Fingerprints (`SHA-256` over canonical identity bindings); silent server-side public key changes trigger a hard key-change warning blocking automatic wrapping. Recipients verify sender ECDSA signatures and sender Safety Fingerprints before trusting shared items.
4. **Cryptographic & server-side permission and expiry enforcement**: `permission` (`read` | `edit`), `expiresAt`, `shareKeyVersion`, and `itemRevision` are bound in both AES-256-GCM AAD and the author's ECDSA signature, and independently enforced in DynamoDB conditional transactions.
5. **Honest revocation disclosure**: Creating or revoking a share explicitly discloses that revoking access blocks future reads and edits on the server and removes active recipient access, but cannot erase secrets a recipient has already viewed or copied while authorized.

---

## 2. Cryptographic Protocol

### 2.1 User Sharing Identity & Keyring (`SharingIdentityV1`)
Each user maintains a versioned asymmetric identity (`keyVersion >= 1`):
- **Key-agreement keypair**: P-256 ECDH (`kty: "EC", crv: "P-256"`).
- **Signing keypair**: P-256 ECDSA (`kty: "EC", crv: "P-256"`).
- **Self-binding signature**: `signingPrivateKey` signs canonical JSON:
  `["passluma-sharing-identity-sig-v1", issuer, subject, keyVersion, encryptionPublicJwk, signingPublicJwk]`.
- **Safety Fingerprint**:
  `SHA-256(UTF8(JSON.stringify(["passluma-sharing-fingerprint-v1", subject, normalizedEmail, keyVersion, encryptionPublicJwk, signingPublicJwk])))`
  Formatted both as a 60-digit (12 × 5) numeric **Safety Code** for out-of-band voice/chat comparison and a compact Base32 key ID.
- **Encrypted private keyring custody**:
  Private PKCS#8 keys across all `keyVersion`s of a user's sharing identity are encrypted in a `SharingKeyringEnvelopeV1` using the user's `vaultKey` (`AES-256-GCM`, 12-byte random nonce) with AAD:
  `["passluma-sharing-keyring", 1, issuer, subject, vaultId, vaultKeyVersion]`.
  Rotating `vaultKey` re-wraps the sharing keyring under `vaultKeyVersion + 1`. Rotating the sharing identity increments `sharingKeyVersion + 1` while retaining prior private keys in the keyring so existing shares remain decryptable until re-keyed.

### 2.2 Per-Share Item Encryption (`ShareKey` + `AES-256-GCM`)
Every shared item uses an independent CSPRNG 256-bit `shareKey` (`randomBytes(32)`):
- Plaintext is validated via `validateVaultRecordPlaintext` (stripping owner-private `collectionIds` and local `attachments` references so owner collection graphs do not leak).
- Encrypted with `AES-256-GCM` (12-byte CSPRNG nonce) and AAD:
  `["passluma-shared-item", 1, shareId, ownerSubject, shareKeyVersion, itemRevision, permission, expiresAt ?? 0]`.

### 2.3 Ephemeral-Static ECDH Key Wrapping (`WrappedShareKeyV1`)
To wrap `shareKey` for a participant (`targetSubject`, `targetKeyVersion`, `targetEncryptionPublicKey`):
1. Generate a single-use ephemeral P-256 ECDH keypair `(ephPriv, ephPub)`.
2. Compute 32-byte raw ECDH shared secret `Z = ECDH(ephPriv, targetEncryptionPublicKey)`. Reject all-zero output; zero `Z` immediately after HKDF import.
3. Derive a non-extractable `AES-256-GCM` wrapping key via `HKDF-SHA256`:
   - `salt`: `UTF8("PassLuma-share-wrap-v1")`
   - `info`: `UTF8(JSON.stringify(["passluma-share-wrap", 1, shareId, shareKeyVersion, ownerSubject, targetSubject, targetKeyVersion, targetEncryptionThumbprint]))`
4. Encrypt `shareKey` (32 bytes) with a fresh 12-byte nonce and AAD:
   `["passluma-share-key-aad", 1, shareId, shareKeyVersion, ownerSubject, targetSubject, permission, expiresAt ?? 0]`.
5. Output `{ version: 1, targetKeyVersion, targetThumbprint, ephemeralPublicKey: ephPubJwk, nonce, wrappedKey }`.

The owner wraps `shareKey` both for `recipientSubject` (`recipientWrappedKey`) and for `ownerSubject` (`ownerWrappedKey`) so all authorized devices of the owner can manage and rotate the share without storing unencrypted share keys.

### 2.4 Author Manifest Signature & Tamper Detection
Every share creation, edit, permission change, or key rotation is signed by `authorSubject` (`ownerSubject` on create/permission/rotation; `ownerSubject` or `recipientSubject` on `edit` item updates) using ECDSA P-256 (`SHA-256`) over:
```json
[
  "passluma-share-manifest-v1",
  shareId,
  ownerSubject,
  recipientSubject,
  shareKeyVersion,
  itemRevision,
  permission,
  expiresAt,
  authorSubject,
  encryptedItemNonce,
  encryptedItemCiphertextSha256,
  recipientEncryptionThumbprint
]
```
Clients verify:
1. If `authorSubject === ownerSubject`, verify against `ownerSigningPublicKey`.
2. If `authorSubject === recipientSubject`, require `permission === "edit"`, `itemRevision > 1`, and verify against `recipientSigningPublicKey`.
3. Any server-side modification of `permission`, `expiresAt`, `itemRevision`, `shareKeyVersion`, or `encryptedItem` fails both ECDSA verification and AES-GCM AAD authentication.

### 2.5 Trusted Contact Pinning (`TrustedSharingContacts`)
Inside encrypted `browser.storage.local` (sealed under `vaultKey` with AAD `["passluma-sharing-pins", 1, issuer, subject, vaultId, vaultKeyVersion]`):
- Stores `{ [recipientSubject]: { email, keyVersion, encryptionThumbprint, signingThumbprint, safetyFingerprint, verifiedAt } }`.
- When looking up a recipient whose returned public key thumbprint differs from a previously pinned thumbprint, the UI blocks submission with a prominent key-change warning until the user explicitly re-verifies the new Safety Fingerprint out-of-band.

---

## 3. Data Model (`SHARING_TABLE`)

Provisioned as `passluma-<env>-sharing` (`PAY_PER_REQUEST`, SSE, PITR, Deletion Protection):
- Partition key: `pk` (`S`), Sort key: `sk` (`S`), TTL attribute: `ttlExpiresAt` (`N`).
- Key patterns (all strongly consistent `ConsistentRead: true`, zero table scans):
  1. `pk = "USER#" + subject`, `sk = "IDENTITY"`: current public keys, `keyVersion`, `selfSignature`, owner-only `encryptedKeyring`, `updatedAt`.
  2. `pk = "USER#" + subject`, `sk = "IDENTITY#v" + keyVersion`: immutable historical public key record.
  3. `pk = "SHARE#" + shareId`, `sk = "META"`: canonical share state (`ownerSubject`, `recipientSubject`, `status`, `permission`, `expiresAt`, `shareKeyVersion`, `itemRevision`, `encryptedItem`, `ownerWrappedKey`, `recipientWrappedKey`, `ownerSigningPublicKey`, `recipientSigningPublicKey`, `authorSubject`, `signature`, timestamps).
  4. `pk = "SHARE#" + shareId`, `sk = "EVENT#" + isoTimestamp + "#" + eventId`: append-only sharing audit history (`invited`, `accepted`, `declined`, `item_updated`, `permission_updated`, `key_rotated`, `revoked`).
  5. `pk = "USER#" + ownerSubject`, `sk = "OUTGOING#" + shareId`: transactional outgoing edge pointer.
  6. `pk = "USER#" + recipientSubject`, `sk = "INCOMING#" + shareId`: transactional incoming edge pointer.

Account deletion (`account-deletion.ts`) queries `pk = "USER#" + subject`, revokes/cleans outgoing and incoming share pointers, and purges `USER#<subject>` rows.

---

## 4. API Contract (Vault Lambda — `passluma/vault.access` + Active Device DPoP)

All sharing endpoints require Cognito JWT (`passluma/vault.access`), active device ES256 DPoP proof, TOTP step-up when enrolled (`every_sign_in`), and `X-PassLuma-Reader-Version: 2`:

| Route | Method | Authorization & Behavior |
| :--- | :--- | :--- |
| `/api/v1/sharing/identity` | `GET` | Returns caller's own `SharingIdentity` + `encryptedKeyring` (`404` if not yet enrolled). |
| `/api/v1/sharing/identity` | `PUT` | `Idempotency-Key`. Publishes initial (`keyVersion = 1`) or rotated (`keyVersion = prev + 1`) public key bundle + `encryptedKeyring`, verifying `selfSignature`. |
| `/api/v1/sharing/recipient/lookup` | `POST` | Rate-limited (`20 / 15m` per caller). Resolves `email` via Cognito `AdminGetUser`, fetches `USER#<sub >/IDENTITY`, returns public key bundle (`404 recipient_sharing_unavailable` if absent or self). Never returns `encryptedKeyring`. |
| `/api/v1/sharing/shares` | `GET` | Returns `{ incoming, outgoing }` shares for `auth.subject` (omitting `ownerWrappedKey` on incoming shares and revoking/hiding ciphertext on revoked/declined/expired shares for recipients). |
| `/api/v1/sharing/shares` | `POST` | `Idempotency-Key`. Creates `SHARE#<id>` (`status = "pending"`), outgoing/incoming edges, and `"invited"` history event. |
| `/api/v1/sharing/shares/{shareId}/respond` | `POST` | `Idempotency-Key`. Recipient-only (`status === "pending"`, non-expired). `decision: "accept" | "decline"`; on accept, attaches verified `recipientSigningPublicKey`. |
| `/api/v1/sharing/shares/{shareId}/item` | `PATCH` | `Idempotency-Key`. Owner (`status` in `pending|accepted`) or Recipient (`status === "accepted"` AND `permission === "edit"`, non-expired). Conditional `expectedItemRevision` check prevents lost updates (`409 share_revision_conflict`). |
| `/api/v1/sharing/shares/{shareId}/access` | `PATCH` | `Idempotency-Key`. Owner-only. Updates `permission`, `expiresAt`, and optionally rotates `shareKeyVersion` (`ownerWrappedKey`, `recipientWrappedKey`, `encryptedItem`, `signature`). |
| `/api/v1/sharing/shares/{shareId}/revoke` | `POST` | `Idempotency-Key`. Owner-only (or recipient leave). Atomically sets `status = "revoked"`, clears `recipientWrappedKey`, and appends `"revoked"` history event. |
| `/api/v1/sharing/shares/{shareId}/history` | `GET` | Owner or recipient participant. Returns chronological sharing history events. |

---

## 5. Threat Model

| Threat | Mitigation & Verification | Residual Risk |
| :--- | :--- | :--- |
| **Public-key substitution (MITM by compromised server/DB)** | Safety Fingerprint (`SHA-256` over subject, email, keyVersion, and public keys) displayed before sharing; explicit verification checkbox + encrypted TOFU pin store blocks unacknowledged key changes; sender identity email resolved from Cognito `sub` and bound to ECDSA signature. | Users who click through fingerprint verification without out-of-band confirmation trust the server's initial key response on first contact (mitigated after first pin). |
| **Backend or DynamoDB compromise** | Item plaintexts are encrypted under random 256-bit `shareKey`; `shareKey` is ECDH-wrapped; user private keys are encrypted under `vaultKey`. Zero plaintext titles, types, or secrets exist in DynamoDB or logs. | Participant graph (`ownerSubject`, `recipientSubject`), timestamps, permissions, and approximate ciphertext sizes are visible to the server. |
| **Permission escalation (`read` -> `edit`) or expiry stripping** | Server enforces `permission === "edit"` and `expiresAt > now` inside DynamoDB `ConditionExpression`; `permission` and `expiresAt` are bound in AES-GCM AAD and ECDSA manifest signature, so clients reject tampered metadata or unauthorized recipient signatures. | A malicious recipient with `read` access can copy plaintext manually into their own vault while authorized. |
| **Post-revocation access & secret retention** | Revocation atomically sets `status = "revoked"`, deletes `recipientWrappedKey` on the server, blocks `/shares` ciphertext delivery to the recipient, and purges cached incoming shares on recipient sync. UI prominently warns that already-copied secrets cannot be remotely erased; owners should rotate downstream website passwords after revoking untrusted recipients. | Any secret viewed or copied by a recipient prior to revocation remains known to that recipient. |
| **Account enumeration via `/recipient/lookup`** | Requires authenticated active device DPoP + per-subject sliding-window rate limit (`20 / 15m`); returns uniform `404 recipient_sharing_unavailable` whether an email is unregistered or has not enabled sharing. | A targeted caller within rate limits can learn whether a known email has an active PassLuma sharing identity. |
| **Replay or rollback of shared item edits** | Monotonic `itemRevision` and `shareKeyVersion` enforced via DynamoDB `ConditionExpression` and bound into AES-GCM AAD + ECDSA signature; clients track last observed `(shareKeyVersion, itemRevision)` per `shareId` and reject regressions. | Before a recipient's first fetch of a share, they rely on the owner's initial signed revision. |


## One-time sharing links

The sender can see their active links and revoke an unopened link in Sharing Center. The list returns an opaque reference and expiry. Only the recipient URL contains the decryption secret. Claim and revocation both remove the same ciphertext record, so whichever commits first wins. The server enforces link ownership with the sender's index row inside the revocation transaction.

Permanent account removal preserves the sender or recipient index until the corresponding share is revoked or its metadata is confirmed absent. Transient database errors leave the account pending removal and retain the information the scheduled worker needs to retry.
