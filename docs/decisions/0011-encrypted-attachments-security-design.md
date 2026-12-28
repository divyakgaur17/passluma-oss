# Phase 3 Security Design & Threat Model: Encrypted File Attachments

Date: 2026-11-30
Status: Accepted (Phase 3 — Section 16)

## 1. Scope and Security Objectives

PassLuma Encrypted File Attachments allow users to attach sensitive files (PDFs, passport scans, driving licences, software licence files, private certificates, recovery documents, images) to supported vault items while preserving PassLuma's strict zero-knowledge guarantees.

### Non-Negotiable Security Guarantees
1. **100% client-side authenticated encryption before upload**: Neither Lambda nor Amazon S3 ever receives plaintext file bytes, plaintext filenames, or MIME types.
2. **Safe nonce & key isolation**: Every attachment uses a dedicated CSPRNG 256-bit AES-GCM key (`fileKey`) and 12-byte random nonce (`fileNonce`) generated once per immutable attachment upload, eliminating multi-message $(key, nonce)$ collision risk and avoiding S3 blob re-uploads during `vaultKey` rotation.
3. **Encrypted metadata & cross-device synchronization**: Filenames, declared MIME types, plaintext byte sizes, SHA-256 digests, and `fileKey` are stored exclusively inside the parent item's AES-256-GCM `RecordEnvelopeV1` (`attachments?: VaultAttachmentRefV1[]`), inheriting full item revision AAD binding, reader-version gating (`VAULT_READER_PROTOCOL_VERSION = 2`), and encrypted sync.
4. **Private S3 storage & short-lived presigned URLs**: S3 buckets enforce `BlockPublicAcls`, `BlockPublicPolicy`, `IgnorePublicAcls`, `RestrictPublicBuckets`, `BucketOwnerEnforced`, SSE-S3 encryption at rest, TLS-only transport, and short-lived presigned URLs (`120s` upload bound to exact `ContentLength` + `ChecksumSHA256`, `60s` download).
5. **Enforced size limits & quotas**: Strict per-file limit (`10 MiB` plaintext), per-item attachment count limit (`10` attachments), and per-account storage quota (`100 MiB` default) enforced both locally and transactionally in DynamoDB.
6. **Zero active rendering or execution in privileged extension contexts**: Uploaded files (including PDFs, HTML, SVG, XML, JS, certificates, and executables) are **never** navigated to, framed (`<iframe>`, `<embed>`, `<object>`), or executed inside `chrome-extension://` pages. Extraction uses download-only `application/octet-stream` (`<a download>`) with strict filename sanitization, plus optional raster-only bitmap re-encoding (`image/png`, `image/jpeg`, `image/webp` magic-byte verified and redrawn via `<canvas>` to `<img>`) with SVG explicitly excluded.

---

## 2. Cryptographic Format

### 2.1 Encrypted Blob Envelope (`AttachmentCiphertextV1`)
For plaintext file bytes `P` (`1 <= |P| <= 10,485,760` bytes = `10 MiB`):
1. Compute `plaintextSha256 = toBase64Url(SHA-256(P))`.
2. Generate `attachmentId = "att_" + crypto.randomUUID().replaceAll("-", "")`.
3. Generate 256-bit `fileKey = randomBytes(32)` and 96-bit `fileNonce = randomBytes(12)`.
4. Construct AAD:
   `UTF8(JSON.stringify(["passluma-attachment-blob", 1, attachmentId, P.byteLength, plaintextSha256]))`.
5. Encrypt `C = AES-256-GCM(fileKey, fileNonce, P, AAD)` (`|C| = |P| + 16`).
6. Assemble binary wire blob:
   `BlobBytes = ASCII("PLATT1") (6B) || fileNonce (12B) || C (|P| + 16B)`.
7. Compute `ciphertextSha256 = toBase64Url(SHA-256(BlobBytes))` and `ciphertextBytes = BlobBytes.byteLength`.

On download/read:
1. Verify `BlobBytes.byteLength === ciphertextBytes` and `SHA-256(BlobBytes) === ciphertextSha256` **before** decryption.
2. Verify 6-byte magic header `"PLATT1"`, extract `fileNonce`, decrypt with `fileKey` and expected AAD `["passluma-attachment-blob", 1, attachmentId, sizeBytes, plaintextSha256]`.
3. Verify `P.byteLength === sizeBytes` and `SHA-256(P) === plaintextSha256`.

### 2.2 Encrypted Item Reference (`VaultAttachmentRefV1`)
Stored inside `CredentialRecordPlaintext.attachments` (`schema: 1` with v2 reader gate) and `VaultItemCommonV2.attachments` (`schema: 2`, max `MAX_ITEM_ATTACHMENTS = 10`, excluded from `COLLECTION` records):
```ts
export type VaultAttachmentRefV1 = {
  attachmentId: string;       // /^att_[A-Za-z0-9_-]{16,64}$/
  fileName: string;           // sanitized, 1..255 UTF-8 bytes
  mimeType: string;           // normalized safe token, 1..128 ASCII chars
  sizeBytes: number;          // 1..10_485_760
  ciphertextBytes: number;    // sizeBytes + 34
  plaintextSha256: string;    // 43-char base64url
  ciphertextSha256: string;   // 43-char base64url
  fileKey: string;            // 43-char base64url (32-byte AES-256-GCM key)
  createdAt: string;          // ISO-8601 timestamp
};
```
- **Reader compatibility**: Adding `attachments` to a `schema: 1` login causes `recordRequiresReaderVersion` to return `2`, raising `VAULTS_TABLE.minReaderVersion` to `2` atomically on sync push while leaving legacy v1 logins without `attachments` byte-for-byte unchanged.
- **Search isolation**: `universal-search.ts` indexes only sanitized `fileName` (non-secret label) or excludes attachment bytes/keys completely; `fileKey` and hashes are never indexed.

---

## 3. Storage, Synchronization & API Architecture

### 3.1 Browser IndexedDB (`passluma-vault` v5)
- `vault-store.ts` upgrades IndexedDB from version `4` to `5`, adding object store `"attachments"` with `keyPath: ["ownerKey", "attachmentId"]`:
  `{ ownerKey, vaultId, attachmentId, ciphertextBytes, ciphertextSha256, bytes: Uint8Array, cloudCommitted: boolean, updatedAt }`.
- Plaintext file bytes are **never** written to IndexedDB or `chrome.storage`.
- Local-vault mode enforces the same `10 MiB` file limit and `100 MiB` owner quota directly in `vault-store.ts`.
- Permanent item deletion, attachment removal, device revocation (`purgeRevokedVault`), and account purge delete associated `"attachments"` records immediately.

### 3.2 Cloud lifecycle

The client requests a reservation for an attachment ID and its parent item ID. DynamoDB charges the full ciphertext size and creates the pending row in one transaction. The account quota includes pending, ready, committed, and deleting objects. An upload URL is valid for 120 seconds and signs the exact content length, SHA-256 checksum, and `If-None-Match` header.

The browser PUT writes ciphertext to `attachments-staging/<subject>/<vaultId>/<attachmentId>.bin`. Completion checks the staged length and checksum, copies the verified object to the private `attachments/` prefix, and marks the reservation ready. The service publishes the ready attachment in the same DynamoDB transaction as the encrypted parent-item sync update. Other browsers can obtain a download URL once that transaction commits. Legacy committed objects keep their original keys.

The encrypted item and the local blob are saved together in IndexedDB. Cloud vault uploads require an online cloud configuration and a valid session. If a reservation expires before the item syncs, the local record and encrypted blob stay available. The user can remove the expired attachment or save a local copy and attach it again.

Removing an attachment or permanently deleting its parent schedules the attachment for deletion in the same transaction as the item change. Attachment IDs and their parent item IDs are visible to the service for this purpose. Names, MIME types, plaintext hashes, file keys, and contents remain encrypted. The cleanup worker blocks new download URLs at the deletion transition, waits out in-flight copy operations, and retries deleting both S3 objects. It releases quota once and only after S3 cleanup succeeds. Signed download URLs already issued expire within 60 seconds.

Pending uploads time out after 15 minutes. Ready uploads time out after seven days. A sparse DynamoDB index and a one-minute EventBridge schedule drive cleanup. S3 independently expires staged objects after one day, including late PUTs. Account removal covers both storage prefixes. Environments retaining disabled sync storage keep the cleanup schedule.

### 3.3 Deployment and verification

Deploy the table index, bucket lifecycle policy, and Lambda worker before distributing the updated extension. Older extension builds can read existing committed files. New uploads and removal of published attachments require the updated client. The direct delete route can still cancel a reservation. Keep the cleanup schedule active while any reserved objects remain. Existing orphaned committed objects require reconciliation against the current encrypted vault records before removal.

Verify cross-browser upload, download, permanent item deletion, interrupted upload, and worker retry against the development bucket before production rollout. Use a synthetic vault and verify that the browser signs the required PUT headers and that only ciphertext reaches S3.

---

## 4. Threat Model

| Threat | Mitigation & Verification | Residual Risk |
| :--- | :--- | :--- |
| **Malicious PDF/HTML/SVG/JS execution inside extension (`XSS` / privilege escalation)** | Never render attachments in `<iframe>`, `<embed>`, `<object>`, or top-level extension tabs; SVG excluded from image preview; raster previews (`PNG`/`JPEG`/`WEBP`) verify magic bytes and transcode via `<canvas>` to `<img>`; downloads force `application/octet-stream` + sanitized `<a download>`. | Once a user saves a decrypted file to their OS filesystem and opens it in an external viewer, OS/viewer security applies. |
| **S3 bucket misconfiguration or storage breach** | All 4 S3 Public Access Blocks enabled, `BucketOwnerEnforced`, TLS-only policy, short-lived presigned URLs (`60–120s`), and client-side `AES-256-GCM` encryption with 256-bit keys stored only inside encrypted vault records. | Ciphertext byte lengths and upload timestamps are observable to an AWS operator with S3/DynamoDB read access. |
| **Ciphertext substitution or truncation in S3** | Both `ciphertextSha256` and `plaintextSha256` plus exact sizes and `attachmentId` are bound in the encrypted item record and AES-GCM AAD; tampered S3 objects fail SHA-256 and GCM authentication before bytes reach UI. | An attacker with S3 write access could delete objects (denial of service), mitigated by S3 IAM scoping and versioning/backups if enabled. |
| **Quota exhaustion / storage abuse** | Reservations hold account quota immediately. Signed PUTs bind the size and checksum, and the staged prefix expires. | Ready reservations charge quota until item sync or expiry. |
| **Filename path traversal or bidi spoofing** | `sanitizeAttachmentFileName` strips `/`, `\`, NUL/control characters, Unicode bidi overrides (`U+202A..U+202E`, `U+2066..U+2069`), leading dots, and reserved device names (`CON`, `NUL`, etc.). | None within extension or browser download manager. |
| **Orphaned attachments on item deletion or duplicate aliasing** | Permanent deletion queues a durable cloud cleanup with the item mutation. The worker retries S3 cleanup and quota release. | An offline deletion stays local until the item mutation syncs. Pre-existing orphans have no reliable server-side parent mapping. |
