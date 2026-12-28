# PassLuma Privacy Policy

**Effective date:** December 8, 2026 (`https://passluma.com/privacy`)  
**Privacy contact:** `support@passluma.com`

PassLuma is built on a zero-knowledge architecture. Your master password, derived vault encryption keys, recovery phrase, saved passwords, notes, and TOTP secrets are encrypted and decrypted locally on your browser and are never transmitted in plaintext to PassLuma servers.

## 1. Zero-Knowledge Vault Data

- All encryption keys are derived locally from your master password using Argon2id inside the Chrome extension.
- Vault records, backups, and sync updates leave your browser only as authenticated ciphertext (`AES-256-GCM`) bound with per-item associated data.
- PassLuma servers store opaque encrypted vault payloads (`vaults` and `vault_sync`) and cannot read, index, or recover your plaintext credentials or master password.

## 2. Information We Collect and Process

When you enroll an account and connect to the PassLuma cloud service, we process only the minimum data needed to authenticate your account, protect access across browsers, and synchronize encrypted ciphertext:

| Category                        | Exact Data Processed                                                                                                                                                              | Purpose                                                                                                                                                                                                             |
| ------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Account identity**            | Email address and Cognito user ID (`sub`)                                                                                                                                         | Send one-time email sign-in verification codes, issue account session tokens, and send security notifications when a new browser is approved or recovered.                                                          |
| **Enrolled browser metadata**   | Browser public key (ECDSA P-256), device label/type, approval state, and per-device most recent gateway IP address, platform (`User-Agent` summary), and UTC session timestamp    | Enforce device-bound proof-of-possession (`DPoP`), show enrolled devices in **Settings → Account & devices**, allow revoking unfamiliar browsers, and include location/platform context in new-device email alerts. |
| **Encrypted vault & sync logs** | Encrypted vault metadata envelope, opaque encrypted item payloads (logins, passkeys, notes, payments, personal info, IDs, collections), revision counters, and idempotency keys | Back up and synchronize your encrypted vault across approved browsers. |
| **Encrypted file attachments** | Client-side AES-256-GCM encrypted binary blobs stored in private Amazon S3 buckets with SHA-256 checksums, plus byte/count quota metadata | Store and synchronize encrypted file attachments without server access to plaintext files or filenames. |
| **Encrypted sharing & links** | User sharing public-key bundles (P-256 ECDH/ECDSA), opaque encrypted shared item payloads, wrapped share keys, share audit events, and 24-hour encrypted one-time share link ciphertext | Enable end-to-end encrypted item sharing between PassLuma accounts and one-time links whose decryption key remains in the URL fragment. |
| **Abuse & bot prevention**      | Short-lived hashed email rate-limit/challenge entries in DynamoDB (auto-expired via TTL) and optional Cloudflare Turnstile verification tokens when human verification is enabled | Protect email sign-in/sign-up endpoints against automated abuse and OTP flooding.                                                                                                                                   |
| **Operational service logs**    | API Gateway request status logs and Lambda error telemetry (no decrypted vault data, passwords, or query secrets)                                                                 | Reliability monitoring, abuse detection, and incident response.                                                                                                                                                     |

## 3. Information PassLuma Does Not Collect

PassLuma does **not**:

- Collect or transmit your master password, plaintext logins, notes, TOTP secrets, or unwrapped vault keys.
- Record or upload your browser history or the websites you visit for autofill/save prompts.
- Fetch external third-party website favicons (icons are generated locally from saved metadata to prevent leaking visited domains).
- Use advertising SDKs, behavioral analytics trackers, or cross-site tracking pixels.
- Sell or rent user data, or use user data for targeted advertising, profiling, or creditworthiness determinations.

## 4. Local Browser Storage & Extension Permissions

- **IndexedDB & Extension Storage:** Stores your encrypted local vault cache, public non-secret device metadata, and your non-secret last signed-in account ownership hint (OAuth access/refresh tokens are kept volatile in `chrome.storage.session` only and cleared on browser restart). Optionally, if you enable **Keep unlocked for 14 days**, the derived storage key for local offline unlock persists for up to 14 days until expiry, lock, or sign-out.
- **Website access (`https://*/*`), `activeTab`, and `scripting`:** Used strictly on-demand inside the browser to detect login forms, offer autofill, open the inline search picker (`inline-search.html`), offer to save newly submitted credentials locally, and support client-side WebAuthn passkeys (`passkey-page.js` / `passkey-prompt.html`).

- **Context menus:** Adds the “Fill with PassLuma” action to editable fields. Frame selection is temporary and used locally for autofill.
- **Password history:** Generator history is encrypted in browser session storage. Previous passwords for edited logins are encrypted on this browser. These histories are local to the browser.

## 5. Data Retention and Deletion

- **Temporary device approval & email challenge records:** Expire automatically via DynamoDB TTL (short-lived email auth challenges and 14-day device approval windows).
- **Synced change history:** Retains encrypted mutations cleanly alongside item tombstones for up to 35 days so offline browsers can reconcile changes.
- **Account deletion:** You can request account deletion directly from **Settings → Account & devices**. Requesting deletion immediately signs out all sessions and disables the account, followed by automated permanent removal of your profile, device keys, encrypted vault, sync log, sharing records, S3 attachments, and Cognito account after a 30-day retention window.
- **Operational API access logs:** Retained up to 90 days in production CloudWatch Logs, then automatically expired.

## 6. Third-Party Infrastructure Processors

- **Amazon Web Services (AWS):** Hosts authentication (Cognito), email delivery (SES), API Gateway, Lambda compute, KMS key encryption, S3 encrypted attachment storage, and DynamoDB storage in the configured region (default `ap-south-1`).
- **Cloudflare Turnstile (optional, when configured by the deployment):** Verifies browser human-presence checks during email authentication start (`https://challenges.cloudflare.com/turnstile/v0/siteverify`).

- **Have I Been Pwned Pwned Passwords (optional, enabled by default and toggleable in Settings):** Checks saved passwords for known public breaches using k-anonymity (`https://api.pwnedpasswords.com/range/{prefix}` with `Add-Padding: true`). Only the first 5 characters of a locally computed SHA-1 hash are sent; plaintext passwords, full hashes, usernames, and website domains never leave your device.

Password strength, reuse, and pattern analysis run strictly locally inside your browser using a locally bundled password-strength engine (`zxcvbn`). You can disable k-anonymity breach checks anytime in **Settings** for 100% offline Password Health auditing.

## 7. Contact

For privacy requests or questions about this policy, contact `support@passluma.com`. For security vulnerability reports, see [SECURITY.md](SECURITY.md).
