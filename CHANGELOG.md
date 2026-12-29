# Changelog

## 2026-12-29 — Security, Mobile Encryption & Documentation Alignment

- **iOS AutoFill catalog encryption (`F-05`):** Encrypted iOS AutoFill catalog metadata (`autofill-catalog.enc`) with Apple CryptoKit AES-256-GCM using a 256-bit key stored in the shared App Group Keychain (`com.passluma.app.autofill.catalog-key`), removing legacy plaintext catalog/index files on sync and wipe while keeping a one-time upgrade read fallback.
- **Android & Dev Terraform parity:** Synced `apps/mobile/android/app/build.gradle` to `1.0.4` (`versionCode 10`) and aligned non-destructive dev Terraform parity (`email_auth` 15s timeout, `dynamodb:BatchWriteItem` IAM permissions for account management and account removal).
- **Documentation cleanup:** Updated active docs and trackers to reflect December 2026 production status and removed superseded pre-launch historical trackers/research notes.

## 2026-12-28 — Chrome v1.1.2, iOS v1.0.4 & Production Hardening

- **Chrome Web Store `v1.1.2`:** Added default password manager control (`privacy` permission + Settings toggle), MV3 `use_dynamic_url` WebAuthn/inline-search fixes, modal event isolation, `Sec-WebSocket-Protocol` Sync Hub auth, `ExtensionErrorBoundary`, and 16/16 Playwright E2E passing.
- **iOS `v1.0.4` (Build 10) submitted to App Store Connect:** Added branded PassLuma AutoFill splash, instant QuickType fills, Snapchat duplicate-save suppression, synchronous `Last used` persistence, Hot Updater RSA-SHA256 signed OTA support, and Apple App Attest + in-app Turnstile.
- **Security & Performance Remediation (`SEC-1`–`SEC-40`, `PERF-1`–`PERF-16`):** Keyless zero-knowledge pending email invites, strict sharing & email rate limits, SSRF-hardened `services/icons`, WebAuthn `UV` truthfulness, Android signing-cert-pinned `AutofillService` and DAL-verified Passkey provider, OWASP Argon2id bounds, mobile Argon2id PIN KDF, DynamoDB conflict retries, `BatchGetItem`/`BatchWriteItem` batching, and supply-chain CVE overrides (`pnpm audit --audit-level=high` clean).
- **Open-source release workflow:** Added `scripts/sync-to-oss.py` (`pnpm sync:oss`) for mirroring public packages/apps/services to `passluma-oss` with leak gating.

## 2026-12-20 to 2026-12-23 — Mobile App, Real-Time Sync Hub, 4-Tier Sharing & HIBP

- Shipped the Expo iOS/Android mobile app (`apps/mobile`) with native iOS AutoFill (`ASCredentialProviderViewController`), Android `AutofillService` & `CredentialProviderService`, Face ID / biometric recovery, PIN unlock, QR device pairing, encrypted SQLite vault + native CryptoKit/Kotlin bulk decrypt, Collections, Password Health, Password Generator with history, `For you` hub, and Notifications.
- Launched Cloudflare Durable Objects Sync Hub (`services/sync-hub`, `wss://sync.passluma.com`) for sub-second vault and sharing nudges, plus privacy-hardened icon proxy (`services/icons`, `icons.passluma.com`).
- Expanded E2EE Sharing to 4 permission tiers (`Full access`, `Can edit`, `Can view`, `Can autofill`), co-owner management, automatic SES share invitation emails, and `https://passluma.com/shared` recipient handoff.
- Added optional Have I Been Pwned k-anonymity compromised-password checks (`5`-char SHA-1 prefix + `Add-Padding: true`) and multi-field login autofill with custom fields.

## 2026-11-30 — Universal Vault, E2EE Sharing & Encrypted Attachments

- Implemented all 14 universal encrypted record types (`LOGIN`, `SECURE_NOTE`, `PAYMENT_CARD`, `BANK_ACCOUNT`, `UPI_ACCOUNT`, `PERSONAL_IDENTITY`, `ADDRESS`, `GOVERNMENT_ID`, `WIFI_CREDENTIAL`, `SSH_KEY`, `API_KEY`, `SOFTWARE_LICENSE`, `CUSTOM_ITEM`, `COLLECTION`) plus WebAuthn `PASSKEY` records with `minReaderVersion` HTTP 426 protection.
- Shipped E2EE Sharing Center (P-256 ECDH/ECDSA, 60-digit Safety Codes, TOFU pinning), `"PLATT1"` client-encrypted S3 attachments, Notifications Center, local `@zxcvbn-ts` Password Health, encrypted item revision history, and multi-manager CSV import/export.

## 2026-11-25 — Foundation (Phases 1–4)

- Implemented Phase 4 password management UI and shared packages (`@passluma/vault-core`, `@passluma/ui`), Phase 3 zero-knowledge `@passluma/crypto` protocol, Phase 2 passwordless Cognito email-OTP + ECDSA P-256 DPoP device sessions + KMS TOTP step-up + account deletion, and initial AWS Terraform infrastructure.
