# PassLuma Security Review & Audit Scope

This document summarizes what independent security auditors, academic reviewers, and grant evaluators should focus on when reviewing PassLuma.

## Recommended Review Scope

| Priority | Component | Focus Areas |
| :--- | :--- | :--- |
| **P0** | `packages/crypto` | Argon2id KDF bounds (`m=65536, t=3, p=1`), AES-256-GCM AAD domain separation, nonce budgets, recovery key derivation (HKDF + Ed25519), backup v1/v2 invariance, E2EE sharing (P-256 ECDH/ECDSA), `"PLATT1"` attachment wire format, and frozen vectors (`vectors.test.ts`). |
| **P0** | `services/api` | Cognito JWT verification, scope enforcement, ECDSA P-256 DPoP replay prevention & body/query hashing, TOTP step-up binding, DynamoDB conditional revisions & `minReaderVersion` HTTP `426` gating, sharing ACLs, presigned S3 upload/download validation, and account deletion cleanup. |
| **P0** | `apps/extension` | Chrome/Firefox/Safari MV3 background worker/page trust boundary, message sender authorization (`popup`, `vault`, `account`, content scripts), strict CSP, Safari native-messaging host allowlists, safe Markdown rendering, autofill top-frame HTTPS gating, CVV/PIN exclusion, WebAuthn passkey bridge, and lock-state memory/DOM clearing. |
| **P1** | `apps/desktop` | Tauri v2 IPC boundary and strict CSP (`lib.rs`, `native-bridge.ts`), macOS Touch ID / Secure Enclave DPoP / Data Protection Keychain custody (`PassLumaMacSecurity.swift`, `macos_security.rs`), encrypted SQLite storage (`db.rs`), E2EE attachments/sharing/QR pairing, `PassLumaSafariExtension` native message allowlisting (`SafariWebExtensionHandler.swift`), and `PassLumaMacAutofill` (`MacCredentialProviderViewController.swift`). |
| **P1** | `apps/mobile` | Secure Enclave / Android Keystore DPoP key custody, SQLite encrypted storage, biometric & Argon2id PIN unlock (`pin-wrap.ts`), App Attest / Play Integrity attestation wiring, native autofill extensions (`native-autofill/`), iOS Safari extension packaging (`native-safari/`), and sync retry/rollback safety. |
| **P2** | `services/sync-hub`, `services/icons`, `infrastructure/terraform/modules` | Room token validation, non-leakage of vault data/domains, IAM least privilege, S3 encryption/public-access blocks, DynamoDB PITR & deletion protection. |

## Core Reference Documents

- [Security Architecture](../SECURITY_ARCHITECTURE.md)
- [Cryptography Protocol](cryptography.md)
- [Threat Model](threat-model.md)
- [API Contract](api.md) · [OpenAPI Spec](openapi.yaml)
- [Protocol ADRs](decisions/) — [0004 (Vault Protocol)](decisions/0004-phase3-vault-protocol.md), [0010 (E2EE Sharing)](decisions/0010-sharing-center-security-design.md), and [0011 (Encrypted Attachments)](decisions/0011-encrypted-attachments-security-design.md)

## Known Boundaries & Honest Disclosures

- Server-visible metadata includes email/Cognito `sub`, enrolled device public keys/labels, timing, IP/User-Agent metadata, ciphertext sizes, revision counters, and sharing participant graphs (`ownerSubject`, `recipientSubject`).
- Revoking a share blocks future server access and clears active recipient access, but cannot erase secrets a recipient already viewed or copied while authorized.
- Out-of-scope for testing: live production DoS, brute-force load against AWS/Cloudflare endpoints, and third-party services.

## Reporting Findings

Please follow [SECURITY.md](../SECURITY.md) (GitHub Private Vulnerability Reporting or `support@passluma.com`). Validated findings are fixed transparently and credited publicly with the researcher's permission.
