# PassLuma

PassLuma is an open-source, zero-knowledge password manager built around client-side encryption, device-bound authentication (`DPoP`), and encrypted multi-device synchronization.

- **License:** [Apache-2.0](LICENSE)
- **Security Policy:** [SECURITY.md](SECURITY.md)
- **Privacy Policy:** [PRIVACY.md](PRIVACY.md)
- **Security Architecture & Audit Scope:** [SECURITY_ARCHITECTURE.md](SECURITY_ARCHITECTURE.md) · [docs/AUDIT_SCOPE.md](docs/AUDIT_SCOPE.md)

> **Status:** PassLuma has not yet completed a formal independent third-party cryptography and application security audit. Do not rely on self-hosted or modified builds without reviewing [SECURITY_ARCHITECTURE.md](SECURITY_ARCHITECTURE.md) and [docs/threat-model.md](docs/threat-model.md).

## Key Security Properties

- **Zero-knowledge client encryption:** Master passwords never leave your device. Argon2id (`m=65536, t=3, p=1`, 16-byte salt) derives the wrapping key; records, notes, cards, IDs, collections, backups, and attachments are encrypted client-side with AES-256-GCM and domain-separated AAD.
- **Device-bound API authentication:** Online sessions use Cognito email OTP, ECDSA P-256 proof-of-possession (`DPoP`) device keys, and optional application-level TOTP step-up.
- **End-to-end encrypted sharing:** P-256 ECDH + ECDSA (`SHA-256`) + HKDF-SHA256 + per-share AES-256-GCM keys with 60-digit Safety Codes and TOFU contact pinning ([ADR 0010](docs/decisions/0010-sharing-center-security-design.md)).
- **Client-encrypted file attachments:** `"PLATT1"` AES-256-GCM blobs stored in private object storage with SHA-256 checksums and presigned URLs ([ADR 0011](docs/decisions/0011-encrypted-attachments-security-design.md)).
- **Local password health + optional breach check:** Strength and reuse analysis runs locally using `@zxcvbn-ts`. Optional breach detection uses Have I Been Pwned k-anonymity (`Add-Padding: true`), sending only a 5-character SHA-1 prefix (toggleable in Settings).
- **Offline unlock:** Previously authorized browsers and mobile devices can unlock their cached encrypted vault offline with the master password.

## Repository Structure

| Path | Purpose |
| :--- | :--- |
| `apps/extension` | WXT / React Chrome, Firefox, and Safari MV3 browser extension (popup, vault workspace, inline autofill, passkeys) |
| `apps/desktop` | Tauri v2 macOS desktop app, Swift Touch ID / Secure Enclave DPoP / Keychain security layer, encrypted SQLite vault, and Apple Safari / AutoFill `.appex` targets |
| `apps/mobile` | Expo / React Native iOS & Android app, native autofill extensions (`native-autofill/`), and iOS Safari Web Extension config (`native-safari/`) |
| `packages/crypto` | Shared Argon2id, AES-256-GCM, recovery proof, sharing, attachment, backup, PIN wrapping, and frozen test vectors |
| `packages/vault-core` | Framework-free universal search, password generator, health rules, CSV importer, and schemas |
| `packages/ui` | Shared Tailwind CSS v4 components and light/dark design tokens |
| `packages/config` | Shared strict TypeScript configuration |
| `services/api` | AWS Lambda API handlers (auth, devices, account management, vault, sync, sharing, attachments) |
| `services/sync-hub` | Cloudflare Durable Object WebSocket nudge relay (never handles plaintext or vault data) |
| `services/icons` | Cloudflare Worker icon service |
| `infrastructure/terraform/modules` | Reusable AWS Terraform modules (reference architecture; environment state/configs are kept private) |
| `scripts` | Reproducible Firefox AMO packaging (`package-firefox-amo.mjs`) and Safari Web Extension resource sync (`sync-safari-extension-resources.mjs`) |
| `tests` | HTTP integration, manifest security, Firefox AMO smoke, and Playwright Chromium E2E test suites |
| `docs` | API contract (`openapi.yaml`), cryptography protocol, threat model, protocol ADRs, and audit scope |

## Local Development

Requirements: **Node 24 LTS** (or 26), **pnpm 12.21.0**, and no AWS credentials for local checks (Rust / Xcode required only for native macOS builds).

```sh
pnpm install --frozen-lockfile
pnpm check
pnpm dev:api
```

In another terminal:

```sh
curl -fsS http://127.0.0.1:4310/api/v1/health
# {"status":"ok"}
```

### Browser Extension (Chrome, Firefox, Safari)

```sh
pnpm build
# Chrome:  load apps/extension/.output/chrome-mv3 via chrome://extensions (Developer mode -> Load unpacked)
# Firefox: load apps/extension/.output/firefox-mv3 via about:debugging
```

For live development, run `pnpm dev:extension` (Chrome) or `pnpm dev:firefox` (Firefox). To build reproducible Firefox AMO archives, run `pnpm package:firefox`.

### Desktop App (macOS)

```sh
pnpm build:desktop
pnpm test:desktop:rust
```

### Mobile App

Copy `apps/mobile/.env.example` to `apps/mobile/.env.development.local` with your development backend settings (public build-time values only; never commit real API keys or secrets). Native `ios/` and `android/` folders are generated via Expo prebuild.

### Automated Verification

```sh
pnpm check                                       # Typecheck, lint, unit tests, builds, manifest & health checks
pnpm exec playwright install chromium --no-shell # One-time browser download
pnpm test:browser                                # End-to-end Chromium suite
pnpm audit --audit-level=high                    # Dependency vulnerability audit
```

DynamoDB Local integration tests can be run with an isolated loopback instance:

```sh
pnpm --filter @passluma/crypto build
pnpm --filter @passluma/api build
PASSLUMA_TEST_DYNAMODB=http://127.0.0.1:8000 node --test services/api/device-access.integration.mjs
PASSLUMA_TEST_DYNAMODB=http://127.0.0.1:8000 node --test services/api/sync.integration.mjs
PASSLUMA_TEST_DYNAMODB=http://127.0.0.1:8000 PASSLUMA_TEST_VAULT_SYNC=1 node --test services/api/vault.integration.mjs
```

## Contributing & Security

- Please read [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) before opening a pull request.
- Report security vulnerabilities privately following [SECURITY.md](SECURITY.md) — **never open a public issue for a security bug**.
- The Diceware generator bundles the Electronic Frontier Foundation's long word list under CC BY 4.0 ([EFF word list](https://www.eff.org/files/2016/07/18/eff_large_wordlist.txt)).

## Trademarks & Licensing

Source code in this repository is licensed under [Apache-2.0](LICENSE). Per Section 6 of Apache-2.0, the license does not grant permission to use the **PassLuma** name, logos, or trademarks.
