# Security Policy

## Reporting a Vulnerability

Please report security vulnerabilities privately rather than opening a public issue:

- **GitHub Private Vulnerability Reporting:** Use the **Security → Advisories → Report a vulnerability** workflow on the repository.
- **Security Contact:** `support@passluma.com`

Please include:

- Affected component and version (extension version, commit/release tag, or API deployment environment).
- Reproduction steps, security impact, and sanitized proof-of-concept evidence (never share real user credentials, OAuth tokens, recovery phrases, or private device keys).

## Response Targets

- Initial acknowledgment: within 3 business days.
- Triage and remediation plan: communicated after reproducibility and severity are confirmed.
- Coordinated disclosure: we ask reporters to allow reasonable remediation time before public disclosure so users can receive extension updates via Chrome Web Store and backend updates in production.

## Supported Scope

- PassLuma browser extensions for Chrome, Firefox, and Safari (`apps/extension`)
- PassLuma macOS desktop app and native Apple extensions (`apps/desktop`)
- PassLuma iOS & Android mobile app and native autofill/passkey extensions (`apps/mobile`)
- Shared cryptography and vault-core packages (`packages/crypto`, `packages/vault-core`)
- PassLuma AWS backend handlers, Cloudflare edge services (`services/api`, `services/sync-hub`, `services/icons`), and Terraform stack (`infrastructure/terraform`)

Out-of-scope testing includes denial-of-service / brute-force load against shared infrastructure, social engineering, and automated vulnerability scanning of third-party services (AWS Cognito, SES, Cloudflare Turnstile).

## Security Design & Policies

- [Threat model](docs/threat-model.md)
- [Cryptography protocol](docs/cryptography.md)
- [Privacy policy](PRIVACY.md)
- [Security architecture](SECURITY_ARCHITECTURE.md)

Use only synthetic credentials during local development and automated testing.
