# Contributing to PassLuma

Thanks for your interest in contributing to PassLuma!

## Security Vulnerabilities

**Do not report security issues in public GitHub issues or pull requests.** Follow [SECURITY.md](SECURITY.md) to disclose vulnerabilities privately.

## Development Setup

1. Install Node 24 LTS (or 26) and pnpm 12.21.0 (`npm install -g pnpm@12.21.0`).
2. Install dependencies: `pnpm install --frozen-lockfile`.
3. Run the baseline check before and after changes: `pnpm check`.
4. Never commit real credentials, emails, API keys, `.env` files, or local vault exports. Use synthetic test data (`@example.com`) only.

## Pull Requests

- Keep PRs focused and small.
- Update relevant unit/E2E tests and documentation when behavior, schemas, or API contracts change.
- Changes affecting `packages/crypto`, authentication, device proofs, sync integrity, sharing, or attachments require explicit security review and updated test vectors where applicable.
- Ensure `pnpm check` passes locally before requesting review.

## Licensing & Contributions

Contributions submitted to this repository are licensed under the [Apache License 2.0](LICENSE), unless explicitly agreed otherwise in writing.

By opening a pull request, you certify that:

1. You created the contribution yourself (or have the right to submit it under Apache-2.0).
2. Your contribution does not include confidential material, third-party copyrighted assets without compatible licensing, or unattributed code.
3. For substantive changes, please include a `Signed-off-by: Name <email>` line (Developer Certificate of Origin, DCO 1.1) in your commit message.
