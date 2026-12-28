# Vault controls and settings cleanup

Date: 2026-11-28

## Contract

The vault opens directly to Logins (`vault.html`). Do not place Get Started navigation inside the vault sidebar (legacy `#welcome` links open Logins); instead, first extension install (`chrome.runtime.onInstalled` with `reason === "install"`) opens a standalone onboarding page (`get-started.html`) with toolbar-pinning guidance and setup checklist links. Remove the internal cache diagnostics card from Settings. Keep backup and sync controls accessible. Hide revoked browsers in the authorized-device list without changing backend revocation or inventory retention.

New master-password setup, password change, and backup export validation require 10+ characters with offline `zxcvbn` score `>= 3/4` and confirmation inputs; existing legacy 8+ character vaults remain unlockable. Password change is supported for both local-only and synced cloud vaults.

Checkbox selection replaces the page heading and add/import actions with a count, Delete, and clear-selection control. Row clicks still open the credential editor. Confirmation snapshots only visible selected items and their edit tokens. Cancellation does not mutate data. Selection clears when switching list filters.

## Mutation and failure rules

Deletion uses the existing authorized delete command and its transactional edit-token comparison. Process confirmed items sequentially; stop at the first error. Remove successful items from the local list and selection, preserving failed and unprocessed items. Never retry automatically. Block dialog dismissal and duplicate confirmation while processing. The existing error banner reports failure; uncertain transport outcomes ask the user to refresh before retrying.

No backend, schema, authentication, encryption-format, or audit changes are needed. Removing items locally after confirmed deletion avoids decrypting the entire vault after each item. Existing sync continues to reconcile external updates.

## Verification and rollout

Verify types, lint, crypto unit tests, build, and focused Chromium vault flows. Cover backup minimum, removed page/status card, selection count and clearing, cancellation, single and multiple deletion, partial failure and retry, blocked dismissal during deletion, and mobile overflow. Inspect revoked-device filtering independently.

The focused browser run uses `PASSLUMA_TEST_VAULT_CONTROLS_ONLY=1 node --test tests/e2e/vault-ui.test.mjs`; remaining broad popup/autofill scenarios continue in the default run.

Rebuild and reload the extension. No migration or server deployment is required. Roll back the UI and shared validation changes if necessary; stored vaults and backups remain compatible. Independent review is required before completion.
