# Recovery, security email, and sync visibility

## Outcome and scope

Recovery follows an introduction, account email verification when signed out,
recovery-key entry, and existing authenticator verification. The popup uses a
400 × 600 CSS-pixel frame with scrolling where needed. Cloud vault pages expose
sync state beside credentials, including pending changes and failures.

## Rules and states

- Email authenticates the account; only the master password or recovery key can
  decrypt the vault. Existing device proofs, TOTP, and account isolation remain.
- Intro → key entry → recovering → unlocked. Cancel clears key/code inputs.
  Lost-key help directs users to an existing browser; it never deletes data.
- Existing signed-in recovery is allowed without an extra email round trip.
- Sync keeps its existing encrypted queue, conflict rules, retry, and atomic
  snapshot application. A first download is not presented as a completed empty
  vault. Failed sync retains local data and offers retry.
- IP comes only from API Gateway's sourceIp, never forwarded headers. Historical
  IPs cannot be backfilled. New activity is visible after a verified request.
- Cognito verification emails use PassLuma branding. The custom sender
  decrypts Cognito codes with its dedicated KMS key and sends them through SES. Security notices include server-observed IP, platform and time;
  no credentials, recovery key, or vault contents enter email.

## Verification and failure handling

Verify popup bounds, recovery intro/cancel/lost-key paths, negative recovery,
existing browser enrollment checks, encrypted sync persistence, first-download
visibility, and server IP validation. Email delivery failures must not roll back
successful browser registration. Duplicate attempts remain subject to existing
rate limits and conditional writes. Offline unlock continues to work.

## Rollout and rollback

Build and test before rollout. Deploy backend activity producers and inventory
reader together, then reload the extension in each browser. Deploy the encrypted email sender with its invoke permission and KMS grant;
retain Cognito OTP verification behavior. Do not reset or
migrate vault data. Rollback code/UI independently; keep encrypted local queues.
Live cross-browser verification requires the user's installed profiles unlocked.

## Evidence and decisions

Observed 2026-11-28: deployed device/account Lambdas lack activity fields;
deployed vault activity omits IP. Cloud sync table is populated. User requested
recovery email, taller popup, IP visibility and cross-browser password access.
No change to cryptographic recovery semantics or destructive reset is authorized.

## Verification evidence (2026-11-28)

Type checking, ESLint, 102 unit tests, encrypted sync queue persistence,
cross-browser account lifecycle, recovery UI and popup dimensions passed locally.
Terraform validate and a scoped plan succeeded. The initial health adapter test
was sandbox-blocked; it passed outside the sandbox. Independent review corrected
recovery failure cleanup, first-sync loading, and the email OTP trigger choice.

Live read-only inspection confirmed old deployed code omitted IP recording and
inventory fields. The cloud sync table contained 2,562 metadata/item/log entries;
this is not a password count. Both installed Brave profiles use the same build
folder. Their running workers and actual downloaded passwords are not verified.

User approved deployment on 2026-11-28 after automatic review identified the
shared AWS changes and Cognito refresh-token lifetime change (1 to 14 days).
The scoped Terraform apply succeeded: 8 resources added, 9 changed, 0 destroyed.
Cognito reports the encrypted sender configured and 14-day refresh tokens with
USER_AUTH preserved. Vault/device/sync routes return 401 without authentication.
A real email sign-in request returned 200 and issued a challenge; inbox receipt
and installed-browser sync remain separate verification steps.
Security notices are best effort: a failed SES call is logged, without retry.
Code-email sending fails visibly to Cognito rather than claiming delivery.

The live sender invocation decrypted the Cognito code successfully, then exposed
an SES sandbox permission requirement for the verified recipient identity. The
sender policy now accepts an explicit `security_email_recipient_identity_arns`
allowlist (no wildcard identities), alongside the sender identity, and retains
`ses:FromAddress`. Configure this allowlist for each verified pilot recipient.
SES production access remains disabled; wider email rollout is not complete.

Final live verification: the exact-recipient permission correction applied
successfully (0 added, 3 policies changed, 0 destroyed). A second real EMAIL_OTP
request returned 200; its encrypted sender invocation completed in 954 ms with
no errors, proving code decryption and SES acceptance. Device enrollment,
account management, vault and sender functions are Active/Successful and their
CodeSha256 values match the packaged builds. Inbox receipt was not inspected.
Reload PassLuma in both installed Brave profiles, then unlock and verify sync.
The browser tool blocks chrome-extension pages, so installed-profile password
visibility remains unverified; no alternate access mechanism was used.
