# Login import fidelity and HTTP autofill

An unlocked vault owner can preview, correct and import login CSVs locally. The preview reports ignored columns, skipped rows and values stored as fallback fields. Bounded validation rejects oversized records instead of shortening passwords or verification keys. Import appends records in an encrypted batch. Exact duplicates are skipped by default and checked again before the local write. Distinct records remain separate and existing records are never overwritten by CSV import.

Keep separate email, username and alternate username values, explicit website lists, collection labels and optional per-login TOTP setup data in encrypted credential records. Existing records read without a conversion. New data syncs as ciphertext and can be exported in encrypted backups. Update all browsers reading a shared development vault before saving these fields, since older releases reject unknown plaintext keys. Keep an encrypted backup before testing upgrades. A rollback to an older reader requires restoring a pre-upgrade backup or removing the new fields with the updated reader first.

Manual fill accepts explicitly saved HTTP and HTTPS origins. A bare hostname defaults to HTTPS. Matching includes scheme, hostname and port for every explicitly saved website. Fill still requires the active tab, the same document and form, and same-origin submission. Automatic save prompts retain their existing HTTPS permission model. HTTP form traffic is unencrypted.

Verify with synthetic export fixtures, malformed rows, repeats and near-duplicates, an HTTP IP-and-port browser test, and RFC 6238 verification-code vectors. Check encrypted backup and existing-record compatibility. Non-login item types and settings absent from CSV require other transfer formats.
