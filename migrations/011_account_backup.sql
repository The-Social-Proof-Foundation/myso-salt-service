-- Verified recoverable backup of an account's phrase key. Onboarding is complete only once one
-- exists: a passkey-wrapped vault that round-tripped (fetched, unwrapped, re-derived to the phrase
-- member) or a recovery phrase the user confirmed. The phrase key signs the record, so only the
-- device holding the key can mark it verified. iCloud Keychain sync never counts.
ALTER TABLE accounts
    ADD COLUMN IF NOT EXISTS backup_method TEXT CHECK (backup_method IN ('passkey', 'phrase')),
    ADD COLUMN IF NOT EXISTS backup_verified_at TIMESTAMPTZ,
    ADD CONSTRAINT accounts_backup_complete CHECK ((backup_method IS NULL) = (backup_verified_at IS NULL));
