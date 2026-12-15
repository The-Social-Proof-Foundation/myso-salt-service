-- A rotated recovery phrase's ML-DSA-65 key, recorded once it proved it is an on-chain address
-- alias of the account, so the phrase alone finds the account again (`/account/lookup`). Lookup
-- re-checks the alias on chain, so a key removed from the account's aliases stops working.
CREATE TABLE IF NOT EXISTS account_phrase_aliases (
    phrase_public_key BYTEA PRIMARY KEY,
    user_identifier TEXT NOT NULL REFERENCES accounts(user_identifier) ON DELETE CASCADE,
    aliases_object_id VARCHAR(66) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS account_phrase_aliases_user_idx ON account_phrase_aliases (user_identifier);
