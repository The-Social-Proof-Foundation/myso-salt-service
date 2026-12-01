-- One account per person. Social accounts (Google/Apple) are the 1-of-2 multisig
-- {zkLogin member, phrase Ed25519 member}; phrase accounts are the phrase key's own address.
-- `user_identifier` is the session subject every other table keys on:
-- `iss:sub` for social accounts, `wallet:<address>` for phrase accounts.
CREATE TABLE IF NOT EXISTS accounts (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    kind TEXT NOT NULL CHECK (kind IN ('social', 'phrase')),
    user_identifier TEXT NOT NULL UNIQUE,
    zklogin_iss TEXT,
    zklogin_sub TEXT,
    zklogin_address_seed TEXT,
    address VARCHAR(66) NOT NULL UNIQUE,
    phrase_public_key BYTEA NOT NULL UNIQUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (zklogin_iss, zklogin_sub),
    CHECK (
        (kind = 'social' AND zklogin_iss IS NOT NULL AND zklogin_sub IS NOT NULL AND zklogin_address_seed IS NOT NULL)
        OR (kind = 'phrase' AND zklogin_iss IS NULL AND zklogin_sub IS NULL AND zklogin_address_seed IS NULL)
    )
);
