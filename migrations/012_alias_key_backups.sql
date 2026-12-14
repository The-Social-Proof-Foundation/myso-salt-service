-- A browser's ML-DSA-65 device key (an on-chain address alias of the account), encrypted under
-- a key derived from a passkey's PRF output. The service only ever sees ciphertext. It lets an
-- account without its phrase sign on a new browser after the network stops accepting zkLogin.
-- One per account; the alias key signs every write.
CREATE TABLE IF NOT EXISTS alias_key_backups (
    user_identifier TEXT PRIMARY KEY,
    address VARCHAR(66) NOT NULL,
    alias_address VARCHAR(66) NOT NULL,
    credential_id TEXT NOT NULL,
    passkey_rp_id TEXT,
    prf_salt TEXT NOT NULL,
    ciphertext TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
