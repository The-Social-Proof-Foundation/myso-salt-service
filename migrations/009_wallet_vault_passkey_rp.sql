-- Relying party used when the PRF wrap was created (e.g. mysocial.network vs localhost).
ALTER TABLE wallet_vaults
    ADD COLUMN IF NOT EXISTS passkey_rp_id TEXT;
