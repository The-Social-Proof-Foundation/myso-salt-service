//! Account addresses and the phrase-key signatures that register and look them up.
//!
//! A Google/Apple account is the 1-of-2 multisig {zkLogin member, phrase member}, weights 1,
//! threshold 1, zkLogin first. Member order is part of the address; the TS and Swift SDKs build
//! the same address from the same inputs (shared vectors in the tests below).
//!
//! A phrase account's address is the phrase key's own address.
//!
//! The phrase key is ML-DSA-65, so accounts keep authorizing once the network requires
//! post-quantum authorization.

use anyhow::{bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use myso_crypto::mldsa65::MlDsa65VerifyingKey;
use myso_crypto::Verifier as _;
use myso_sdk_types::{
    Bn254FieldElement, MlDsa65PublicKey, MlDsa65Signature, MultisigCommittee, MultisigMember,
    MultisigMemberPublicKey, ZkLoginPublicIdentifier,
};

pub(crate) const MLDSA65_FLAG: u8 = 0x07;

/// A phrase member key (ML-DSA-65).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PhraseKey(Box<MlDsa65PublicKey>);

impl PhraseKey {
    /// Parse stored or submitted key bytes (1952 bytes, a valid ML-DSA-65 key).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != MlDsa65PublicKey::LENGTH {
            bail!(
                "phrasePublicKey must be {} bytes (ML-DSA-65), got {}",
                MlDsa65PublicKey::LENGTH,
                bytes.len()
            );
        }
        let key = MlDsa65PublicKey::from_bytes(bytes).expect("length checked");
        MlDsa65VerifyingKey::new(&key)
            .map_err(|_| anyhow::anyhow!("phrasePublicKey is not an ML-DSA-65 key"))?;
        Ok(Self(Box::new(key)))
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_ref().as_ref()
    }

    /// Short stable id (rate-limit keys): the first 16 bytes of SHA-256(key), hex.
    pub fn id(&self) -> String {
        use sha2::{Digest, Sha256};
        hex::encode(&Sha256::digest(self.as_bytes())[..16])
    }

    fn multisig_member(&self) -> MultisigMemberPublicKey {
        MultisigMemberPublicKey::MlDsa65(self.0.clone())
    }

    /// The key's own address (a phrase account).
    pub fn address(&self) -> String {
        self.0.derive_address().to_string()
    }

    /// Verify a SimpleSignature (`0x07 || sig || pk`) by this key over the raw UTF-8 `message`.
    pub fn verify(&self, message: &str, signature_b64: &str) -> Result<()> {
        let bytes = BASE64
            .decode(signature_b64.trim())
            .context("Invalid base64 in signature")?;
        let (flag, rest) = bytes.split_first().context("signature is empty")?;
        if *flag != MLDSA65_FLAG || rest.len() != MlDsa65Signature::LENGTH + MlDsa65PublicKey::LENGTH {
            bail!("signature must be an ML-DSA-65 SimpleSignature");
        }
        if rest[MlDsa65Signature::LENGTH..] != *self.as_bytes() {
            bail!("signature is not from the phrase key");
        }
        let signature =
            MlDsa65Signature::from_bytes(&rest[..MlDsa65Signature::LENGTH]).expect("length checked");
        MlDsa65VerifyingKey::new(&self.0)
            .map_err(|_| anyhow::anyhow!("Invalid ML-DSA-65 public key"))?
            .verify(message.as_bytes(), &signature)
            .map_err(|_| anyhow::anyhow!("Signature verification failed"))
    }
}

/// Address of the social account for a zkLogin identity and a phrase key.
pub fn social_account_address(iss: &str, address_seed: &str, phrase_key: &PhraseKey) -> Result<String> {
    let seed = Bn254FieldElement::from_str_radix_10(address_seed.trim())
        .map_err(|_| anyhow::anyhow!("address seed must be a decimal field element"))?;
    let identifier = ZkLoginPublicIdentifier::new(normalize_iss(iss), seed)
        .context("invalid zkLogin issuer")?;
    let committee = MultisigCommittee::new(
        vec![
            MultisigMember::new(MultisigMemberPublicKey::ZkLogin(identifier), 1),
            MultisigMember::new(phrase_key.multisig_member(), 1),
        ],
        1,
    );
    Ok(committee.derive_address().to_string())
}

/// Address of a phrase account (the phrase key's own address).
pub fn phrase_account_address(phrase_key: &PhraseKey) -> String {
    phrase_key.address()
}

/// zkLogin issuers are hashed with their `https://` prefix, as the SDKs do. Google ID tokens
/// may carry `accounts.google.com` without it.
pub fn normalize_iss(iss: &str) -> String {
    let iss = iss.trim();
    if iss.starts_with("https://") {
        iss.to_string()
    } else {
        format!("https://{iss}")
    }
}

/// The ML-DSA-65 key that made `signature_b64` (a SimpleSignature carries its public key).
/// Callers still verify the signature with it.
pub fn signature_signer(signature_b64: &str) -> Result<PhraseKey> {
    let bytes = BASE64
        .decode(signature_b64.trim())
        .context("Invalid base64 in signature")?;
    let (flag, rest) = bytes.split_first().context("signature is empty")?;
    if *flag != MLDSA65_FLAG || rest.len() != MlDsa65Signature::LENGTH + MlDsa65PublicKey::LENGTH {
        bail!("signature must be an ML-DSA-65 SimpleSignature");
    }
    PhraseKey::from_bytes(&rest[MlDsa65Signature::LENGTH..])
}

/// Parse a hex (optionally `0x`) ML-DSA-65 phrase public key.
pub fn parse_phrase_public_key(hex_key: &str) -> Result<PhraseKey> {
    let trimmed = hex_key.trim();
    let bytes = hex::decode(trimmed.strip_prefix("0x").unwrap_or(trimmed))
        .context("phrasePublicKey must be hex")?;
    PhraseKey::from_bytes(&bytes)
}

/// Verify `signature_b64` (a SimpleSignature by the phrase key) over the UTF-8 `message`.
pub fn verify_phrase_signature(phrase_key: &PhraseKey, message: &str, signature_b64: &str) -> Result<()> {
    phrase_key.verify(message, signature_b64)
}

/// Signed by the phrase key to create a social account for the session's (iss, sub).
pub fn social_account_message(iss: &str, sub: &str, phrase_key: &PhraseKey, nonce: &str) -> String {
    format!(
        "mysocial/account/v1\n{}\n{}\n{}\n{}",
        iss.trim(),
        sub.trim(),
        hex::encode(phrase_key.as_bytes()),
        nonce.trim()
    )
}

/// Signed by the phrase key to create a phrase account.
pub fn phrase_account_message(phrase_key: &PhraseKey, nonce: &str) -> String {
    format!(
        "mysocial/account-phrase/v1\n{}\n{}",
        hex::encode(phrase_key.as_bytes()),
        nonce.trim()
    )
}

/// Signed by the phrase key to look up the account it is a member of.
pub fn account_lookup_message(phrase_key: &PhraseKey, nonce: &str) -> String {
    format!(
        "mysocial/account-lookup/v1\n{}\n{}",
        hex::encode(phrase_key.as_bytes()),
        nonce.trim()
    )
}

/// Backup methods that count as a verified, recoverable backup of the phrase key.
pub const BACKUP_METHODS: [&str; 2] = ["passkey", "phrase"];

/// Signed by a rotated phrase key to record it for the account, so the phrase alone finds it.
pub fn phrase_alias_message(address: &str, nonce: &str) -> String {
    format!(
        "mysocial/account-phrase-alias/v1\n{}\n{}",
        address.trim().to_lowercase(),
        nonce.trim()
    )
}

/// Signed by the phrase key once onboarding has verified a backup of it.
pub fn backup_verified_message(address: &str, method: &str, nonce: &str) -> String {
    format!(
        "mysocial/account-backup/v1\n{}\n{}\n{}",
        address.trim().to_lowercase(),
        method.trim(),
        nonce.trim()
    )
}

/// Signed by a browser's alias key to store its passkey-encrypted backup for the session's account.
pub fn alias_key_backup_message(
    sub: &str,
    address: &str,
    alias_address: &str,
    ciphertext_hash: &str,
    nonce: &str,
) -> String {
    format!(
        "mysocial/alias-key-backup/v1\n{}\n{}\n{}\n{}\n{}",
        sub.trim(),
        address.trim().to_lowercase(),
        alias_address.trim().to_lowercase(),
        ciphertext_hash.trim(),
        nonce.trim()
    )
}

/// Split an OAuth session subject (`iss:sub`) into its issuer and subject. Subjects from
/// Google and Apple never contain `:`; issuers may (`https://`). Phrase sessions (`wallet:`) are
/// not OAuth subjects.
pub fn split_oauth_subject(user_identifier: &str) -> Option<(&str, &str)> {
    if user_identifier.starts_with("wallet:") {
        return None;
    }
    let (iss, sub) = user_identifier.rsplit_once(':')?;
    (!iss.is_empty() && !sub.is_empty()).then_some((iss, sub))
}

/// Issuers that may create social accounts.
pub fn is_social_issuer(iss: &str) -> bool {
    matches!(
        normalize_iss(iss).as_str(),
        "https://accounts.google.com" | "https://appleid.apple.com"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use myso_crypto::mldsa65::MlDsa65PrivateKey;
    use signature::RandomizedSigner;

    /// Shared with myso-ts-sdks, myso-core (myso-keys tests) and the Swift kit.
    const VECTORS: &str = include_str!("testdata/pq-social-account-vectors.json");

    fn vectors() -> serde_json::Value {
        serde_json::from_str(VECTORS).unwrap()
    }

    fn vector_key() -> PhraseKey {
        parse_phrase_public_key(vectors()["phrase"]["publicKeyHex"].as_str().unwrap()).unwrap()
    }

    fn other_key() -> PhraseKey {
        PhraseKey::from_bytes(MlDsa65PrivateKey::new([5u8; 32]).public_key().as_ref()).unwrap()
    }

    #[test]
    fn social_addresses_match_shared_vectors() {
        let v = vectors();
        for account in v["accounts"].as_array().unwrap() {
            let iss = account["iss"].as_str().unwrap();
            let seed = account["addressSeed"].as_str().unwrap();
            let address = account["address"].as_str().unwrap();
            assert_eq!(social_account_address(iss, seed, &vector_key()).unwrap(), address);
            // Issuer without the scheme hashes like the SDKs (normalized).
            let bare = iss.trim_start_matches("https://");
            assert_eq!(social_account_address(bare, seed, &vector_key()).unwrap(), address);
        }
    }

    #[test]
    fn phrase_address_matches_shared_vector() {
        assert_eq!(
            phrase_account_address(&vector_key()),
            vectors()["phrase"]["address"].as_str().unwrap()
        );
    }

    #[test]
    fn rejects_bad_seeds_and_keys() {
        assert!(social_account_address("https://accounts.google.com", "x", &vector_key()).is_err());
        assert!(parse_phrase_public_key("00").is_err());
        assert!(parse_phrase_public_key(&"11".repeat(1000)).is_err());
        // Ed25519-sized (32-byte) keys are refused: phrase keys are ML-DSA-65.
        assert!(parse_phrase_public_key(&"11".repeat(32)).is_err());
        assert!(parse_phrase_public_key(vectors()["phrase"]["publicKeyHex"].as_str().unwrap()).is_ok());
    }

    fn mldsa_signature(key: &MlDsa65PrivateKey, message: &str) -> String {
        let sig: MlDsa65Signature = key
            .try_sign_with_rng(&mut rand::thread_rng(), message.as_bytes())
            .unwrap();
        let mut bytes = vec![MLDSA65_FLAG];
        bytes.extend_from_slice(sig.as_ref());
        bytes.extend_from_slice(key.public_key().as_ref());
        BASE64.encode(bytes)
    }

    fn ed25519_signature(key: &SigningKey, message: &str) -> String {
        let mut bytes = vec![0x00];
        bytes.extend_from_slice(&key.sign(message.as_bytes()).to_bytes());
        bytes.extend_from_slice(key.verifying_key().as_bytes());
        BASE64.encode(bytes)
    }

    #[test]
    fn mldsa_phrase_signature_must_come_from_the_key() {
        let key = MlDsa65PrivateKey::new([3u8; 32]);
        let pk = PhraseKey::from_bytes(key.public_key().as_ref()).unwrap();
        let message = account_lookup_message(&pk, "n1");
        let sig = mldsa_signature(&key, &message);
        verify_phrase_signature(&pk, &message, &sig).unwrap();

        assert!(verify_phrase_signature(&pk, &account_lookup_message(&pk, "n2"), &sig).is_err());
        let other = MlDsa65PrivateKey::new([4u8; 32]);
        assert!(verify_phrase_signature(&pk, &message, &mldsa_signature(&other, &message)).is_err());
        // An Ed25519 signature can't stand in for the ML-DSA-65 key.
        let ed = SigningKey::from_bytes(&[3u8; 32]);
        assert!(verify_phrase_signature(&pk, &message, &ed25519_signature(&ed, &message)).is_err());
    }

    /// Clients sign with the TypeScript SDK (`MLDSA65Keypair.sign` over the raw UTF-8 message,
    /// empty FIPS 204 context); this fixture was made that way with the shared vector's key.
    #[test]
    fn verifies_typescript_sdk_signature() {
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("testdata/ts-mldsa65-raw-signature.json")).unwrap();
        let message = fixture["message"].as_str().unwrap();
        let signature = fixture["signature"].as_str().unwrap();
        verify_phrase_signature(&vector_key(), message, signature).unwrap();
        assert!(verify_phrase_signature(&vector_key(), "other", signature).is_err());
    }

    #[test]
    fn messages_bind_every_field() {
        let pk = vector_key();
        let other = other_key();
        let base = social_account_message("https://accounts.google.com", "1", &pk, "n");
        assert_ne!(base, social_account_message("https://appleid.apple.com", "1", &pk, "n"));
        assert_ne!(base, social_account_message("https://accounts.google.com", "2", &pk, "n"));
        assert_ne!(base, social_account_message("https://accounts.google.com", "1", &other, "n"));
        assert_ne!(base, social_account_message("https://accounts.google.com", "1", &pk, "m"));
        assert_ne!(phrase_account_message(&pk, "n"), account_lookup_message(&pk, "n"));
        let backup = backup_verified_message("0xabc", "passkey", "n");
        assert_ne!(backup, backup_verified_message("0xabd", "passkey", "n"));
        assert_ne!(backup, backup_verified_message("0xabc", "phrase", "n"));
        assert_ne!(backup, backup_verified_message("0xabc", "passkey", "m"));
        assert_eq!(backup, backup_verified_message("0xABC", "passkey", "n"));
    }

    #[test]
    fn splits_oauth_subjects_and_limits_issuers() {
        assert_eq!(
            split_oauth_subject("https://accounts.google.com:1116"),
            Some(("https://accounts.google.com", "1116"))
        );
        assert_eq!(
            split_oauth_subject("accounts.google.com:1116"),
            Some(("accounts.google.com", "1116"))
        );
        assert_eq!(split_oauth_subject("wallet:0xabc"), None);
        assert!(is_social_issuer("accounts.google.com"));
        assert!(is_social_issuer("https://accounts.google.com"));
        assert!(is_social_issuer("https://appleid.apple.com"));
        assert!(!is_social_issuer("https://www.facebook.com"));
        assert!(!is_social_issuer("https://id.twitch.tv/oauth2"));
    }
}
