//! Account addresses and the phrase-key signatures that register and look them up.
//!
//! A Google/Apple account is the 1-of-2 multisig {zkLogin member, phrase Ed25519 member}, weights
//! 1, threshold 1, zkLogin first. Member order is part of the address; the TS and Swift SDKs build
//! the same address from the same inputs (shared vectors in the tests below).
//!
//! A phrase account's address is the phrase key's plain Ed25519 address.

use anyhow::{bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use myso_sdk_types::{
    Bn254FieldElement, Ed25519PublicKey, MultisigCommittee, MultisigMember,
    MultisigMemberPublicKey, ZkLoginPublicIdentifier,
};

const ED25519_FLAG: u8 = 0x00;

/// Address of the social account for a zkLogin identity and a phrase key.
pub fn social_account_address(
    iss: &str,
    address_seed: &str,
    phrase_public_key: &[u8; 32],
) -> Result<String> {
    let seed = Bn254FieldElement::from_str_radix_10(address_seed.trim())
        .map_err(|_| anyhow::anyhow!("address seed must be a decimal field element"))?;
    let identifier = ZkLoginPublicIdentifier::new(normalize_iss(iss), seed)
        .context("invalid zkLogin issuer")?;
    let committee = MultisigCommittee::new(
        vec![
            MultisigMember::new(MultisigMemberPublicKey::ZkLogin(identifier), 1),
            MultisigMember::new(
                MultisigMemberPublicKey::Ed25519(Ed25519PublicKey::new(*phrase_public_key)),
                1,
            ),
        ],
        1,
    );
    Ok(committee.derive_address().to_string())
}

/// Address of a phrase account (the phrase key's own Ed25519 address).
pub fn phrase_account_address(phrase_public_key: &[u8; 32]) -> String {
    Ed25519PublicKey::new(*phrase_public_key)
        .derive_address()
        .to_string()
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

/// Parse a hex (optionally `0x`) 32-byte Ed25519 public key.
pub fn parse_phrase_public_key(hex_key: &str) -> Result<[u8; 32]> {
    let trimmed = hex_key.trim();
    let bytes = hex::decode(trimmed.strip_prefix("0x").unwrap_or(trimmed))
        .context("phrasePublicKey must be hex")?;
    let key: [u8; 32] = bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("phrasePublicKey must be 32 bytes"))?;
    VerifyingKey::from_bytes(&key).context("phrasePublicKey is not an Ed25519 key")?;
    Ok(key)
}

/// Verify `signature_b64` (Ed25519 SimpleSignature: `00 || sig(64) || pk(32)`) is `public_key`'s
/// signature over the UTF-8 `message`.
pub fn verify_phrase_signature(public_key: &[u8; 32], message: &str, signature_b64: &str) -> Result<()> {
    let bytes = BASE64
        .decode(signature_b64.trim())
        .context("Invalid base64 in signature")?;
    if bytes.len() != 97 || bytes[0] != ED25519_FLAG {
        bail!("signature must be an Ed25519 SimpleSignature");
    }
    if bytes[65..] != public_key[..] {
        bail!("signature is not from the phrase key");
    }
    let signature = Signature::from_bytes(
        bytes[1..65]
            .try_into()
            .map_err(|_| anyhow::anyhow!("Invalid signature slice"))?,
    );
    VerifyingKey::from_bytes(public_key)
        .context("Invalid Ed25519 public key")?
        .verify(message.as_bytes(), &signature)
        .context("Signature verification failed")
}

/// Signed by the phrase key to create a social account for the session's (iss, sub).
pub fn social_account_message(iss: &str, sub: &str, phrase_public_key: &[u8; 32], nonce: &str) -> String {
    format!(
        "mysocial/account/v1\n{}\n{}\n{}\n{}",
        iss.trim(),
        sub.trim(),
        hex::encode(phrase_public_key),
        nonce.trim()
    )
}

/// Signed by the phrase key to create a phrase account.
pub fn phrase_account_message(phrase_public_key: &[u8; 32], nonce: &str) -> String {
    format!(
        "mysocial/account-phrase/v1\n{}\n{}",
        hex::encode(phrase_public_key),
        nonce.trim()
    )
}

/// Signed by the phrase key to look up the account it is a member of.
pub fn account_lookup_message(phrase_public_key: &[u8; 32], nonce: &str) -> String {
    format!(
        "mysocial/account-lookup/v1\n{}\n{}",
        hex::encode(phrase_public_key),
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

    // Shared with myso-ts-sdks `social-account-vectors.json`, the Swift kit and the relayer.
    const PHRASE_PK: &str = "656bc488c55e1264da1112f803da8e0a8f3b9988a9fdaa0c6fde7f5caa811c35";

    fn vector_key() -> [u8; 32] {
        parse_phrase_public_key(PHRASE_PK).unwrap()
    }

    #[test]
    fn social_addresses_match_shared_vectors() {
        assert_eq!(
            social_account_address(
                "https://accounts.google.com",
                "13322897930163218532266430409510394316985274769125667290600321564259466511711",
                &vector_key(),
            )
            .unwrap(),
            "0xb29a3a15f189ee65ac7d500827338e7191247762da96c9d8411f735c3fb8ebbc"
        );
        assert_eq!(
            social_account_address("https://appleid.apple.com", "1", &vector_key()).unwrap(),
            "0xb42e2bf9b8b1a4513f5994e741be0f322c113a809e564aac920c0ebd91310e73"
        );
        // Issuer without the scheme hashes like the SDKs (normalized).
        assert_eq!(
            social_account_address("appleid.apple.com", "1", &vector_key()).unwrap(),
            "0xb42e2bf9b8b1a4513f5994e741be0f322c113a809e564aac920c0ebd91310e73"
        );
    }

    #[test]
    fn phrase_address_matches_shared_vector() {
        assert_eq!(
            phrase_account_address(&vector_key()),
            "0xf88207df089355ea71e04f6f6fb0b8c7ca7c21c8fc1c29562a75ac23db1186c3"
        );
    }

    #[test]
    fn rejects_bad_seeds_and_keys() {
        assert!(social_account_address("https://accounts.google.com", "x", &vector_key()).is_err());
        assert!(parse_phrase_public_key("00").is_err());
    }

    fn simple_signature(key: &SigningKey, message: &str) -> String {
        let mut bytes = vec![ED25519_FLAG];
        bytes.extend_from_slice(&key.sign(message.as_bytes()).to_bytes());
        bytes.extend_from_slice(key.verifying_key().as_bytes());
        BASE64.encode(bytes)
    }

    #[test]
    fn phrase_signature_must_come_from_the_key() {
        let key = SigningKey::from_bytes(&[3u8; 32]);
        let pk = key.verifying_key().to_bytes();
        let message = account_lookup_message(&pk, "n1");
        let sig = simple_signature(&key, &message);
        verify_phrase_signature(&pk, &message, &sig).unwrap();

        assert!(verify_phrase_signature(&pk, &account_lookup_message(&pk, "n2"), &sig).is_err());
        let other = SigningKey::from_bytes(&[4u8; 32]);
        let other_sig = simple_signature(&other, &message);
        assert!(verify_phrase_signature(&pk, &message, &other_sig).is_err());
    }

    #[test]
    fn messages_bind_every_field() {
        let pk = vector_key();
        let base = social_account_message("https://accounts.google.com", "1", &pk, "n");
        assert_ne!(base, social_account_message("https://appleid.apple.com", "1", &pk, "n"));
        assert_ne!(base, social_account_message("https://accounts.google.com", "2", &pk, "n"));
        assert_ne!(base, social_account_message("https://accounts.google.com", "1", &[0u8; 32], "n"));
        assert_ne!(base, social_account_message("https://accounts.google.com", "1", &pk, "m"));
        assert_ne!(phrase_account_message(&pk, "n"), account_lookup_message(&pk, "n"));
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
