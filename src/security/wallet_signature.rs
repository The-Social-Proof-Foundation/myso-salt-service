//! Signature verification for wallet authentication.
//!
//! Expects a base64-encoded SimpleSignature, `flag || signature || public_key`:
//! - Ed25519: `0x00 || sig (64) || pk (32)`
//! - ML-DSA-65: `0x07 || sig (3309) || pk (1952)`
//!
//! The signer's address must equal the claimed `address`.

use anyhow::{Context, Result};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use ed25519_dalek::{Signature, Verifier as _, VerifyingKey};
use myso_sdk_types::{Ed25519PublicKey, MlDsa65Signature};

use super::account::{PhraseKey, MLDSA65_FLAG};

const ED25519_FLAG: u8 = 0x00;
const ED25519_SIG_LEN: usize = 64;
const ED25519_KEY_LEN: usize = 32;

/// Normalize a MySo address for comparison (lowercase, ensure 0x prefix).
fn normalize_address(addr: &str) -> String {
    let s = addr.trim().to_lowercase();
    if s.starts_with("0x") {
        s
    } else {
        format!("0x{}", s)
    }
}

/// Verify that the signature was produced by the private key corresponding to the given address.
///
/// - `address`: MySo-style address (0x + 64 hex chars)
/// - `message`: The message that was signed (e.g. challenge text)
/// - `signature_b64`: Base64-encoded Ed25519 or ML-DSA-65 SimpleSignature
pub fn verify_wallet_signature(address: &str, message: &str, signature_b64: &str) -> Result<()> {
    let bytes = BASE64
        .decode(signature_b64.trim())
        .context("Invalid base64 in signature")?;
    let (flag, rest) = bytes.split_first().context("Empty signature")?;
    let sig_len = match *flag {
        ED25519_FLAG => ED25519_SIG_LEN,
        MLDSA65_FLAG => MlDsa65Signature::LENGTH,
        other => anyhow::bail!(
            "Unsupported signature scheme: expected Ed25519 (0x00) or ML-DSA-65 (0x07), got 0x{other:02x}"
        ),
    };
    if rest.len() <= sig_len {
        anyhow::bail!("Invalid signature length: {} bytes", bytes.len());
    }
    let (sig, key) = rest.split_at(sig_len);
    let derived_address = if *flag == MLDSA65_FLAG {
        let public_key = PhraseKey::from_bytes(key).context("Invalid public key")?;
        public_key.verify(message, signature_b64)?;
        public_key.address()
    } else {
        let key: [u8; ED25519_KEY_LEN] = key.try_into().context("Invalid Ed25519 public key length")?;
        let signature = Signature::from_bytes(sig.try_into().expect("length checked"));
        VerifyingKey::from_bytes(&key)
            .context("Invalid Ed25519 public key")?
            .verify(message.as_bytes(), &signature)
            .context("Signature verification failed")?;
        Ed25519PublicKey::new(key).derive_address().to_string()
    };
    if normalize_address(address) != normalize_address(&derived_address) {
        anyhow::bail!(
            "Address mismatch: request address does not match signer (derived: {})",
            derived_address
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::Signer;
    use ed25519_dalek::SigningKey;
    use myso_sdk_types::Ed25519PublicKey;
    use rand::rngs::OsRng;

    fn make_simple_signature(signing_key: &SigningKey, message: &[u8]) -> Vec<u8> {
        let sig = signing_key.sign(message);
        let mut buf = vec![ED25519_FLAG];
        buf.extend_from_slice(sig.to_bytes().as_ref());
        buf.extend_from_slice(signing_key.verifying_key().as_bytes());
        buf
    }

    #[test]
    fn test_verify_wallet_signature_success() {
        let mut csprng = OsRng;
        let signing_key = SigningKey::generate(&mut csprng);
        let pubkey = Ed25519PublicKey::new(signing_key.verifying_key().to_bytes());
        let address = pubkey.derive_address().to_string();

        let message = "Sign in to MySocial at 2025-03-11";
        let sig_bytes = make_simple_signature(&signing_key, message.as_bytes());
        let sig_b64 = BASE64.encode(&sig_bytes);

        let result = verify_wallet_signature(&address, message, &sig_b64);
        assert!(result.is_ok(), "Verification should succeed: {:?}", result.err());
    }

    #[test]
    fn test_verify_wallet_signature_wrong_address() {
        let mut csprng = OsRng;
        let signing_key = SigningKey::generate(&mut csprng);
        let message = "test message";
        let sig_bytes = make_simple_signature(&signing_key, message.as_bytes());
        let sig_b64 = BASE64.encode(&sig_bytes);

        let wrong_address = "0x0000000000000000000000000000000000000000000000000000000000000001";
        let result = verify_wallet_signature(wrong_address, message, &sig_b64);
        assert!(result.is_err());
    }

    #[test]
    fn test_verify_wallet_signature_wrong_message() {
        let mut csprng = OsRng;
        let signing_key = SigningKey::generate(&mut csprng);
        let pubkey = Ed25519PublicKey::new(signing_key.verifying_key().to_bytes());
        let address = pubkey.derive_address().to_string();

        let sig_bytes = make_simple_signature(&signing_key, b"original message");
        let sig_b64 = BASE64.encode(&sig_bytes);

        let result = verify_wallet_signature(&address, "tampered message", &sig_b64);
        assert!(result.is_err());
    }

    #[test]
    fn test_verify_wallet_signature_mldsa65() {
        use myso_crypto::mldsa65::MlDsa65PrivateKey;
        use signature::RandomizedSigner;

        let key = MlDsa65PrivateKey::new([9u8; 32]);
        let public_key = key.public_key();
        let address = public_key.derive_address().to_string();
        let message = "Sign in to MySocial at 2026-12-07";
        let sig: myso_sdk_types::MlDsa65Signature =
            key.try_sign_with_rng(&mut OsRng, message.as_bytes()).unwrap();
        let mut bytes = vec![MLDSA65_FLAG];
        bytes.extend_from_slice(sig.as_ref());
        bytes.extend_from_slice(public_key.as_ref());
        let sig_b64 = BASE64.encode(&bytes);

        verify_wallet_signature(&address, message, &sig_b64).unwrap();
        assert!(verify_wallet_signature(&address, "tampered", &sig_b64).is_err());
        let wrong_address = "0x0000000000000000000000000000000000000000000000000000000000000001";
        assert!(verify_wallet_signature(wrong_address, message, &sig_b64).is_err());
        // An Ed25519 flag on ML-DSA-65 bytes is refused.
        bytes[0] = ED25519_FLAG;
        assert!(verify_wallet_signature(&address, message, &BASE64.encode(&bytes)).is_err());
    }
}
