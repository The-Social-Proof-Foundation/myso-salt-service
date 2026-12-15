use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JwtClaims {
    pub iss: String,  // Issuer
    #[serde(deserialize_with = "deserialize_audience")]
    pub aud: String,  // Audience (can be string or array, we take first if array)
    pub sub: String,  // Subject (user ID)
    pub exp: i64,     // Expiration
    pub iat: i64,     // Issued at
    pub nonce: Option<String>,
    pub email: Option<String>,
    // Add common Google JWT fields that we might want to use
    pub email_verified: Option<bool>,
    pub name: Option<String>,
    pub picture: Option<String>,
    pub given_name: Option<String>,
    pub family_name: Option<String>,
}

// Custom deserializer for audience field to handle both string and array
fn deserialize_audience<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::de::{self, Visitor};
    use std::fmt;
    
    struct AudienceVisitor;
    
    impl<'de> Visitor<'de> for AudienceVisitor {
        type Value = String;
        
        fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
            formatter.write_str("a string or array of strings")
        }
        
        fn visit_str<E>(self, value: &str) -> Result<String, E>
        where
            E: de::Error,
        {
            Ok(value.to_owned())
        }
        
        fn visit_seq<S>(self, mut seq: S) -> Result<String, S::Error>
        where
            S: de::SeqAccess<'de>,
        {
            if let Some(first) = seq.next_element::<String>()? {
                Ok(first)
            } else {
                Err(de::Error::custom("audience array is empty"))
            }
        }
    }
    
    deserializer.deserialize_any(AudienceVisitor)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum GetSaltRequest {
    /// Legacy format: JWT token
    Jwt { jwt: String },
    /// New format: Provider + access token
    Provider { provider: String, token: String },
}

impl GetSaltRequest {
    /// Check if this is a JWT-based request
    pub fn is_jwt(&self) -> bool {
        matches!(self, Self::Jwt { .. })
    }

    /// Get the token string (works for both formats)
    pub fn token(&self) -> &str {
        match self {
            Self::Jwt { jwt } => jwt,
            Self::Provider { token, .. } => token,
        }
    }

    /// Get the provider name if available
    pub fn provider(&self) -> Option<&str> {
        match self {
            Self::Jwt { .. } => None,
            Self::Provider { provider, .. } => Some(provider),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GetSaltResponse {
    pub salt: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthCallbackRequest {
    pub client_id: String,
    pub code: String,
    #[serde(default)]
    pub provider: Option<String>,
    pub state: Option<String>,
    pub nonce: Option<String>,
    /// PKCE (stored for API compatibility; token exchange uses `code_verifier`).
    #[serde(default)]
    pub code_challenge: Option<String>,
    /// OAuth provider redirect URI — must match the `redirect_uri` used in the authorize request
    /// (auth frontend `/callback`), not the consuming app’s final redirect.
    #[serde(default)]
    pub redirect_uri: Option<String>,
    #[serde(rename = "code_verifier")]
    pub code_verifier: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthExchangeResponse {
    pub access_token: Option<String>,
    #[serde(rename = "id_token")]
    pub id_token: Option<String>,
    pub refresh_token: Option<String>,
    pub expires_in: Option<u64>,
    pub user: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthCallbackResponse {
    pub code: String,
    pub id_token: Option<String>,
    pub user: Option<serde_json::Value>,
    pub access_token: Option<String>,
    /// Session access token (JWT, 30 min) when JWT_SIGNING_KEY is configured.
    #[serde(rename = "session_access_token")]
    pub session_access_token: Option<String>,
    /// Refresh token (opaque, 30 days) when JWT_SIGNING_KEY is configured.
    #[serde(rename = "refresh_token")]
    pub refresh_token: Option<String>,
    /// Access token expiry in seconds (1800).
    #[serde(rename = "expires_in")]
    pub expires_in: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct RefreshSession {
    pub id: Uuid,
    pub user_identifier: String,
    pub wallet_address: String,
    pub provider: String,
    pub client_id: String,
    pub refresh_token_hash: String,
    pub expires_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RefreshRequest {
    pub refresh_token: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RefreshResponse {
    pub access_token: String,
    pub session_access_token: String,
    pub refresh_token: String,
    pub expires_in: u64,
    pub user: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogoutRequest {
    pub refresh_token: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WalletAuthRequest {
    pub address: String,
    pub message: String,
    /// Base64-encoded Ed25519 SimpleSignature (1 + 64 + 32 bytes).
    pub signature: String,
    pub client_id: String,
    #[serde(default)]
    pub redirect_uri: Option<String>,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub nonce: Option<String>,
    #[serde(rename = "request_id")]
    pub request_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct WalletVaultRecord {
    pub user_identifier: String,
    pub address: String,
    pub version: i32,
    pub credential_id: Option<String>,
    pub prf_salt: Option<String>,
    pub prf_wrapped_wek: Option<String>,
    pub passkey_rp_id: Option<String>,
    pub recovery_wrapped_wek: String,
    pub recovery_kdf_salt: String,
    pub vault: String,
    pub vault_hash: String,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PutWalletVaultRequest {
    pub address: String,
    pub version: i32,
    pub credential_id: Option<String>,
    pub prf_salt: Option<String>,
    pub prf_wrapped_wek: Option<String>,
    pub passkey_rp_id: Option<String>,
    pub recovery_wrapped_wek: String,
    pub recovery_kdf_salt: String,
    pub vault: String,
    pub nonce: String,
    /// SimpleSignature over the vault possession message: by the account's phrase member, or by
    /// a rotated phrase key that is an on-chain address alias of the account.
    pub signature: String,
    /// The account's `AddressAliases` object, when a rotated phrase key (an alias) signs.
    pub aliases_object_id: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WalletVaultResponse {
    pub address: String,
    pub version: i32,
    pub credential_id: Option<String>,
    pub prf_salt: Option<String>,
    pub prf_wrapped_wek: Option<String>,
    pub passkey_rp_id: Option<String>,
    pub recovery_wrapped_wek: String,
    pub recovery_kdf_salt: String,
    pub vault: String,
    pub vault_hash: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PasskeyVaultResponse {
    pub address: String,
    pub version: i32,
    pub credential_id: String,
    pub prf_salt: String,
    pub prf_wrapped_wek: String,
    pub vault: String,
}

/// A browser's ML-DSA-65 alias key, encrypted under a passkey PRF-derived key (ciphertext only).
#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct AliasKeyBackupRecord {
    pub user_identifier: String,
    pub address: String,
    pub alias_address: String,
    pub credential_id: String,
    pub passkey_rp_id: Option<String>,
    pub prf_salt: String,
    pub ciphertext: String,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PutAliasKeyBackupRequest {
    pub address: String,
    /// The alias key's ML-DSA-65 public key, hex.
    pub alias_public_key: String,
    pub credential_id: String,
    pub passkey_rp_id: Option<String>,
    pub prf_salt: String,
    pub ciphertext: String,
    pub nonce: String,
    /// SimpleSignature by the alias key over the alias key backup message.
    pub signature: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AliasKeyBackupResponse {
    pub address: String,
    pub alias_address: String,
    pub credential_id: String,
    pub passkey_rp_id: Option<String>,
    pub prf_salt: String,
    pub ciphertext: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct VaultChallengeResponse {
    pub nonce: String,
    pub expires_in: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthCheckResponse {
    pub status: String,
    pub timestamp: DateTime<Utc>,
    pub version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthProviderConfig {
    pub issuer: String,
    pub jwks_uri: String,
    pub token_endpoint: Option<String>,
    pub userinfo_endpoint: Option<String>,
}

impl OAuthProviderConfig {
    pub fn google() -> Self {
        Self {
            issuer: "https://accounts.google.com".to_string(),
            jwks_uri: "https://www.googleapis.com/oauth2/v3/certs".to_string(),
            token_endpoint: Some("https://oauth2.googleapis.com/token".to_string()),
            userinfo_endpoint: Some("https://openidconnect.googleapis.com/v1/userinfo".to_string()),
        }
    }

    pub fn facebook() -> Self {
        Self {
            issuer: "https://www.facebook.com".to_string(),
            jwks_uri: "https://www.facebook.com/.well-known/oauth/openid/jwks/".to_string(),
            token_endpoint: Some("https://graph.facebook.com/v12.0/oauth/access_token".to_string()),
            userinfo_endpoint: Some("https://graph.facebook.com/me".to_string()),
        }
    }
    
    pub fn apple() -> Self {
        Self {
            issuer: "https://appleid.apple.com".to_string(),
            jwks_uri: "https://appleid.apple.com/auth/keys".to_string(),
            token_endpoint: Some("https://appleid.apple.com/auth/token".to_string()),
            userinfo_endpoint: None, // Apple doesn't provide a userinfo endpoint
        }
    }

    pub fn twitch() -> Self {
        Self {
            issuer: "https://id.twitch.tv/oauth2".to_string(),
            jwks_uri: "https://id.twitch.tv/oauth2/keys".to_string(),
            token_endpoint: Some("https://id.twitch.tv/oauth2/token".to_string()),
            userinfo_endpoint: Some("https://api.twitch.tv/helix/users".to_string()),
        }
    }

    pub fn mysocial(issuer: String, jwks_uri: String) -> Self {
        Self {
            issuer,
            jwks_uri,
            token_endpoint: None,
            userinfo_endpoint: None,
        }
    }
}

/// An `accounts` row.
#[derive(Debug, Clone, FromRow)]
pub struct AccountRecord {
    pub id: Uuid,
    pub kind: String,
    pub user_identifier: String,
    pub zklogin_iss: Option<String>,
    pub zklogin_sub: Option<String>,
    pub zklogin_address_seed: Option<String>,
    pub address: String,
    pub phrase_public_key: Vec<u8>,
    pub created_at: DateTime<Utc>,
    /// `passkey` or `phrase` once a recoverable backup was verified.
    #[sqlx(default)]
    pub backup_method: Option<String>,
    #[sqlx(default)]
    pub backup_verified_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountZkLoginMember {
    pub iss: String,
    pub address_seed: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountMembers {
    /// zkLogin member (social accounts only), always member 0.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub zk_login: Option<AccountZkLoginMember>,
    /// Hex ML-DSA-65 phrase key (member 1 of a social account, or a phrase account's own key).
    pub phrase_public_key: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountBackup {
    /// `passkey` or `phrase`.
    pub method: String,
    pub verified_at: DateTime<Utc>,
}

/// `POST /account/phrase-alias`: a rotated phrase key records itself for the account.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisterPhraseAliasRequest {
    pub nonce: String,
    /// SimpleSignature over `mysocial/account-phrase-alias/v1` by the rotated phrase key.
    pub signature: String,
    /// The account's `AddressAliases` object, which must list the signer.
    pub aliases_object_id: String,
}

/// `POST /account/backup`: the phrase key attests a verified backup.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecordBackupRequest {
    /// `passkey` (vault round trip passed) or `phrase` (recovery phrase confirmed).
    pub method: String,
    pub nonce: String,
    /// SimpleSignature over `mysocial/account-backup/v1`: by the phrase member, or by a rotated
    /// phrase key that is an on-chain address alias of the account.
    pub signature: String,
    /// The account's `AddressAliases` object, when a rotated phrase key (an alias) signs.
    pub aliases_object_id: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountResponse {
    pub address: String,
    /// `social` or `phrase`.
    pub kind: String,
    pub members: AccountMembers,
    /// The verified backup; absent until onboarding has verified one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backup: Option<AccountBackup>,
}

impl From<&AccountRecord> for AccountResponse {
    fn from(record: &AccountRecord) -> Self {
        let zk_login = match (&record.zklogin_iss, &record.zklogin_address_seed) {
            (Some(iss), Some(address_seed)) => Some(AccountZkLoginMember {
                iss: iss.clone(),
                address_seed: address_seed.clone(),
            }),
            _ => None,
        };
        Self {
            address: record.address.clone(),
            kind: record.kind.clone(),
            members: AccountMembers {
                zk_login,
                phrase_public_key: hex::encode(&record.phrase_public_key),
            },
            backup: match (&record.backup_method, record.backup_verified_at) {
                (Some(method), Some(verified_at)) => Some(AccountBackup {
                    method: method.clone(),
                    verified_at,
                }),
                _ => None,
            },
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountChallengeResponse {
    pub nonce: String,
    pub expires_in: u64,
}

/// `POST /account` (OAuth session): create the social account for the session's (iss, sub).
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateSocialAccountRequest {
    /// Decimal zkLogin address seed for this (iss, sub, aud, salt).
    pub address_seed: String,
    /// Hex 32-byte Ed25519 phrase key.
    pub phrase_public_key: String,
    /// Ed25519 SimpleSignature (base64) by the phrase key over the account message.
    pub signature: String,
    pub nonce: String,
}

/// `POST /account/phrase` and `POST /account/lookup` (no session).
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PhraseKeyRequest {
    pub phrase_public_key: String,
    pub signature: String,
    pub nonce: String,
    pub client_id: String,
}

/// An account plus a session for it.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountSessionResponse {
    #[serde(flatten)]
    pub account: AccountResponse,
    #[serde(rename = "session_access_token")]
    pub session_access_token: String,
    #[serde(rename = "refresh_token", skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    #[serde(rename = "expires_in")]
    pub expires_in: u64,
}
