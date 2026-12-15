//! `/account` endpoints: one account per person, one address.
//!
//! - `POST /account/challenge`: single-use nonce (5 minutes) for the signatures below.
//! - `POST /account` (OAuth session, Google/Apple): the phrase key signs; the service builds the
//!   social multisig address and binds it to the session.
//! - `POST /account/phrase` (no session): register a phrase account; returns a session.
//! - `GET /account` (session): the session's account.
//! - `POST /account/lookup` (no session): the phrase key finds its account; returns a session.
//! - `POST /account/backup` (session): the phrase key records that onboarding verified a
//!   recoverable backup (passkey vault round trip or confirmed recovery phrase).
//!
//! The unauthenticated endpoints issue sessions from a signature alone, so they are rate-limited
//! per IP and per key, nonces are single use, and every session they issue is logged.

use axum::{
    extract::{ConnectInfo, Json, State},
    http::{HeaderMap, StatusCode},
};
use std::net::SocketAddr;
use tracing::{error, info, warn};

use super::{authenticated_claims, client_ip};
use crate::{
    models::{
        AccountChallengeResponse, AccountRecord, AccountResponse, AccountSessionResponse,
        CreateSocialAccountRequest, PhraseKeyRequest, RecordBackupRequest, RegisterPhraseAliasRequest,
    },
    security::{account, session_token},
    state::AppState,
};

type ApiError = (StatusCode, String);

/// Nonces for account signatures share the vault challenge table under this subject.
const ACCOUNT_CHALLENGE_SUBJECT: &str = "account";
const CHALLENGE_TTL_SECS: i64 = 300;
/// Challenges per IP per minute.
const CHALLENGE_PER_IP_PER_MINUTE: i32 = 30;
/// Session-issuing attempts (phrase registration / lookup) per IP and per key per minute,
/// the same budget as `/auth/wallet/callback`.
const SESSION_PER_KEY_PER_MINUTE: i32 = 5;

fn internal(context: &str) -> impl Fn(anyhow::Error) -> ApiError + '_ {
    move |e| {
        error!("{context}: {e}");
        (StatusCode::INTERNAL_SERVER_ERROR, "Internal error".to_string())
    }
}

async fn rate_limit(state: &AppState, key: &str, max: i32) -> Result<(), ApiError> {
    let allowed = state
        .store
        .check_rate_limit(key, 1, max)
        .await
        .map_err(internal("Rate limit check failed"))?;
    if allowed {
        Ok(())
    } else {
        state.metrics.increment_rate_limit();
        Err((StatusCode::TOO_MANY_REQUESTS, "Rate limit exceeded".to_string()))
    }
}

async fn consume_nonce(state: &AppState, nonce: &str) -> Result<(), ApiError> {
    let consumed = state
        .store
        .consume_vault_challenge(nonce.trim(), ACCOUNT_CHALLENGE_SUBJECT)
        .await
        .map_err(internal("Failed to consume account challenge"))?;
    if consumed {
        Ok(())
    } else {
        Err((
            StatusCode::UNAUTHORIZED,
            "Challenge is invalid or already used".to_string(),
        ))
    }
}

fn bad_request(e: anyhow::Error) -> ApiError {
    (StatusCode::BAD_REQUEST, e.to_string())
}

fn bad_signature(e: anyhow::Error) -> ApiError {
    warn!("Account signature rejected: {e}");
    (StatusCode::UNAUTHORIZED, "Invalid signature".to_string())
}

/// An access token for `account`, plus a refresh session when `with_refresh` (a fresh sign-in;
/// an existing session keeps its own refresh token).
async fn issue_session(
    state: &AppState,
    account: &AccountRecord,
    provider: &str,
    client_id: &str,
    with_refresh: bool,
) -> Result<AccountSessionResponse, ApiError> {
    let (Some(key), Some(issuer)) = (
        state.config.jwt_signing_key.as_deref(),
        state.config.jwt_issuer.as_deref(),
    ) else {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            "MySocial session signing is not configured".to_string(),
        ));
    };
    let access_token = session_token::issue_access_token(
        &account.user_identifier,
        Some(&account.address),
        provider,
        client_id,
        issuer,
        key,
        &state.config.jwt_key_id,
    )
    .map_err(internal("Failed to issue access token"))?;
    let refresh_token = if with_refresh {
        let (refresh_token, refresh_hash) =
            session_token::generate_refresh_token().map_err(internal("Failed to generate refresh token"))?;
        state
            .store
            .store_refresh_session(
                &account.user_identifier,
                &account.address,
                provider,
                client_id,
                &refresh_hash,
                chrono::Utc::now() + chrono::Duration::days(30),
            )
            .await
            .map_err(internal("Failed to store refresh session"))?;
        Some(refresh_token)
    } else {
        None
    };
    Ok(AccountSessionResponse {
        account: AccountResponse::from(account),
        session_access_token: access_token,
        refresh_token,
        expires_in: session_token::ACCESS_TOKEN_EXPIRY_SECS as u64,
    })
}

fn known_client(state: &AppState, client_id: &str) -> Result<(), ApiError> {
    state
        .config
        .allowed_clients
        .iter()
        .any(|c| c.client_id == client_id)
        .then_some(())
        .ok_or((StatusCode::BAD_REQUEST, "Unknown client".to_string()))
}

pub async fn account_challenge(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<Json<AccountChallengeResponse>, ApiError> {
    rate_limit(
        &state,
        &format!("account-challenge-ip:{}", client_ip(&headers, &addr)),
        CHALLENGE_PER_IP_PER_MINUTE,
    )
    .await?;
    let nonce = uuid::Uuid::new_v4().to_string();
    state
        .store
        .insert_vault_challenge(
            &nonce,
            ACCOUNT_CHALLENGE_SUBJECT,
            chrono::Utc::now() + chrono::Duration::seconds(CHALLENGE_TTL_SECS),
        )
        .await
        .map_err(internal("Failed to store account challenge"))?;
    Ok(Json(AccountChallengeResponse {
        nonce,
        expires_in: CHALLENGE_TTL_SECS as u64,
    }))
}

/// `POST /account`: create the social account for the session's Google/Apple identity.
pub async fn create_social_account(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<CreateSocialAccountRequest>,
) -> Result<Json<AccountSessionResponse>, ApiError> {
    let claims = authenticated_claims(&state, &headers).await?;
    let Some((raw_iss, sub)) = account::split_oauth_subject(&claims.sub) else {
        return Err((
            StatusCode::FORBIDDEN,
            "A Google or Apple session is required".to_string(),
        ));
    };
    let iss = account::normalize_iss(raw_iss);
    let iss = iss.as_str();
    if !account::is_social_issuer(iss) {
        return Err((
            StatusCode::FORBIDDEN,
            "Only Google and Apple can create accounts".to_string(),
        ));
    }
    let phrase_key = account::parse_phrase_public_key(&request.phrase_public_key).map_err(bad_request)?;
    let message = account::social_account_message(iss, sub, &phrase_key, &request.nonce);
    account::verify_phrase_signature(&phrase_key, &message, &request.signature).map_err(bad_signature)?;
    consume_nonce(&state, &request.nonce).await?;

    // The address seed comes from the client (Poseidon of sub, aud and salt). A wrong seed only
    // produces an account its own owner can't prove with zkLogin; the row stays bound to this
    // session's (iss, sub), so it can never claim someone else's identity.
    let address = account::social_account_address(iss, &request.address_seed, &phrase_key)
        .map_err(bad_request)?;
    let record = AccountRecord {
        id: uuid::Uuid::new_v4(),
        kind: "social".to_string(),
        user_identifier: claims.sub.clone(),
        zklogin_iss: Some(iss.to_string()),
        zklogin_sub: Some(sub.to_string()),
        zklogin_address_seed: Some(request.address_seed.trim().to_string()),
        address,
        phrase_public_key: phrase_key.as_bytes().to_vec(),
        created_at: chrono::Utc::now(),
        backup_method: None,
        backup_verified_at: None,
    };
    let inserted = state
        .store
        .insert_account(&record)
        .await
        .map_err(internal("Failed to store account"))?;
    if !inserted {
        return Err((
            StatusCode::CONFLICT,
            "An account already exists for this sign-in or phrase key".to_string(),
        ));
    }
    state
        .store
        .set_refresh_wallet_address(&record.user_identifier, &record.address)
        .await
        .map_err(internal("Failed to bind account to sessions"))?;
    info!(address = %record.address, "social account created");

    // The caller keeps its existing refresh token (now bound to the address); only the access
    // token is reissued so it carries the address right away.
    Ok(Json(issue_session(&state, &record, &claims.provider, &claims.aud, false).await?))
}

/// `POST /account/phrase`: register a phrase account (the ML-DSA-65 key's own address) and sign in.
pub async fn create_phrase_account(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(request): Json<PhraseKeyRequest>,
) -> Result<Json<AccountSessionResponse>, ApiError> {
    known_client(&state, &request.client_id)?;
    let phrase_key = account::parse_phrase_public_key(&request.phrase_public_key).map_err(bad_request)?;
    let ip = client_ip(&headers, &addr);
    rate_limit(&state, &format!("account-session-ip:{ip}"), state.config.rate_limit_per_minute).await?;
    rate_limit(
        &state,
        &format!("account-session-key:{}", phrase_key.id()),
        SESSION_PER_KEY_PER_MINUTE,
    )
    .await?;

    let message = account::phrase_account_message(&phrase_key, &request.nonce);
    account::verify_phrase_signature(&phrase_key, &message, &request.signature).map_err(bad_signature)?;
    consume_nonce(&state, &request.nonce).await?;
    if state
        .store
        .get_account_by_phrase_alias(phrase_key.as_bytes())
        .await
        .map_err(internal("Failed to look up phrase alias"))?
        .is_some()
    {
        return Err((
            StatusCode::CONFLICT,
            "This recovery phrase was a replacement phrase for another account, so it can't start a new one".to_string(),
        ));
    }

    let address = account::phrase_account_address(&phrase_key);
    let record = AccountRecord {
        id: uuid::Uuid::new_v4(),
        kind: "phrase".to_string(),
        user_identifier: format!("wallet:{address}"),
        zklogin_iss: None,
        zklogin_sub: None,
        zklogin_address_seed: None,
        address,
        phrase_public_key: phrase_key.as_bytes().to_vec(),
        created_at: chrono::Utc::now(),
        backup_method: None,
        backup_verified_at: None,
    };
    let inserted = state
        .store
        .insert_account(&record)
        .await
        .map_err(internal("Failed to store account"))?;
    if !inserted {
        return Err((
            StatusCode::CONFLICT,
            "This phrase key already has an account".to_string(),
        ));
    }
    info!(address = %record.address, ip = %ip, "phrase account created; session issued");
    Ok(Json(issue_session(&state, &record, "wallet", &request.client_id, true).await?))
}

/// `GET /account`: the session's account, 404 when it has none yet.
pub async fn get_account(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<AccountResponse>, ApiError> {
    let claims = authenticated_claims(&state, &headers).await?;
    let record = state
        .store
        .get_account_by_user(&claims.sub)
        .await
        .map_err(internal("Failed to load account"))?
        .ok_or((StatusCode::NOT_FOUND, "No account".to_string()))?;
    Ok(Json(AccountResponse::from(&record)))
}

/// `POST /account/lookup`: the phrase key finds the account it belongs to and signs in to it.
pub async fn lookup_account(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(request): Json<PhraseKeyRequest>,
) -> Result<Json<AccountSessionResponse>, ApiError> {
    known_client(&state, &request.client_id)?;
    let phrase_key = account::parse_phrase_public_key(&request.phrase_public_key).map_err(bad_request)?;
    let ip = client_ip(&headers, &addr);
    rate_limit(&state, &format!("account-session-ip:{ip}"), state.config.rate_limit_per_minute).await?;
    rate_limit(
        &state,
        &format!("account-session-key:{}", phrase_key.id()),
        SESSION_PER_KEY_PER_MINUTE,
    )
    .await?;

    let message = account::account_lookup_message(&phrase_key, &request.nonce);
    account::verify_phrase_signature(&phrase_key, &message, &request.signature).map_err(bad_signature)?;
    consume_nonce(&state, &request.nonce).await?;

    let record = match state
        .store
        .get_account_by_phrase_key(phrase_key.as_bytes())
        .await
        .map_err(internal("Failed to look up account"))?
    {
        Some(record) => record,
        None => rotated_phrase_account(&state, &phrase_key).await?.ok_or((
            StatusCode::NOT_FOUND,
            "This phrase doesn't match an account".to_string(),
        ))?,
    };
    info!(address = %record.address, ip = %ip, kind = %record.kind, "account lookup; session issued");
    Ok(Json(issue_session(&state, &record, "phrase", &request.client_id, true).await?))
}

/// The account a rotated phrase key was recorded for, while the key is still one of its on-chain
/// address aliases. `None` when it was never recorded or has since been removed on chain.
async fn rotated_phrase_account(
    state: &AppState,
    phrase_key: &account::PhraseKey,
) -> Result<Option<AccountRecord>, ApiError> {
    let Some((record, aliases_object_id)) = state
        .store
        .get_account_by_phrase_alias(phrase_key.as_bytes())
        .await
        .map_err(internal("Failed to look up phrase alias"))?
    else {
        return Ok(None);
    };
    match crate::security::account_alias::require_account_alias(
        &state.http_client,
        &state.config.myso_rpc_url,
        &record.address,
        &aliases_object_id,
        phrase_key,
    )
    .await
    {
        Ok(()) => Ok(Some(record)),
        Err(e) => {
            warn!(address = %record.address, "rotated phrase is no longer an alias: {e}");
            Ok(None)
        }
    }
}

/// `POST /account/phrase-alias`: a rotated phrase key on a signed-in device proves it is an
/// on-chain address alias of the session's account, so the phrase alone can sign in to it later.
pub async fn register_phrase_alias(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<RegisterPhraseAliasRequest>,
) -> Result<StatusCode, ApiError> {
    let claims = authenticated_claims(&state, &headers).await?;
    let record = state
        .store
        .get_account_by_user(&claims.sub)
        .await
        .map_err(internal("Failed to load account"))?
        .ok_or((StatusCode::NOT_FOUND, "No account".to_string()))?;
    let phrase_key = account::PhraseKey::from_bytes(&record.phrase_public_key)
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Corrupt account key".to_string()))?;
    let message = account::phrase_alias_message(&record.address, &request.nonce);
    let rotated_signer = super::verify_account_key_signature(
        &state,
        &record.address,
        &phrase_key,
        &message,
        &request.signature,
        Some(&request.aliases_object_id),
    )
    .await
    .map_err(bad_signature)?;
    consume_nonce(&state, &request.nonce).await?;
    if let Some(signer) = rotated_signer {
        super::remember_phrase_alias(&state, &claims.sub, &signer, &request.aliases_object_id).await;
        info!(address = %record.address, "rotated phrase key recorded");
    }
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /account/backup`: the phrase key attests that onboarding verified a recoverable backup.
/// Only the device holding the phrase key can sign it, so the session alone can't mark a backup.
pub async fn record_backup(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<RecordBackupRequest>,
) -> Result<Json<AccountResponse>, ApiError> {
    let claims = authenticated_claims(&state, &headers).await?;
    let method = request.method.trim();
    if !account::BACKUP_METHODS.contains(&method) {
        return Err((
            StatusCode::BAD_REQUEST,
            "method must be `passkey` or `phrase`".to_string(),
        ));
    }
    let record = state
        .store
        .get_account_by_user(&claims.sub)
        .await
        .map_err(internal("Failed to load account"))?
        .ok_or((StatusCode::NOT_FOUND, "No account".to_string()))?;
    let phrase_key = account::PhraseKey::from_bytes(&record.phrase_public_key)
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Corrupt account key".to_string()))?;
    let message = account::backup_verified_message(&record.address, method, &request.nonce);
    let rotated_signer = super::verify_account_key_signature(
        &state,
        &record.address,
        &phrase_key,
        &message,
        &request.signature,
        request.aliases_object_id.as_deref(),
    )
    .await
    .map_err(bad_signature)?;
    consume_nonce(&state, &request.nonce).await?;
    if let (Some(signer), Some(aliases_object_id)) = (&rotated_signer, request.aliases_object_id.as_deref()) {
        super::remember_phrase_alias(&state, &claims.sub, signer, aliases_object_id).await;
    }

    state
        .store
        .set_account_backup(&claims.sub, method)
        .await
        .map_err(internal("Failed to record account backup"))?;
    info!(address = %record.address, method, "account backup verified");
    let record = state
        .store
        .get_account_by_user(&claims.sub)
        .await
        .map_err(internal("Failed to load account"))?
        .ok_or((StatusCode::NOT_FOUND, "No account".to_string()))?;
    Ok(Json(AccountResponse::from(&record)))
}
