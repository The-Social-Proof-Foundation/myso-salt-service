//! Rotated phrase keys recorded for an account. Needs a database: set `DATABASE_URL` to a
//! throwaway Postgres database to run it; without one it does nothing.

use myso_salt_service::db::SaltStore;
use myso_salt_service::models::AccountRecord;
use myso_salt_service::security::account::phrase_alias_message;

fn account(user: &str, address: &str, phrase_key: u8) -> AccountRecord {
    AccountRecord {
        id: uuid::Uuid::new_v4(),
        kind: "social".into(),
        user_identifier: user.into(),
        zklogin_iss: Some("https://accounts.google.com".into()),
        zklogin_sub: Some(user.into()),
        zklogin_address_seed: Some("1".into()),
        address: address.into(),
        phrase_public_key: vec![phrase_key; 4],
        created_at: chrono::Utc::now(),
        backup_method: None,
        backup_verified_at: None,
    }
}

#[tokio::test]
async fn rotated_phrase_keys_find_their_account() {
    let Ok(url) = std::env::var("DATABASE_URL") else {
        return;
    };
    let store = SaltStore::new(&url).await.unwrap();
    sqlx::migrate!("./migrations").run(store.pool()).await.unwrap();

    let first = account("google:alias-test-1", &format!("0x{}", "a1".repeat(32)), 1);
    let second = account("google:alias-test-2", &format!("0x{}", "b2".repeat(32)), 2);
    assert!(store.insert_account(&first).await.unwrap());
    assert!(store.insert_account(&second).await.unwrap());

    let rotated = [9u8; 4];
    assert!(store.get_account_by_phrase_alias(&rotated).await.unwrap().is_none());

    store.upsert_phrase_alias(&rotated, &first.user_identifier, "0xaa").await.unwrap();
    let (found, object) = store.get_account_by_phrase_alias(&rotated).await.unwrap().unwrap();
    assert_eq!(found.address, first.address);
    assert_eq!(object, "0xaa");
    assert!(store.get_account_by_phrase_key(&rotated).await.unwrap().is_none());

    store.upsert_phrase_alias(&rotated, &second.user_identifier, "0xbb").await.unwrap();
    let (found, object) = store.get_account_by_phrase_alias(&rotated).await.unwrap().unwrap();
    assert_eq!(found.address, second.address);
    assert_eq!(object, "0xbb");
}

#[test]
fn phrase_alias_message_binds_the_account_and_nonce() {
    let message = phrase_alias_message("0xABC", "nonce");
    assert_eq!(message, "mysocial/account-phrase-alias/v1\n0xabc\nnonce");
    assert_ne!(message, phrase_alias_message("0xabd", "nonce"));
    assert_ne!(message, phrase_alias_message("0xabc", "other"));
}
