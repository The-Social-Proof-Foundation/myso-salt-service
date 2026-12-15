use anyhow::{Context, Result};
use axum::{
    Router,
    routing::{get, post},
    http::{header, Method},
};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::signal;
use tower_http::{
    cors::CorsLayer,
    limit::RequestBodyLimitLayer,
    trace::TraceLayer,
};
use tracing::{info, error, warn};
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

use myso_salt_service::{
    config::Config,
    db::SaltStore,
    indexer_platforms::{self, merge_allowed_clients},
    monitoring::Metrics,
    state::AppState,
    security::{jwt::JwtValidator, access_token::AccessTokenValidator},
};

#[tokio::main]
async fn main() -> Result<()> {
    // Initialize logging
    tracing_subscriber::registry()
        .with(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info".into()),
        )
        .with(tracing_subscriber::fmt::layer())
        .init();

    info!("Starting the MySocial auth service");

    // Load configuration
    let mut config = Config::from_env()?;

    let http_for_indexer = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .build()
        .context("Failed to build HTTP client for indexer")?;

    let indexer_url_set = config
        .myso_indexer_graphql_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .is_some();

    if indexer_url_set {
        match indexer_platforms::fetch_allowed_clients_from_indexer(&http_for_indexer, &config).await {
            Ok(from_indexer) => {
                let env_clients = std::mem::take(&mut config.allowed_clients_env);
                config.allowed_clients = merge_allowed_clients(from_indexer, env_clients);
                info!(
                    count = config.allowed_clients.len(),
                    "Merged allowed clients from indexer and ALLOWED_CLIENTS"
                );
            }
            Err(e) => {
                warn!(
                    error = %e,
                    "Indexer platform fetch failed; continuing with ALLOWED_CLIENTS env only (indexer DB may be behind — e.g. missing cover_photo column)"
                );
                config.allowed_clients = std::mem::take(&mut config.allowed_clients_env);
            }
        }
    } else {
        config.allowed_clients = std::mem::take(&mut config.allowed_clients_env);
    }

    config.validate()?;

    let config = Arc::new(config);
    info!("Configuration loaded successfully");

    let store = SaltStore::new(&config.database_url).await?;
    info!("Database connection established");

    // Run migrations
    run_migrations(&store).await?;
    info!("Database migrations completed");

    let jwt_validator = Arc::new(JwtValidator::new(
        config.allowed_audience_google.clone(),
        config.allowed_audience_apple.clone(),
        config.mysocial_auth_issuer.clone(),
        config.mysocial_auth_jwks_uri.clone(),
        config.allowed_audience_mysocial.clone(),
    ));
    let access_token_validator = Arc::new(AccessTokenValidator::new(
        config.twitch_client_id.clone(),
        config.facebook_app_secret.clone(),
        config.facebook_app_id.clone(),
        config.allowed_audience_facebook.clone(),
        config.allowed_audience_twitch.clone(),
    ));
    let metrics = Arc::new(Metrics::new());
    let http_client = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .build()
        .context("Failed to build HTTP client")?;

    let state = AppState {
        config: config.clone(),
        store,
        jwt_validator,
        access_token_validator,
        metrics,
        http_client,
    };

    // Build router
    let app = build_router(state.clone(), &config.allowed_origins);

    // Start background tasks
    tokio::spawn(cleanup_task(state.store.clone()));

    // Start server
    let addr = SocketAddr::from(([0, 0, 0, 0], config.port));
    info!("Starting server on {}", addr);

    let listener = tokio::net::TcpListener::bind(addr).await?;
    
    axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
        .with_graceful_shutdown(shutdown_signal())
        .await?;

    Ok(())
}

fn build_router(state: AppState, allowed_origins: &[String]) -> Router {
    let origins: Vec<_> = allowed_origins
        .iter()
        .filter_map(|o| {
            o.trim()
                .parse()
                .map_err(|e| {
                    error!("Invalid ALLOWED_ORIGINS entry {:?}: {}", o, e);
                })
                .ok()
        })
        .collect();

    let cors = if origins.is_empty() {
        CorsLayer::new()
            .allow_methods([Method::GET, Method::POST, Method::PUT, Method::OPTIONS])
            .allow_headers([header::CONTENT_TYPE, header::AUTHORIZATION])
    } else {
        CorsLayer::new()
            .allow_origin(origins)
            .allow_methods([Method::GET, Method::POST, Method::PUT, Method::OPTIONS])
            .allow_headers([header::CONTENT_TYPE, header::AUTHORIZATION])
    };

    let mut router = Router::new()
        .route("/health", get(myso_salt_service::handlers::health_check))
        .route("/metrics", get(myso_salt_service::handlers::get_metrics))
        .route(
            "/wallet-vault/challenge",
            post(myso_salt_service::handlers::wallet_vault_challenge),
        )
        .route(
            "/wallet-vault/passkey",
            get(myso_salt_service::handlers::get_wallet_vault_by_passkey),
        )
        .route(
            "/wallet-vault/alias-key",
            get(myso_salt_service::handlers::get_alias_key_backup)
                .put(myso_salt_service::handlers::put_alias_key_backup),
        )
        .route(
            "/wallet-vault",
            get(myso_salt_service::handlers::get_wallet_vault)
                .put(myso_salt_service::handlers::put_wallet_vault),
        )
        .route(
            "/zklogin-salt",
            get(myso_salt_service::handlers::get_zklogin_salt)
                .put(myso_salt_service::handlers::put_zklogin_salt),
        )
        .route(
            "/account/challenge",
            post(myso_salt_service::handlers::account::account_challenge),
        )
        .route(
            "/account",
            get(myso_salt_service::handlers::account::get_account)
                .post(myso_salt_service::handlers::account::create_social_account),
        )
        .route(
            "/account/backup",
            post(myso_salt_service::handlers::account::record_backup),
        )
        .route(
            "/account/phrase-alias",
            post(myso_salt_service::handlers::account::register_phrase_alias),
        )
        .route(
            "/.well-known/jwks.json",
            get(myso_salt_service::handlers::session_jwks),
        )
        .route(
            "/auth/refresh",
            post(myso_salt_service::handlers::auth_refresh),
        )
        .route(
            "/auth/logout",
            post(myso_salt_service::handlers::auth_logout),
        );

    if !state.config.allowed_clients.is_empty() {
        router = router
            .route(
                "/auth/provider/callback",
                post(myso_salt_service::handlers::auth_provider_callback),
            )
            .route(
                "/auth/wallet/callback",
                post(myso_salt_service::handlers::auth_wallet_callback),
            )
            .route(
                "/account/phrase",
                post(myso_salt_service::handlers::account::create_phrase_account),
            )
            .route(
                "/account/lookup",
                post(myso_salt_service::handlers::account::lookup_account),
            );
    }

    router
        .with_state(state)
        .layer(RequestBodyLimitLayer::new(1024 * 1024)) // 1MB limit
        .layer(cors)
        .layer(TraceLayer::new_for_http())
}

async fn run_migrations(store: &SaltStore) -> Result<()> {
    let mut migrator = sqlx::migrate!("./migrations");
    // 002 and 003 are not in the source. A database that already recorded them
    // should still boot.
    migrator.set_ignore_missing(true);
    adopt_existing_schema(store.pool(), &migrator).await?;
    migrator
        .run(store.pool())
        .await
        .context("Failed to run migrations")?;
    Ok(())
}

/// The Railway database already has tables from before these versions were
/// recorded in `_sqlx_migrations`. Re-running `CREATE TABLE` crashes startup.
/// When the objects a migration creates are already there, record that version
/// with the checksum of the current file so sqlx skips it and still applies
/// anything that is actually missing.
async fn adopt_existing_schema(
    pool: &sqlx::PgPool,
    migrator: &sqlx::migrate::Migrator,
) -> Result<()> {
    if !relation_exists(pool, "rate_limit_entries").await? {
        return Ok(());
    }

    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS _sqlx_migrations (
            version BIGINT PRIMARY KEY,
            description TEXT NOT NULL,
            installed_on TIMESTAMPTZ NOT NULL DEFAULT now(),
            success BOOLEAN NOT NULL,
            checksum BYTEA NOT NULL,
            execution_time BIGINT NOT NULL
        )
        "#,
    )
    .execute(pool)
    .await
    .context("Failed to ensure migration table")?;

    for migration in migrator.iter() {
        if !schema_matches_migration(pool, migration.version).await? {
            continue;
        }

        match migration.version {
            1 => {
                sqlx::query(
                    "CREATE INDEX IF NOT EXISTS idx_rate_limit_identifier ON rate_limit_entries (identifier, window_start)",
                )
                .execute(pool)
                .await
                .context("Failed to ensure rate limit index")?;
            }
            4 => {
                sqlx::query(
                    "CREATE INDEX IF NOT EXISTS idx_refresh_token_hash ON refresh_sessions (refresh_token_hash)",
                )
                .execute(pool)
                .await
                .context("Failed to ensure refresh token index")?;
                sqlx::query(
                    "CREATE INDEX IF NOT EXISTS idx_refresh_expires ON refresh_sessions (expires_at)",
                )
                .execute(pool)
                .await
                .context("Failed to ensure refresh expiry index")?;
                sqlx::query(
                    "CREATE INDEX IF NOT EXISTS idx_revoked_user ON revoked_refresh_tokens (user_identifier)",
                )
                .execute(pool)
                .await
                .context("Failed to ensure revoked-token index")?;
            }
            5 => {
                sqlx::query(
                    "CREATE INDEX IF NOT EXISTS idx_refresh_user_identifier ON refresh_sessions (user_identifier)",
                )
                .execute(pool)
                .await
                .context("Failed to ensure refresh user index")?;
            }
            _ => {}
        }

        let inserted = sqlx::query(
            r#"
            INSERT INTO _sqlx_migrations (version, description, success, checksum, execution_time)
            VALUES ($1, $2, TRUE, $3, 0)
            ON CONFLICT (version) DO NOTHING
            "#,
        )
        .bind(migration.version)
        .bind(migration.description.as_ref())
        .bind(migration.checksum.as_ref())
        .execute(pool)
        .await
        .with_context(|| format!("Failed to record existing migration {}", migration.version))?;

        if inserted.rows_affected() > 0 {
            info!(
                version = migration.version,
                "Recorded already-applied schema so startup does not recreate it"
            );
        }
    }

    Ok(())
}

async fn schema_matches_migration(pool: &sqlx::PgPool, version: i64) -> Result<bool> {
    let present = match version {
        1 => relation_exists(pool, "rate_limit_entries").await?,
        4 => {
            relation_exists(pool, "refresh_sessions").await?
                && relation_exists(pool, "revoked_refresh_tokens").await?
        }
        5 => column_exists(pool, "refresh_sessions", "wallet_address").await?,
        6 => {
            relation_exists(pool, "wallet_vaults").await?
                && relation_exists(pool, "wallet_vault_challenges").await?
        }
        10 => relation_exists(pool, "accounts").await?,
        11 => column_exists(pool, "accounts", "backup_method").await?,
        _ => false,
    };
    Ok(present)
}

async fn relation_exists(pool: &sqlx::PgPool, name: &str) -> Result<bool> {
    let exists: bool = sqlx::query_scalar("SELECT to_regclass($1) IS NOT NULL")
        .bind(format!("public.{name}"))
        .fetch_one(pool)
        .await
        .with_context(|| format!("Failed to check for relation {name}"))?;
    Ok(exists)
}

async fn column_exists(pool: &sqlx::PgPool, table: &str, column: &str) -> Result<bool> {
    let exists: bool = sqlx::query_scalar(
        r#"
        SELECT EXISTS (
            SELECT 1
            FROM information_schema.columns
            WHERE table_schema = 'public'
              AND table_name = $1
              AND column_name = $2
        )
        "#,
    )
    .bind(table)
    .bind(column)
    .fetch_one(pool)
    .await
    .with_context(|| format!("Failed to check for column {table}.{column}"))?;
    Ok(exists)
}

async fn cleanup_task(store: SaltStore) {
    let mut interval = tokio::time::interval(Duration::from_secs(3600)); // 1 hour

    loop {
        interval.tick().await;

        match store.cleanup_rate_limits(24).await {
            Ok(count) => {
                if count > 0 {
                    info!("Cleaned up {} old rate limit entries", count);
                }
            }
            Err(e) => {
                error!("Failed to cleanup rate limits: {}", e);
            }
        }

        match store.cleanup_expired_refresh_sessions().await {
            Ok(count) => {
                if count > 0 {
                    info!("Cleaned up {} expired refresh sessions", count);
                }
            }
            Err(e) => {
                error!("Failed to cleanup expired refresh sessions: {}", e);
            }
        }
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        signal::ctrl_c()
            .await
            .expect("failed to install Ctrl+C handler");
    };

    #[cfg(unix)]
    let terminate = async {
        signal::unix::signal(signal::unix::SignalKind::terminate())
            .expect("failed to install signal handler")
            .recv()
            .await;
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }

    info!("Shutdown signal received");
}
