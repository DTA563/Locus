//! Binary entrypoint for Locus Attest-CA.

use std::env;
use std::net::SocketAddr;
use std::sync::Arc;

use attest_ca::attest::android::Es256PlayIntegrityVerifier;
use attest_ca::config::{
    ServiceConfig, DEFAULT_CHALLENGE_TTL_SECONDS, DEFAULT_LEAF_CERT_TTL_DAYS,
};
use attest_ca::store::{AttestStore, InMemoryStore, PostgresStore};
use attest_ca::{build_router, AppState, LocusIntermediateCa, SystemClock};
use sqlx::postgres::PgPoolOptions;
use tracing_subscriber::EnvFilter;

fn required_env(name: &str) -> Result<String, String> {
    env::var(name).map_err(|_| format!("missing required environment variable: {name}"))
}

fn load_config_from_env() -> Result<ServiceConfig, String> {
    let inter_cert_pem = ServiceConfig::read_pem_file(
        &required_env("LOCUS_INTERMEDIATE_CERT_PEM_PATH")?,
        "LOCUS_INTERMEDIATE_CERT_PEM_PATH",
    )
    .map_err(|e| e.to_string())?;
    let inter_key_pem = ServiceConfig::read_pem_file(
        &required_env("LOCUS_INTERMEDIATE_KEY_PEM_PATH")?,
        "LOCUS_INTERMEDIATE_KEY_PEM_PATH",
    )
    .map_err(|e| e.to_string())?;
    let locus_ca = Arc::new(
        LocusIntermediateCa::from_pem(&inter_cert_pem, &inter_key_pem)
            .map_err(|e| e.to_string())?,
    );

    let google_pem = ServiceConfig::read_pem_file(
        &required_env("GOOGLE_HARDWARE_ROOT_CA_PEM_PATH")?,
        "GOOGLE_HARDWARE_ROOT_CA_PEM_PATH",
    )
    .map_err(|e| e.to_string())?;
    let google_root_cas_der = ServiceConfig::parse_pem_certs(&google_pem).map_err(|e| e.to_string())?;

    let apple_pem = ServiceConfig::read_pem_file(
        &required_env("APPLE_APP_ATTEST_ROOT_CA_PEM_PATH")?,
        "APPLE_APP_ATTEST_ROOT_CA_PEM_PATH",
    )
    .map_err(|e| e.to_string())?;
    let apple_root_cas_der = ServiceConfig::parse_pem_certs(&apple_pem).map_err(|e| e.to_string())?;

    let pi_key_pem = ServiceConfig::read_pem_file(
        &required_env("PLAY_INTEGRITY_PUBLIC_KEY_PEM_PATH")?,
        "PLAY_INTEGRITY_PUBLIC_KEY_PEM_PATH",
    )
    .map_err(|e| e.to_string())?;
    let pi_vk = ServiceConfig::parse_p256_pubkey_pem(&pi_key_pem).map_err(|e| e.to_string())?;

    let android_package_name = required_env("ANDROID_PACKAGE_NAME")?;
    let ios_app_id = required_env("IOS_APP_ID")?;
    let ios_allow_dev_aaguid = env::var("IOS_ALLOW_DEV_AAGUID")
        .map(|v| v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);

    let challenge_ttl_seconds = env::var("CHALLENGE_TTL_SECONDS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(DEFAULT_CHALLENGE_TTL_SECONDS);
    let leaf_cert_ttl_days = env::var("LEAF_CERT_TTL_DAYS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(DEFAULT_LEAF_CERT_TTL_DAYS);

    Ok(ServiceConfig {
        locus_ca,
        google_root_cas_der,
        apple_root_cas_der,
        android_package_name,
        play_integrity_verifier: Arc::new(Es256PlayIntegrityVerifier::new(pi_vk)),
        ios_app_id,
        ios_allow_dev_aaguid,
        challenge_ttl_seconds,
        leaf_cert_ttl_days,
    })
}

async fn init_store() -> Result<Arc<dyn AttestStore>, String> {
    let use_memory = env::var("ATTEST_CA_IN_MEMORY")
        .map(|v| v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    if use_memory {
        tracing::warn!("starting attest-ca with InMemoryStore (development mode only)");
        return Ok(Arc::new(InMemoryStore::new()));
    }

    let db_url = required_env("DATABASE_URL")?;
    let pool = PgPoolOptions::new()
        .max_connections(10)
        .connect(&db_url)
        .await
        .map_err(|e| format!("failed to connect to PostgreSQL: {e}"))?;
    let store = PostgresStore::new(pool);
    store.run_migrations().await.map_err(|e| e.to_string())?;
    Ok(Arc::new(store))
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env().add_directive("info".parse().unwrap()))
        .init();

    let config = match load_config_from_env() {
        Ok(c) => c,
        Err(e) => {
            tracing::error!("configuration error: {e}");
            std::process::exit(1);
        }
    };

    let store = match init_store().await {
        Ok(s) => s,
        Err(e) => {
            tracing::error!("storage initialization error: {e}");
            std::process::exit(1);
        }
    };

    let bind_str = env::var("ATTEST_CA_BIND").unwrap_or_else(|_| "0.0.0.0:8080".to_string());
    let addr: SocketAddr = match bind_str.parse() {
        Ok(a) => a,
        Err(e) => {
            tracing::error!("invalid ATTEST_CA_BIND '{bind_str}': {e}");
            std::process::exit(1);
        }
    };

    let app = build_router(AppState {
        store,
        config,
        clock: Arc::new(SystemClock),
    });

    tracing::info!(%addr, "listening for Locus Attest-CA requests");
    let listener = match tokio::net::TcpListener::bind(addr).await {
        Ok(l) => l,
        Err(e) => {
            tracing::error!("failed to bind {addr}: {e}");
            std::process::exit(1);
        }
    };

    if let Err(e) = axum::serve(listener, app).await {
        tracing::error!("server terminated with error: {e}");
        std::process::exit(1);
    }
}
