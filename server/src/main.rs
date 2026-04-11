mod config;
mod error;
mod oauth;
mod protocol;
mod server;
mod session;
mod storage;
mod vault;

use axum::routing::{delete, get, post, put};
use axum::Router;
use sqlx::sqlite::SqlitePoolOptions;
use tower_http::services::ServeDir;
use tower_http::cors::CorsLayer;

use server::{AppState, AppStateInner};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    dotenvy::dotenv().ok();
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_target(true)
        .with_thread_ids(true)
        .init();
    tracing::info!("nvault server starting");

    let config = config::Config::load()?;
    let pool = SqlitePoolOptions::new()
        .max_connections(5)
        .connect(&config.database_url)
        .await?;

    sqlx::migrate!().run(&pool).await?;

    let state: AppState = std::sync::Arc::new(AppStateInner {
        pool,
        config,
        oauth_states: tokio::sync::RwLock::new(std::collections::HashMap::new()),
    });

    let auth_routes = Router::new()
        .route("/auth/{provider}", get(server::auth_provider))
        .route("/auth/{provider}/callback", get(server::auth_callback))
        .with_state(state.clone());

    let vault_routes = Router::new()
        .route("/vault/keys", post(server::create_key))
        .route("/vault/keys", get(server::list_keys))
        .route("/vault/keys/{id}", put(server::update_key_handler))
        .route("/vault/keys/{id}", delete(server::delete_key_handler))
        .route("/vault", delete(server::delete_vault_handler))
        .with_state(state.clone());

    let connection_routes = Router::new()
        .route("/connections", get(server::list_connections_handler))
        .route("/connections/{provider}", post(server::link_connection))
        .route(
            "/connections/{provider}/{provider_id}",
            delete(server::unlink_connection),
        )
        .with_state(state.clone());

     let sso_routes = Router::new()
        .route("/sso", get(server::sso_entry))
        .with_state(state.clone());

    let sdk_routes = Router::new().nest_service("/sdk", ServeDir::new("../sdk/dist"));

    let app = Router::new()
        .route("/", get(server::landing_page))
        .route("/api/status", get(server::status_handler))
        .merge(auth_routes)
        .merge(vault_routes)
        .merge(connection_routes)
        .merge(sso_routes)
        .merge(sdk_routes)
        .layer(CorsLayer::permissive());

    let bind = &state.config.bind.clone();
    let listener = tokio::net::TcpListener::bind(bind).await?;
    tracing::info!("nvault listening on {bind}");
    let app = app.with_state(state);
    axum::serve(listener, app).await?;

    Ok(())
}
