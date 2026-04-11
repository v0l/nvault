use axum::extract::{FromRequestParts, Path, Query, State};
use axum::http::request::Parts;
use axum::response::{IntoResponse, Redirect};
use axum::Json;
use axum_extra::extract::CookieJar;
use serde::Deserialize;
use sqlx::SqlitePool;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::RwLock;

use crate::config::Config;
use crate::error::AppError;
use crate::protocol::*;
use crate::session;
use crate::{oauth, storage, vault};

use oauth2::PkceCodeChallenge;

pub type AppState = Arc<AppStateInner>;

pub struct AppStateInner {
    pub pool: SqlitePool,
    pub config: Config,
    pub oauth_states: RwLock<HashMap<String, oauth::OAuthState>>,
}

#[derive(Clone)]
pub struct VaultId(pub Vec<u8>);

impl FromRequestParts<AppState> for VaultId {
    type Rejection = AppError;

    fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> impl std::future::Future<Output = Result<Self, Self::Rejection>> + Send {
        async move {
            // In dev mode, create a default vault if no session exists
            if state.config.dev_mode {
                let vault = vault::find_or_create_vault(
                    &state.pool,
                    "dev",
                    "default",
                    None,
                    None,
                    None,
                    None,
                )
                .await?;
                return Ok(VaultId(vault.id));
            }

            let token = session::extract_session_token_from_parts(parts)?;
            let vault_id = session::verify_session(&state.pool, &token).await?;
            Ok(VaultId(vault_id))
        }
    }
}

#[derive(Deserialize)]
pub struct CallbackParams {
    code: String,
    state: String,
}

fn generate_state() -> String {
    uuid::Uuid::new_v4().to_string()
}

pub async fn auth_provider(
    State(state): State<AppState>,
    Path(provider): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    tracing::debug!(target: "nvault::auth", "Starting OAuth flow for provider: {}", provider);
    
    let provider = oauth::Provider::from_str(&provider)
        .ok_or_else(|| AppError::BadRequest(format!("unknown provider: {provider}")))?;

    let state_value = generate_state();
    let (url, oauth_state) = oauth::authorize_url(provider, &state.config, &state_value).await?;

    tracing::debug!(target: "nvault::auth", "Generated OAuth URL, pkce_verifier: {}", oauth_state.pkce_verifier.is_some());
    
    state
        .oauth_states
        .write()
        .await
        .insert(state_value.clone(), oauth_state);

    tracing::debug!(target: "nvault::auth", "Stored OAuth state: {}", state_value);
    tracing::info!(target: "nvault::auth", "Redirecting to OAuth provider: {:?}", provider);

    Ok(Redirect::to(&url))
}

pub async fn auth_callback(
    State(state): State<AppState>,
    Path(provider_str): Path<String>,
    Query(params): Query<CallbackParams>,
    jar: CookieJar,
) -> Result<impl IntoResponse, AppError> {
    let mut states = state.oauth_states.write().await;
    let oauth_state = states
        .remove(&params.state)
        .ok_or_else(|| AppError::BadRequest("invalid or expired state".into()))?;
    tracing::info!(target: "nvault::auth", "Retrieved OAuth state: {} (nonce: {})", params.state, oauth_state.nonce.is_some());

    if oauth_state.provider.as_str() != provider_str {
        tracing::error!(target: "nvault::auth", "Provider mismatch: state has {}, callback has {}", oauth_state.provider.as_str(), provider_str);
        return Err(AppError::BadRequest("provider mismatch".into()));
    }

    tracing::info!(target: "nvault::auth", "Exchanging code for provider: {}", oauth_state.provider.as_str());
    
    let tokens = oauth::exchange_code(
        oauth_state.provider,
        &state.config,
        &params.code,
        oauth_state.pkce_verifier,
        oauth_state.nonce.as_ref(),
    )
    .await?;

    tracing::info!(target: "nvault::auth", "Successfully exchanged code, fetching user info");

    let user_info = oauth::fetch_user_info(
        oauth_state.provider,
        &tokens.access_token,
        tokens.id_token_claims.as_ref(),
    )
    .await?;

    let vault_id = if let Some(link_vault_id) = oauth_state.link_vault_id {
        storage::add_connection(
            &state.pool,
            link_vault_id.as_slice(),
            oauth_state.provider.as_str(),
            &user_info.provider_id,
            Some(&tokens.access_token),
            tokens.refresh_token.as_deref(),
            tokens.expires_at,
            user_info.display_name.as_deref(),
        )
        .await?;
        link_vault_id
    } else {
        vault::find_or_create_vault(
            &state.pool,
            oauth_state.provider.as_str(),
            &user_info.provider_id,
            Some(&tokens.access_token),
            tokens.refresh_token.as_deref(),
            tokens.expires_at,
            user_info.display_name.as_deref(),
        )
        .await?
        .id
    };

    tracing::info!(target: "nvault::auth", "Created/found vault, session created");

    let session_token = session::create_session(&state.pool, vault_id.as_slice()).await?;
    let is_secure = state.config.app_url.starts_with("https://");
    let cookie = session::create_session_cookie(&session_token, is_secure);

    let updated_jar = jar.add(cookie);
    tracing::info!(target: "nvault::auth", "OAuth callback complete, redirecting to app (secure: {})", is_secure);
    Ok((updated_jar, Redirect::to(&state.config.app_url)))
}

pub async fn create_key(
    State(state): State<AppState>,
    vault_id: VaultId,
    Json(body): Json<CreateKeyRequest>,
) -> Result<impl IntoResponse, AppError> {
    if body.ncryptsec.is_empty() || !body.ncryptsec.starts_with("ncryptsec1") {
        return Err(AppError::BadRequest("invalid ncryptsec".into()));
    }
    if body.label.is_empty() {
        return Err(AppError::BadRequest("label is required".into()));
    }
    let key = vault::add_key(&state.pool, &vault_id.0, &body.label, &body.ncryptsec).await?;
    Ok((
        axum::http::StatusCode::CREATED,
        Json(CreateKeyResponse {
            id: hex::encode(&key.id),
            label: key.label,
            created_at: key.created_at,
        }),
    ))
}

pub async fn list_keys(
    State(state): State<AppState>,
    vault_id: VaultId,
) -> Result<impl IntoResponse, AppError> {
    let keys = vault::list_keys(&state.pool, &vault_id.0).await?;
    let response: Vec<KeyResponse> = keys
        .into_iter()
        .map(|k| KeyResponse {
            id: hex::encode(&k.id),
            label: k.label,
            ncryptsec: k.ncryptsec,
            created_at: k.created_at,
        })
        .collect();
    Ok(Json(response))
}

pub async fn update_key_handler(
    State(state): State<AppState>,
    vault_id: VaultId,
    Path(key_id_hex): Path<String>,
    Json(body): Json<UpdateKeyRequest>,
) -> Result<impl IntoResponse, AppError> {
    let key_id =
        hex::decode(&key_id_hex).map_err(|_| AppError::BadRequest("invalid key id".into()))?;
    let key = vault::update_key(
        &state.pool,
        &vault_id.0,
        &key_id,
        body.label.as_deref(),
        body.ncryptsec.as_deref(),
    )
    .await?;
    Ok(Json(UpdateKeyResponse {
        id: hex::encode(&key.id),
        label: key.label,
        updated_at: key.updated_at,
    }))
}

pub async fn delete_key_handler(
    State(state): State<AppState>,
    vault_id: VaultId,
    Path(key_id_hex): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    let key_id =
        hex::decode(&key_id_hex).map_err(|_| AppError::BadRequest("invalid key id".into()))?;
    vault::delete_key(&state.pool, &vault_id.0, &key_id).await?;
    Ok(Json(StatusResponse {
        authenticated: true,
        vault_id: None,
    }))
}

pub async fn delete_vault_handler(
    State(state): State<AppState>,
    vault_id: VaultId,
) -> Result<impl IntoResponse, AppError> {
    vault::delete_vault(&state.pool, &vault_id.0).await?;
    Ok(Json(StatusResponse {
        authenticated: true,
        vault_id: None,
    }))
}

pub async fn list_connections_handler(
    State(state): State<AppState>,
    vault_id: VaultId,
) -> Result<impl IntoResponse, AppError> {
    let conns = vault::list_connections(&state.pool, &vault_id.0).await?;
    let response: Vec<ConnectionResponse> = conns
        .into_iter()
        .map(|c| ConnectionResponse {
            provider: c.provider,
            provider_id: c.provider_id,
            display_name: c.display_name,
            created_at: c.created_at,
        })
        .collect();
    Ok(Json(response))
}

pub async fn link_connection(
    State(state): State<AppState>,
    vault_id: VaultId,
    Path(provider_str): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    let provider = oauth::Provider::from_str(&provider_str)
        .ok_or_else(|| AppError::BadRequest(format!("unknown provider: {provider_str}")))?;

    let state_value = generate_state();
    let (url, oauth_state) = oauth::authorize_url(provider, &state.config, &state_value).await?;

    let oauth_state = oauth::OAuthState {
        link_vault_id: Some(vault_id.0),
        ..oauth_state
    };
    state
        .oauth_states
        .write()
        .await
        .insert(state_value, oauth_state);

    Ok(Redirect::to(&url))
}

pub async fn unlink_connection(
    State(state): State<AppState>,
    Path((provider, provider_id)): Path<(String, String)>,
) -> Result<impl IntoResponse, AppError> {
    vault::unlink_connection(&state.pool, &provider, &provider_id).await?;
    Ok(Json(StatusResponse {
        authenticated: true,
        vault_id: None,
    }))
}

pub async fn status_handler(State(state): State<AppState>, jar: CookieJar) -> Json<StatusResponse> {
    let cookies = jar.get("__Host-nvault-session");
    if let Some(cookie) = cookies {
        if let Ok(vault_id) = session::verify_session(&state.pool, cookie.value()).await {
            return Json(StatusResponse {
                authenticated: true,
                vault_id: Some(hex::encode(vault_id)),
            });
        }
    }
    Json(StatusResponse {
        authenticated: false,
        vault_id: None,
    })
}

pub async fn sso_entry(Query(params): Query<SsoParams>) -> impl IntoResponse {
    let origin = params.origin.as_deref().unwrap_or("*");
    let html = format!(
        r#"<!DOCTYPE html>
<html>
<head><title>Nvault SSO</title></head>
<body>
<script>
const targetOrigin = decodeURIComponent("{}");
window.addEventListener("message", (e) => {{
    if (e.origin !== targetOrigin) return;
}});
</script>
<p>Nvault SSO - authenticating...</p>
</body>
</html>"#,
        urlencoding::encode(origin)
    );
    axum::response::Html(html)
}

pub async fn landing_page() -> impl IntoResponse {
    axum::response::Html(include_str!("../index.html"))
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn test_generate_state() {
        use super::generate_state;
        let state1 = generate_state();
        let state2 = generate_state();
        assert_ne!(state1, state2);
        assert_eq!(state1.len(), 36);
    }
}
