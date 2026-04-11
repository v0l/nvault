use axum::http::request::Parts;
use sha2::{Digest, Sha256};
use sqlx::SqlitePool;

use crate::error::AppError;
use crate::storage;

#[cfg(test)]
use axum::body::Body;
#[cfg(test)]
use axum::http::Request;

pub(crate) const COOKIE_NAME: &str = "__Host-nvault-session";
const SESSION_DURATION_SECS: i64 = 7 * 24 * 60 * 60;

fn hash_token(token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(token.as_bytes());
    format!("{:x}", hasher.finalize())
}

pub fn create_session_cookie(token: &str, secure: bool) -> axum_extra::extract::cookie::Cookie<'static> {
    let mut builder = axum_extra::extract::cookie::Cookie::build((COOKIE_NAME, token.to_string()))
        .http_only(true)
        .same_site(axum_extra::extract::cookie::SameSite::Strict)
        .path("/")
        .max_age(time::Duration::seconds(SESSION_DURATION_SECS));
    
    if secure {
        builder = builder.secure(true);
    }
    
    builder.build()
}

pub async fn create_session(pool: &SqlitePool, vault_id: &[u8]) -> Result<String, AppError> {
    let token = uuid::Uuid::new_v4().to_string();
    let token_hash = hash_token(&token);
    let expires_at = chrono::Utc::now().timestamp() + SESSION_DURATION_SECS;
    storage::create_session(pool, vault_id, &token_hash, expires_at).await?;
    Ok(token)
}

pub async fn verify_session(pool: &SqlitePool, token: &str) -> Result<Vec<u8>, AppError> {
    let token_hash = hash_token(token);
    let session = storage::find_session_by_token_hash(pool, &token_hash)
        .await?
        .ok_or(AppError::Unauthorized)?;
    Ok(session.vault_id)
}

pub async fn destroy_session(pool: &SqlitePool, token: &str) -> Result<(), AppError> {
    let token_hash = hash_token(token);
    storage::delete_session(pool, &token_hash).await?;
    Ok(())
}

pub fn extract_session_token_from_parts(parts: &Parts) -> Result<String, AppError> {
    let cookies = parts.headers.get_all(axum::http::header::COOKIE);
    for cookie in cookies {
        let val = cookie.to_str().map_err(|_| AppError::Unauthorized)?;
        for pair in val.split(';') {
            let pair = pair.trim();
            if let Some(token) = pair.strip_prefix(&format!("{COOKIE_NAME}=")) {
                return Ok(token.to_string());
            }
        }
    }
    Err(AppError::Unauthorized)
}

pub async fn cleanup_expired_sessions(pool: &SqlitePool) -> Result<(), AppError> {
    let now = chrono::Utc::now().timestamp();
    sqlx::query("DELETE FROM sessions WHERE expires_at <= ?1")
        .bind(now)
        .execute(pool)
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hash_token_deterministic() {
        let token = "test-token-123";
        let hash1 = hash_token(token);
        let hash2 = hash_token(token);
        assert_eq!(hash1, hash2);
    }

    #[test]
    fn test_hash_token_unique() {
        let hash1 = hash_token("token1");
        let hash2 = hash_token("token2");
        assert_ne!(hash1, hash2);
    }

    #[test]
    fn test_hash_token_format() {
        let hash = hash_token("test");
        assert_eq!(hash.len(), 64);
        assert!(hash.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn test_extract_session_token_from_parts_empty() {
        let parts = Request::new(Body::empty()).into_parts().0;
        let result = extract_session_token_from_parts(&parts);
        assert!(result.is_err());
    }

    #[test]
    fn test_extract_session_token_from_parts_valid() {
        let req = Request::builder()
            .header("cookie", "__Host-nvault-session=test-token-123")
            .body(Body::empty())
            .unwrap();
        let (parts, _) = req.into_parts();
        
        let result = extract_session_token_from_parts(&parts);
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), "test-token-123");
    }

    #[test]
    fn test_extract_session_token_from_parts_multiple_cookies() {
        let req = Request::builder()
            .header("cookie", "other=value; __Host-nvault-session=my-token; another=x")
            .body(Body::empty())
            .unwrap();
        let (parts, _) = req.into_parts();
        
        let result = extract_session_token_from_parts(&parts);
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), "my-token");
    }
}
