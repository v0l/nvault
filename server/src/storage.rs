use sqlx::SqlitePool;
use uuid::Uuid;

use crate::error::AppError;

#[derive(Debug, sqlx::FromRow)]
pub struct VaultRow {
    pub id: Vec<u8>,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, sqlx::FromRow)]
pub struct KeyRow {
    pub id: Vec<u8>,
    pub vault_id: Vec<u8>,
    pub label: String,
    pub ncryptsec: String,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, sqlx::FromRow)]
pub struct ConnectionRow {
    pub id: Vec<u8>,
    pub vault_id: Vec<u8>,
    pub provider: String,
    pub provider_id: String,
    pub access_token: Option<String>,
    pub refresh_token: Option<String>,
    pub token_expires_at: Option<i64>,
    pub display_name: Option<String>,
    pub created_at: i64,
}

#[derive(Debug, sqlx::FromRow)]
pub struct SessionRow {
    pub id: Vec<u8>,
    pub vault_id: Vec<u8>,
    pub token_hash: String,
    pub created_at: i64,
    pub expires_at: i64,
}

pub async fn create_vault(pool: &SqlitePool) -> Result<VaultRow, AppError> {
    let id = Uuid::new_v4().as_bytes().to_vec();
    let now = chrono::Utc::now().timestamp();
    let row = sqlx::query_as::<_, VaultRow>(
        "INSERT INTO vaults (id, created_at, updated_at) VALUES (?1, ?2, ?3) RETURNING *",
    )
    .bind(&id)
    .bind(now)
    .bind(now)
    .fetch_one(pool)
    .await?;
    Ok(row)
}

pub async fn delete_vault(pool: &SqlitePool, vault_id: &[u8]) -> Result<(), AppError> {
    let result = sqlx::query("DELETE FROM vaults WHERE id = ?1")
        .bind(vault_id)
        .execute(pool)
        .await?;
    if result.rows_affected() == 0 {
        return Err(AppError::NotFound("vault not found".into()));
    }
    Ok(())
}

pub async fn add_key(
    pool: &SqlitePool,
    vault_id: &[u8],
    label: &str,
    ncryptsec: &str,
) -> Result<KeyRow, AppError> {
    let id = Uuid::new_v4().as_bytes().to_vec();
    let now = chrono::Utc::now().timestamp();
    let row = sqlx::query_as::<_, KeyRow>(
        "INSERT INTO keys (id, vault_id, label, ncryptsec, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6) RETURNING *",
    )
    .bind(&id)
    .bind(vault_id)
    .bind(label)
    .bind(ncryptsec)
    .bind(now)
    .bind(now)
    .fetch_one(pool)
    .await?;
    Ok(row)
}

pub async fn list_keys(pool: &SqlitePool, vault_id: &[u8]) -> Result<Vec<KeyRow>, AppError> {
    let rows = sqlx::query_as::<_, KeyRow>(
        "SELECT id, vault_id, label, ncryptsec, created_at, updated_at FROM keys WHERE vault_id = ?1",
    )
    .bind(vault_id)
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

pub async fn get_key(pool: &SqlitePool, key_id: &[u8]) -> Result<KeyRow, AppError> {
    let row = sqlx::query_as::<_, KeyRow>(
        "SELECT id, vault_id, label, ncryptsec, created_at, updated_at FROM keys WHERE id = ?1",
    )
    .bind(key_id)
    .fetch_optional(pool)
    .await?;
    row.ok_or_else(|| AppError::NotFound("key not found".into()))
}

pub async fn update_key(
    pool: &SqlitePool,
    key_id: &[u8],
    label: Option<&str>,
    ncryptsec: Option<&str>,
) -> Result<KeyRow, AppError> {
    let now = chrono::Utc::now().timestamp();
    if label.is_none() && ncryptsec.is_none() {
        return Err(AppError::BadRequest("nothing to update".into()));
    }
    let row = sqlx::query_as::<_, KeyRow>(
        "UPDATE keys SET label = COALESCE(?1, label), ncryptsec = COALESCE(?2, ncryptsec), updated_at = ?3 WHERE id = ?4 RETURNING *",
    )
    .bind(label)
    .bind(ncryptsec)
    .bind(now)
    .bind(key_id)
    .fetch_optional(pool)
    .await?;
    row.ok_or_else(|| AppError::NotFound("key not found".into()))
}

pub async fn delete_key(pool: &SqlitePool, key_id: &[u8]) -> Result<(), AppError> {
    let result = sqlx::query("DELETE FROM keys WHERE id = ?1")
        .bind(key_id)
        .execute(pool)
        .await?;
    if result.rows_affected() == 0 {
        return Err(AppError::NotFound("key not found".into()));
    }
    Ok(())
}

pub async fn add_connection(
    pool: &SqlitePool,
    vault_id: &[u8],
    provider: &str,
    provider_id: &str,
    access_token: Option<&str>,
    refresh_token: Option<&str>,
    token_expires_at: Option<i64>,
    display_name: Option<&str>,
) -> Result<ConnectionRow, AppError> {
    let id = Uuid::new_v4().as_bytes().to_vec();
    let now = chrono::Utc::now().timestamp();
    let result = sqlx::query_as::<_, ConnectionRow>(
        "INSERT INTO connections (id, vault_id, provider, provider_id, access_token, refresh_token, token_expires_at, display_name, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9) RETURNING *",
    )
    .bind(&id)
    .bind(vault_id)
    .bind(provider)
    .bind(provider_id)
    .bind(access_token)
    .bind(refresh_token)
    .bind(token_expires_at)
    .bind(display_name)
    .bind(now)
    .fetch_one(pool)
    .await;
    match result {
        Ok(row) => Ok(row),
        Err(sqlx::Error::Database(e)) if e.is_unique_violation() => {
            Err(AppError::Conflict(format!(
                "connection {provider}/{provider_id} already exists"
            )))
        }
        Err(e) => Err(AppError::from(e)),
    }
}

pub async fn find_vault_by_connection(
    pool: &SqlitePool,
    provider: &str,
    provider_id: &str,
) -> Result<Option<ConnectionRow>, AppError> {
    let row = sqlx::query_as::<_, ConnectionRow>(
        "SELECT id, vault_id, provider, provider_id, access_token, refresh_token, token_expires_at, display_name, created_at FROM connections WHERE provider = ?1 AND provider_id = ?2",
    )
    .bind(provider)
    .bind(provider_id)
    .fetch_optional(pool)
    .await?;
    Ok(row)
}

pub async fn list_connections(
    pool: &SqlitePool,
    vault_id: &[u8],
) -> Result<Vec<ConnectionRow>, AppError> {
    let rows = sqlx::query_as::<_, ConnectionRow>(
        "SELECT id, vault_id, provider, provider_id, access_token, refresh_token, token_expires_at, display_name, created_at FROM connections WHERE vault_id = ?1",
    )
    .bind(vault_id)
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

pub async fn delete_connection(
    pool: &SqlitePool,
    provider: &str,
    provider_id: &str,
) -> Result<(), AppError> {
    let result = sqlx::query("DELETE FROM connections WHERE provider = ?1 AND provider_id = ?2")
        .bind(provider)
        .bind(provider_id)
        .execute(pool)
        .await?;
    if result.rows_affected() == 0 {
        return Err(AppError::NotFound("connection not found".into()));
    }
    Ok(())
}

pub async fn create_session(
    pool: &SqlitePool,
    vault_id: &[u8],
    token_hash: &str,
    expires_at: i64,
) -> Result<(), AppError> {
    let id = Uuid::new_v4().as_bytes().to_vec();
    let now = chrono::Utc::now().timestamp();
    sqlx::query(
        "INSERT INTO sessions (id, vault_id, token_hash, created_at, expires_at) VALUES (?1, ?2, ?3, ?4, ?5)",
    )
    .bind(&id)
    .bind(vault_id)
    .bind(token_hash)
    .bind(now)
    .bind(expires_at)
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn find_session_by_token_hash(
    pool: &SqlitePool,
    token_hash: &str,
) -> Result<Option<SessionRow>, AppError> {
    let now = chrono::Utc::now().timestamp();
    let row = sqlx::query_as::<_, SessionRow>(
        "SELECT id, vault_id, token_hash, created_at, expires_at FROM sessions WHERE token_hash = ?1 AND expires_at > ?2",
    )
    .bind(token_hash)
    .bind(now)
    .fetch_optional(pool)
    .await?;
    Ok(row)
}

pub async fn delete_session(pool: &SqlitePool, token_hash: &str) -> Result<(), AppError> {
    sqlx::query("DELETE FROM sessions WHERE token_hash = ?1")
        .bind(token_hash)
        .execute(pool)
        .await?;
    Ok(())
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

    async fn setup_test_db() -> SqlitePool {
        let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::migrate!().run(&pool).await.unwrap();
        pool
    }

    #[tokio::test]
    async fn test_create_vault() {
        let pool = setup_test_db().await;
        let vault = create_vault(&pool).await.unwrap();
        assert!(!vault.id.is_empty());
        assert!(vault.created_at > 0);
        assert!(vault.updated_at > 0);
    }

    #[tokio::test]
    async fn test_add_and_list_keys() {
        let pool = setup_test_db().await;
        let vault = create_vault(&pool).await.unwrap();

        let key1 = add_key(&pool, &vault.id, "identity", "ncryptsec1abc").await.unwrap();
        let key2 = add_key(&pool, &vault.id, "posting", "ncryptsec1xyz").await.unwrap();

        let keys = list_keys(&pool, &vault.id).await.unwrap();
        assert_eq!(keys.len(), 2);
        assert_eq!(keys[0].label, "identity");
        assert_eq!(keys[1].label, "posting");
        assert_ne!(key1.id, key2.id);
    }

    #[tokio::test]
    async fn test_update_key() {
        let pool = setup_test_db().await;
        let vault = create_vault(&pool).await.unwrap();
        let key = add_key(&pool, &vault.id, "old-label", "ncryptsec1abc").await.unwrap();

        let updated = update_key(&pool, &key.id, Some("new-label"), None).await.unwrap();
        assert_eq!(updated.label, "new-label");
        assert_eq!(updated.ncryptsec, "ncryptsec1abc");
    }

    #[tokio::test]
    async fn test_update_key_no_changes() {
        let pool = setup_test_db().await;
        let vault = create_vault(&pool).await.unwrap();
        let key = add_key(&pool, &vault.id, "label", "ncryptsec1abc").await.unwrap();

        let result = update_key(&pool, &key.id, None, None).await;
        assert!(matches!(result, Err(AppError::BadRequest(_))));
    }

    #[tokio::test]
    async fn test_delete_key() {
        let pool = setup_test_db().await;
        let vault = create_vault(&pool).await.unwrap();
        let key = add_key(&pool, &vault.id, "test", "ncryptsec1abc").await.unwrap();

        delete_key(&pool, &key.id).await.unwrap();
        let keys = list_keys(&pool, &vault.id).await.unwrap();
        assert!(keys.is_empty());
    }

    #[tokio::test]
    async fn test_add_connection_unique_violation() {
        let pool = setup_test_db().await;
        let vault = create_vault(&pool).await.unwrap();

        add_connection(&pool, &vault.id, "twitter", "user123", None, None, None, None).await.unwrap();
        let result = add_connection(&pool, &vault.id, "twitter", "user123", None, None, None, None).await;
        assert!(matches!(result, Err(AppError::Conflict(_))));
    }

    #[tokio::test]
    async fn test_list_connections() {
        let pool = setup_test_db().await;
        let vault = create_vault(&pool).await.unwrap();

        add_connection(&pool, &vault.id, "twitter", "user1", None, None, None, None).await.unwrap();
        add_connection(&pool, &vault.id, "github", "user2", None, None, None, None).await.unwrap();

        let conns = list_connections(&pool, &vault.id).await.unwrap();
        assert_eq!(conns.len(), 2);
    }

    #[tokio::test]
    async fn test_delete_connection() {
        let pool = setup_test_db().await;
        let vault = create_vault(&pool).await.unwrap();

        add_connection(&pool, &vault.id, "twitter", "user123", None, None, None, None).await.unwrap();
        delete_connection(&pool, "twitter", "user123").await.unwrap();

        let conns = list_connections(&pool, &vault.id).await.unwrap();
        assert!(conns.is_empty());
    }

    #[tokio::test]
    async fn test_create_and_find_session() {
        let pool = setup_test_db().await;
        let vault = create_vault(&pool).await.unwrap();

        create_session(&pool, &vault.id, "token123", 9999999999).await.unwrap();
        let session = find_session_by_token_hash(&pool, "token123").await.unwrap();
        assert!(session.is_some());
        assert_eq!(session.unwrap().vault_id, vault.id);
    }

    #[tokio::test]
    async fn test_find_session_expired() {
        let pool = setup_test_db().await;
        let vault = create_vault(&pool).await.unwrap();

        create_session(&pool, &vault.id, "token123", 1234567890).await.unwrap();
        let session = find_session_by_token_hash(&pool, "token123").await.unwrap();
        assert!(session.is_none());
    }

    #[tokio::test]
    async fn test_delete_session() {
        let pool = setup_test_db().await;
        let vault = create_vault(&pool).await.unwrap();

        create_session(&pool, &vault.id, "token123", 9999999999).await.unwrap();
        delete_session(&pool, "token123").await.unwrap();

        let session = find_session_by_token_hash(&pool, "token123").await.unwrap();
        assert!(session.is_none());
    }

    #[tokio::test]
    async fn test_cleanup_expired_sessions() {
        let pool = setup_test_db().await;
        let vault = create_vault(&pool).await.unwrap();

        create_session(&pool, &vault.id, "expired", 1234567890).await.unwrap();
        create_session(&pool, &vault.id, "valid", 9999999999).await.unwrap();

        cleanup_expired_sessions(&pool).await.unwrap();

        let expired = find_session_by_token_hash(&pool, "expired").await.unwrap();
        let valid = find_session_by_token_hash(&pool, "valid").await.unwrap();
        assert!(expired.is_none());
        assert!(valid.is_some());
    }

    #[tokio::test]
    async fn test_delete_vault() {
        let pool = setup_test_db().await;
        let vault = create_vault(&pool).await.unwrap();

        delete_vault(&pool, &vault.id).await.unwrap();

        let key = add_key(&pool, &vault.id, "test", "ncryptsec1abc").await;
        assert!(key.is_err());
    }
}
