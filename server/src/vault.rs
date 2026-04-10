use sqlx::SqlitePool;

use crate::error::AppError;
use crate::storage;

pub async fn create_vault_with_connection(
    pool: &SqlitePool,
    provider: &str,
    provider_id: &str,
    access_token: Option<&str>,
    refresh_token: Option<&str>,
    token_expires_at: Option<i64>,
    display_name: Option<&str>,
) -> Result<storage::VaultRow, AppError> {
    let vault = storage::create_vault(pool).await?;
    storage::add_connection(
        pool,
        &vault.id,
        provider,
        provider_id,
        access_token,
        refresh_token,
        token_expires_at,
        display_name,
    )
    .await?;
    Ok(vault)
}

pub async fn find_or_create_vault(
    pool: &SqlitePool,
    provider: &str,
    provider_id: &str,
    access_token: Option<&str>,
    refresh_token: Option<&str>,
    token_expires_at: Option<i64>,
    display_name: Option<&str>,
) -> Result<storage::VaultRow, AppError> {
    if let Some(conn) = storage::find_vault_by_connection(pool, provider, provider_id).await? {
        let vault = storage::VaultRow {
            id: conn.vault_id,
            created_at: 0,
            updated_at: 0,
        };
        return Ok(vault);
    }
    create_vault_with_connection(
        pool,
        provider,
        provider_id,
        access_token,
        refresh_token,
        token_expires_at,
        display_name,
    )
    .await
}

pub async fn add_key(
    pool: &SqlitePool,
    vault_id: &[u8],
    label: &str,
    ncryptsec: &str,
) -> Result<storage::KeyRow, AppError> {
    storage::add_key(pool, vault_id, label, ncryptsec).await
}

pub async fn list_keys(
    pool: &SqlitePool,
    vault_id: &[u8],
) -> Result<Vec<storage::KeyRow>, AppError> {
    storage::list_keys(pool, vault_id).await
}

pub async fn update_key(
    pool: &SqlitePool,
    vault_id: &[u8],
    key_id: &[u8],
    label: Option<&str>,
    ncryptsec: Option<&str>,
) -> Result<storage::KeyRow, AppError> {
    let key = storage::get_key(pool, key_id).await?;
    if key.vault_id != vault_id {
        return Err(AppError::NotFound("key not found".into()));
    }
    storage::update_key(pool, key_id, label, ncryptsec).await
}

pub async fn delete_key(
    pool: &SqlitePool,
    vault_id: &[u8],
    key_id: &[u8],
) -> Result<(), AppError> {
    let key = storage::get_key(pool, key_id).await?;
    if key.vault_id != vault_id {
        return Err(AppError::NotFound("key not found".into()));
    }
    storage::delete_key(pool, key_id).await
}

pub async fn delete_vault(
    pool: &SqlitePool,
    vault_id: &[u8],
) -> Result<(), AppError> {
    storage::delete_vault(pool, vault_id).await
}

pub async fn list_connections(
    pool: &SqlitePool,
    vault_id: &[u8],
) -> Result<Vec<storage::ConnectionRow>, AppError> {
    storage::list_connections(pool, vault_id).await
}

pub async fn unlink_connection(
    pool: &SqlitePool,
    provider: &str,
    provider_id: &str,
) -> Result<(), AppError> {
    storage::delete_connection(pool, provider, provider_id).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx::SqlitePool;

    async fn setup_test_db() -> SqlitePool {
        SqlitePool::connect("sqlite::memory:").await.unwrap()
    }

    #[tokio::test]
    async fn test_update_key_cross_vault_rejection() {
        let pool = setup_test_db().await;
        sqlx::migrate!().run(&pool).await.unwrap();

        let vault1 = storage::create_vault(&pool).await.unwrap();
        let vault2 = storage::create_vault(&pool).await.unwrap();
        let key = storage::add_key(&pool, &vault1.id, "test", "ncryptsec1abc").await.unwrap();

        let result = update_key(&pool, &vault2.id, &key.id, Some("new label"), None).await;
        assert!(matches!(result, Err(AppError::NotFound(_))));
    }

    #[tokio::test]
    async fn test_delete_key_cross_vault_rejection() {
        let pool = setup_test_db().await;
        sqlx::migrate!().run(&pool).await.unwrap();

        let vault1 = storage::create_vault(&pool).await.unwrap();
        let vault2 = storage::create_vault(&pool).await.unwrap();
        let key = storage::add_key(&pool, &vault1.id, "test", "ncryptsec1abc").await.unwrap();

        let result = delete_key(&pool, &vault2.id, &key.id).await;
        assert!(matches!(result, Err(AppError::NotFound(_))));
    }

    #[tokio::test]
    async fn test_find_or_create_vault_creates_new() {
        let pool = setup_test_db().await;
        sqlx::migrate!().run(&pool).await.unwrap();

        let vault = find_or_create_vault(&pool, "test", "user123", None, None, None, None).await.unwrap();
        assert!(!vault.id.is_empty());

        let keys = storage::list_keys(&pool, &vault.id).await.unwrap();
        assert!(keys.is_empty());
    }

    #[tokio::test]
    async fn test_find_or_create_vault_returns_existing() {
        let pool = setup_test_db().await;
        sqlx::migrate!().run(&pool).await.unwrap();

        let vault1 = find_or_create_vault(&pool, "test", "user123", None, None, None, None).await.unwrap();
        let vault2 = find_or_create_vault(&pool, "test", "user123", None, None, None, None).await.unwrap();

        assert_eq!(vault1.id, vault2.id);
    }
}
