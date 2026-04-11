use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize)]
pub struct CreateKeyRequest {
    pub label: String,
    pub ncryptsec: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct UpdateKeyRequest {
    pub label: Option<String>,
    pub ncryptsec: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct KeyResponse {
    pub id: String,
    pub label: String,
    pub ncryptsec: String,
    pub created_at: i64,
}

#[derive(Debug, Serialize)]
pub struct CreateKeyResponse {
    pub id: String,
    pub label: String,
    pub created_at: i64,
}

#[derive(Debug, Serialize)]
pub struct UpdateKeyResponse {
    pub id: String,
    pub label: String,
    pub updated_at: i64,
}

#[derive(Debug, Serialize)]
pub struct ConnectionResponse {
    pub provider: String,
    pub provider_id: String,
    pub display_name: Option<String>,
    pub created_at: i64,
}

#[derive(Debug, Serialize)]
pub struct StatusResponse {
    pub authenticated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vault_id: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct SsoParams {
    #[serde(default)]
    pub origin: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_create_key_request_serialization() {
        let req = CreateKeyRequest {
            label: "test".to_string(),
            ncryptsec: "ncryptsec1abc".to_string(),
        };
        let json = serde_json::to_string(&req).unwrap();
        assert!(json.contains("test"));
        assert!(json.contains("ncryptsec1abc"));
    }

    #[test]
    fn test_update_key_request_with_optional_fields() {
        let req = UpdateKeyRequest {
            label: Some("new label".to_string()),
            ncryptsec: None,
        };
        let json = serde_json::to_string(&req).unwrap();
        assert!(json.contains("new label"));
    }

    #[test]
    fn test_key_response_serialization() {
        let resp = KeyResponse {
            id: "abc123".to_string(),
            label: "test".to_string(),
            ncryptsec: "ncryptsec1abc".to_string(),
            created_at: 1234567890,
        };
        let json = serde_json::to_string(&resp).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed["id"], "abc123");
        assert_eq!(parsed["label"], "test");
        assert_eq!(parsed["created_at"], 1234567890);
    }
}
