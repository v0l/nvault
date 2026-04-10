use serde::Deserialize;

#[derive(Clone, Deserialize)]
pub struct Config {
    #[serde(default = "default_bind")]
    pub bind: String,
    #[serde(default = "default_database_url")]
    pub database_url: String,
    #[serde(default = "default_session_secret")]
    pub session_secret: String,
    #[serde(default = "default_server_key")]
    pub server_key: String,
    #[serde(default = "default_app_url")]
    pub app_url: String,
    #[serde(default = "default_dev_mode")]
    pub dev_mode: bool,
    #[serde(default)]
    pub twitter: OAuthProviderConfig,
    #[serde(default)]
    pub google: OAuthProviderConfig,
    #[serde(default)]
    pub github: OAuthProviderConfig,
    #[serde(default)]
    pub apple: AppleProviderConfig,
}

fn default_bind() -> String {
    "0.0.0.0:3000".into()
}
fn default_database_url() -> String {
    "sqlite:nvault.db".into()
}
fn default_session_secret() -> String {
    "change-me-in-production".into()
}
fn default_server_key() -> String {
    "change-me-in-production".into()
}
fn default_app_url() -> String {
    "http://localhost:3000".into()
}
fn default_dev_mode() -> bool {
    false
}

#[derive(Clone, Deserialize, Default)]
pub struct OAuthProviderConfig {
    #[serde(default)]
    pub client_id: String,
    #[serde(default)]
    pub client_secret: String,
}

#[derive(Clone, Deserialize, Default)]
pub struct AppleProviderConfig {
    #[serde(default)]
    pub client_id: String,
    #[serde(default)]
    pub team_id: String,
    #[serde(default)]
    pub key_id: String,
    #[serde(default)]
    pub private_key_path: String,
}

impl Config {
    pub fn load() -> Result<Self, config::ConfigError> {
        config::Config::builder()
            .add_source(config::File::with_name("config").required(false))
            .add_source(config::Environment::with_prefix("NVAULT").separator("_"))
            .build()?
            .try_deserialize()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_values() {
        let config = Config {
            bind: default_bind(),
            database_url: default_database_url(),
            session_secret: default_session_secret(),
            server_key: default_server_key(),
            app_url: default_app_url(),
            dev_mode: default_dev_mode(),
            twitter: OAuthProviderConfig::default(),
            google: OAuthProviderConfig::default(),
            github: OAuthProviderConfig::default(),
            apple: AppleProviderConfig::default(),
        };

        assert_eq!(config.bind, "0.0.0.0:3000");
        assert_eq!(config.database_url, "sqlite:nvault.db");
        assert_eq!(config.session_secret, "change-me-in-production");
        assert_eq!(config.server_key, "change-me-in-production");
        assert_eq!(config.app_url, "http://localhost:3000");
    }

    #[test]
    fn test_oauth_provider_config_default() {
        let config = OAuthProviderConfig::default();
        assert!(config.client_id.is_empty());
        assert!(config.client_secret.is_empty());
    }

    #[test]
    fn test_apple_provider_config_default() {
        let config = AppleProviderConfig::default();
        assert!(config.client_id.is_empty());
        assert!(config.team_id.is_empty());
        assert!(config.key_id.is_empty());
        assert!(config.private_key_path.is_empty());
    }

    #[test]
    fn test_config_deserialization() {
        let yaml = r#"
bind: "127.0.0.1:8080"
database_url: "sqlite:test.db"
session_secret: "my-secret"
server_key: "my-server-key"
app_url: "https://example.com"
twitter:
  client_id: "tw-id"
  client_secret: "tw-secret"
google:
  client_id: "google-id"
  client_secret: "google-secret"
github:
  client_id: "gh-id"
  client_secret: "gh-secret"
apple:
  client_id: "apple-id"
  team_id: "team123"
  key_id: "key456"
  private_key_path: "/path/to/key.p8"
"#;

        let config: Config = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(config.bind, "127.0.0.1:8080");
        assert_eq!(config.database_url, "sqlite:test.db");
        assert_eq!(config.session_secret, "my-secret");
        assert_eq!(config.twitter.client_id, "tw-id");
        assert_eq!(config.google.client_id, "google-id");
        assert_eq!(config.github.client_id, "gh-id");
        assert_eq!(config.apple.client_id, "apple-id");
        assert_eq!(config.apple.team_id, "team123");
    }
}
