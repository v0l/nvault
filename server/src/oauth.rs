use base64::Engine;
use ecdsa::signature::Signer;
use openidconnect::core::{CoreClient, CoreIdTokenClaims, CoreProviderMetadata, CoreResponseType};
use openidconnect::*;
use serde::Deserialize;

use crate::config::Config;
use crate::error::AppError;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Provider {
    Twitter,
    Google,
    GitHub,
    Apple,
}

impl Provider {
    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "twitter" => Some(Self::Twitter),
            "google" => Some(Self::Google),
            "github" => Some(Self::GitHub),
            "apple" => Some(Self::Apple),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Twitter => "twitter",
            Self::Google => "google",
            Self::GitHub => "github",
            Self::Apple => "apple",
        }
    }
}

#[derive(Debug)]
pub struct OAuthUserInfo {
    pub provider_id: String,
    pub display_name: Option<String>,
}

#[derive(Debug, Deserialize)]
struct TwitterUserResponse {
    data: TwitterUserData,
}

#[derive(Debug, Deserialize)]
struct TwitterUserData {
    id: String,
    username: Option<String>,
    name: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GitHubUser {
    id: u64,
    login: Option<String>,
    name: Option<String>,
}

pub struct OAuthState {
    pub provider: Provider,
    pub pkce_verifier: Option<PkceCodeVerifier>,
    pub nonce: Option<String>,
    pub link_vault_id: Option<Vec<u8>>,
}

fn redirect_uri(config: &Config, provider: Provider) -> Result<RedirectUrl, AppError> {
    let url = format!("{}/auth/{}/callback", config.app_url, provider.as_str());
    RedirectUrl::new(url).map_err(|e| AppError::Internal(format!("invalid redirect url: {e}")))
}

fn http_client() -> reqwest::Client {
    reqwest::ClientBuilder::new()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("failed to build http client")
}

pub async fn authorize_url(
    provider: Provider,
    config: &Config,
    _state_value: &str,
) -> Result<(String, OAuthState), AppError> {
    let redirect = redirect_uri(config, provider)?;
    let http = http_client();

    let (auth_url, pkce_verifier, nonce) = match provider {
        Provider::Google => {
            let metadata = CoreProviderMetadata::discover_async(
                IssuerUrl::new("https://accounts.google.com".into())
                    .map_err(|e| AppError::Internal(format!("invalid issuer: {e}")))?,
                &http,
            )
            .await
            .map_err(|e| AppError::OAuthError(format!("google discovery failed: {e}")))?;

            let client = CoreClient::from_provider_metadata(
                metadata,
                ClientId::new(config.google.client_id.clone()),
                Some(ClientSecret::new(config.google.client_secret.clone())),
            )
            .set_redirect_uri(redirect);

            let nonce = Nonce::new_random();
            let nonce_str = nonce.secret().to_string();
            let csrf_token_value = _state_value.to_string();
            
            // Google doesn't require PKCE for most OAuth clients
            let (auth_url, _, _) = client
                .authorize_url(AuthenticationFlow::<CoreResponseType>::AuthorizationCode, move || CsrfToken::new(csrf_token_value.clone()), move || nonce.clone())
                .add_scope(Scope::new("openid".into()))
                .add_scope(Scope::new("email".into()))
                .add_scope(Scope::new("profile".into()))
                .url();

            (auth_url.to_string(), None, Some(nonce_str))
        }
        Provider::Twitter => {
            let client = oauth2::basic::BasicClient::new(ClientId::new(config.twitter.client_id.clone()))
                .set_client_secret(ClientSecret::new(config.twitter.client_secret.clone()))
                .set_auth_uri(
                    AuthUrl::new("https://twitter.com/i/oauth2/authorize".into())
                        .map_err(|e| AppError::Internal(format!("invalid auth url: {e}")))?,
                )
                .set_token_uri(
                    TokenUrl::new("https://api.twitter.com/2/oauth2/token".into())
                        .map_err(|e| AppError::Internal(format!("invalid token url: {e}")))?,
                )
                .set_redirect_uri(redirect)
                .set_auth_type(oauth2::AuthType::RequestBody);

            let (auth_url, pkce_verifier) = {
                let (pkce_challenge, pkce_verifier) = PkceCodeChallenge::new_random_sha256();
                let (auth_url, _) = client
                    .authorize_url(|| CsrfToken::new_random())
                    .add_scope(Scope::new("tweet.read".into()))
                    .add_scope(Scope::new("users.read".into()))
                    .set_pkce_challenge(pkce_challenge)
                    .url();
                (auth_url, Some(pkce_verifier))
            };

            (auth_url.to_string(), pkce_verifier, None)
        }
        Provider::GitHub => {
            let client = oauth2::basic::BasicClient::new(ClientId::new(config.github.client_id.clone()))
                .set_client_secret(ClientSecret::new(config.github.client_secret.clone()))
                .set_auth_uri(
                    AuthUrl::new("https://github.com/login/oauth/authorize".into())
                        .map_err(|e| AppError::Internal(format!("invalid auth url: {e}")))?,
                )
                .set_token_uri(
                    TokenUrl::new("https://github.com/login/oauth/access_token".into())
                        .map_err(|e| AppError::Internal(format!("invalid token url: {e}")))?,
                )
                .set_redirect_uri(redirect);

            let (auth_url, _) = client
                .authorize_url(|| CsrfToken::new_random())
                .add_scope(Scope::new("read:user".into()))
                .add_scope(Scope::new("user:email".into()))
                .url();

            (auth_url.to_string(), None, None)
        }
        Provider::Apple => {
            let client = oauth2::basic::BasicClient::new(ClientId::new(config.apple.client_id.clone()))
                .set_auth_uri(
                    AuthUrl::new("https://appleid.apple.com/auth/authorize".into())
                        .map_err(|e| AppError::Internal(format!("invalid auth url: {e}")))?,
                )
                .set_token_uri(
                    TokenUrl::new("https://appleid.apple.com/auth/token".into())
                        .map_err(|e| AppError::Internal(format!("invalid token url: {e}")))?,
                )
                .set_redirect_uri(redirect);

            let nonce = Nonce::new_random();
            let (auth_url, _) = client
                .authorize_url(|| CsrfToken::new_random())
                .add_scope(Scope::new("name".into()))
                .add_scope(Scope::new("email".into()))
                .url();

            (auth_url.to_string(), None, Some(nonce.secret().to_string()))
        }
    };

    Ok((
        auth_url.to_string(),
        OAuthState {
            provider,
            pkce_verifier,
            nonce,
            link_vault_id: None,
        },
    ))
}

#[derive(Debug)]
pub struct TokenResult {
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub expires_at: Option<i64>,
    pub id_token_claims: Option<CoreIdTokenClaims>,
}

pub async fn exchange_code(
    provider: Provider,
    config: &Config,
    code: &str,
    pkce_verifier: Option<PkceCodeVerifier>,
    nonce: Option<&String>,
) -> Result<TokenResult, AppError> {
    let redirect = redirect_uri(config, provider)?;
    let http = http_client();

    match provider {
        Provider::Google => {
            let metadata = CoreProviderMetadata::discover_async(
                IssuerUrl::new("https://accounts.google.com".into())
                    .map_err(|e| AppError::Internal(format!("invalid issuer: {e}")))?,
                &http,
            )
            .await
            .map_err(|e| AppError::OAuthError(format!("google discovery failed: {e}")))?;

            let client = CoreClient::from_provider_metadata(
                metadata,
                ClientId::new(config.google.client_id.clone()),
                Some(ClientSecret::new(config.google.client_secret.clone())),
            )
            .set_redirect_uri(redirect);

            let token_req = client
                .exchange_code(AuthorizationCode::new(code.to_string()))?;
            let request = if let Some(verifier) = pkce_verifier {
                token_req.set_pkce_verifier(verifier)
            } else {
                token_req
            };

            let token_response = request
                .request_async(&http)
                .await
                .map_err(|e| AppError::OAuthError(format!("token exchange failed: {e}")))?;

            let id_token_claims = if let Some(id_token) = token_response.extra_fields().id_token() {
                let verifier = client.id_token_verifier();
                let nonce_from_str = nonce.as_ref().map(|s| Nonce::new(s.to_string()));
                tracing::debug!(target: "nvault::oauth", "Verifying ID token with nonce: {:?}", nonce);
                let claims = match nonce_from_str.as_ref() {
                    Some(n) => id_token.claims(&verifier, n),
                    None => id_token.claims(&verifier, &Nonce::new("".to_string())),
                }
                .map_err(|e| AppError::OAuthError(format!("id token verification failed: {e}")))?;
                Some(claims.clone())
            } else {
                None
            };

            Ok(TokenResult {
                access_token: token_response.access_token().secret().to_string(),
                refresh_token: token_response
                    .refresh_token()
                    .map(|t| t.secret().to_string()),
                expires_at: token_response
                    .expires_in()
                    .map(|d| chrono::Utc::now().timestamp() + d.as_secs() as i64),
                id_token_claims,
            })
        }
        Provider::Twitter => {
            let client = oauth2::basic::BasicClient::new(ClientId::new(config.twitter.client_id.clone()))
                .set_client_secret(ClientSecret::new(config.twitter.client_secret.clone()))
                .set_auth_uri(
                    AuthUrl::new("https://twitter.com/i/oauth2/authorize".into())
                        .map_err(|e| AppError::Internal(format!("invalid auth url: {e}")))?,
                )
                .set_token_uri(
                    TokenUrl::new("https://api.twitter.com/2/oauth2/token".into())
                        .map_err(|e| AppError::Internal(format!("invalid token url: {e}")))?,
                )
                .set_redirect_uri(redirect)
                .set_auth_type(oauth2::AuthType::RequestBody);

            let token_req = client
                .exchange_code(AuthorizationCode::new(code.to_string()));
            let request = if let Some(verifier) = pkce_verifier {
                token_req.set_pkce_verifier(verifier)
            } else {
                token_req
            };

            let token_response = request
                .request_async(&http)
                .await
                .map_err(|e| AppError::OAuthError(format!("token exchange failed: {e}")))?;

            Ok(TokenResult {
                access_token: token_response.access_token().secret().to_string(),
                refresh_token: token_response
                    .refresh_token()
                    .map(|t| t.secret().to_string()),
                expires_at: token_response
                    .expires_in()
                    .map(|d| chrono::Utc::now().timestamp() + d.as_secs() as i64),
                id_token_claims: None,
            })
        }
        Provider::GitHub => {
            let client = oauth2::basic::BasicClient::new(ClientId::new(config.github.client_id.clone()))
                .set_client_secret(ClientSecret::new(config.github.client_secret.clone()))
                .set_auth_uri(
                    AuthUrl::new("https://github.com/login/oauth/authorize".into())
                        .map_err(|e| AppError::Internal(format!("invalid auth url: {e}")))?,
                )
                .set_token_uri(
                    TokenUrl::new("https://github.com/login/oauth/access_token".into())
                        .map_err(|e| AppError::Internal(format!("invalid token url: {e}")))?,
                )
                .set_redirect_uri(redirect);

            let token_response = client
                .exchange_code(AuthorizationCode::new(code.to_string()))
                .request_async(&http)
                .await
                .map_err(|e| AppError::OAuthError(format!("token exchange failed: {e}")))?;

            Ok(TokenResult {
                access_token: token_response.access_token().secret().to_string(),
                refresh_token: token_response
                    .refresh_token()
                    .map(|t| t.secret().to_string()),
                expires_at: token_response
                    .expires_in()
                    .map(|d| chrono::Utc::now().timestamp() + d.as_secs() as i64),
                id_token_claims: None,
            })
        }
        Provider::Apple => {
            let client = oauth2::basic::BasicClient::new(ClientId::new(config.apple.client_id.clone()))
                .set_auth_uri(
                    AuthUrl::new("https://appleid.apple.com/auth/authorize".into())
                        .map_err(|e| AppError::Internal(format!("invalid auth url: {e}")))?,
                )
                .set_token_uri(
                    TokenUrl::new("https://appleid.apple.com/auth/token".into())
                        .map_err(|e| AppError::Internal(format!("invalid token url: {e}")))?,
                )
                .set_redirect_uri(redirect);

            let apple_secret = generate_apple_client_secret(config)?;
            let token_response = client
                .exchange_code(AuthorizationCode::new(code.to_string()))
                .add_extra_param("client_secret", apple_secret)
                .request_async(&http)
                .await
                .map_err(|e| AppError::OAuthError(format!("token exchange failed: {e}")))?;

            let id_token_claims = None;

            Ok(TokenResult {
                access_token: token_response.access_token().secret().to_string(),
                refresh_token: token_response
                    .refresh_token()
                    .map(|t| t.secret().to_string()),
                expires_at: token_response
                    .expires_in()
                    .map(|d| chrono::Utc::now().timestamp() + d.as_secs() as i64),
                id_token_claims,
            })
        }
    }
}

pub async fn fetch_user_info(
    provider: Provider,
    access_token: &str,
    id_token_claims: Option<&CoreIdTokenClaims>,
) -> Result<OAuthUserInfo, AppError> {
    if let Some(claims) = id_token_claims {
        let provider_id = claims.subject().to_string();
        let display_name = claims
            .name()
            .and_then(|n| n.get(None))
            .map(|s| s.to_string());
        return Ok(OAuthUserInfo {
            provider_id,
            display_name,
        });
    }

    let http = reqwest::Client::new();
    match provider {
        Provider::Twitter => {
            let resp = http
                .get("https://api.twitter.com/2/users/me")
                .bearer_auth(access_token)
                .send()
                .await
                .map_err(|e| AppError::OAuthError(e.to_string()))?;
            let data: TwitterUserResponse = resp
                .json()
                .await
                .map_err(|e| AppError::OAuthError(e.to_string()))?;
            Ok(OAuthUserInfo {
                provider_id: data.data.id,
                display_name: data.data.username.or(data.data.name),
            })
        }
        Provider::GitHub => {
            let resp = http
                .get("https://api.github.com/user")
                .bearer_auth(access_token)
                .header("User-Agent", "nvault")
                .send()
                .await
                .map_err(|e| AppError::OAuthError(e.to_string()))?;
            let data: GitHubUser = resp
                .json()
                .await
                .map_err(|e| AppError::OAuthError(e.to_string()))?;
            Ok(OAuthUserInfo {
                provider_id: data.id.to_string(),
                display_name: data.login.or(data.name),
            })
        }
        _ => Err(AppError::OAuthError(
            "no id token claims and no userinfo endpoint".into(),
        )),
    }
}

fn generate_apple_client_secret(config: &Config) -> Result<String, AppError> {
    use sha2::{Digest, Sha256};

    let private_key_pem = std::fs::read_to_string(&config.apple.private_key_path)
        .map_err(|e| AppError::Internal(format!("failed to read apple private key: {e}")))?;

    let header = serde_json::json!({
        "alg": "ES256",
        "kid": config.apple.key_id,
    });
    let now = chrono::Utc::now().timestamp();
    let payload = serde_json::json!({
        "iss": config.apple.team_id,
        "iat": now,
        "exp": now + 15777000,
        "aud": "https://appleid.apple.com",
        "sub": config.apple.client_id,
    });

    let header_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(serde_json::to_vec(&header).unwrap());
    let payload_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(serde_json::to_vec(&payload).unwrap());

    let signing_input = format!("{header_b64}.{payload_b64}");
    let signing_input_bytes = signing_input.as_bytes();

    let private_key = ec_key_from_pem(&private_key_pem)?;
    let signature: ecdsa::Signature<p256::NistP256> =
        private_key.sign(&Sha256::digest(signing_input_bytes));

    let sig_b64 =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(signature.to_bytes());

    Ok(format!("{signing_input}.{sig_b64}"))
}

fn ec_key_from_pem(pem_str: &str) -> Result<ecdsa::SigningKey<p256::NistP256>, AppError> {
    use ecdsa::SigningKey;
    use p256::pkcs8::DecodePrivateKey;
    use p256::NistP256;

    let key = SigningKey::<NistP256>::from_pkcs8_pem(pem_str)
        .map_err(|e| AppError::Internal(format!("failed to parse apple ecdsa key: {e}")))?;

    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_provider_from_str() {
        assert_eq!(Provider::from_str("twitter"), Some(Provider::Twitter));
        assert_eq!(Provider::from_str("google"), Some(Provider::Google));
        assert_eq!(Provider::from_str("github"), Some(Provider::GitHub));
        assert_eq!(Provider::from_str("apple"), Some(Provider::Apple));
        assert_eq!(Provider::from_str("unknown"), None);
    }

    #[test]
    fn test_provider_as_str() {
        assert_eq!(Provider::Twitter.as_str(), "twitter");
        assert_eq!(Provider::Google.as_str(), "google");
        assert_eq!(Provider::GitHub.as_str(), "github");
        assert_eq!(Provider::Apple.as_str(), "apple");
    }

    #[test]
    fn test_provider_roundtrip() {
        for provider in [Provider::Twitter, Provider::Google, Provider::GitHub, Provider::Apple] {
            assert_eq!(Provider::from_str(provider.as_str()), Some(provider));
        }
    }
}
