// Built-in OAuth2 providers for rauth.
// Implement the SocialProvider trait for popular providers.

use async_trait::async_trait;
use std::collections::HashMap;
use reqwest::Client;
use rauth_core::plugin::{
    AuthorizationUrl, AuthorizationUrlParams, OAuth2Tokens, OAuth2UserInfo,
    SocialProvider, ValidateAuthCodeParams,
};

/// GitHub OAuth2 provider
#[derive(Debug)]
pub struct GitHub {
    pub client_id: String,
    pub client_secret: String,
    pub scopes: Vec<String>,
}

impl GitHub {
    pub fn new(client_id: impl Into<String>, client_secret: impl Into<String>) -> Self {
        Self {
            client_id: client_id.into(),
            client_secret: client_secret.into(),
            scopes: vec!["user:email".to_string()],
        }
    }
}

#[async_trait]
impl SocialProvider for GitHub {
    fn id(&self) -> &'static str { "github" }
    fn name(&self) -> &'static str { "GitHub" }

    async fn create_authorization_url(&self, params: AuthorizationUrlParams) -> anyhow::Result<AuthorizationUrl> {
        let scopes = if params.scopes.is_empty() {
            self.scopes.clone()
        } else {
            params.scopes
        };

        let url = format!(
            "https://github.com/login/oauth/authorize?client_id={}&redirect_uri={}&scope={}&state={}",
            self.client_id,
            urlencoding_encode(&params.redirect_uri),
            scopes.join(","),
            params.state,
        );

        Ok(AuthorizationUrl {
            url,
            code_verifier: None,
            state: params.state,
        })
    }

    async fn validate_authorization_code(&self, params: ValidateAuthCodeParams) -> anyhow::Result<OAuth2Tokens> {
        let client = Client::new();
        let resp = client
            .post("https://github.com/login/oauth/access_token")
            .header("Accept", "application/json")
            .json(&serde_json::json!({
                "client_id": self.client_id,
                "client_secret": self.client_secret,
                "code": params.code,
                "redirect_uri": params.redirect_uri,
            }))
            .send()
            .await?
            .json::<serde_json::Value>()
            .await?;

        let access_token = resp["access_token"].as_str()
            .ok_or_else(|| anyhow::anyhow!("No access token in response"))?
            .to_string();

        Ok(OAuth2Tokens {
            access_token,
            refresh_token: None,
            id_token: None,
            expires_in: None,
            scope: resp["scope"].as_str().map(String::from),
            token_type: resp["token_type"].as_str().unwrap_or("bearer").to_string(),
        })
    }

    async fn get_user_info(&self, tokens: &OAuth2Tokens) -> anyhow::Result<OAuth2UserInfo> {
        let client = Client::new();

        let user: serde_json::Value = client
            .get("https://api.github.com/user")
            .header("Authorization", format!("Bearer {}", tokens.access_token))
            .header("User-Agent", "rauth/0.1")
            .send()
            .await?
            .json()
            .await?;

        // Get emails
        let emails: Vec<serde_json::Value> = client
            .get("https://api.github.com/user/emails")
            .header("Authorization", format!("Bearer {}", tokens.access_token))
            .header("User-Agent", "rauth/0.1")
            .send()
            .await?
            .json()
            .await
            .unwrap_or_default();

        let primary_email = emails.iter()
            .find(|e| e["primary"].as_bool().unwrap_or(false))
            .and_then(|e| e["email"].as_str())
            .map(String::from);

        let email_verified = emails.iter()
            .find(|e| e["primary"].as_bool().unwrap_or(false))
            .and_then(|e| e["verified"].as_bool());

        let id = user["id"].as_i64()
            .map(|i| i.to_string())
            .or_else(|| user["id"].as_str().map(String::from))
            .unwrap_or_default();

        Ok(OAuth2UserInfo {
            id,
            email: primary_email.or_else(|| user["email"].as_str().map(String::from)),
            email_verified,
            name: user["name"].as_str().map(String::from),
            image: user["avatar_url"].as_str().map(String::from),
            raw: user.as_object().cloned().unwrap_or_default()
                .into_iter()
                .map(|(k, v)| (k, v))
                .collect(),
        })
    }
}

/// Google OAuth2 provider
#[derive(Debug)]
pub struct Google {
    pub client_id: String,
    pub client_secret: String,
    pub scopes: Vec<String>,
}

impl Google {
    pub fn new(client_id: impl Into<String>, client_secret: impl Into<String>) -> Self {
        Self {
            client_id: client_id.into(),
            client_secret: client_secret.into(),
            scopes: vec![
                "openid".to_string(),
                "email".to_string(),
                "profile".to_string(),
            ],
        }
    }
}

#[async_trait]
impl SocialProvider for Google {
    fn id(&self) -> &'static str { "google" }
    fn name(&self) -> &'static str { "Google" }

    async fn create_authorization_url(&self, params: AuthorizationUrlParams) -> anyhow::Result<AuthorizationUrl> {
        let scopes = if params.scopes.is_empty() {
            self.scopes.clone()
        } else {
            params.scopes
        };

        let url = format!(
            "https://accounts.google.com/o/oauth2/v2/auth?client_id={}&redirect_uri={}&response_type=code&scope={}&state={}&access_type=offline",
            self.client_id,
            urlencoding_encode(&params.redirect_uri),
            scopes.join(" "),
            params.state,
        );

        Ok(AuthorizationUrl {
            url,
            code_verifier: None,
            state: params.state,
        })
    }

    async fn validate_authorization_code(&self, params: ValidateAuthCodeParams) -> anyhow::Result<OAuth2Tokens> {
        let client = Client::new();
        let resp: serde_json::Value = client
            .post("https://oauth2.googleapis.com/token")
            .form(&[
                ("client_id", self.client_id.as_str()),
                ("client_secret", self.client_secret.as_str()),
                ("code", params.code.as_str()),
                ("grant_type", "authorization_code"),
                ("redirect_uri", params.redirect_uri.as_str()),
            ])
            .send()
            .await?
            .json()
            .await?;

        Ok(OAuth2Tokens {
            access_token: resp["access_token"].as_str().unwrap_or("").to_string(),
            refresh_token: resp["refresh_token"].as_str().map(String::from),
            id_token: resp["id_token"].as_str().map(String::from),
            expires_in: resp["expires_in"].as_u64(),
            scope: resp["scope"].as_str().map(String::from),
            token_type: resp["token_type"].as_str().unwrap_or("Bearer").to_string(),
        })
    }

    async fn get_user_info(&self, tokens: &OAuth2Tokens) -> anyhow::Result<OAuth2UserInfo> {
        let client = Client::new();
        let user: serde_json::Value = client
            .get("https://www.googleapis.com/oauth2/v2/userinfo")
            .header("Authorization", format!("Bearer {}", tokens.access_token))
            .send()
            .await?
            .json()
            .await?;

        Ok(OAuth2UserInfo {
            id: user["id"].as_str().unwrap_or("").to_string(),
            email: user["email"].as_str().map(String::from),
            email_verified: user["verified_email"].as_bool(),
            name: user["name"].as_str().map(String::from),
            image: user["picture"].as_str().map(String::from),
            raw: user.as_object().cloned().unwrap_or_default()
                .into_iter()
                .collect(),
        })
    }
}

fn urlencoding_encode(s: &str) -> String {
    s.chars().flat_map(|c| {
        if c.is_alphanumeric() || c == '-' || c == '_' || c == '.' || c == '~' {
            vec![c.to_string()]
        } else {
            vec![format!("%{:02X}", c as u32)]
        }
    }).collect()
}
