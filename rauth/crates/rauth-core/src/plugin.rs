use std::{any::Any, collections::HashMap, sync::Arc};
use async_trait::async_trait;
use serde_json::Value;

use crate::context::AuthContext;

/// Trait that all authentication plugins must implement
#[async_trait]
pub trait AuthPlugin: Send + Sync {
    fn id(&self) -> &'static str;
    fn version(&self) -> Option<&'static str> {
        None
    }

    fn as_any(&self) -> &dyn Any;

    async fn init(&self, _context: Arc<AuthContext>) -> anyhow::Result<()> {
        Ok(())
    }
}

/// OAuth2/Social provider trait
#[async_trait]
pub trait SocialProvider: Send + Sync + std::fmt::Debug {
    fn id(&self) -> &'static str;
    fn name(&self) -> &'static str;

    async fn create_authorization_url(
        &self,
        params: AuthorizationUrlParams,
    ) -> anyhow::Result<AuthorizationUrl>;

    async fn validate_authorization_code(
        &self,
        params: ValidateAuthCodeParams,
    ) -> anyhow::Result<OAuth2Tokens>;

    async fn get_user_info(
        &self,
        tokens: &OAuth2Tokens,
    ) -> anyhow::Result<OAuth2UserInfo>;
}

#[derive(Debug, Clone)]
pub struct AuthorizationUrlParams {
    pub redirect_uri: String,
    pub state: String,
    pub code_verifier: Option<String>,
    pub scopes: Vec<String>,
    pub login_hint: Option<String>,
}

#[derive(Debug, Clone)]
pub struct AuthorizationUrl {
    pub url: String,
    pub code_verifier: Option<String>,
    pub state: String,
}

#[derive(Debug, Clone)]
pub struct ValidateAuthCodeParams {
    pub code: String,
    pub code_verifier: Option<String>,
    pub redirect_uri: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct OAuth2Tokens {
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub id_token: Option<String>,
    pub expires_in: Option<u64>,
    pub scope: Option<String>,
    pub token_type: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct OAuth2UserInfo {
    pub id: String,
    pub email: Option<String>,
    pub email_verified: Option<bool>,
    pub name: Option<String>,
    pub image: Option<String>,
    pub raw: HashMap<String, Value>,
}
