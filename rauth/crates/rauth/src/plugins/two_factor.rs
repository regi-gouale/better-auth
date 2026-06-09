use std::any::Any;

use axum::http::HeaderMap;
use chrono::Utc;
use rauth_core::{context::AuthContext, options::TwoFactorConfig, plugin::AuthPlugin};
use rauth_cookies::{builder::CookieOptions, utils::{parse_cookies, sign_cookie_value, unsign_cookie_value}};

#[derive(Debug, Clone, Default)]
pub struct TwoFactorPlugin;

impl TwoFactorPlugin {
    pub fn new() -> Self {
        Self
    }

    pub fn cookie_name() -> &'static str {
        "better-auth.two_factor_trust"
    }

    pub fn challenge_identifier(token: &str) -> String {
        format!("2fa_challenge:{}", token)
    }

    pub fn trust_cookie_value(user_id: &str) -> String {
        user_id.to_string()
    }

    pub fn build_trust_cookie(secret: &str, user_id: &str, config: &TwoFactorConfig) -> Option<CookieOptions> {
        let signed = sign_cookie_value(&Self::trust_cookie_value(user_id), secret).ok()?;
        let mut cookie = CookieOptions::new(Self::cookie_name(), signed);
        cookie.max_age = Some(config.trust_device_max_age_seconds as i64);
        cookie.http_only = true;
        cookie.same_site = rauth_cookies::builder::SameSite::Lax;
        cookie.secure = true;
        Some(cookie)
    }

    pub fn is_trusted_device(secret: &str, headers: &HeaderMap, user_id: &str) -> bool {
        let cookie_header = headers
            .get("cookie")
            .and_then(|value| value.to_str().ok())
            .unwrap_or("");

        let cookies = parse_cookies(cookie_header);
        let Some(signed_value) = cookies.get(Self::cookie_name()) else {
            return false;
        };

        match unsign_cookie_value(signed_value, secret) {
            Ok(Some(value)) => value == user_id,
            _ => false,
        }
    }

    pub fn otp_window(_config: &TwoFactorConfig) -> i64 {
        1
    }

    pub fn current_timestamp() -> chrono::DateTime<Utc> {
        Utc::now()
    }
}

#[async_trait::async_trait]
impl AuthPlugin for TwoFactorPlugin {
    fn id(&self) -> &'static str {
        "two-factor"
    }

    fn as_any(&self) -> &dyn Any {
        self
    }

    async fn init(&self, _context: std::sync::Arc<AuthContext>) -> anyhow::Result<()> {
        Ok(())
    }
}