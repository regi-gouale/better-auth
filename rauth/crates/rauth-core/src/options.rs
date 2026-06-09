use std::sync::Arc;


#[derive(Clone)]
pub struct BetterAuthOptions {
    /// Base URL (e.g. "https://example.com")
    pub base_url: BaseUrlConfig,
    /// Base path for auth routes (default: "/api/auth")
    pub base_path: String,
    /// Secret for signing cookies and tokens
    pub secret: String,
    /// Session configuration
    pub session: SessionConfig,
    /// Email/password authentication
    pub email_and_password: EmailAndPasswordConfig,
    /// Trusted origins for CSRF protection
    pub trusted_origins: TrustedOrigins,
    /// Rate limiting
    pub rate_limit: RateLimitConfig,
    /// Social providers
    pub social_providers: Vec<Arc<dyn crate::plugin::SocialProvider>>,
    /// Plugins
    pub plugins: Vec<Arc<dyn crate::plugin::AuthPlugin>>,
    /// 2FA configuration
    pub two_factor: TwoFactorConfig,
    /// Email sender (for verification, password reset)
    pub email_sender: Option<Arc<dyn EmailSender>>,
    /// Password configuration
    pub password: PasswordConfig,
    /// Whether to skip CSRF check
    pub skip_csrf_check: bool,
    /// Whether to skip origin check
    pub skip_origin_check: bool,
}

impl Default for BetterAuthOptions {
    fn default() -> Self {
        Self {
            base_url: BaseUrlConfig::Static("http://localhost:3000".to_string()),
            base_path: "/api/auth".to_string(),
            secret: String::new(),
            session: SessionConfig::default(),
            email_and_password: EmailAndPasswordConfig::default(),
            trusted_origins: TrustedOrigins::Static(vec![]),
            rate_limit: RateLimitConfig::default(),
            social_providers: vec![],
            plugins: vec![],
            two_factor: TwoFactorConfig::default(),
            email_sender: None,
            password: PasswordConfig::default(),
            skip_csrf_check: false,
            skip_origin_check: false,
        }
    }
}

#[derive(Debug, Clone)]
pub enum BaseUrlConfig {
    Static(String),
    Dynamic {
        allowed_hosts: Vec<String>,
        fallback: Option<String>,
        protocol: DynamicProtocol,
    },
}

impl BaseUrlConfig {
    pub fn is_dynamic(&self) -> bool {
        matches!(self, BaseUrlConfig::Dynamic { .. })
    }

    pub fn as_static(&self) -> Option<&str> {
        match self {
            BaseUrlConfig::Static(s) => Some(s.as_str()),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub enum DynamicProtocol {
    Http,
    Https,
    #[default]
    Auto,
}

#[derive(Clone)]
pub enum TrustedOrigins {
    Static(Vec<String>),
    Dynamic(Arc<dyn Fn() -> Vec<String> + Send + Sync>),
}

impl std::fmt::Debug for TrustedOrigins {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TrustedOrigins::Static(v) => write!(f, "TrustedOrigins::Static({:?})", v),
            TrustedOrigins::Dynamic(_) => write!(f, "TrustedOrigins::Dynamic(...)"),
        }
    }
}

impl Default for TrustedOrigins {
    fn default() -> Self {
        TrustedOrigins::Static(vec![])
    }
}

#[derive(Debug, Clone)]
pub struct SessionConfig {
    /// Session expiry in seconds (default: 7 days)
    pub expires_in: i64,
    /// How often to update session age (seconds, default: 1 day)
    pub update_age: i64,
    /// Fresh session max age in seconds (default: 10 min)
    pub fresh_age: i64,
    /// Cookie cache config
    pub cookie_cache: Option<CookieCacheConfig>,
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            expires_in: 60 * 60 * 24 * 7, // 7 days
            update_age: 60 * 60 * 24,      // 1 day
            fresh_age: 60 * 10,             // 10 minutes
            cookie_cache: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct CookieCacheConfig {
    pub enabled: bool,
    pub max_age: i64,
    pub refresh_cache: bool,
}

#[derive(Debug, Clone)]
pub struct EmailAndPasswordConfig {
    pub enabled: bool,
    pub disable_sign_up: bool,
    pub require_email_verification: bool,
    pub auto_sign_in: bool,
    pub min_password_length: usize,
    pub max_password_length: usize,
    pub send_verification_on_sign_up: bool,
    pub send_reset_password: Option<Arc<dyn SendResetPassword>>,
    pub send_verification_email: Option<Arc<dyn SendVerificationEmail>>,
}

impl Default for EmailAndPasswordConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            disable_sign_up: false,
            require_email_verification: false,
            auto_sign_in: true,
            min_password_length: 8,
            max_password_length: 128,
            send_verification_on_sign_up: false,
            send_reset_password: None,
            send_verification_email: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct PasswordConfig {
    pub min_length: usize,
    pub max_length: usize,
}

impl Default for PasswordConfig {
    fn default() -> Self {
        Self {
            min_length: 8,
            max_length: 128,
        }
    }
}

#[derive(Debug, Clone)]
pub struct RateLimitConfig {
    pub enabled: bool,
    pub window: u64,   // seconds
    pub max: u64,      // max requests per window
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            window: 60,
            max: 100,
        }
    }
}

#[derive(Debug, Clone)]
pub struct TwoFactorConfig {
    pub enabled: bool,
    pub otp_expiry_seconds: u64,
    pub trust_device_max_age_seconds: u64,
    pub otp_digits: usize,
    pub issuer: String,
}

impl Default for TwoFactorConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            otp_expiry_seconds: 600,
            trust_device_max_age_seconds: 60 * 60 * 24 * 30,
            otp_digits: 6,
            issuer: "rauth".to_string(),
        }
    }
}

#[async_trait::async_trait]
pub trait SendResetPassword: Send + Sync + std::fmt::Debug {
    async fn send(
        &self,
        user: &crate::models::user::User,
        url: &str,
        token: &str,
    ) -> anyhow::Result<()>;
}

#[async_trait::async_trait]
pub trait SendVerificationEmail: Send + Sync + std::fmt::Debug {
    async fn send(
        &self,
        user: &crate::models::user::User,
        url: &str,
        token: &str,
    ) -> anyhow::Result<()>;
}

#[async_trait::async_trait]
pub trait EmailSender: Send + Sync + std::fmt::Debug {
    async fn send(&self, to: &str, subject: &str, body: &str) -> anyhow::Result<()>;
}
