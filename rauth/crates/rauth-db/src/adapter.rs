use async_trait::async_trait;
use chrono::{DateTime, Utc};
use thiserror::Error;
use rauth_core::models::{
    account::Account,
    session::Session,
    two_factor::TwoFactor,
    user::User,
    verification::Verification,
    rate_limit::RateLimit,
};

#[derive(Debug, Error)]
pub enum DbAdapterError {
    #[error("Database error: {0}")]
    Db(String),
    #[error("Not found")]
    NotFound,
    #[error("Duplicate key: {0}")]
    DuplicateKey(String),
}

/// Core database adapter trait.
/// Implement this for each database backend (SQLite, PostgreSQL, MySQL, etc.)
#[async_trait]
pub trait DbAdapter: Send + Sync + 'static {
    // ─── User ───────────────────────────────────────────────────────────────

    async fn create_user(&self, user: User) -> Result<User, DbAdapterError>;
    async fn find_user_by_id(&self, id: &str) -> Result<Option<User>, DbAdapterError>;
    async fn find_user_by_email(&self, email: &str) -> Result<Option<User>, DbAdapterError>;
    async fn update_user(&self, id: &str, data: UpdateUserData) -> Result<User, DbAdapterError>;
    async fn delete_user(&self, id: &str) -> Result<(), DbAdapterError>;

    // ─── Session ─────────────────────────────────────────────────────────────

    async fn create_session(&self, session: Session) -> Result<Session, DbAdapterError>;
    async fn find_session_by_token(&self, token: &str) -> Result<Option<SessionWithUser>, DbAdapterError>;
    async fn find_sessions_by_user_id(&self, user_id: &str) -> Result<Vec<Session>, DbAdapterError>;
    async fn update_session(&self, id: &str, data: UpdateSessionData) -> Result<Session, DbAdapterError>;
    async fn delete_session(&self, id: &str) -> Result<(), DbAdapterError>;
    async fn delete_sessions_by_user_id(&self, user_id: &str) -> Result<(), DbAdapterError>;
    async fn delete_sessions_by_user_id_except(
        &self,
        user_id: &str,
        session_id: &str,
    ) -> Result<(), DbAdapterError>;

    // ─── Account ─────────────────────────────────────────────────────────────

    async fn create_account(&self, account: Account) -> Result<Account, DbAdapterError>;
    async fn find_account(&self, provider_id: &str, account_id: &str) -> Result<Option<Account>, DbAdapterError>;
    async fn find_accounts_by_user_id(&self, user_id: &str) -> Result<Vec<Account>, DbAdapterError>;
    async fn update_account(&self, id: &str, data: UpdateAccountData) -> Result<Account, DbAdapterError>;
    async fn delete_account(&self, provider_id: &str, account_id: &str) -> Result<(), DbAdapterError>;

    // ─── Verification ────────────────────────────────────────────────────────

    async fn create_verification(&self, v: Verification) -> Result<Verification, DbAdapterError>;
    async fn find_verification_by_identifier(&self, identifier: &str) -> Result<Option<Verification>, DbAdapterError>;
    async fn delete_verification_by_identifier(&self, identifier: &str) -> Result<(), DbAdapterError>;
    async fn delete_expired_verifications(&self) -> Result<(), DbAdapterError>;

    // ─── Two Factor ─────────────────────────────────────────────────────────

    async fn create_two_factor(&self, two_factor: TwoFactor) -> Result<TwoFactor, DbAdapterError>;
    async fn find_two_factor_by_user_id(&self, user_id: &str) -> Result<Option<TwoFactor>, DbAdapterError>;
    async fn update_two_factor(&self, id: &str, data: UpdateTwoFactorData) -> Result<TwoFactor, DbAdapterError>;
    async fn delete_two_factor_by_user_id(&self, user_id: &str) -> Result<(), DbAdapterError>;

    // ─── Rate Limit ──────────────────────────────────────────────────────────

    async fn get_rate_limit(&self, key: &str) -> Result<Option<RateLimit>, DbAdapterError>;
    async fn upsert_rate_limit(&self, key: &str, count: i64, window_start: DateTime<Utc>) -> Result<RateLimit, DbAdapterError>;
    async fn delete_rate_limit(&self, key: &str) -> Result<(), DbAdapterError>;
}

// Re-export types that implementations need
pub use rauth_core::models::session::SessionWithUser;

#[derive(Debug, Default, Clone)]
pub struct UpdateUserData {
    pub name: Option<String>,
    pub email: Option<String>,
    pub email_verified: Option<bool>,
    pub image: Option<Option<String>>,
}

#[derive(Debug, Default, Clone)]
pub struct UpdateSessionData {
    pub expires_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Default, Clone)]
pub struct UpdateAccountData {
    pub access_token: Option<Option<String>>,
    pub refresh_token: Option<Option<String>>,
    pub access_token_expires_at: Option<Option<DateTime<Utc>>>,
    pub refresh_token_expires_at: Option<Option<DateTime<Utc>>>,
    pub scope: Option<Option<String>>,
    pub password: Option<Option<String>>,
}

#[derive(Debug, Default, Clone)]
pub struct UpdateTwoFactorData {
    pub secret: Option<String>,
    pub verified: Option<bool>,
}
