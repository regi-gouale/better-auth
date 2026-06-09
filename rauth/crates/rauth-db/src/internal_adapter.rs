use std::sync::Arc;

use chrono::{Duration, Utc};
use rauth_core::{
    error::AuthError,
    models::{account::Account, session::Session, two_factor::TwoFactor, user::User, verification::Verification},
    options::SessionConfig,
};
use crate::adapter::{DbAdapter, DbAdapterError, SessionWithUser, UpdateSessionData, UpdateTwoFactorData, UpdateUserData};
use rauth_crypto::utils::generate_id;

/// Higher-level adapter wrapping `DbAdapter` with business logic.
/// Mirrors TypeScript's `createInternalAdapter`.
pub struct InternalAdapter {
    adapter: Arc<dyn DbAdapter>,
    session_config: SessionConfig,
}

impl InternalAdapter {
    pub fn new(adapter: Arc<dyn DbAdapter>, session_config: SessionConfig) -> Self {
        Self { adapter, session_config }
    }

    /// Access the raw DbAdapter for operations not covered by InternalAdapter helpers.
    pub fn adapter(&self) -> &dyn DbAdapter {
        self.adapter.as_ref()
    }

    // ─── Session ─────────────────────────────────────────────────────────────

    /// Find a session by token, refresh expiry if needed, return (session, user).
    pub async fn find_session(
        &self,
        token: &str,
    ) -> Result<Option<SessionWithUser>, AuthError> {
        let result = self
            .adapter
            .find_session_by_token(token)
            .await
            .map_err(|e| AuthError::DatabaseError(e.to_string()))?;

        let Some(sw) = result else {
            return Ok(None);
        };

        if sw.session.is_expired() {
            let _ = self.adapter.delete_session(&sw.session.id).await;
            return Ok(None);
        }

        Ok(Some(sw))
    }

    /// Create a new session for a user.
    pub async fn create_session(
        &self,
        user_id: &str,
        ip_address: Option<String>,
        user_agent: Option<String>,
        remember_me: bool,
    ) -> Result<Session, AuthError> {
        let expires_in = if remember_me {
            self.session_config.expires_in
        } else {
            // Non-persistent: expire when browser closes (set small expiry)
            60 * 60 * 24 // 24h
        };

        let token = generate_id();
        let now = Utc::now();
        let session = Session {
            id: generate_id(),
            user_id: user_id.to_string(),
            token,
            expires_at: now + Duration::seconds(expires_in),
            ip_address,
            user_agent,
            created_at: now,
            updated_at: now,
        };

        self.adapter
            .create_session(session)
            .await
            .map_err(|e| AuthError::DatabaseError(e.to_string()))
    }

    /// Refresh a session's expiry date if update_age has passed.
    pub async fn refresh_session_if_needed(&self, session: &Session) -> Result<(), AuthError> {
        let update_age = Duration::seconds(self.session_config.update_age);
        let now = Utc::now();
        if now - session.updated_at > update_age {
            let new_expiry = now + Duration::seconds(self.session_config.expires_in);
            self.adapter
                .update_session(&session.id, UpdateSessionData { expires_at: Some(new_expiry) })
                .await
                .map_err(|e| AuthError::DatabaseError(e.to_string()))?;
        }
        Ok(())
    }

    /// Delete a session by its token.
    pub async fn delete_session_by_token(&self, token: &str) -> Result<(), AuthError> {
        let session = self.adapter.find_session_by_token(token).await
            .map_err(|e| AuthError::DatabaseError(e.to_string()))?;
        if let Some(sw) = session {
            self.adapter.delete_session(&sw.session.id).await
                .map_err(|e| AuthError::DatabaseError(e.to_string()))?;
        }
        Ok(())
    }

    // ─── User ────────────────────────────────────────────────────────────────

    pub async fn find_user_by_email(&self, email: &str) -> Result<Option<User>, AuthError> {
        self.adapter
            .find_user_by_email(&email.to_lowercase())
            .await
            .map_err(|e| AuthError::DatabaseError(e.to_string()))
    }

    pub async fn find_user_by_id(&self, id: &str) -> Result<Option<User>, AuthError> {
        self.adapter
            .find_user_by_id(id)
            .await
            .map_err(|e| AuthError::DatabaseError(e.to_string()))
    }

    pub async fn create_user(&self, user: User) -> Result<User, AuthError> {
        self.adapter
            .create_user(user)
            .await
            .map_err(|e| match e {
                DbAdapterError::DuplicateKey(_) => AuthError::UserAlreadyExists,
                other => AuthError::DatabaseError(other.to_string()),
            })
    }

    pub async fn update_user(&self, id: &str, data: UpdateUserData) -> Result<User, AuthError> {
        self.adapter
            .update_user(id, data)
            .await
            .map_err(|e| AuthError::DatabaseError(e.to_string()))
    }

    // ─── Account ─────────────────────────────────────────────────────────────

    pub async fn find_account(
        &self,
        provider_id: &str,
        account_id: &str,
    ) -> Result<Option<Account>, AuthError> {
        self.adapter
            .find_account(provider_id, account_id)
            .await
            .map_err(|e| AuthError::DatabaseError(e.to_string()))
    }

    pub async fn find_credential_account(&self, user_id: &str) -> Result<Option<Account>, AuthError> {
        let accounts = self
            .adapter
            .find_accounts_by_user_id(user_id)
            .await
            .map_err(|e| AuthError::DatabaseError(e.to_string()))?;
        Ok(accounts.into_iter().find(|a| a.provider_id == "credential"))
    }

    pub async fn create_account(&self, account: Account) -> Result<Account, AuthError> {
        self.adapter
            .create_account(account)
            .await
            .map_err(|e| AuthError::DatabaseError(e.to_string()))
    }

    pub async fn find_accounts_by_user_id(&self, user_id: &str) -> Result<Vec<Account>, AuthError> {
        self.adapter
            .find_accounts_by_user_id(user_id)
            .await
            .map_err(|e| AuthError::DatabaseError(e.to_string()))
    }

    // ─── Verification ────────────────────────────────────────────────────────

    pub async fn create_verification(&self, v: Verification) -> Result<Verification, AuthError> {
        self.adapter
            .create_verification(v)
            .await
            .map_err(|e| AuthError::DatabaseError(e.to_string()))
    }

    pub async fn find_verification_by_identifier(
        &self,
        identifier: &str,
    ) -> Result<Option<Verification>, AuthError> {
        let v = self
            .adapter
            .find_verification_by_identifier(identifier)
            .await
            .map_err(|e| AuthError::DatabaseError(e.to_string()))?;
        // Check expiry
        if let Some(ref v) = v {
            if v.is_expired() {
                let _ = self.adapter.delete_verification_by_identifier(identifier).await;
                return Ok(None);
            }
        }
        Ok(v)
    }

    pub async fn delete_verification_by_identifier(&self, identifier: &str) -> Result<(), AuthError> {
        self.adapter
            .delete_verification_by_identifier(identifier)
            .await
            .map_err(|e| AuthError::DatabaseError(e.to_string()))
    }

    pub async fn create_two_factor(&self, two_factor: TwoFactor) -> Result<TwoFactor, AuthError> {
        self.adapter
            .create_two_factor(two_factor)
            .await
            .map_err(|e| AuthError::DatabaseError(e.to_string()))
    }

    pub async fn find_two_factor_by_user_id(&self, user_id: &str) -> Result<Option<TwoFactor>, AuthError> {
        self.adapter
            .find_two_factor_by_user_id(user_id)
            .await
            .map_err(|e| AuthError::DatabaseError(e.to_string()))
    }

    pub async fn update_two_factor(&self, id: &str, data: UpdateTwoFactorData) -> Result<TwoFactor, AuthError> {
        self.adapter
            .update_two_factor(id, data)
            .await
            .map_err(|e| AuthError::DatabaseError(e.to_string()))
    }

    pub async fn delete_two_factor_by_user_id(&self, user_id: &str) -> Result<(), AuthError> {
        self.adapter
            .delete_two_factor_by_user_id(user_id)
            .await
            .map_err(|e| AuthError::DatabaseError(e.to_string()))
    }
}
