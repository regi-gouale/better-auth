pub mod auth;
pub mod context;
pub mod middleware;
pub mod oauth2;
pub mod plugins;
pub mod rate_limit;
pub mod router;
pub mod trusted_origins;

pub mod endpoints {
    pub mod accounts;
    pub mod email_verification;
    pub mod get_session;
    pub mod password_reset;
    pub mod sessions;
    pub mod sign_in;
    pub mod sign_out;
    pub mod sign_up;
    pub mod social;
    pub mod two_factor;
    pub mod update_user;
    pub mod health;
}

pub use auth::{rauth, RAuth};
pub use rauth_core::error::AuthError;
pub use rauth_core::options::BetterAuthOptions;
