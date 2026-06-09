use std::sync::Arc;
use rauth_core::{context::AuthContext, options::BetterAuthOptions};
use rauth_db::internal_adapter::InternalAdapter;
use crate::rate_limit::RateLimiter;

/// Extended runtime context with all services.
#[derive(Clone)]
pub struct AppContext {
    pub auth: Arc<AuthContext>,
    pub db: Arc<InternalAdapter>,
    pub rate_limiter: Arc<RateLimiter>,
}

impl AppContext {
    pub fn new(
        auth: AuthContext,
        db: InternalAdapter,
        rate_limiter: RateLimiter,
    ) -> Self {
        Self {
            auth: Arc::new(auth),
            db: Arc::new(db),
            rate_limiter: Arc::new(rate_limiter),
        }
    }

    pub fn secret(&self) -> &str {
        &self.auth.secret
    }

    pub fn base_path(&self) -> &str {
        &self.auth.base_path
    }
}
