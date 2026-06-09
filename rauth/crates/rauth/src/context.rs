use std::sync::Arc;
use rauth_core::context::AuthContext;
use rauth_db::internal_adapter::InternalAdapter;
use crate::rate_limit::RateLimiter;
use crate::plugins::PluginRegistry;

/// Extended runtime context with all services.
#[derive(Clone)]
pub struct AppContext {
    pub auth: Arc<AuthContext>,
    pub db: Arc<InternalAdapter>,
    pub rate_limiter: Arc<RateLimiter>,
    pub plugins: Arc<PluginRegistry>,
}

impl AppContext {
    pub fn new(
        auth: AuthContext,
        db: InternalAdapter,
        rate_limiter: RateLimiter,
        plugins: PluginRegistry,
    ) -> Self {
        Self {
            auth: Arc::new(auth),
            db: Arc::new(db),
            rate_limiter: Arc::new(rate_limiter),
            plugins: Arc::new(plugins),
        }
    }

    pub fn secret(&self) -> &str {
        &self.auth.secret
    }

    pub fn base_path(&self) -> &str {
        &self.auth.base_path
    }
}
