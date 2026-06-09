use std::sync::Arc;
use axum::Router;
use rauth_core::options::BetterAuthOptions;
use rauth_db::{adapter::DbAdapter, internal_adapter::InternalAdapter, sqlite::SqliteAdapter};
use crate::{
    context::AppContext,
    rate_limit::RateLimiter,
    router::build_router,
};

pub struct RAuth {
    pub router: Router,
    pub ctx: Arc<AppContext>,
}

impl RAuth {
    pub fn router(self) -> Router {
        self.router
    }
}

/// Build the rauth instance from options and a database adapter.
pub async fn rauth(
    options: BetterAuthOptions,
    adapter: Arc<dyn DbAdapter>,
) -> anyhow::Result<RAuth> {
    // Resolve base URL
    let base_url = match &options.base_url {
        rauth_core::options::BaseUrlConfig::Static(url) => url.clone(),
        rauth_core::options::BaseUrlConfig::Dynamic { fallback, .. } => {
            fallback.clone().unwrap_or_else(|| "http://localhost:3000".to_string())
        }
    };

    // Compute trusted origins
    let mut trusted_origins = vec![base_url.clone()];
    if let rauth_core::options::TrustedOrigins::Static(origins) = &options.trusted_origins {
        trusted_origins.extend(origins.iter().cloned());
    }

    // Build auth context
    let auth_ctx = rauth_core::context::AuthContext::new(options.clone(), base_url, trusted_origins);

    // Build internal adapter
    let internal = InternalAdapter::new(adapter, options.session.clone());

    // Build rate limiter
    let rate_limiter = RateLimiter::new(options.rate_limit.clone());

    let ctx = Arc::new(AppContext::new(auth_ctx, internal, rate_limiter));

    // Build the Axum router
    let router = build_router(ctx.clone());

    Ok(RAuth { router, ctx })
}
