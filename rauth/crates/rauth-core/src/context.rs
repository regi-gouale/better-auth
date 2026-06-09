use std::sync::Arc;
use crate::options::BetterAuthOptions;
use crate::plugin::SocialProvider;

/// Shared auth context, built once from options.
#[derive(Clone)]
pub struct AuthContext {
    pub options: Arc<BetterAuthOptions>,
    pub base_url: String,
    pub base_path: String,
    pub secret: String,
    pub trusted_origins: Vec<String>,
    pub social_providers: Vec<Arc<dyn SocialProvider>>,
}

impl AuthContext {
    pub fn new(options: BetterAuthOptions, base_url: String, trusted_origins: Vec<String>) -> Self {
        let secret = options.secret.clone();
        let base_path = options.base_path.clone();
        let social_providers = options.social_providers.clone();
        Self {
            options: Arc::new(options),
            base_url,
            base_path,
            secret,
            trusted_origins,
            social_providers,
        }
    }

    pub fn full_path(&self, path: &str) -> String {
        format!("{}{}", self.base_path, path)
    }
}
