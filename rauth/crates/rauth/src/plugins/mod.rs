use std::sync::Arc;

use rauth_core::context::AuthContext;
use rauth_core::plugin::AuthPlugin;

pub mod two_factor;

#[derive(Clone)]
pub struct PluginRegistry {
    plugins: Vec<Arc<dyn AuthPlugin>>,
}

impl PluginRegistry {
	pub async fn new(plugins: Vec<Arc<dyn AuthPlugin>>, auth: Arc<AuthContext>) -> anyhow::Result<Self> {
	    for plugin in &plugins {
	        plugin.init(auth.clone()).await?;
	    }

	    Ok(Self { plugins })
	}

	pub fn all(&self) -> &[Arc<dyn AuthPlugin>] {
	    &self.plugins
	}

	pub fn find<T: 'static>(&self) -> Option<&T> {
	    self.plugins
	        .iter()
	        .find_map(|plugin| plugin.as_any().downcast_ref::<T>())
	}
}

pub use two_factor::TwoFactorPlugin;
