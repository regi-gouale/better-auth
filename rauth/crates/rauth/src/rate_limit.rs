use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use rauth_core::options::RateLimitConfig;
use rauth_core::error::AuthError;

struct RateLimitEntry {
    count: u64,
    window_start: Instant,
}

pub struct RateLimiter {
    config: RateLimitConfig,
    store: Mutex<HashMap<String, RateLimitEntry>>,
}

impl RateLimiter {
    pub fn new(config: RateLimitConfig) -> Self {
        Self {
            config,
            store: Mutex::new(HashMap::new()),
        }
    }

    pub fn check(&self, key: &str) -> Result<(), AuthError> {
        if !self.config.enabled {
            return Ok(());
        }

        let window = Duration::from_secs(self.config.window);
        let max = self.config.max;
        let now = Instant::now();

        let mut store = self.store.lock().unwrap();
        let entry = store.entry(key.to_string()).or_insert(RateLimitEntry {
            count: 0,
            window_start: now,
        });

        if now.duration_since(entry.window_start) > window {
            entry.count = 0;
            entry.window_start = now;
        }

        entry.count += 1;
        if entry.count > max {
            Err(AuthError::TooManyRequests)
        } else {
            Ok(())
        }
    }
}
